use std::io::Read;
use std::time::Duration;

use rv_config::Profile;
use rv_net::Protect;
use rv_vless::Address;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ping::ProbeUrl;
use crate::{Error, Proxy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Open,
    Blocked,
    Silent,
    Unknown,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::Open => "ok",
            Access::Blocked => "blocked",
            Access::Silent => "silent",
            Access::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub access: Access,
    pub detail: Option<String>,
}

impl Check {
    fn open(detail: impl Into<String>) -> Self {
        Self { access: Access::Open, detail: Some(detail.into()) }
    }
    fn blocked(detail: impl Into<String>) -> Self {
        Self { access: Access::Blocked, detail: Some(detail.into()) }
    }
    fn unknown(detail: impl Into<String>) -> Self {
        Self { access: Access::Unknown, detail: Some(detail.into()) }
    }
}

pub const SERVICES: [&str; 3] = ["chatgpt", "claude", "gemini"];

const GEMINI_CLOSED: [&str; 9] = ["RUS", "BLR", "CHN", "HKG", "MAC", "IRN", "PRK", "CUB", "SYR"];

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub key: String,
    pub url: String,
    pub deny: String,
}

impl Service {
    pub fn list(options: &Value) -> Vec<Service> {
        match options.get("services").and_then(Value::as_array) {
            Some(a) => a.iter().filter_map(Service::of).collect(),
            None => SERVICES.iter().map(|k| Service { key: k.to_string(), ..Default::default() }).collect(),
        }
    }

    fn of(v: &Value) -> Option<Service> {
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().trim().to_string();
        let s = Service { key: text("key"), url: text("url"), deny: text("deny").to_lowercase() };
        (!s.key.is_empty()).then_some(s)
    }

    fn verdict(&self, a: &Answer, url: &ProbeUrl) -> Access {
        if !self.deny.is_empty() && (url.path.to_lowercase().contains(&self.deny) || a.text().to_lowercase().contains(&self.deny)) {
            return Access::Blocked;
        }
        match a.status {
            403 | 503 if a.header("cf-mitigated").is_some_and(|v| v.eq_ignore_ascii_case("challenge")) => Access::Open,
            403 | 451 => Access::Blocked,
            429 | 500.. => Access::Unknown,
            _ => Access::Open,
        }
    }
}

pub async fn services(profile: &Profile, protect: Option<Protect>, timeout: Duration, list: &[Service]) -> Vec<(String, Access)> {
    let found = match profile.main_outbound().and_then(|ob| Proxy::build(profile, &ob.tag, protect).ok()) {
        Some(out) => {
            let checks = list.iter().map(|s| async {
                let late = if s.url.is_empty() { Access::Unknown } else { Access::Silent };
                tokio::time::timeout(timeout, check(&out, s)).await.unwrap_or(late)
            });
            tokio::task::LocalSet::new().run_until(crate::speedtest::join_all(checks)).await
        }
        None => vec![Access::Unknown; list.len()],
    };
    list.iter().map(|s| s.key.clone()).zip(found).collect()
}

pub async fn services_detailed(profile: &Profile, protect: Option<Protect>, timeout: Duration) -> Vec<(&'static str, Check)> {
    let Some(out) = profile.main_outbound().and_then(|ob| Proxy::build(profile, &ob.tag, protect).ok()) else {
        return SERVICES.iter().map(|s| (*s, Check::unknown("профиль не поддерживается"))).collect();
    };
    let out = &out;
    tokio::task::LocalSet::new()
        .run_until(async {
            let (a, b, c) = tokio::join!(
                Box::pin(within(timeout, chatgpt_check(out))),
                Box::pin(within(timeout, claude_check(out))),
                Box::pin(within(timeout, gemini_check(out)))
            );
            vec![("chatgpt", a), ("claude", b), ("gemini", c)]
        })
        .await
}

async fn within(timeout: Duration, f: impl std::future::Future<Output = Check>) -> Check {
    tokio::time::timeout(timeout, f)
        .await
        .unwrap_or_else(|_| Check::unknown("таймаут"))
}

async fn check(out: &Proxy, s: &Service) -> Access {
    match s.key.as_str() {
        _ if !s.url.is_empty() => Box::pin(site(out, s)).await.unwrap_or(Access::Silent),
        "chatgpt" => Box::pin(chatgpt_check(out)).await.access,
        "claude" => Box::pin(claude_check(out)).await.access,
        "gemini" => Box::pin(gemini_check(out)).await.access,
        _ => Access::Unknown,
    }
}

async fn site(out: &Proxy, s: &Service) -> Option<Access> {
    let mut url = ProbeUrl::parse_one(&s.url)?;
    for _ in 0..HOPS {
        let a = match send(out, "GET", &url, &[], "", !s.deny.is_empty()).await {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!("{}: {e}", s.key);
                return None;
            }
        };
        match a.header("location").filter(|_| (300..400).contains(&a.status)).and_then(|l| url.follow(l)) {
            Some(next) => url = next,
            None => {
                tracing::debug!("{}: {}", s.key, a.status);
                return Some(s.verdict(&a, &url));
            }
        }
    }
    Some(Access::Open)
}

async fn chatgpt_check(out: &Proxy) -> Check {
    let device = uuid();
    let web = request(
        out,
        "POST",
        "https://chatgpt.com/backend-anon/sentinel/chat-requirements",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://chatgpt.com"),
            ("Referer", "https://chatgpt.com/"),
            ("oai-device-id", &device),
        ],
        "{\"p\":null}",
    )
    .await;
    if let Ok(a) = &web
        && a.status == 200
        && a.text().contains("\"token\"")
    {
        return Check::open("web 200");
    }
    let api = request(out, "GET", "https://api.openai.com/v1/models", &[("Authorization", "Bearer sk-invalid")], "").await;
    match api {
        Ok(a) if a.status == 401 => Check::open("api 401"),
        Ok(a) if a.status == 403 && a.text().contains("unsupported_country") => Check::blocked("регион не поддерживается"),
        Ok(a) => {
            tracing::debug!("chatgpt: web {:?}, api {}", web.as_ref().map(|w| w.status).ok(), a.status);
            Check::unknown(format!("HTTP {}", a.status))
        }
        Err(e) => {
            tracing::debug!("chatgpt: {e}");
            Check::unknown(format!("{e}"))
        }
    }
}

async fn claude_check(out: &Proxy) -> Check {
    let r = request(
        out,
        "POST",
        "https://api.anthropic.com/v1/messages",
        &[("Content-Type", "application/json"), ("x-api-key", "sk-ant-invalid"), ("anthropic-version", "2023-06-01")],
        "{\"model\":\"claude-haiku-4-5\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}",
    )
    .await;
    match r {
        Ok(a) if a.status == 401 => Check::open("api 401"),
        Ok(a) if a.status == 403 && a.text().contains("forbidden") => Check::blocked("HTTP 403 (регион заблокирован)"),
        Ok(a) => {
            tracing::debug!("claude: {}", a.status);
            Check::unknown(format!("HTTP {}", a.status))
        }
        Err(e) => {
            tracing::debug!("claude: {e}");
            Check::unknown(format!("{e}"))
        }
    }
}

fn classify_gemini(a: &Answer) -> Check {
    match a.status {
        200 => match gemini_country(&a.text()) {
            Some(code) if GEMINI_CLOSED.contains(&code.as_str()) => {
                tracing::debug!("gemini: 200 country={code} -> blocked");
                Check::blocked(format!("регион {code}"))
            }
            Some(code) => {
                tracing::debug!("gemini: 200 country={code} -> ok");
                Check::open(format!("регион {code}"))
            }
            None => {
                tracing::debug!("gemini: 200 no country marker body_len={}", a.body.len());
                Check::unknown("нет маркера региона")
            }
        },
        403 => {
            tracing::debug!("gemini: 403 forbidden -> blocked");
            Check::blocked("HTTP 403 (IP заблокирован Google)")
        }
        429 => {
            tracing::debug!("gemini: 429 rate limited");
            Check::unknown("капча / лимит Google (429)")
        }
        301 | 302 | 303 | 307 | 308 => {
            let loc = a.header("location").unwrap_or("");
            tracing::debug!("gemini: {} loc={loc}", a.status);
            if loc.to_ascii_lowercase().contains("/sorry/") {
                Check::unknown("капча Google (/sorry) на этом IP")
            } else if loc.is_empty() {
                Check::unknown(format!("HTTP {}", a.status))
            } else {
                Check::unknown(format!("редирект HTTP {}", a.status))
            }
        }
        code => {
            tracing::debug!("gemini: status={code}");
            Check::unknown(format!("HTTP {code}"))
        }
    }
}

async fn gemini_check(out: &Proxy) -> Check {
    let r = request(out, "GET", "https://gemini.google.com/app?hl=en", &[("Cookie", "SOCS=CAI")], "").await;
    match r {
        Ok(a) => classify_gemini(&a),
        Err(e) => {
            tracing::debug!("gemini: {e}");
            Check::unknown(format!("{e}"))
        }
    }
}

fn gemini_country(page: &str) -> Option<String> {
    const MARK: &str = ",2,1,200,\"";
    let mut rest = page;
    while let Some(i) = rest.find(MARK) {
        rest = &rest[i + MARK.len()..];
        let code = rest.get(..4)?;
        if code.ends_with('"') && code[..3].bytes().all(|b| b.is_ascii_uppercase()) {
            return Some(code[..3].to_string());
        }
    }
    None
}

fn uuid() -> String {
    let mut b = [0u8; 16];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new().fill(&mut b).ok();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    crate::link::uuid(&b)
}

const LIMIT: usize = 1024 * 1024;
const HOPS: usize = 6;

async fn request(out: &Proxy, method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Result<Answer, Error> {
    let url = ProbeUrl::parse(url).ok_or_else(|| Error::Config("bad url".into()))?;
    send(out, method, &url, headers, body, true).await
}

async fn send(out: &Proxy, method: &str, url: &ProbeUrl, headers: &[(&str, &str)], body: &str, page: bool) -> Result<Answer, Error> {
    let s = Box::pin(out.connect(Address::Domain(url.host.clone()), url.port)).await?;
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip\r\nConnection: close\r\n",
        url.path,
        url.authority()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    let mut s = crate::ping::secured(s, url).await?;
    let raw = if page {
        read_http_framed(&mut s, req.as_bytes(), LIMIT).await?
    } else {
        crate::ping::answer(&mut s, req.as_bytes(), &mut false).await?.0
    };
    parse(&raw).ok_or_else(|| Error::Config("bad http answer".into()))
}

#[derive(Clone, Copy)]
enum BodyFraming {
    Chunked,
    Length(usize),
    Eof,
}

fn detect_framing(head: &[u8]) -> BodyFraming {
    let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    if lower.contains("\r\ntransfer-encoding: chunked") {
        return BodyFraming::Chunked;
    }
    for line in lower.lines().skip(1) {
        if let Some(v) = line.strip_prefix("content-length:")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            return BodyFraming::Length(n);
        }
    }
    BodyFraming::Eof
}

fn body_complete(body: &[u8], framing: BodyFraming) -> bool {
    match framing {
        BodyFraming::Length(n) => body.len() >= n,
        BodyFraming::Chunked => {
            let mut b = body;
            loop {
                let Some(nl) = b.windows(2).position(|w| w == b"\r\n") else {
                    return false;
                };
                let Some(size) = std::str::from_utf8(&b[..nl])
                    .ok()
                    .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok())
                else {
                    return false;
                };
                b = &b[nl + 2..];
                if size == 0 {
                    return b.starts_with(b"\r\n") || b.windows(4).any(|w| w == b"\r\n\r\n");
                }
                if b.len() < size + 2 {
                    return false;
                }
                b = &b[size + 2..];
            }
        }
        BodyFraming::Eof => false,
    }
}

async fn read_http_framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    req: &[u8],
    limit: usize,
) -> Result<Vec<u8>, Error> {
    s.write_all(req).await?;
    s.flush().await?;
    let mut buf = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    let mut framing: Option<(usize, BodyFraming)> = None;
    while buf.len() < limit {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(m) => {
                buf.extend_from_slice(&chunk[..m]);
                if framing.is_none()
                    && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    framing = Some((end + 4, detect_framing(&buf[..end])));
                }
                if let Some((body_off, f)) = framing
                    && body_complete(&buf[body_off..], f)
                {
                    break;
                }
            }
            Err(_) if !buf.is_empty() => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buf)
}

fn parse(raw: &[u8]) -> Option<Answer> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status: u16 = head.strip_prefix("HTTP/")?.split(' ').nth(1)?.parse().ok()?;
    let lower = head.to_ascii_lowercase();
    let mut body = raw[end + 4..].to_vec();
    if lower.contains("\r\ntransfer-encoding: chunked") {
        body = crate::speedtest::dechunk(&body);
    }
    if lower.contains("\r\ncontent-encoding: gzip") {
        let mut out = Vec::new();
        let mut d = flate2::read::GzDecoder::new(&body[..]).take(LIMIT as u64);
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match d.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(m) => out.extend_from_slice(&chunk[..m]),
            }
        }
        body = out;
    }
    Some(Answer { status, head, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_country_from_page() {
        assert_eq!(gemini_country("x,2,1,200,\"ab\",2,1,200,\"GBR\"]").as_deref(), Some("GBR"));
        assert_eq!(gemini_country("nothing"), None);
    }

    #[test]
    fn chunked_gzip_answer() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, b"{\"token\":1}").unwrap();
        let z = gz.finish().unwrap();
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let (a, b) = z.split_at(5);
        for part in [a, b] {
            raw.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            raw.extend_from_slice(part);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let ans = parse(&raw).unwrap();
        assert_eq!((ans.status, ans.text().as_ref()), (200, "{\"token\":1}"));
    }

    fn verdict(deny: &str, path: &str, raw: &str) -> Access {
        let s = Service::of(&serde_json::json!({ "key": "own", "url": "https://a.com", "deny": deny })).unwrap();
        s.verdict(&parse(raw.as_bytes()).unwrap(), &ProbeUrl::parse(&format!("https://a.com{path}")).unwrap())
    }

    #[test]
    fn site_verdicts() {
        for (status, want) in [
            (200, Access::Open),
            (401, Access::Open),
            (404, Access::Open),
            (403, Access::Blocked),
            (451, Access::Blocked),
            (429, Access::Unknown),
            (502, Access::Unknown),
        ] {
            assert_eq!(verdict("", "/", &format!("HTTP/1.1 {status} x\r\nServer: a\r\n\r\n")), want, "{status}");
        }
        assert_eq!(verdict("", "/", "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n\r\n"), Access::Open);
        assert_eq!(
            verdict("Not Available", "/", "HTTP/1.1 200 OK\r\nServer: a\r\n\r\n<p>not available in your country</p>"),
            Access::Blocked
        );
        assert_eq!(verdict("why-not-available", "/int/why-not-available/", "HTTP/1.1 200 OK\r\nServer: a\r\n\r\n"), Access::Blocked);
        assert_eq!(verdict("not available", "/", "HTTP/1.1 200 OK\r\nServer: a\r\n\r\nwelcome"), Access::Open);
    }

    #[test]
    fn service_list() {
        let keys = |v: Value| Service::list(&v).into_iter().map(|s| s.key).collect::<Vec<_>>();
        assert_eq!(keys(serde_json::json!({})), SERVICES);
        assert!(keys(serde_json::json!({ "services": [] })).is_empty());
        assert_eq!(
            keys(
                serde_json::json!({ "services": [{ "key": "claude" }, { "url": "https://a.com" }, { "key": "own", "url": "https://a.com" }] })
            ),
            ["claude", "own"]
        );
    }

    async fn server(answers: &'static [(&'static str, &'static str)]) -> Profile {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 2048];
                s.read(&mut buf).await.ok();
                s.write_all(&[5, 0]).await.ok();
                s.read(&mut buf).await.ok();
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
                let n = s.read(&mut buf).await.unwrap_or(0);
                let path = String::from_utf8_lossy(&buf[..n]).split(' ').nth(1).unwrap_or_default().to_string();
                if let Some((_, a)) = answers.iter().find(|(p, _)| *p == path) {
                    s.write_all(a.as_bytes()).await.ok();
                }
            }
        });
        let text = format!(
            r#"{{"outbounds":[{{"tag":"proxy","protocol":"socks","settings":{{"servers":[{{"address":"127.0.0.1","port":{port}}}]}}}}]}}"#
        );
        rv_config::parse_subscription(&text).unwrap().remove(0)
    }

    #[tokio::test]
    async fn sites_through_server() {
        let server = server(&[
            ("/", "HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n"),
            ("/home", "HTTP/1.1 200 OK\r\nServer: a\r\n\r\nSorry, NOT available here"),
            ("/closed", "HTTP/1.1 403 Forbidden\r\nServer: a\r\n\r\n"),
            ("/loop", "HTTP/1.1 302 Found\r\nLocation: /loop\r\n\r\n"),
        ])
        .await;
        let s = |key: &str, path: &str, deny: &str| Service { key: key.into(), url: format!("http://site.test{path}"), deny: deny.into() };
        let list = [
            s("open", "/", ""),
            s("text", "/", "not available"),
            s("closed", "/closed", ""),
            s("loop", "/loop", ""),
            s("silent", "/drop", ""),
        ];
        let found: Vec<_> = services(&server, None, Duration::from_secs(5), &list).await.into_iter().map(|(_, a)| a).collect();
        assert_eq!(found, [Access::Open, Access::Blocked, Access::Blocked, Access::Open, Access::Silent]);
    }

    #[test]
    fn uuid_shape() {
        let u = uuid();
        assert_eq!((u.len(), u.as_bytes()[14]), (36, b'4'));
    }
}
