use std::io::Read;
use std::time::Duration;

use rv_config::Profile;
use rv_net::Protect;
use rv_vless::Address;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ping::ProbeUrl;
use crate::{Error, Proxy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Open,
    Blocked,
    Unknown,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::Open => "ok",
            Access::Blocked => "blocked",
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
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

pub async fn services(profile: &Profile, protect: Option<Protect>, timeout: Duration) -> Vec<(&'static str, Access)> {
    services_detailed(profile, protect, timeout)
        .await
        .into_iter()
        .map(|(name, c)| (name, c.access))
        .collect()
}

pub async fn services_detailed(profile: &Profile, protect: Option<Protect>, timeout: Duration) -> Vec<(&'static str, Check)> {
    let Some(out) = profile.main_outbound().and_then(|ob| Proxy::build(profile, &ob.tag, protect).ok()) else {
        return SERVICES.iter().map(|s| (*s, Check::unknown("профиль не поддерживается"))).collect();
    };
    let out = &out;
    tokio::task::LocalSet::new()
        .run_until(async {
            let (a, b, c) = tokio::join!(
                Box::pin(within(timeout, chatgpt(out))),
                Box::pin(within(timeout, claude(out))),
                Box::pin(within(timeout, gemini(out)))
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

async fn chatgpt(out: &Proxy) -> Check {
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

async fn claude(out: &Proxy) -> Check {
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

async fn gemini(out: &Proxy) -> Check {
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
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

const LIMIT: usize = 1024 * 1024;

async fn request(out: &Proxy, method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Result<Answer, Error> {
    let url = ProbeUrl::parse(url).ok_or_else(|| Error::Config("bad url".into()))?;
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
    async fn all<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, req: &[u8]) -> Result<Vec<u8>, Error> {
        s.write_all(req).await?;
        s.flush().await?;
        let mut buf = Vec::with_capacity(16 * 1024);
        let mut chunk = [0u8; 16 * 1024];
        let mut framing: Option<(usize, BodyFraming)> = None;
        while buf.len() < LIMIT {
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
    let raw = if url.https {
        let cfg = std::sync::Arc::new(rv_tls::ClientConfig {
            server_name: url.host.clone(),
            alpn: vec![b"http/1.1".to_vec()],
            alpn_override: true,
            fingerprint: rv_tls::Fingerprint::Chrome,
            verify: rv_tls::Verify::WebPki,
        });
        let mut t = Box::pin(rv_tls::connect(s, cfg)).await?;
        all(&mut t, req.as_bytes()).await?
    } else {
        let mut s = s;
        all(&mut s, req.as_bytes()).await?
    };
    parse(&raw).ok_or_else(|| Error::Config("bad http answer".into()))
}

fn parse(raw: &[u8]) -> Option<Answer> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status: u16 = head.strip_prefix("HTTP/")?.split(' ').nth(1)?.parse().ok()?;
    let lower = head.to_ascii_lowercase();
    let mut body = raw[end + 4..].to_vec();
    if lower.contains("\r\ntransfer-encoding: chunked") {
        body = dechunk(&body);
    }
    if lower.contains("\r\ncontent-encoding: gzip") {
        let mut out = Vec::new();
        let mut d = flate2::read::GzDecoder::new(&body[..]);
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

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    loop {
        let Some(nl) = b.windows(2).position(|w| w == b"\r\n") else { break };
        let size = std::str::from_utf8(&b[..nl]).ok().and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
        let Some(size) = size else { break };
        if size == 0 {
            break;
        }
        b = &b[nl + 2..];
        let take = size.min(b.len());
        out.extend_from_slice(&b[..take]);
        if take < size || b.len() < take + 2 {
            break;
        }
        b = &b[take + 2..];
    }
    out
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
    fn gemini_classification_cases() {
        let ok = Answer { status: 200, head: "HTTP/1.1 200 OK".into(), body: b"a,2,1,200,\"FRA\"]".to_vec() };
        assert_eq!(classify_gemini(&ok).access, Access::Open);
        assert_eq!(classify_gemini(&ok).detail.as_deref(), Some("регион FRA"));

        let geo_ru = Answer { status: 200, head: "HTTP/1.1 200 OK".into(), body: b"a,2,1,200,\"RUS\"]".to_vec() };
        assert_eq!(classify_gemini(&geo_ru).access, Access::Blocked);
        assert_eq!(classify_gemini(&geo_ru).detail.as_deref(), Some("регион RUS"));

        let forbidden = Answer { status: 403, head: "HTTP/1.1 403 Forbidden".into(), body: b"Error 403".to_vec() };
        assert_eq!(classify_gemini(&forbidden).access, Access::Blocked);
        assert_eq!(classify_gemini(&forbidden).detail.as_deref(), Some("HTTP 403 (IP заблокирован Google)"));

        let sorry = Answer {
            status: 302,
            head: "HTTP/1.1 302 Found\r\nLocation: https://www.google.com/sorry/index?continue=https://gemini.google.com/app".into(),
            body: Vec::new(),
        };
        assert_eq!(classify_gemini(&sorry).access, Access::Unknown);
        assert_eq!(classify_gemini(&sorry).detail.as_deref(), Some("капча Google (/sorry) на этом IP"));

        let rl = Answer { status: 429, head: "HTTP/1.1 429 Too Many Requests".into(), body: Vec::new() };
        assert_eq!(classify_gemini(&rl).access, Access::Unknown);
    }

    #[test]
    fn framing_completion() {
        assert!(!body_complete(b"abc", BodyFraming::Length(5)));
        assert!(body_complete(b"abcde", BodyFraming::Length(5)));
        assert!(!body_complete(b"3\r\nabc\r\n", BodyFraming::Chunked));
        assert!(body_complete(b"3\r\nabc\r\n0\r\n\r\n", BodyFraming::Chunked));
        assert!(body_complete(b"0\r\n\r\n", BodyFraming::Chunked));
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

    #[test]
    fn uuid_shape() {
        let u = uuid();
        assert_eq!((u.len(), u.as_bytes()[14]), (36, b'4'));
    }
}
