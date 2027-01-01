use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rv_core::{Destination, Proxy};
use rv_net::{DialOptions, Protect};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const HAPP_AGENT: &str = "Happ/4.3.0";
const MAX_BODY: usize = 16 << 20;
const HTTP_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubMeta {
    pub url: String,
    pub title: Option<String>,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
    pub updated: u64,
    pub interval_hours: Option<u32>,
    pub announce: Option<String>,
    pub support_url: Option<String>,
    pub web_page: Option<String>,
    pub routing: Option<String>,
    pub server_count: usize,
}

#[derive(Clone)]
pub struct FetchOptions {
    pub client_kind: String, // "rynet" | "happ" | "custom" | custom UA
    pub custom_headers: Vec<(String, String)>,
    pub send_hwid: bool,
    pub hwid: String,
    pub protect: Option<Protect>,
    pub via_proxy: Option<Arc<rv_config::Profile>>,
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let u = url.trim();
    let (https, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with https:// or http://".into());
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (hostport, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') { format!("/{path}") } else { path.to_string() };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (addr, tail) = h.split_once(']').ok_or("bad IPv6 host in URL")?;
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':').ok_or("bad port")?.parse::<u16>().map_err(|_| "bad port")?
        };
        (addr.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?)
    } else {
        (hostport.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("empty host in URL".into());
    }
    Ok(ParsedUrl { https, host, port, path })
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    port: u16,
    https: bool,
    path: &str,
    headers: &[(&str, String)],
) -> Result<HttpResponse, String> {
    let host_hdr = if (https && port == 443) || (!https && port == 80) {
        if host.contains(':') { format!("[{host}]") } else { host.to_string() }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: */*\r\nAccept-Encoding: gzip, identity\r\nConnection: close\r\n");
    for (k, v) in headers {
        if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            req += &format!("{k}: {v}\r\n");
        }
    }
    req += "\r\n";
    stream.write_all(req.as_bytes()).await.map_err(|e| format!("http write: {e}"))?;
    stream.flush().await.map_err(|e| format!("http flush: {e}"))?;

    let mut raw = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf).await.map_err(|e| format!("http read: {e}"))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_BODY + 65536 {
            return Err("response too large".into());
        }
        raw.extend_from_slice(&buf[..n]);
    }

    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = hdr_text.split("\r\n");
    let status_line = lines.next().ok_or("empty HTTP status")?;
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("bad HTTP status")?;
    let mut resp_headers = Vec::new();
    let mut chunked = false;
    let mut gzip = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_string();
            if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            if kl == "content-encoding" && vl.to_ascii_lowercase().contains("gzip") {
                gzip = true;
            }
            resp_headers.push((kl, vl));
        }
    }
    let mut body = raw[hdr_end + 4..].to_vec();
    if chunked {
        body = decode_chunked(&body)?;
    }
    if gzip {
        let dec = flate2::read::GzDecoder::new(&body[..]);
        let mut out = Vec::new();
        dec.take(MAX_BODY as u64).read_to_end(&mut out).map_err(|e| format!("gzip decode: {e}"))?;
        body = out;
    }
    Ok(HttpResponse { status, headers: resp_headers, body })
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let Some(pos) = src.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_s = std::str::from_utf8(&src[..pos]).map_err(|_| "bad chunk size")?.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_s, 16).map_err(|_| "bad chunk hex")?;
        src = &src[pos + 2..];
        if size == 0 {
            break;
        }
        if src.len() < size || out.len() + size > MAX_BODY {
            return Err("truncated or oversized chunk".into());
        }
        out.extend_from_slice(&src[..size]);
        src = src.get(size + 2..).unwrap_or(&[]);
    }
    Ok(out)
}

async fn http_get_once(url: &str, headers: &[(&str, String)], protect: Option<Protect>, proxy: Option<&Proxy>) -> Result<HttpResponse, String> {
    let parsed = parse_url(url)?;
    tokio::time::timeout(HTTP_TIMEOUT, async {
        let tcp: rv_core::BoxStream = if let Some(p) = proxy {
            let dest = match parsed.host.parse::<std::net::IpAddr>() {
                Ok(ip) => Destination::from_ip(ip),
                Err(_) => Destination::Domain(parsed.host.clone()),
            };
            p.connect(dest, parsed.port).await.map_err(|e| format!("proxy dial: {e}"))?
        } else {
            let opts = DialOptions { protect: protect.clone(), tcp_no_delay: true, timeout: Some(Duration::from_secs(15)), ..Default::default() };
            let s = rv_net::dial_tcp(&parsed.host, parsed.port, &opts).await.map_err(|e| format!("tcp dial: {e}"))?;
            Box::new(s)
        };
        if parsed.https {
            let tls_cfg = Arc::new(rv_tls::ClientConfig {
                server_name: parsed.host.clone(),
                alpn: vec![b"http/1.1".to_vec()],
                alpn_override: true,
                fingerprint: rv_tls::Fingerprint::Chrome,
                verify: rv_tls::Verify::WebPki,
            });
            let tls = rv_tls::connect(tcp, tls_cfg).await.map_err(|e| format!("tls: {e}"))?;
            http_exchange(tls, &parsed.host, parsed.port, true, &parsed.path, headers).await
        } else {
            http_exchange(tcp, &parsed.host, parsed.port, false, &parsed.path, headers).await
        }
    })
    .await
    .map_err(|_| "request timed out".to_string())?
}

/// Fallback via system curl (for legacy TLS 1.2 servers) when direct fetch fails with TLS error.
fn curl_fallback(url: &str, headers: &[(&str, String)]) -> Result<HttpResponse, String> {
    let mut cmd = std::process::Command::new("curl");
    cmd.args(["-fsSLi", "--max-time", "25", "--max-redirs", "5", "--compressed"]);
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    cmd.arg(url);
    let out = cmd.output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let raw = out.stdout;
    // Find the last HTTP header block (after redirects)
    let mut slice = &raw[..];
    let mut last_hdr = None;
    while slice.starts_with(b"HTTP/") {
        let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") else { break };
        last_hdr = Some(&slice[..pos]);
        slice = &slice[pos + 4..];
    }
    let hdr_text = String::from_utf8_lossy(last_hdr.unwrap_or(&[]));
    let mut lines = hdr_text.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(200);
    let mut resp_headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            resp_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok(HttpResponse { status, headers: resp_headers, body: slice.to_vec() })
}

async fn http_get(url: &str, headers: &[(&str, String)], protect: Option<Protect>, proxy: Option<&Proxy>) -> Result<HttpResponse, String> {
    let mut cur = url.to_string();
    for _ in 0..=5 {
        let resp = match http_get_once(&cur, headers, protect.clone(), proxy).await {
            Ok(r) => r,
            Err(e) if proxy.is_none() && e.starts_with("tls:") => curl_fallback(&cur, headers).map_err(|_| e)?,
            Err(e) => return Err(e),
        };
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && let Some((_, loc)) = resp.headers.iter().find(|(k, _)| k == "location")
        {
            let next = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.clone()
            } else if loc.starts_with('/') {
                let p = parse_url(&cur)?;
                let sch = if p.https { "https" } else { "http" };
                format!("{sch}://{}:{}{loc}", p.host, p.port)
            } else {
                return Ok(resp);
            };
            // Do not downgrade https -> http
            if cur.starts_with("https://") && next.starts_with("http://") {
                return Err("refusing https to http redirect".into());
            }
            cur = next;
            continue;
        }
        return Ok(resp);
    }
    Err("too many redirects".into())
}

fn b64(s: &str) -> Option<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let t = s.trim();
    [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(t.trim_end_matches('=')).ok().or_else(|| e.decode(t).ok()))
        .and_then(|b| String::from_utf8(b).ok())
}

fn decode_text_hdr(v: Option<String>) -> Option<String> {
    let v = v?.trim().to_string();
    let v = match v.strip_prefix("base64:") {
        Some(b) => b64(b)?,
        None => v,
    };
    Some(v.trim().to_string()).filter(|s| !s.is_empty())
}

fn happ_routing(link: Option<String>) -> Option<String> {
    let link = link?;
    let text = link.trim();
    let data = if let Some(at) = text.to_ascii_lowercase().find("://routing/") {
        let rest = &text[at + 11..];
        let kind = rest.split(['/', '?']).next()?;
        if !kind.eq_ignore_ascii_case("add") && !kind.eq_ignore_ascii_case("onadd") {
            return None;
        }
        rest.split_once("?data=").map(|(_, b)| b).or_else(|| rest.split_once('/').map(|(_, b)| b))?
    } else {
        text
    };
    let bytes = data.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16))
        {
            decoded.push((h << 4 | l) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let json = b64(std::str::from_utf8(&decoded).ok()?.trim())?;
    serde_json::from_str::<serde_json::Value>(&json).ok().filter(|v| v.is_object()).map(|v| v.to_string())
}

fn routing_line(body: &str) -> Option<String> {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let plain = b64(&compact).unwrap_or_else(|| body.to_string());
    plain
        .lines()
        .map(str::trim)
        .find(|l| l.split_once("://").is_some_and(|(_, r)| r.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("routing/"))))
        .map(str::to_string)
}

fn migrated(url: &str, new_url: Option<String>, new_domain: Option<String>) -> String {
    let cleartext = url.trim_start().to_ascii_lowercase().starts_with("http://");
    if let Some(u) =
        new_url.map(|u| u.trim().to_string()).filter(|u| u.starts_with("https://") || (u.starts_with("http://") && cleartext))
    {
        return u;
    }
    let Some(d) =
        new_domain.map(|d| d.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string())
    else {
        return url.to_string();
    };
    if d.is_empty() || !d.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
        return url.to_string();
    }
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let path = rest.find('/').map_or("", |i| &rest[i..]);
            format!("{scheme}://{d}{path}")
        }
        None => url.to_string(),
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn ensure_hwid(path: &Path) -> String {
    if let Ok(s) = std::fs::read_to_string(path)
        && s.trim().len() >= 8
    {
        return s.trim().to_string();
    }
    let mut b = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, &h);
    h
}

pub async fn fetch_bytes(url: &str, protect: Option<Protect>, proxy: Option<&Proxy>) -> Result<Vec<u8>, String> {
    let headers = vec![("User-Agent", format!("ryNet/{} (OpenWrt)", env!("CARGO_PKG_VERSION")))];
    let resp = http_get(url, &headers, protect, proxy).await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP {}", resp.status));
    }
    Ok(resp.body)
}

pub fn parse_custom_headers(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || v.is_empty() || k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return None;
            }
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

pub async fn fetch_subscription(url: &str, opts: &FetchOptions) -> Result<(SubMeta, String), String> {
    let proxy = match &opts.via_proxy {
        Some(p) => {
            let tag = p.main_outbound().map(|o| o.tag.as_str()).ok_or("active profile has no outbound")?;
            Some(Proxy::build(p, tag, opts.protect.clone()).map_err(|e| format!("proxy build: {e}"))?)
        }
        None => None,
    };

    let os_ver = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|_| "OpenWrt".into());
    let os_ver = os_ver.trim().to_string();
    let ua = match opts.client_kind.as_str() {
        "happ" => HAPP_AGENT.to_string(),
        "" | "rynet" | "custom" => format!("ryNet/{} (Linux {os_ver})", env!("CARGO_PKG_VERSION")),
        other => other.to_string(),
    };
    let build_headers = |agent: &str| {
        let mut h: Vec<(&str, String)> = Vec::new();
        let has_custom_ua = opts.client_kind == "custom"
            && opts.custom_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
        if !has_custom_ua {
            h.push(("User-Agent", agent.to_string()));
        }
        if opts.client_kind == "custom" {
            for (k, v) in &opts.custom_headers {
                h.push((k.as_str(), v.clone()));
            }
        }
        if opts.send_hwid && !opts.hwid.is_empty() && url.trim_start().to_ascii_lowercase().starts_with("https://") {
            h.push(("x-hwid", opts.hwid.clone()));
            h.push(("x-device-os", "Linux".into()));
            h.push(("x-ver-os", os_ver.clone()));
            h.push(("x-device-model", "OpenWrt".into()));
        }
        h
    };

    let mut resp = http_get(url, &build_headers(&ua), opts.protect.clone(), proxy.as_ref()).await?;
    let body_text = |r: &HttpResponse| String::from_utf8_lossy(&r.body).into_owned();
    let only_stubs = |t: &str| {
        rv_core::describe::describe(t)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .is_none_or(|a| a.is_empty() || a.iter().all(|x| x["placeholder"] == true))
    };
    if (opts.client_kind.is_empty() || opts.client_kind == "rynet") && (200..300).contains(&resp.status) && only_stubs(&body_text(&resp)) {
        if let Ok(r2) = http_get(url, &build_headers(HAPP_AGENT), opts.protect.clone(), proxy.as_ref()).await {
            resp = r2;
        }
    }
    if resp.headers.iter().any(|(k, _)| k == "x-hwid-max-devices-reached") {
        return Err("Достигнут лимит устройств в подписке (HWID)".into());
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("Сервер подписки ответил кодом HTTP {}", resp.status));
    }
    let body = body_text(&resp);
    let described = rv_core::describe::describe(&body).map_err(|e| format!("Не похоже на подписку: {e}"))?;
    let profiles = described.as_array().cloned().unwrap_or_default();
    let real_count = profiles.iter().filter(|p| p["placeholder"] != true).count();
    if real_count == 0 {
        return Err("Подписка не содержит рабочих серверов (возможно требуется HWID или другой User-Agent)".into());
    }

    let hdr = |name: &str| -> Option<String> {
        resp.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).or_else(|| {
            body.lines()
                .map(str::trim)
                .take_while(|l| l.is_empty() || l.starts_with('#'))
                .filter_map(|l| l.trim_start_matches('#').split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
        })
    };
    let ui: Vec<(String, u64)> = hdr("subscription-userinfo")
        .unwrap_or_default()
        .split(';')
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().parse().unwrap_or(0))))
        .collect();
    let u = |k: &str| ui.iter().find(|(n, _)| n == k).map_or(0, |(_, v)| *v);
    let link = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| s.starts_with("https://") || s.starts_with("http://"));

    let meta = SubMeta {
        url: migrated(url, hdr("new-url"), hdr("new-domain")),
        title: decode_text_hdr(hdr("profile-title")),
        upload: u("upload"),
        download: u("download"),
        total: u("total"),
        expire: u("expire"),
        updated: now_secs(),
        interval_hours: hdr("profile-update-interval").and_then(|v| v.trim().parse().ok()),
        announce: decode_text_hdr(hdr("announce")),
        support_url: link(hdr("support-url")),
        web_page: link(hdr("profile-web-page-url")),
        routing: happ_routing(hdr("routing").or_else(|| routing_line(&body))),
        server_count: real_count,
    };
    Ok((meta, body))
}

/// Download referenced geosite/geoip lists and user remote URL lists into RAM geo_dir (/tmp/rynet/geo).
pub async fn update_geo_and_remote_lists(
    cfg: &crate::config::RuntimeConfig,
    protect: Option<Protect>,
    proxy: Option<&Proxy>,
) -> serde_json::Value {
    sync_geo_and_remote_lists(cfg, protect, proxy, false).await
}

/// Ensure required geo/remote files exist in RAM geo_dir (downloads only missing/empty files).
pub async fn ensure_missing_geo(cfg: &crate::config::RuntimeConfig, protect: Option<Protect>) -> serde_json::Value {
    sync_geo_and_remote_lists(cfg, protect, None, true).await
}

fn file_nonempty(p: &std::path::Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.len() > 0)
}

async fn sync_geo_and_remote_lists(
    cfg: &crate::config::RuntimeConfig,
    protect: Option<Protect>,
    proxy: Option<&Proxy>,
    only_missing: bool,
) -> serde_json::Value {
    let dir = cfg.geo_path();
    let _ = std::fs::create_dir_all(&dir);
    let ua = vec![("User-Agent", format!("ryNet/{} (OpenWrt)", env!("CARGO_PKG_VERSION")))];
    let mut updated = Vec::new();
    let mut failed = Vec::new();

    // 1. User remote domain lists
    for url in &cfg.remote_domain_lists {
        let u = url.trim();
        if !u.starts_with("https://") && !u.starts_with("http://") {
            continue;
        }
        let key = rv_rules::mihomo::rule_set_key(u);
        let path = dir.join(format!("geosite-{key}.list"));
        if only_missing && file_nonempty(&path) {
            continue;
        }
        match http_get(u, &ua, protect.clone(), proxy).await {
            Ok(r) if (200..300).contains(&r.status) => {
                let text = String::from_utf8_lossy(&r.body);
                let (domains, _) = rv_rules::mihomo::parse_rule_set(&text, Some("domain"));
                let content = domains.join("\n") + "\n";
                if std::fs::write(&path, content).is_ok() {
                    updated.push(format!("domains:{u} ({} entries)", domains.len()));
                }
            }
            Ok(r) => failed.push(format!("{u}: HTTP {}", r.status)),
            Err(e) => failed.push(format!("{u}: {e}")),
        }
    }

    // 2. User remote subnet lists
    for url in &cfg.remote_subnet_lists {
        let u = url.trim();
        if !u.starts_with("https://") && !u.starts_with("http://") {
            continue;
        }
        let key = rv_rules::mihomo::rule_set_key(u);
        let path = dir.join(format!("geoip-{key}.list"));
        if only_missing && file_nonempty(&path) {
            continue;
        }
        match http_get(u, &ua, protect.clone(), proxy).await {
            Ok(r) if (200..300).contains(&r.status) => {
                let text = String::from_utf8_lossy(&r.body);
                let (_, ips) = rv_rules::mihomo::parse_rule_set(&text, Some("ipcidr"));
                let content: String = ips.iter().map(|(ip, len)| format!("{ip}/{len}\n")).collect();
                if std::fs::write(&path, content).is_ok() {
                    updated.push(format!("subnets:{u} ({} cidrs)", ips.len()));
                }
            }
            Ok(r) => failed.push(format!("{u}: HTTP {}", r.status)),
            Err(e) => failed.push(format!("{u}: {e}")),
        }
    }

    // 3. Referenced geosite:* and geoip:* from rules + smart mode
    let mut refs: Vec<(String, String)> = Vec::new();
    let rules_text = cfg.build_user_rules();
    if cfg.routing_mode == "smart" {
        refs.push(("geosite".into(), "category-ru".into()));
        refs.push(("geoip".into(), "ru".into()));
    } else if cfg.bypass_ru_direct && cfg.scope != "all_lan" {
        refs.push(("geoip".into(), "ru".into()));
    }
    let mut push_ref = |k: &str, v: &str| {
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().to_ascii_lowercase();
        if !v.is_empty() && !v.starts_with("ruleset-") && !(k == "geoip" && v == "private") && !v.contains('/') && !v.contains("..") {
            let item = (k, v);
            if !refs.contains(&item) {
                refs.push(item);
            }
        }
    };
    for l in rules_text.lines() {
        let t = l.trim();
        let parts: Vec<&str> = t.split(',').map(str::trim).collect();
        if parts.len() >= 2 && (parts[0].eq_ignore_ascii_case("GEOSITE") || parts[0].eq_ignore_ascii_case("GEOIP")) {
            push_ref(parts[0], parts[1]);
        } else {
            for kw in ["(GEOSITE,", "(GEOIP,"] {
                let mut rest = t;
                while let Some(i) = rest.find(kw) {
                    let after = &rest[i + kw.len()..];
                    if let Some(end) = after.find(')') {
                        let k = if kw.contains("GEOSITE") { "geosite" } else { "geoip" };
                        push_ref(k, &after[..end]);
                        rest = &after[end + 1..];
                    } else {
                        break;
                    }
                }
            }
        }
    }
    for (kind, name) in refs {
        let path = dir.join(format!("{kind}-{name}.list"));
        if only_missing && file_nonempty(&path) {
            continue;
        }
        let urls = [
            format!("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{kind}/{name}.list"),
            format!("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/{kind}/{name}.list"),
        ];
        let mut ok = false;
        for u in &urls {
            match http_get(u, &ua, protect.clone(), proxy).await {
                Ok(r) if r.status == 200 && !r.body.is_empty() => {
                    if std::fs::write(&path, &r.body).is_ok() {
                        updated.push(format!("{kind}:{name}"));
                        ok = true;
                        break;
                    }
                }
                Ok(r) if r.status == 404 => break,
                _ => continue,
            }
        }
        if !ok {
            failed.push(format!("{kind}:{name}"));
        }
    }

    serde_json::json!({ "updated": updated, "failed": failed })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_happ_routing_and_base64_title() {
        assert_eq!(decode_text_hdr(Some("base64:0J/RgNC40LLQtdGC".into())).as_deref(), Some("Привет"));
        let raw = base64::engine::general_purpose::STANDARD.encode(r#"{"Name":"Test","DirectSites":["geosite:ru"]}"#);
        let parsed = happ_routing(Some(format!("happ://routing/onadd/{raw}"))).unwrap();
        assert!(parsed.contains("geosite:ru"));
    }

    #[test]
    fn decodes_chunked_body() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"hello world");
    }
}
