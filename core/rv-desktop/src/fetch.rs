use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use base64::Engine;

use rv_core::geodat::{self, MAX_DAT};
use serde_json::Value;

use crate::store::{self, Sub};

const HALF_DAY: Duration = Duration::from_secs(12 * 3600);
const HAPP_AGENT: &str = "Happ/4.3.0";

static PROXY: AtomicU16 = AtomicU16::new(0);

pub struct Via(());

impl Via {
    pub fn new(port: u16) -> Self {
        PROXY.store(port, Ordering::Relaxed);
        Self(())
    }
}

impl Drop for Via {
    fn drop(&mut self) {
        PROXY.store(0, Ordering::Relaxed);
    }
}

type Answer = Result<ureq::http::Response<ureq::Body>, ureq::Error>;

fn through_vpn(ask: impl Fn(Option<ureq::Proxy>) -> Answer) -> Answer {
    let port = PROXY.load(Ordering::Relaxed);
    if port == 0 {
        return ask(None);
    }
    let first = ask(ureq::Proxy::new(&format!("http://127.0.0.1:{port}")).ok());
    if first.as_ref().is_ok_and(|r| !matches!(r.status().as_u16(), 403 | 429 | 451 | 500..)) {
        return first;
    }
    ask(None).or_else(|e| first.or(Err(e)))
}

fn agent(https_only: bool, proxy: Option<ureq::Proxy>) -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(https_only)
        .timeout_global(Some(Duration::from_secs(30)))
        .proxy(proxy.or_else(ureq::Proxy::try_from_env))
        .build()
        .into()
}

fn cleartext(url: &str) -> bool {
    url.trim_start().get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

fn b64(s: &str) -> Option<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let t = s.trim();
    [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(t.trim_end_matches('=')).ok().or_else(|| e.decode(t).ok()))
        .and_then(|b| String::from_utf8(b).ok())
}

fn text(v: Option<String>) -> Option<String> {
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

pub struct Client {
    pub agent: Option<String>,
    pub headers: Vec<(String, String)>,
    pub hwid: Option<String>,
    pub happ_retry: bool,
    pub plugin: Option<String>,
}

struct Got {
    headers: Vec<(String, String)>,
    body: String,
}

struct Changed {
    text: String,
    title: Option<String>,
    expire: u64,
}

fn through_plugin(url: &str, id: &str, client: &Client, got: &Got) -> Result<Option<Changed>, String> {
    let arg = serde_json::json!({ "id": id, "hwid": client.hwid, "url": url, "title": text(got.find("profile-title")), "text": got.body });
    let v = rv_core::plugin::call("subscription", &arg, None)?;
    Ok(v["links"].as_str().map(|links| Changed {
        text: links.to_string(),
        title: text(v["title"].as_str().map(str::to_string)),
        expire: v["expire"].as_u64().unwrap_or(0),
    }))
}

impl Got {
    fn find(&self, name: &str) -> Option<String> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).or_else(|| {
            self.body
                .lines()
                .map(str::trim)
                .take_while(|l| l.is_empty() || l.starts_with('#'))
                .filter_map(|l| l.trim_start_matches('#').split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
        })
    }
}

fn device_os() -> (&'static str, String) {
    #[cfg(windows)]
    {
        ("Windows", windows_version())
    }
    #[cfg(target_os = "macos")]
    {
        ("macOS", macos_version())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        ("Linux", std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string())
    }
}

#[cfg(windows)]
fn windows_version() -> String {
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
    let mut v: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    v.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    if unsafe { windows_sys::Wdk::System::SystemServices::RtlGetVersion(&mut v) } != 0 {
        return String::new();
    }
    match (v.dwMajorVersion, v.dwMinorVersion) {
        (10, 0) if v.dwBuildNumber >= 22000 => "11".into(),
        (10, 0) => "10".into(),
        (6, 3) => "8.1".into(),
        (6, 2) => "8".into(),
        (6, 1) => "7".into(),
        (a, b) => format!("{a}.{b}"),
    }
}

#[cfg(target_os = "macos")]
fn macos_version() -> String {
    let mut buf = [0u8; 32];
    let mut len = buf.len();
    let r = unsafe { libc::sysctlbyname(c"kern.osproductversion".as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if r != 0 {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..len]).trim_end_matches('\0').to_string()
}

fn get(url: &str, ua: &str, client: &Client, retry_after: &mut Option<String>) -> Result<Got, String> {
    let ask = |proxy| {
        let mut req = agent(!cleartext(url), proxy).get(url).header("User-Agent", ua);
        if let Some(hwid) = &client.hwid
            && !cleartext(url)
        {
            let (os, version) = device_os();
            req = req.header("x-hwid", hwid).header("x-device-os", os).header("x-ver-os", version).header("x-device-model", "PC");
        }
        for (k, v) in &client.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req.call()
    };
    let mut resp = through_vpn(ask).map_err(|e| no_answer(&e))?;
    let headers =
        resp.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string())).collect::<Vec<_>>();
    let status = resp.status().as_u16();
    if matches!(status, 429 | 503) {
        *retry_after = headers.iter().find(|(k, _)| k == "retry-after").map(|(_, v)| v.chars().take(128).collect());
    }
    let mut body = String::new();
    resp.body_mut().as_reader().take(32 << 20).read_to_string(&mut body).map_err(|e| no_answer(&ureq::Error::from(e)))?;
    let has = |name: &str| headers.iter().any(|(k, _)| k == name);
    if has("x-hwid-max-devices-reached") || has("x-hwid-limit") && !has("x-hwid-not-supported") && status != 200 {
        return Err(rv_core::lang::t(
            "Достигнут лимит устройств подписки: удалите лишнее устройство у провайдера (в боте или личном кабинете)",
            "Subscription device limit reached: remove an extra device with your provider (in the bot or account page)",
        )
        .into());
    }
    if !(200..300).contains(&status) {
        return Err(refused(status));
    }
    Ok(Got { headers, body })
}

fn no_name(e: &ureq::Error) -> bool {
    match e {
        ureq::Error::HostNotFound => true,
        ureq::Error::Io(e) => matches!(e.raw_os_error(), Some(11001..=11004)) || e.to_string().contains("failed to lookup address"),
        _ => false,
    }
}

fn no_answer(e: &ureq::Error) -> String {
    use std::io::ErrorKind::*;
    use ureq::Error::*;
    let t = rv_core::lang::t;
    let slow = t(
        "Сайт подписки не ответил вовремя — возможно, он недоступен в этой сети",
        "The subscription site didn't answer in time — it may be unreachable on this network",
    );
    let silent = t(
        "Сайт подписки не отвечает — возможно, он недоступен в этой сети",
        "The subscription site isn't responding — it may be unreachable on this network",
    );
    let unsafe_tls = t("Не удалось защищённо подключиться к сайту подписки", "Couldn't connect securely to the subscription site");
    tracing::info!("subscription: {e}");
    match e {
        BadUri(_) | Http(_) => t("Не похоже на ссылку подписки или сервера", "This doesn't look like a subscription or server link"),
        _ if no_name(e) => {
            t("Адрес подписки не найден — проверьте ссылку и интернет", "Subscription address not found — check the link and the internet")
        }
        RequireHttpsOnly(_) => t(
            "Сайт подписки перенаправил на незащищённый адрес — подписка не загружена",
            "The subscription site redirected to an insecure address, so the subscription was not loaded",
        ),
        Timeout(_) => slow,
        Io(e) if e.kind() == TimedOut => slow,
        ConnectionFailed => silent,
        Io(e) if matches!(e.kind(), ConnectionRefused | HostUnreachable | NetworkUnreachable | AddrNotAvailable) => silent,
        Tls(_) | Pem(_) | Rustls(_) | TlsRequired => unsafe_tls,
        Io(e) if e.kind() == InvalidData => unsafe_tls,
        _ => t("Не удалось скачать подписку — проверьте интернет", "Couldn't download the subscription — check the internet"),
    }
    .into()
}

fn refused(status: u16) -> String {
    let t = rv_core::lang::t;
    match status {
        401 | 403 => t(
            "Провайдер подписки не пустил: ссылка устарела или подписка закончилась",
            "The subscription provider refused: the link is outdated or the subscription has ended",
        )
        .into(),
        404 | 410 => t(
            "Ссылка не найдена — возможно, устарела: возьмите новую у провайдера",
            "Link not found — it may be outdated: get a new one from the provider",
        )
        .into(),
        429 => t("Слишком много запросов — попробуйте через минуту", "Too many requests — try again in a minute").into(),
        500..=599 => rv_core::tr!(
            "Сайт подписки сейчас не работает (ошибка {status}) — попробуйте позже",
            "The subscription site is down right now (error {status}) — try later"
        ),
        _ => rv_core::tr!("Сервер подписки ответил ошибкой {status}", "Subscription server returned error {status}"),
    }
}

pub fn need_hwid() -> String {
    rv_core::lang::t(
        "Провайдер подписки требует HWID: включите «Отправлять HWID»",
        "The subscription provider requires HWID: turn on “Send HWID”",
    )
    .into()
}

fn hwid_cleartext() -> String {
    rv_core::lang::t(
        "Нужна ссылка https://: провайдер требует HWID, а по http:// он не передаётся",
        "An https:// link is needed: the provider requires HWID, which isn't sent over http://",
    )
    .into()
}

pub fn describe(text: &str) -> Result<Vec<serde_json::Value>, String> {
    let v = rv_core::describe::describe(text).map_err(|e| {
        tracing::info!("subscription: {e}");
        if e.to_string().contains("clash") {
            rv_core::lang::t("Подписка в формате Clash — он не поддерживается", "Clash subscriptions are not supported")
        } else {
            rv_core::lang::t("В ссылке не нашлось серверов", "No servers found in this link")
        }
    })?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

pub fn download(url: &str, id: Option<&str>, client: &Client) -> Result<(Sub, String), String> {
    download_metadata(url, id, client, &mut None)
}

fn from_plugin(url: &str, plugin: &str, id: Option<&str>, client: &Client) -> Result<(Sub, String), String> {
    let v = rv_core::plugin::call("servers", &serde_json::json!({ "id": plugin, "hwid": client.hwid }), None)?;
    let links = v["links"].as_str().unwrap_or_default().to_string();
    let sub = Sub {
        id: id.map(str::to_string).unwrap_or_else(store::new_id),
        url: url.into(),
        title: text(v["title"].as_str().map(str::to_string)),
        expire: v["expire"].as_u64().unwrap_or(0),
        updated: store::now(),
        interval_hours: Some(24),
        ..Default::default()
    };
    Ok((sub, links))
}

pub fn download_metadata(url: &str, id: Option<&str>, client: &Client, retry_after: &mut Option<String>) -> Result<(Sub, String), String> {
    *retry_after = None;
    if let Some(plugin) = url.strip_prefix("plugin://") {
        return from_plugin(url, plugin, id, client);
    }
    let version = env!("CARGO_PKG_VERSION");
    let ua = client.agent.clone().unwrap_or_else(|| {
        let (os, os_version) = device_os();
        format!("ryNet/{version} ({os} {os_version})").replace(" )", ")")
    });
    let change = |got: &Got| client.plugin.as_deref().map_or(Ok(None), |id| through_plugin(url, id, client, got));
    let mut got = get(url, &ua, client, retry_after)?;
    let mut changed = change(&got)?;
    let only_stubs = |t: &str| describe(t).map(|p| !p.is_empty() && p.iter().all(|x| x["placeholder"] == true)).unwrap_or(true);
    if client.happ_retry && only_stubs(changed.as_ref().map_or(&got.body, |c| &c.text)) {
        got = get(url, HAPP_AGENT, client, retry_after)?;
        changed = change(&got)?;
    }
    let body = changed.as_ref().map_or(&got.body, |c| &c.text);
    let sent_hwid = client.hwid.is_some() && !cleartext(url);
    let wants_hwid = !sent_hwid && got.headers.iter().any(|(k, _)| k == "x-hwid-not-supported");
    let hwid_error = || if client.hwid.is_some() { hwid_cleartext() } else { need_hwid() };
    let profiles = describe(body).map_err(|e| if wants_hwid { hwid_error() } else { e })?;
    if profiles.iter().all(|p| p["placeholder"] == true) {
        if wants_hwid {
            return Err(hwid_error());
        }
        let said: Vec<&str> = profiles.iter().filter_map(|p| p["remarks"].as_str()).collect();
        let said: String = said.join(" ").trim().chars().take(160).collect();
        return Err(if said.is_empty() {
            rv_core::lang::t("В подписке нет серверов", "The subscription has no servers").into()
        } else {
            rv_core::tr!("Подписка без серверов: {said}", "Subscription has no servers: {said}")
        });
    }
    let h = |name: &str| got.find(name);
    let ui: Vec<(String, u64)> = h("subscription-userinfo")
        .unwrap_or_default()
        .split(';')
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().parse().unwrap_or(0))))
        .collect();
    let u = |k: &str| ui.iter().find(|(n, _)| n == k).map_or(0, |(_, v)| *v);
    let link = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| s.starts_with("https://") || s.starts_with("http://"));
    let sub = Sub {
        id: id.map(str::to_string).unwrap_or_else(store::new_id),
        url: migrated(url, h("new-url"), h("new-domain")),
        title: changed.as_ref().and_then(|c| c.title.clone()).or_else(|| text(h("profile-title"))),
        upload: u("upload"),
        download: u("download"),
        total: u("total"),
        expire: Some(u("expire")).filter(|e| *e > 0).or(changed.as_ref().map(|c| c.expire)).unwrap_or(0),
        updated: store::now(),
        interval_hours: h("profile-update-interval").and_then(|v| v.trim().parse().ok()),
        announce: text(h("announce")),
        support_url: link(h("support-url")),
        web_page: link(h("profile-web-page-url")),
        client_override: None,
        headers_override: None,
        update_interval_minutes: None,
        extra: Default::default(),
        routing: happ_routing(h("routing").or_else(|| routing_line(&got.body))),
    };
    let geo_text = format!("{}\n{}", got.body, sub.routing.clone().unwrap_or_default());
    std::thread::spawn(move || update_geo(&geo_text));
    Ok((sub, changed.map_or(got.body, |c| c.text)))
}

fn migrated(url: &str, new_url: Option<String>, new_domain: Option<String>) -> String {
    if let Some(u) =
        new_url.map(|u| u.trim().to_string()).filter(|u| u.starts_with("https://") || (u.starts_with("http://") && cleartext(url)))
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

fn referenced(text: &str) -> Vec<(&'static str, String)> {
    let smart = [("geosite", "category-ru".to_string()), ("geoip", "ru".to_string())];
    let more: Vec<_> = geodat::refs(text).into_iter().filter(|x| !smart.contains(x)).collect();
    smart.into_iter().chain(more).collect()
}

fn geo_agent(proxy: Option<ureq::Proxy>) -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(proxy.or_else(ureq::Proxy::try_from_env))
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .build()
        .into()
}

fn fresh(path: &Path, age: Duration) -> bool {
    std::fs::metadata(path).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|x| x < age)
}

fn download_dat(url: &str, etag: Option<&Path>, to: &Path) -> Result<Option<String>, String> {
    let etag = etag.and_then(|p| std::fs::read_to_string(p).ok()).filter(|e| !e.trim().is_empty());
    let ask = |proxy| {
        let req = geo_agent(proxy).get(url);
        match &etag {
            Some(e) => req.header("If-None-Match", e.trim()).call(),
            None => req.call(),
        }
    };
    let mut resp = through_vpn(ask).map_err(|e| e.to_string())?;
    match resp.status().as_u16() {
        200 => {}
        304 => return Ok(None),
        s => return Err(rv_core::tr!("сервер ответил кодом {s}", "the server returned code {s}")),
    }
    let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    save_dat(resp.body_mut().as_reader(), to)?;
    Ok(Some(etag))
}

fn save_dat(from: impl Read, to: &Path) -> Result<(), String> {
    let mut f = std::fs::File::create(to).map_err(|e| e.to_string())?;
    let n = std::io::copy(&mut from.take(MAX_DAT + 1), &mut f).map_err(|e| e.to_string())?;
    if n > MAX_DAT { Err(geodat::too_big()) } else { Ok(()) }
}

pub fn source(src: &Value, now: bool) -> Result<Value, String> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let s = |k: &str| src[k].as_str().unwrap_or_default();
    let (dir, id) = (store::geo_dir(), s("id"));
    if geodat::tags(&serde_json::json!([id])).is_empty() {
        return Err(rv_core::lang::t("Неизвестный источник правил", "Unknown rule source").into());
    }
    let part = |ext: &str| dir.join(format!("src-{id}.{ext}"));
    let (etag, tmp) = (part("etag"), part("tmp"));
    let have = !geodat::info(&dir, id).is_null();
    if have && !now && fresh(&etag, HALF_DAY) {
        return Ok(geodat::info(&dir, id));
    }
    let got = if s("file").is_empty() {
        download_dat(s("url"), have.then_some(&etag), &tmp)
            .map_err(|e| format!("{}: {e}", rv_core::lang::t("Не удалось скачать файл", "Couldn't download the file")))
    } else {
        std::fs::File::open(s("file"))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => rv_core::lang::t("Файл не найден", "File not found").into(),
                std::io::ErrorKind::PermissionDenied => rv_core::lang::t("Нет доступа к файлу", "No access to the file").into(),
                _ => e.to_string(),
            })
            .and_then(|f| save_dat(f, &tmp))
            .map(|_| Some(String::new()))
    };
    let r = got.and_then(|new| match new {
        Some(new) => geodat::put(&dir, id, &tmp).map(|_| new),
        None => std::fs::read_to_string(&etag).map_err(|e| e.to_string()),
    });
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&etag, r?).map_err(|e| e.to_string())?;
    Ok(geodat::info(&dir, id))
}

fn subscription_dat(dir: &Path, w: &geodat::Want) -> Result<usize, String> {
    let etag = dir.join(format!("{}-{}.etag", w.kind, w.tag));
    let tmp = dir.join(format!("{}-{}.tmp", w.kind, w.tag));
    let r = download_dat(&w.url, w.ready.then_some(&etag), &tmp).and_then(|new| {
        let Some(new) = new else { return Ok(0) };
        let n = geodat::extract(dir, w.kind, &w.tag, &w.names, &tmp)?;
        std::fs::write(&etag, new).map_err(|e| e.to_string())?;
        Ok(n)
    });
    let _ = std::fs::remove_file(&tmp);
    r
}

pub fn update_rules(req: &Value) -> bool {
    let dir = store::geo_dir();
    for src in req["geo"].as_array().into_iter().flatten().filter(|s| s["url"].as_str().is_some_and(|u| !u.is_empty())) {
        if let Err(e) = source(src, false) {
            tracing::warn!("geo source {}: {e}", src["name"]);
        }
    }
    update_geo(&geodat::Own::new(&dir, &req["geo"]).rules(req["text"].as_str().unwrap_or_default()))
}

pub fn lacks_list(rules: &str) -> bool {
    let dir = store::geo_dir();
    geodat::rule_sets(rules).iter().any(|s| !dir.join(format!("{}.list", s.key)).exists())
}

fn download_list(url: &str, path: &Path) -> Result<bool, u16> {
    let mut resp = through_vpn(|proxy| geo_agent(proxy).get(url).call()).map_err(|_| 0u16)?;
    if resp.status().as_u16() != 200 {
        return Err(resp.status().as_u16());
    }
    let mut body = String::new();
    let whole = resp.body_mut().as_reader().take(64 << 20).read_to_string(&mut body).is_ok();
    let tmp = path.with_extension("tmp");
    Ok(whole && !body.trim().is_empty() && std::fs::write(&tmp, body).is_ok() && std::fs::rename(&tmp, path).is_ok())
}

pub fn update_geo(text: &str) -> bool {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = store::geo_dir();
    let mut arrived = false;
    for w in geodat::wants(text, &dir) {
        match subscription_dat(&dir, &w).or_else(|_| subscription_dat(&dir, &w)) {
            Ok(n) => tracing::info!("geo {} from subscription: {n} of {} lists", w.kind, w.names.len()),
            Err(e) => tracing::warn!("geo {} from subscription: {e}", w.kind),
        }
    }
    let asked = geodat::refs(text);
    for (kind, name) in referenced(text) {
        let path = dir.join(format!("{kind}-{name}.list"));
        if fresh(&path, HALF_DAY) {
            continue;
        }
        let urls = [
            format!("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{kind}/{name}.list"),
            format!("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/{kind}/{name}.list"),
        ];
        let new = !path.exists() && asked.iter().any(|(k, n)| (*k, n) == (kind, &name));
        for url in &urls {
            match download_list(url, &path) {
                Ok(true) => {
                    tracing::info!("geo {kind}:{name} updated");
                    arrived |= new;
                    break;
                }
                Err(404) => break,
                _ => {}
            }
        }
    }
    for set in geodat::rule_sets(text) {
        let path = dir.join(format!("{}.list", set.key));
        if fresh(&path, HALF_DAY) {
            continue;
        }
        let had = path.exists();
        match download_list(&set.url, &path) {
            Ok(true) => {
                tracing::info!("rule list {} updated", set.url);
                arrived |= !had;
            }
            Ok(false) => tracing::warn!("rule list {}: empty or unreadable", set.url),
            Err(0) => tracing::warn!("rule list {}: no answer", set.url),
            Err(code) => tracing::warn!("rule list {}: the server returned code {code}", set.url),
        }
    }
    arrived
}

pub fn smart_lists(arg: &Value) -> Value {
    let dir = store::geo_dir();
    let names = [("geosite", "category-ru"), ("geoip", "ru")];
    if arg["load"] == true {
        update_geo("");
    }
    let empty = |(kind, name): &(&str, &str)| std::fs::metadata(dir.join(format!("{kind}-{name}.list"))).map_or(0, |m| m.len()) == 0;
    let lost: Vec<_> = names.into_iter().filter(empty).collect();
    let own = (!lost.is_empty()).then(|| geodat::Own::new(&dir, &arg["geo"]));
    let missing = own.is_some_and(|own| lost.iter().any(|(kind, name)| own.count(kind, name, false) <= 0));
    serde_json::json!({ "missing": missing })
}

pub fn ensure_geo() {
    let dir = store::geo_dir();
    let week = Duration::from_secs(7 * 24 * 3600);
    if !fresh(&dir.join("geosite-category-ru.list"), week) || !fresh(&dir.join("geoip-ru.list"), week) {
        std::thread::spawn(|| update_geo(""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_links_match_android() {
        let json = base64::engine::general_purpose::STANDARD.encode(r#"{"Name":"RU","DirectSites":["geosite:ru"]}"#);
        let expected = happ_routing(Some(json.clone())).unwrap();
        for link in [
            format!("happ://routing/onadd/{json}"),
            format!("incy://routing/onadd/{json}"),
            format!("INCY://ROUTING/ADD/{json}"),
            format!("://routing/add?data={}", json.replace('=', "%3D")),
        ] {
            assert_eq!(happ_routing(Some(link)).as_deref(), Some(expected.as_str()));
        }
        let body = format!("incy://routing/onadd/{json}\ntrojan://pw@example.org:443#Test");
        assert_eq!(happ_routing(routing_line(&body)).as_deref(), Some(expected.as_str()));
        let encoded = base64::engine::general_purpose::STANDARD.encode(body);
        assert_eq!(happ_routing(routing_line(&format!("{}\n{}", &encoded[..20], &encoded[20..]))).as_deref(), Some(expected.as_str()));
        assert!(happ_routing(Some("incy://routing/off".into())).is_none());
        assert!(happ_routing(Some(base64::engine::general_purpose::STANDARD.encode("[]"))).is_none());
    }

    #[test]
    fn headers_and_geo() {
        assert_eq!(text(Some("base64:0J/RgNC40LLQtdGC".into())).as_deref(), Some("Привет"));
        assert_eq!(text(Some(" plain ".into())).as_deref(), Some("plain"));
        let r = referenced(r#"{"domain":["geosite:youtube","geosite:!cn"],"ip":["geoip:private","!geoip:NL"]}"#);
        assert!(r.contains(&("geosite", "youtube".into())));
        assert!(r.contains(&("geosite", "cn".into())));
        assert!(r.contains(&("geoip", "nl".into())));
        assert!(!r.contains(&("geoip", "private".into())));
        let json = base64::engine::general_purpose::STANDARD.encode(r#"{"GlobalProxy":"true"}"#);
        assert!(happ_routing(Some(format!("happ://routing/onadd/{json}"))).is_some());
        assert!(happ_routing(Some("happ://routing/off".into())).is_none());
        assert_eq!(migrated("https://a.example/sub/x?y=1", None, Some("b.example".into())), "https://b.example/sub/x?y=1");
        assert_eq!(migrated("https://a.example/s", Some("https://c.example/t".into()), None), "https://c.example/t");
    }

    #[test]
    fn a_cut_download_keeps_the_working_list() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("rynet-geo-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/geosite.dat", server.local_addr().unwrap());
        let dat = b"\x0a\x15\x0a\x02RU\x12\x0f\x08\x02\x12\x0bnew.example\x0a\x17\x0a\x02ZZ\x12\x11\x08\x02\x12\x0dother.example".to_vec();
        std::thread::spawn(move || {
            for sent in [23, dat.len()] {
                let (mut s, _) = server.accept().unwrap();
                let _ = s.read(&mut [0; 4096]);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", dat.len());
                let _ = s.write_all(&dat[..sent]);
            }
        });
        let w = geodat::wants(&format!(r#"{{"geositeurl":"{url}","ProxySites":["geosite:ru"]}}"#), &dir).remove(0);
        let path = dir.join(format!("geosite-{}-ru.list", w.tag));
        std::fs::write(&path, "old.example\n").unwrap();
        assert!(subscription_dat(&dir, &w).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old.example\n");
        assert_eq!(subscription_dat(&dir, &w), Ok(1));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "domain:new.example\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_downgrade_to_http_and_geo_names_are_plain() {
        assert_eq!(migrated("https://a.example/s", Some("http://c.example/t".into()), None), "https://a.example/s");
        assert_eq!(migrated("http://a.example/s", Some("http://c.example/t".into()), None), "http://c.example/t");
        assert_eq!(migrated("http://a.example/s", Some("https://c.example/t".into()), None), "https://c.example/t");
        assert_eq!(migrated("https://a.example/s", None, Some("http://b.example/".into())), "https://b.example/s");
        assert!(cleartext("http://a.example") && cleartext(" HTTP://a.example") && !cleartext("https://a.example"));

        let r = referenced(
            "GEOSITE,../../../.config/autostart/x,PROXY\nGEOIP,a/b,DIRECT\n- GEOSITE,Google,PROXY\nGEOSITE,x?y#z,PROXY\nGEOIP,..,DIRECT",
        );
        assert_eq!(r, vec![("geosite", "category-ru".into()), ("geoip", "ru".into()), ("geosite", "google".into())]);
        let many: String = (0..1000).map(|i| format!("GEOSITE,list{i},PROXY\n")).collect();
        assert_eq!(referenced(&many).len(), 258);
    }
}

#[cfg(test)]
mod retry_metadata_tests {
    use super::*;
    use std::io::{Read, Write};
    #[test]
    fn retry_after_survives_a_rejected_fetch_without_retrying() {
        for header in ["7200", "Wed, 21 Oct 2037 07:28:00 GMT"] {
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();
            let header = header.to_string();
            let expected = header.clone();
            let thread = std::thread::spawn(move || {
                let (mut s, _) = server.accept().unwrap();
                let mut buf = [0; 4096];
                let _ = s.read(&mut buf);
                s.write_all(
                    format!("HTTP/1.1 429 Too Many Requests\r\nRetry-After: {header}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .unwrap();
            });
            let client = Client { agent: Some("ryNet/test".into()), headers: vec![], hwid: None, happ_retry: true, plugin: None };
            let mut retry = None;
            let result = download_metadata(&format!("http://{addr}/sub"), None, &client, &mut retry);
            assert_eq!(result.unwrap_err(), refused(429));
            assert_eq!(retry.as_deref(), Some(expected.as_str()));
            thread.join().unwrap();
        }
    }
}
