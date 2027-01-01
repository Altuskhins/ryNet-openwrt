use std::rc::Rc;
use std::time::Duration;

use serde_json::{Value, json};

use super::instance::Instance;
use super::{Ctx, by_id};
use crate::lang::t;

const LIMIT: Duration = Duration::from_secs(60);
const FUEL: u64 = 2_000_000_000;

fn empty_profile() -> rv_config::Profile {
    rv_config::Profile {
        remarks: String::new(),
        description: None,
        outbounds: Vec::new(),
        routing: None,
        dns: None,
        observatory: None,
        conn_idle: None,
    }
}

const TEXT_MAX: usize = 4 << 20;

pub fn servers(id: &str, arg: &Value) -> Result<Value, String> {
    let p = by_id(id).ok_or_else(|| super::missing(id))?;
    if !p.manifest.servers {
        return Err(crate::tr!("Плагин «{}» не даёт список серверов", "“{}” has no server list", p.manifest.name));
    }
    if !p.enabled() {
        return Err(crate::tr!("Плагин «{}» выключен", "“{}” is turned off", p.manifest.name));
    }
    ask(&p, arg["hwid"].as_str(), None)
}

pub fn subscription(id: &str, arg: &Value) -> Result<Value, String> {
    let Some(p) = by_id(id).filter(|p| p.enabled() && p.manifest.subscriptions) else { return Ok(Value::Null) };
    let named = |e: String| crate::tr!("Плагин «{}»: {e}", "“{}” plugin: {e}", p.manifest.name);
    let text = rv_config::plain_text(arg["text"].as_str().unwrap_or_default());
    if text.len() > TEXT_MAX {
        return Err(named(t("подписка слишком большая", "the subscription is too large").into()));
    }
    let sub = json!({ "url": arg["url"], "title": arg["title"], "text": text });
    ask(&p, arg["hwid"].as_str(), Some(sub)).map_err(named)
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    Some(host.to_ascii_lowercase()).filter(|h| !h.is_empty())
}

fn ask(p: &std::sync::Arc<super::Plugin>, hwid: Option<&str>, sub: Option<Value>) -> Result<Value, String> {
    let mut global = p.grants().global;
    p.manifest.fill_hwid(&mut global, hwid);
    let user_hosts = sub.as_ref().and_then(|s| host_of(s["url"].as_str()?)).into_iter().collect();
    let s = json!({
        "protocol": p.manifest.protocols.first().cloned().unwrap_or_default(),
        "tag": "servers",
        "settings": {},
        "global": global,
        "server": null,
        "transport": false,
        "lang": crate::lang::code(),
        "subscription": sub,
    });
    let ctx = Ctx {
        perms: p.permissions(),
        plugin: p.clone(),
        settings: s.to_string().into_bytes(),
        server: None,
        user_hosts,
        default_hosts: Vec::new(),
        profile: Some(empty_profile()),
        stream_settings: rv_config::StreamSettings::default(),
        transport: None,
        dgram: None,
        protect: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let local = tokio::task::LocalSet::new();
    let out = local.block_on(&rt, async move {
        let inst = Instance::start_with(Rc::new(ctx), true, false)?;
        inst.fuel.set(FUEL);
        if let Some(r) = inst.call("rn_servers", Vec::new())? {
            return Ok(r);
        }
        let deadline = tokio::time::Instant::now() + LIMIT;
        loop {
            while let Some((k, a, b)) = inst.shared.pop() {
                inst.dispatch(k, a, b)?;
                if let Some(r) = inst.take_ret() {
                    return Ok(r);
                }
            }
            if inst.dead() {
                return Err(t("Плагин остановился", "The plugin stopped").to_string());
            }
            tokio::select! {
                () = inst.shared.wake.notified() => {}
                () = tokio::time::sleep_until(deadline) => return Err(t("Плагин не ответил за минуту", "The plugin didn't respond within a minute").to_string()),
            }
        }
    });
    let out = out.inspect_err(|e| p.diag.error(&format!("servers: {e}")))?;
    let v: Value = serde_json::from_slice(&out)
        .map_err(|_| t("Плагин прислал список серверов с ошибкой", "The plugin returned a broken server list").to_string())?;
    if let Some(e) = v["error"].as_str() {
        p.diag.error(&format!("servers: {e}"));
        return Err(e.to_string());
    }
    if !v["links"].is_string() {
        return Err(t("Плагин не прислал серверы", "The plugin returned no servers").into());
    }
    Ok(v)
}
