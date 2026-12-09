use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::config::RuntimeConfig;
use crate::protect::{DEFAULT_OUTBOUND_MARK, parse_mark, protect_mark, system_dns};
use crate::sub;

pub const DEFAULT_PLUGINS_DIR: &str = "/etc/rynet/plugins";
pub const DEFAULT_PLUGIN_KEY: &str = "/etc/rynet/plugin_key";

static PLUGINS_INIT: OnceLock<()> = OnceLock::new();

fn key_path_for(dir: &Path) -> PathBuf {
    if dir == Path::new(DEFAULT_PLUGINS_DIR) {
        PathBuf::from(DEFAULT_PLUGIN_KEY)
    } else {
        dir.join(".plugin_key")
    }
}

pub fn ensure_plugin_key(path: &Path) -> Result<String, String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let hex = existing.trim();
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(hex.to_ascii_lowercase());
        }
    }
    let mut raw = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).map_err(|_| "rng failed".to_string())?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    use std::io::Write;
    let mut f = opts.open(path).map_err(|e| format!("write plugin key: {e}"))?;
    f.write_all(hex.as_bytes()).map_err(|e| format!("write plugin key: {e}"))?;
    Ok(hex)
}

/// Initialize the WASM plugin registry once per process (best-effort on missing dir).
pub fn init_plugins(dir: Option<&str>) {
    let target = dir.filter(|s| !s.trim().is_empty()).unwrap_or(DEFAULT_PLUGINS_DIR);
    PLUGINS_INIT.get_or_init(|| {
        let p = Path::new(target);
        let key = ensure_plugin_key(&key_path_for(p)).ok();
        let arg = match key {
            Some(k) => json!({ "dir": target, "key": k }),
            None => json!({ "dir": target }),
        };
        if let Err(e) = rv_core::plugin::call("init", &arg, None) {
            tracing::warn!("plugin init ({target}): {e}");
        }
    });
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn parse_denied(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split([',', ' ', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn load_plugin_bytes(args: &[String]) -> Result<Vec<u8>, String> {
    if let Some(path) = flag_value(args, "--file") {
        return std::fs::read(&path).map_err(|e| format!("не удалось прочитать {path}: {e}"));
    }
    if let Some(path) = flag_value(args, "--b64-file") {
        use base64::Engine as _;
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("не удалось прочитать {path}: {e}"))?;
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        return base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| format!("ошибка декодирования файла плагина (base64): {e}"));
    }
    if let Some(url) = flag_value(args, "--url") {
        let mark = flag_value(args, "--mark")
            .map(|m| parse_mark(&m, DEFAULT_OUTBOUND_MARK))
            .unwrap_or(DEFAULT_OUTBOUND_MARK);
        let via_runtime = flag_value(args, "--via-runtime");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let local = tokio::task::LocalSet::new();
        return local.block_on(&rt, async move {
            rv_net::set_system_servers(system_dns);
            let prot = protect_mark(mark);
            let proxy = via_runtime.and_then(|p| {
                let t = std::fs::read_to_string(p).ok()?;
                let c: RuntimeConfig = serde_json::from_str(&t).ok()?;
                let prof = c.load_profile().ok()?;
                let tag = prof.main_outbound()?.tag.clone();
                rv_core::Proxy::build(&prof, &tag, Some(prot.clone())).ok()
            });
            sub::fetch_bytes(&url, Some(prot), proxy.as_ref()).await
        });
    }
    Err("укажите --file <путь> или --url <ссылка>".into())
}

pub fn cmd_plugin(args: &[String]) -> Result<(), String> {
    let dir = flag_value(args, "--dir");
    init_plugins(dir.as_deref());

    let action = args.first().map(String::as_str).unwrap_or("");
    match action {
        "list" => {
            let v = rv_core::plugin::call("list", &json!({}), None)?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "inspect" => {
            let bytes = load_plugin_bytes(&args[1..])?;
            let v = rv_core::plugin::call("inspect", &json!({}), Some(&bytes))?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "install" => {
            let bytes = load_plugin_bytes(&args[1..])?;
            let denied = parse_denied(flag_value(&args[1..], "--denied"));
            let v = rv_core::plugin::call("install", &json!({ "denied": denied }), Some(&bytes))?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "enable" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let on = flag_value(&args[1..], "--on").is_none_or(|v| v != "0" && v != "false");
            let v = rv_core::plugin::call("enable", &json!({ "id": id, "on": on }), None)?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "deny" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let denied = parse_denied(flag_value(&args[1..], "--denied"));
            let v = rv_core::plugin::call("deny", &json!({ "id": id, "denied": denied }), None)?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "global" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let raw = if let Some(vf) = flag_value(&args[1..], "--values-file") {
                std::fs::read_to_string(&vf).map_err(|e| format!("read {vf}: {e}"))?
            } else if let Some(val) = flag_value(&args[1..], "--values") {
                val
            } else {
                "{}".into()
            };
            let values: Value = serde_json::from_str(&raw).map_err(|e| format!("bad values json: {e}"))?;
            let v = rv_core::plugin::call("global", &json!({ "id": id, "values": values }), None)?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "remove" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let _ = rv_core::plugin::call("remove", &json!({ "id": id }), None)?;
            println!("{}", json!({ "ok": true, "id": id }));
            Ok(())
        }
        "logs" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let v = rv_core::plugin::call("logs", &json!({ "id": id }), None)?;
            println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            Ok(())
        }
        "clear-logs" | "clear_logs" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let _ = rv_core::plugin::call("clear_logs", &json!({ "id": id }), None)?;
            println!("{}", json!({ "ok": true }));
            Ok(())
        }
        "servers" => {
            let id = flag_value(&args[1..], "--id").ok_or("missing --id")?;
            let v = rv_core::plugin::call("servers", &json!({ "id": id }), None)?;
            if let Some(out_file) = flag_value(&args[1..], "--out") {
                let links = v["links"].as_str().unwrap_or("");
                if let Some(parent) = Path::new(&out_file).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let tmp = format!("{out_file}.tmp");
                std::fs::write(&tmp, links)
                    .and_then(|_| std::fs::rename(&tmp, &out_file))
                    .map_err(|e| format!("save {out_file}: {e}"))?;
                let count = rv_core::describe::describe(links)
                    .ok()
                    .and_then(|arr| arr.as_array().map(|a| a.iter().filter(|x| x["placeholder"] != true).count()))
                    .unwrap_or(0);
                let title = v["title"].as_str().or_else(|| v["name"].as_str()).unwrap_or("");
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "server_count": count,
                        "title": title,
                        "updated": sub::now_secs(),
                    })
                );
            } else {
                println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
            }
            Ok(())
        }
        _ => Err("usage: rynetd plugin <list|inspect|install|enable|deny|global|remove|logs|clear-logs|servers> ...".into()),
    }
}
