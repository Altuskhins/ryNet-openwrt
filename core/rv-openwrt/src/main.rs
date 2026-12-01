mod config;
mod control;
mod nft;
mod protect;
mod socks;
mod sub;
mod tproxy;

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rv_core::engine::{Engine, Options};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{DEFAULT_CONTROL_SOCK, DEFAULT_SUBS_DIR, RuntimeConfig};
use crate::control::{DaemonState, LogBuffers, RingLayer};
use crate::protect::{protect_mark, system_dns};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn build_rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())
}

static CUSTOM_SYSTEM_DNS: std::sync::Mutex<Vec<IpAddr>> = std::sync::Mutex::new(Vec::new());

fn effective_system_dns() -> Vec<IpAddr> {
    let custom = CUSTOM_SYSTEM_DNS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if custom.is_empty() { system_dns() } else { custom }
}

fn build_engine(cfg: &RuntimeConfig, logs: &Arc<LogBuffers>) -> Result<(Rc<Engine>, String), String> {
    let mut sys_dns: Vec<SocketAddr> = cfg.custom_system_dns_addrs();
    {
        let mut guard = CUSTOM_SYSTEM_DNS.lock().unwrap_or_else(|e| e.into_inner());
        *guard = sys_dns.iter().map(SocketAddr::ip).collect();
    }
    rv_net::set_system_servers(effective_system_dns);
    let profile = cfg.load_profile()?;
    let protocol = rv_core::describe::kind(&profile);
    let geo = rv_core::geo::load_dir(&cfg.geo_path());
    if sys_dns.is_empty() {
        sys_dns = system_dns().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
    }
    let opts = Options {
        user_rules: cfg.build_user_rules(),
        routing: cfg.effective_routing_mode(),
        system_dns: Arc::new(std::sync::Mutex::new(sys_dns)),
        fake_dns: false,
        ipv4_only: cfg.ipv4_only,
        owner: None,
        log_apps: false,
        sub_routing: cfg.sub_routing_json(),
        on_failing: None,
        dns: cfg.custom_dns.clone(),
        background: false,
        sniff_override_dest: cfg.sni_override_dest,
        block_quic_matched: cfg.quic_mode == "block_matched",
        direct_protect: Some(protect_mark(cfg.effective_direct_mark())),
        on_route: Some(logs.route_hook()),
    };
    let proxy_protect = protect_mark(cfg.effective_outbound_mark());
    let engine = Rc::new(Engine::new(&profile, &geo, Some(proxy_protect), &opts).map_err(|e| e.to_string())?);
    for w in &engine.warnings {
        tracing::warn!("routing warning: {w}");
    }
    Ok((engine, protocol))
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let cfg_path = flag_value(args, "--config").ok_or("missing --config <path>")?;
    let text = std::fs::read_to_string(&cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RuntimeConfig = serde_json::from_str(&text).map_err(|e| format!("parse {cfg_path}: {e}"))?;

    let logs = Arc::new(LogBuffers::default());
    let level = match cfg.log_level.to_ascii_lowercase().as_str() {
        "debug" => "rv_openwrt=debug,rv_core=debug,rv::conn=debug,rv::tproxy=debug,info",
        "warn" => "warn",
        "error" => "error",
        _ => "info",
    };
    let filter = tracing_subscriber::EnvFilter::try_new(level).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(true).with_ansi(false))
        .with(RingLayer(logs.clone()))
        .try_init();

    let rt = build_rt()?;
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async move {
        let (eng, protocol) = build_engine(&cfg, &logs)?;
        if eng.has_balancers() {
            let e = eng.clone();
            tokio::task::spawn_local(e.watch_balancers());
        }
        let summary = eng.routing_summary.clone();
        let warnings = eng.warnings.clone();
        tracing::info!("rynetd v{VERSION} started: server={:?} ({protocol}) scope={} {summary}", cfg.active_server, cfg.scope);

        rv_stats::reset(
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
        );
        let shared = Rc::new(RefCell::new(eng));
        let now = Instant::now();
        let state = Rc::new(RefCell::new(DaemonState {
            started: now,
            cfg_path: cfg_path.clone(),
            cfg: cfg.clone(),
            protocol,
            routing_summary: summary,
            warnings,
            last_sample: (now, 0, 0),
            up_bps: 0,
            down_bps: 0,
        }));

        let reply_mark = cfg.effective_direct_mark();
        let _h_proxy = tproxy::spawn_tproxy(cfg.tproxy_proxy_port, cfg.ipv4_only, shared.clone(), config::INBOUND_TPROXY_PROXY, reply_mark)
            .await
            .map_err(|e| format!("tproxy proxy :{}: {e}", cfg.tproxy_proxy_port))?;
        let _h_rules = tproxy::spawn_tproxy(cfg.tproxy_rules_port, cfg.ipv4_only, shared.clone(), config::INBOUND_TPROXY_RULES, reply_mark)
            .await
            .map_err(|e| format!("tproxy rules :{}: {e}", cfg.tproxy_rules_port))?;

        if cfg.socks_enabled && cfg.socks_port > 0 {
            let bind_addr = format!("{}:{}", cfg.socks_listen, cfg.socks_port);
            match TcpListener::bind(&bind_addr).await {
                Ok(listener) => {
                    tracing::info!("mixed SOCKS5/HTTP proxy listening on {bind_addr}");
                    let shared_s = shared.clone();
                    tokio::task::spawn_local(async move {
                        let mut conns = tokio::task::JoinSet::new();
                        loop {
                            tokio::select! {
                                res = listener.accept() => {
                                    let Ok((s, src)) = res else { continue };
                                    let e = shared_s.borrow().clone();
                                    conns.spawn_local(async move {
                                        if let Err(err) = socks::handle(&e, s, src).await {
                                            tracing::debug!("socks conn: {err}");
                                        }
                                    });
                                }
                                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("could not bind socks proxy on {bind_addr}: {e}"),
            }
        }

        let logs_r = logs.clone();
        let rebuild: Rc<dyn Fn(&RuntimeConfig) -> Result<(Rc<Engine>, String), String>> =
            Rc::new(move |new_cfg: &RuntimeConfig| build_engine(new_cfg, &logs_r));
        let sock_path = cfg.control_sock.clone();
        let ctl_sock_cleanup = sock_path.clone();
        tokio::task::spawn_local(async move {
            if let Err(e) = control::serve_control(sock_path, shared, state, logs, rebuild).await {
                tracing::error!("control socket error: {e}");
            }
        });

        wait_shutdown().await;
        tracing::info!("rynetd shutting down");
        let _ = std::fs::remove_file(&ctl_sock_cleanup);
        Ok(())
    })
}

#[cfg(unix)]
async fn wait_shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    let mut int = signal(SignalKind::interrupt()).ok();
    tokio::select! {
        _ = async { if let Some(s) = &mut term { s.recv().await; } else { std::future::pending::<()>().await; } } => {}
        _ = async { if let Some(s) = &mut int { s.recv().await; } else { std::future::pending::<()>().await; } } => {}
    }
}

#[cfg(not(unix))]
async fn wait_shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Generate runtime.json, atomic nftables.nft, and optional dnsmasq nftset config from UCI JSON.
fn cmd_prepare(args: &[String]) -> Result<(), String> {
    let input = flag_value(args, "--input").ok_or("missing --input <path|->")?;
    let out_runtime = flag_value(args, "--runtime").ok_or("missing --runtime <path>")?;
    let out_nft = flag_value(args, "--nft").ok_or("missing --nft <path>")?;
    let out_dnsmasq = flag_value(args, "--dnsmasq");

    let raw = if input == "-" {
        use std::io::Read;
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
        s
    } else {
        std::fs::read_to_string(&input).map_err(|e| format!("read {input}: {e}"))?
    };

    let mut cfg: RuntimeConfig = serde_json::from_str(&raw).map_err(|e| format!("parse input json: {e}"))?;
    // Resolve active VPN server IP(s) and auto-populate missing geo/remote lists in /tmp
    let rt = build_rt()?;
    rt.block_on(async {
        rv_net::set_system_servers(system_dns);
        let protect = protect_mark(cfg.effective_outbound_mark());
        if let Ok(profile) = cfg.load_profile() {
            let mut ips: Vec<IpAddr> = Vec::new();
            for ob in &profile.outbounds {
                if let Some((host, _)) = ob.kind.server() {
                    let h = host.trim_matches(['[', ']']);
                    if let Ok(ip) = h.parse::<IpAddr>() {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    } else if let Ok(resolved) =
                        tokio::time::timeout(Duration::from_secs(4), rv_net::resolve_protected(h, Some(&protect))).await
                        && let Ok(list) = resolved
                    {
                        for ip in list {
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                    }
                }
            }
            cfg.server_ips = ips;
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), sub::ensure_missing_geo(&cfg, Some(protect))).await;
    });

    if let Some(p) = Path::new(&out_runtime).parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let runtime_json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    std::fs::write(&out_runtime, runtime_json).map_err(|e| format!("write {out_runtime}: {e}"))?;

    if let Some(p) = Path::new(&out_nft).parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let nft_script = nft::generate_nftables(&cfg);
    std::fs::write(&out_nft, nft_script).map_err(|e| format!("write {out_nft}: {e}"))?;

    if let Some(dm_path) = out_dnsmasq {
        let dm = nft::generate_dnsmasq_nftset(&cfg);
        if dm.is_empty() {
            let _ = std::fs::remove_file(&dm_path);
        } else {
            if let Some(p) = Path::new(&dm_path).parent() {
                let _ = std::fs::create_dir_all(p);
            }
            std::fs::write(&dm_path, dm).map_err(|e| format!("write {dm_path}: {e}"))?;
        }
    }
    println!("{}", json!({ "ok": true, "server_ips": cfg.server_ips }));
    Ok(())
}

fn cmd_sub(args: &[String]) -> Result<(), String> {
    let action = args.first().map(String::as_str).unwrap_or("");
    match action {
        "fetch" => {
            let url = flag_value(args, "--url").ok_or("missing --url")?;
            let out_file = flag_value(args, "--out").ok_or("missing --out")?;
            let routing_out = flag_value(args, "--routing-out");
            let client_kind = flag_value(args, "--client").unwrap_or_else(|| "rynet".into());
            let send_hwid = flag_value(args, "--send-hwid").is_none_or(|v| v != "0" && v != "false");
            let hwid = flag_value(args, "--hwid")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| sub::ensure_hwid(Path::new("/etc/rynet/hwid")));
            let mark = flag_value(args, "--mark")
                .map(|m| protect::parse_mark(&m, protect::DEFAULT_OUTBOUND_MARK))
                .unwrap_or(protect::DEFAULT_OUTBOUND_MARK);
            let via_runtime = flag_value(args, "--via-runtime");

            let rt = build_rt()?;
            let local = tokio::task::LocalSet::new();
            let (meta, body) = local.block_on(&rt, async {
                rv_net::set_system_servers(system_dns);
                let via_proxy = via_runtime.and_then(|p| {
                    let t = std::fs::read_to_string(p).ok()?;
                    let c: RuntimeConfig = serde_json::from_str(&t).ok()?;
                    c.load_profile().ok().map(Arc::new)
                });
                let opts = sub::FetchOptions {
                    client_kind,
                    send_hwid,
                    hwid,
                    protect: Some(protect_mark(mark)),
                    via_proxy,
                };
                sub::fetch_subscription(&url, &opts).await
            })?;

            if let Some(p) = Path::new(&out_file).parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let tmp = format!("{out_file}.tmp");
            std::fs::write(&tmp, &body).and_then(|_| std::fs::rename(&tmp, &out_file)).map_err(|e| format!("save sub: {e}"))?;
            if let Some(rout_path) = routing_out {
                if let Some(rjson) = &meta.routing {
                    let _ = std::fs::write(&rout_path, rjson);
                } else {
                    let _ = std::fs::remove_file(&rout_path);
                }
            }
            println!("{}", serde_json::to_string(&meta).map_err(|e| e.to_string())?);
            Ok(())
        }
        "parse" => {
            let file = args.get(1).ok_or("usage: rynetd sub parse <file>")?;
            let text = std::fs::read_to_string(file).unwrap_or_default();
            if text.trim().is_empty() {
                println!("[]");
                return Ok(());
            }
            let described = rv_core::describe::describe(&text).map_err(|e| format!("parse error: {e}"))?;
            // Enrich with server address/port for UI display
            let parsed = rv_config::parse_subscription_dial(&text).unwrap_or_default();
            let mut items = described.as_array().cloned().unwrap_or_default();
            for item in &mut items {
                if let Some(name) = item["remarks"].as_str()
                    && let Some(p) = rv_config::find_profile(&parsed, name)
                    && let Some(ob) = p.main_outbound()
                    && let Some((host, port)) = ob.kind.server()
                {
                    item["address"] = json!(host);
                    item["port"] = json!(port);
                }
            }
            println!("{}", serde_json::to_string(&items).map_err(|e| e.to_string())?);
            Ok(())
        }
        _ => Err("usage: rynetd sub <fetch|parse> ...".into()),
    }
}

fn cmd_ping(args: &[String]) -> Result<(), String> {
    let file = flag_value(args, "--file")
        .or_else(|| args.first().filter(|a| !a.starts_with("--")).cloned())
        .ok_or("usage: rynetd ping --file <sub_file> [--server <name>] [--mode proxy|tcp] [--timeout 5000] [--parallel 8]")?;
    let server = flag_value(args, "--server");
    let mode_s = flag_value(args, "--mode").unwrap_or_else(|| "proxy".into());
    let timeout_ms: u64 = flag_value(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(5000).clamp(1000, 20000);
    let parallel: usize = flag_value(args, "--parallel").and_then(|v| v.parse().ok()).unwrap_or(8).clamp(1, 32);
    let mark = flag_value(args, "--mark")
        .map(|m| protect::parse_mark(&m, protect::DEFAULT_OUTBOUND_MARK))
        .unwrap_or(protect::DEFAULT_OUTBOUND_MARK);

    let mode = match mode_s.to_ascii_lowercase().as_str() {
        "tcp" => rv_core::ping::Mode::Tcp,
        "icmp" => rv_core::ping::Mode::Icmp,
        _ => rv_core::ping::Mode::Proxy,
    };

    let text = std::fs::read_to_string(&file).map_err(|e| format!("read {file}: {e}"))?;
    let all = rv_config::parse_subscription_dial(&text).map_err(|e| format!("parse: {e}"))?;
    let targets: Vec<rv_config::Profile> = if let Some(name) = server {
        vec![rv_config::find_profile(&all, &name).ok_or_else(|| format!("server {name:?} not found"))?]
    } else {
        all.into_iter().filter(|p| !rv_core::describe::is_placeholder(p)).collect()
    };
    let names: Vec<String> = targets.iter().map(|p| p.remarks.clone()).collect();

    let rt = build_rt()?;
    let local = tokio::task::LocalSet::new();
    let results = local.block_on(&rt, async {
        rv_net::set_system_servers(system_dns);
        let map = RefCell::new(serde_json::Map::new());
        let opts = rv_core::ping::Opts {
            parallel,
            timeout: Duration::from_millis(timeout_ms),
            url: rv_core::ping::ProbeUrl::default(),
            cancel: None,
        };
        rv_core::ping::ping_stream(targets, mode, Some(protect_mark(mark)), opts, |i, r| {
            let v = match r {
                Ok(ms) => json!({ "ms": ms }),
                Err(e) => json!({ "error": e }),
            };
            map.borrow_mut().insert(names[i].clone(), v);
        })
        .await;
        map.into_inner()
    });
    println!("{}", serde_json::to_string(&Value::Object(results)).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_geo(args: &[String]) -> Result<(), String> {
    let cfg_path = flag_value(args, "--config").ok_or("usage: rynetd geo --config <runtime.json> [--via-proxy]")?;
    let via = args.iter().any(|a| a == "--via-proxy");
    let text = std::fs::read_to_string(&cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RuntimeConfig = serde_json::from_str(&text).map_err(|e| format!("parse {cfg_path}: {e}"))?;

    let rt = build_rt()?;
    let local = tokio::task::LocalSet::new();
    let report = local.block_on(&rt, async {
        rv_net::set_system_servers(system_dns);
        let protect = protect_mark(cfg.effective_outbound_mark());
        let proxy = if via {
            cfg.load_profile()
                .ok()
                .and_then(|p| {
                    let tag = p.main_outbound()?.tag.clone();
                    rv_core::Proxy::build(&p, &tag, Some(protect.clone())).ok()
                })
        } else {
            None
        };
        sub::update_geo_and_remote_lists(&cfg, Some(protect), proxy.as_ref()).await
    });
    println!("{}", serde_json::to_string(&report).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let cfg_path = flag_value(args, "--config").ok_or("usage: rynetd inspect --config <runtime.json>")?;
    let text = std::fs::read_to_string(&cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RuntimeConfig = serde_json::from_str(&text).map_err(|e| format!("parse {cfg_path}: {e}"))?;
    let profile = cfg.load_profile()?;
    let geo = rv_core::geo::load_dir(&cfg.geo_path());
    let opts = Options {
        user_rules: cfg.build_user_rules(),
        routing: cfg.effective_routing_mode(),
        ipv4_only: cfg.ipv4_only,
        sub_routing: cfg.sub_routing_json(),
        dns: cfg.custom_dns.clone(),
        sniff_override_dest: cfg.sni_override_dest,
        block_quic_matched: cfg.quic_mode == "block_matched",
        ..Default::default()
    };
    let view = Engine::inspect(&profile, &geo, &opts).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string(&view).map_err(|e| e.to_string())?);
    Ok(())
}

fn cmd_ctl(args: &[String]) -> Result<(), String> {
    let sock = flag_value(args, "--sock").unwrap_or_else(|| DEFAULT_CONTROL_SOCK.into());
    let positional: Vec<&str> = {
        let mut out = Vec::new();
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--sock" {
                i += 2;
                continue;
            }
            out.push(args[i].as_str());
            i += 1;
        }
        out
    };
    let cmd = positional.first().copied().ok_or("usage: rynetd ctl [--sock path] <status|decisions|logs|clear_logs|reset_pools|reload>")?;
    let req = match cmd {
        "status" => json!({ "cmd": "status" }),
        "decisions" => json!({ "cmd": "decisions", "limit": positional.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(100) }),
        "logs" => json!({ "cmd": "logs", "limit": positional.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(100) }),
        "clear_logs" => json!({ "cmd": "clear_logs" }),
        "reset_pools" => json!({ "cmd": "reset_pools" }),
        "reload" => {
            if let Some(p) = positional.get(1) {
                json!({ "cmd": "reload", "config": p })
            } else {
                json!({ "cmd": "reload" })
            }
        }
        other if other.starts_with('{') => serde_json::from_str(other).map_err(|e| e.to_string())?,
        _ => return Err(format!("unknown ctl command: {cmd}")),
    };
    let resp = control::ctl_request(&sock, &req.to_string())?;
    println!("{resp}");
    Ok(())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("serve") => cmd_serve(&args[1..]),
        Some("prepare") => cmd_prepare(&args[1..]),
        Some("sub") => cmd_sub(&args[1..]),
        Some("ping") => cmd_ping(&args[1..]),
        Some("geo") => cmd_geo(&args[1..]),
        Some("inspect") => cmd_inspect(&args[1..]),
        Some("ctl") => cmd_ctl(&args[1..]),
        Some("version" | "--version" | "-V") => {
            println!("rynetd {VERSION} (subs={DEFAULT_SUBS_DIR})");
            Ok(())
        }
        _ => {
            eprintln!("rynetd {VERSION} — ryNet OpenWrt daemon & CLI");
            eprintln!("Commands:");
            eprintln!("  serve    --config <runtime.json>");
            eprintln!("  prepare  --input <uci.json|-> --runtime <out.json> --nft <out.nft> [--dnsmasq <out.conf>]");
            eprintln!("  sub      fetch --url <url> --out <file> [--routing-out <file>] [--client rynet|happ] [--send-hwid 1|0] [--via-runtime <json>]");
            eprintln!("  sub      parse <file>");
            eprintln!("  ping     --file <file> [--server <name>] [--mode proxy|tcp] [--timeout 5000] [--parallel 8]");
            eprintln!("  geo      --config <runtime.json> [--via-proxy]");
            eprintln!("  inspect  --config <runtime.json>");
            eprintln!("  ctl      [--sock <path>] <status|decisions|logs|clear_logs|reset_pools|reload>");
            std::process::exit(2);
        }
    };
    if let Err(e) = res {
        eprintln!("{}", json!({ "error": e }));
        std::process::exit(1);
    }
}
