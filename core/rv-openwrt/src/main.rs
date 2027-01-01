#![recursion_limit = "256"]

mod auto;
mod config;
mod conn;
mod control;
mod mac;
mod nft;
mod plugins;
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

use rv_core::engine::{Engine, Failing, Options};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::auto::AutoHandle;
use crate::config::{AutoCandidate, DEFAULT_CONTROL_SOCK, DEFAULT_SUBS_DIR, RuntimeConfig};
use crate::conn::ConnRegistry;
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

fn build_engine_from_profile(
    cfg: &RuntimeConfig,
    profile: &rv_config::Profile,
    routing_file: &str,
    logs: &Arc<LogBuffers>,
    conns: &ConnRegistry,
    on_failing: Option<Failing>,
) -> Result<(Rc<Engine>, String), String> {
    plugins::init_plugins(Some(&cfg.plugins_dir));
    logs.set_tag_labels(cfg.split_tag_labels());
    let mut sys_dns: Vec<SocketAddr> = cfg.custom_system_dns_addrs();
    {
        let mut guard = CUSTOM_SYSTEM_DNS.lock().unwrap_or_else(|e| e.into_inner());
        *guard = sys_dns.iter().map(SocketAddr::ip).collect();
    }
    rv_net::set_system_servers(effective_system_dns);
    // Pre-seed short-TTL DNS cache from `rynetd prepare` so first dial skips a duplicate lookup
    if !cfg.server_hosts.is_empty() && cfg.server_hosts_ts > 0 {
        let now = sub::now_secs();
        let age = now.saturating_sub(cfg.server_hosts_ts);
        if age < 300 {
            rv_net::seed_dns_cache(cfg.server_hosts.clone(), Duration::from_secs(300 - age));
        }
    }
    let protocol = rv_core::describe::kind(profile);
    let geo = rv_core::geo::load_dir(&cfg.geo_path());
    if sys_dns.is_empty() {
        sys_dns = system_dns().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
    }
    let has_native_balancers = profile
        .routing
        .as_ref()
        .and_then(|r| r.get("balancers"))
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let logs_h = logs.clone();
    let conns_h = conns.clone();
    let on_route: rv_core::engine::RouteHook = Arc::new(move |ev| {
        conns_h.note_route(ev);
        logs_h.push_decision(ev);
    });
    let opts = Options {
        user_rules: cfg.build_user_rules(),
        routing: cfg.effective_routing_mode(),
        system_dns: Arc::new(std::sync::Mutex::new(sys_dns)),
        fake_dns: false,
        ipv4_only: cfg.ipv4_only,
        owner: cfg.has_mac_split_rules().then(mac::lan_mac_owner),
        sub_routing: cfg.sub_routing_json_for(routing_file),
        on_failing,
        dns: cfg.custom_dns.clone(),
        background: has_native_balancers,
        proxy_hosts: Vec::new(),
        sniff_disabled: !cfg.sni_enabled,
        sniff_skip_inbounds: cfg.sniff_skip_inbounds(),
        sniff_inbound_ports: cfg.sniff_inbound_ports(),
        sniff_excludes: cfg.build_sniff_excludes(),
        sniff_override_dest: cfg.sni_override_dest,
        block_quic_matched: cfg.quic_mode == "block_matched",
        direct_protect: Some(protect_mark(cfg.effective_direct_mark())),
        on_route: Some(on_route),
        ..Options::default()
    };
    let proxy_protect = protect_mark(cfg.effective_outbound_mark());
    let engine = Rc::new(Engine::new(profile, &geo, Some(proxy_protect), &opts).map_err(|e| e.to_string())?);
    for w in &engine.warnings {
        tracing::warn!("routing warning: {w}");
    }
    Ok((engine, protocol))
}

fn build_engine(cfg: &RuntimeConfig, logs: &Arc<LogBuffers>, conns: &ConnRegistry, auto: &AutoHandle) -> Result<(Rc<Engine>, String), String> {
    plugins::init_plugins(Some(&cfg.plugins_dir));
    let profile = cfg.load_profile()?;
    let hook = cfg.is_auto().then(|| auto.failing_hook());
    build_engine_from_profile(cfg, &profile, &cfg.sub_routing_file, logs, conns, hook)
}

fn build_engine_for_candidate(
    cfg: &RuntimeConfig,
    cand: &AutoCandidate,
    logs: &Arc<LogBuffers>,
    conns: &ConnRegistry,
    auto: &AutoHandle,
) -> Result<(Rc<Engine>, String), String> {
    let mut profile = cand.profile.clone();
    cfg.apply_tune(&mut profile)?;
    build_engine_from_profile(cfg, &profile, &cand.routing_file, logs, conns, Some(auto.failing_hook()))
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
        let auto_handle = AutoHandle::new();
        let conns = ConnRegistry::new();
        let (eng, protocol) = build_engine(&cfg, &logs, &conns, &auto_handle)?;
        if eng.has_balancers() {
            let e = eng.clone();
            tokio::task::spawn_local(e.watch_balancers());
        }
        let summary = eng.routing_summary.clone();
        let mut warnings = eng.warnings.clone();
        if let Some(reason) = cfg.ru_bypass_conflict_reason() {
            tracing::warn!("{reason}");
            warnings.push(reason);
        }
        tracing::info!("rynetd v{VERSION} started: server={:?} ({protocol}) scope={} {summary}", cfg.active_server, cfg.scope);

        rv_stats::reset(
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
        );
        tproxy::reset_udp_stats();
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
            auto_checking: cfg.is_auto(),
            resolved_sub: String::new(),
            resolved_sub_name: String::new(),
            resolved_server: String::new(),
            resolved_ms: None,
            auto_alive: 0,
            auto_total: 0,
            auto_checked_at: 0,
        }));

        let reply_mark = cfg.effective_direct_mark();
        let _h_proxy = tproxy::spawn_tproxy(cfg.tproxy_proxy_port, cfg.ipv4_only, shared.clone(), conns.clone(), config::INBOUND_TPROXY_PROXY, reply_mark)
            .await
            .map_err(|e| format!("tproxy proxy :{}: {e}", cfg.tproxy_proxy_port))?;
        let _h_rules = tproxy::spawn_tproxy(cfg.tproxy_rules_port, cfg.ipv4_only, shared.clone(), conns.clone(), config::INBOUND_TPROXY_RULES, reply_mark)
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

        let logs_a = logs.clone();
        let conns_a = conns.clone();
        let auto_b = auto_handle.clone();
        let cand_builder: auto::CandidateBuilder = Rc::new(move |c: &RuntimeConfig, cand: &AutoCandidate| {
            build_engine_for_candidate(c, cand, &logs_a, &conns_a, &auto_b)
        });
        tokio::task::spawn_local(auto::run_auto_loop(
            auto_handle.clone(),
            shared.clone(),
            state.clone(),
            conns.clone(),
            cand_builder,
        ));

        let logs_r = logs.clone();
        let conns_r = conns.clone();
        let auto_r = auto_handle.clone();
        let rebuild: Rc<dyn Fn(&RuntimeConfig) -> Result<(Rc<Engine>, String), String>> =
            Rc::new(move |new_cfg: &RuntimeConfig| build_engine(new_cfg, &logs_r, &conns_r, &auto_r));
        let sock_path = cfg.control_sock.clone();
        let ctl_sock_cleanup = sock_path.clone();
        tokio::task::spawn_local(async move {
            if let Err(e) = control::serve_control(sock_path, shared, state, logs, conns, rebuild, auto_handle).await {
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
    plugins::init_plugins(Some(&cfg.plugins_dir));
    // Resolve active VPN server IP(s) + split targets + chain entry, and auto-populate missing geo/remote lists in /tmp
    let rt = build_rt()?;
    rt.block_on(async {
        rv_net::set_system_servers(system_dns);
        let protect = protect_mark(cfg.effective_outbound_mark());
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut resolved_hosts: std::collections::HashMap<String, Vec<IpAddr>> = std::collections::HashMap::new();
        let add_host = |host: &str, ips: &mut Vec<IpAddr>| {
            let h = host.trim_matches(['[', ']']);
            if let Ok(ip) = h.parse::<IpAddr>()
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
        };
        if cfg.is_auto() {
            for cand in cfg.collect_auto_candidates() {
                for ob in &cand.profile.outbounds {
                    if let Some((host, _)) = ob.kind.server() {
                        add_host(host, &mut ips);
                    }
                }
            }
            if let Ok(profile) = cfg.load_profile() {
                for ob in &profile.outbounds {
                    if let Some((host, _)) = ob.kind.server() {
                        let h = host.trim_matches(['[', ']']);
                        if let Ok(ip) = h.parse::<IpAddr>() {
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        } else if let Ok(Ok(list)) =
                            tokio::time::timeout(Duration::from_secs(3), rv_net::resolve_protected(h, Some(&protect))).await
                        {
                            if !list.is_empty() {
                                resolved_hosts.insert(h.to_ascii_lowercase(), list.clone());
                            }
                            for ip in list {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                    }
                }
            }
        } else if let Ok(profile) = cfg.load_profile() {
            for ob in &profile.outbounds {
                if let Some((host, _)) = ob.kind.server() {
                    let h = host.trim_matches(['[', ']']);
                    if let Ok(ip) = h.parse::<IpAddr>() {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    } else if let Ok(Ok(list)) =
                        tokio::time::timeout(Duration::from_secs(4), rv_net::resolve_protected(h, Some(&protect))).await
                    {
                        if !list.is_empty() {
                            resolved_hosts.insert(h.to_ascii_lowercase(), list.clone());
                        }
                        for ip in list {
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                    }
                }
            }
        }
        cfg.server_ips = ips;
        cfg.server_hosts = resolved_hosts;
        cfg.server_hosts_ts = if cfg.server_hosts.is_empty() { 0 } else { sub::now_secs() };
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
    plugins::init_plugins(None);
    let action = args.first().map(String::as_str).unwrap_or("");
    match action {
        "fetch" => {
            let url = flag_value(args, "--url").ok_or("missing --url")?;
            let out_file = flag_value(args, "--out").ok_or("missing --out")?;
            let routing_out = flag_value(args, "--routing-out");
            let client_kind = flag_value(args, "--client").unwrap_or_else(|| "rynet".into());
            let custom_headers = flag_value(args, "--headers-file")
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| sub::parse_custom_headers(&s))
                .unwrap_or_default();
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
                    custom_headers,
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
    plugins::init_plugins(None);
    let file = flag_value(args, "--file")
        .or_else(|| args.first().filter(|a| !a.starts_with("--")).cloned())
        .ok_or("usage: rynetd ping --file <sub_file> [--server <name>] [--servers-file <path>] [--mode proxy|tcp|icmp] [--url <url>] [--timeout 3500] [--parallel 8]")?;
    let server = flag_value(args, "--server");
    let servers_file = flag_value(args, "--servers-file");
    let server_dns = flag_value(args, "--server-dns").unwrap_or_else(|| "auto".into());
    let mode_s = flag_value(args, "--mode").unwrap_or_else(|| "proxy".into());
    let ping_url = flag_value(args, "--url")
        .filter(|s| !s.trim().is_empty())
        .and_then(|u| rv_core::ping::ProbeUrl::parse(u.trim()));
    let timeout_ms: u64 = flag_value(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(3500).clamp(1000, 15000);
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

    let mut map = serde_json::Map::new();
    let targets: Vec<rv_config::Profile> = if let Some(sf) = servers_file {
        let raw = std::fs::read_to_string(&sf).map_err(|e| format!("read {sf}: {e}"))?;
        let mut wanted = Vec::new();
        for line in raw.lines() {
            let name = line.trim();
            if name.is_empty() {
                continue;
            }
            match rv_config::find_profile(&all, name) {
                Some(p) => wanted.push(p),
                None => {
                    map.insert(name.to_string(), json!({ "error": "не найден" }));
                }
            }
        }
        wanted
    } else if let Some(name) = server {
        vec![rv_config::find_profile(&all, &name).ok_or_else(|| format!("server {name:?} not found"))?]
    } else {
        all.into_iter().filter(|p| !rv_core::describe::is_placeholder(p)).collect()
    };

    let mut runnable: Vec<rv_config::Profile> = Vec::with_capacity(targets.len());
    for p in targets {
        let supported = p.main_outbound().is_some_and(|o| !matches!(o.kind, rv_config::OutboundKind::Unsupported { .. }));
        if !supported {
            map.insert(p.remarks.clone(), json!({ "error": "не поддерживается" }));
        } else {
            runnable.push(p);
        }
    }

    if !runnable.is_empty() {
        let dns_cfg = {
            let mut c = RuntimeConfig::default();
            c.server_dns = server_dns;
            c.normalized_server_dns()
        };
        if rv_net::bootstrap::configure(&dns_cfg).is_err() {
            let _ = rv_net::bootstrap::configure("auto");
        }

        let waves = runnable.len().div_ceil(parallel).max(1) as u64;
        let hard_cap = Duration::from_millis((timeout_ms * waves + 3000).min(22_000));
        let req_timeout = Duration::from_millis(timeout_ms);

        let rt = build_rt()?;
        let local = tokio::task::LocalSet::new();
        let res_map = local.block_on(&rt, async move {
            rv_net::set_system_servers(system_dns);
            let prot = protect_mark(mark);
            let sem = Rc::new(tokio::sync::Semaphore::new(parallel));
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
            let total = runnable.len();
            let mut names = Vec::with_capacity(total);
            let mut handles = Vec::with_capacity(total);

            let probe_url = Rc::new(ping_url);
            for prof in runnable {
                let name = prof.remarks.clone();
                names.push(name.clone());
                let sem_c = sem.clone();
                let tx_c = tx.clone();
                let prot_c = prot.clone();
                let url_c = probe_url.clone();
                handles.push(tokio::task::spawn_local(async move {
                    let _permit = sem_c.acquire().await.ok();
                    let res = match url_c.as_ref() {
                        Some(u) => rv_core::ping::ping_url(&prof, mode, Some(prot_c), req_timeout, u).await,
                        None => rv_core::ping::ping_with(&prof, mode, Some(prot_c), req_timeout).await,
                    };
                    let val = match res {
                        Ok(ms) => json!({ "ms": ms }),
                        Err(e) => json!({ "error": rv_core::explain::explain(&e) }),
                    };
                    let _ = tx_c.send((name, val));
                }));
            }
            drop(tx);

            let mut out = serde_json::Map::new();
            let collect = async {
                let mut got = 0usize;
                while got < total {
                    let Some((name, val)) = rx.recv().await else { break };
                    out.insert(name, val);
                    got += 1;
                }
            };
            let _ = tokio::time::timeout(hard_cap, collect).await;
            for h in handles {
                h.abort();
            }
            for name in names {
                out.entry(name).or_insert_with(|| json!({ "error": "таймаут" }));
            }
            out
        });
        for (k, v) in res_map {
            map.insert(k, v);
        }
    }

    println!("{}", serde_json::to_string(&Value::Object(map)).map_err(|e| e.to_string())?);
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

fn cmd_services(args: &[String]) -> Result<(), String> {
    if std::env::var_os("RUST_LOG").is_some() {
        let filter = tracing_subscriber::EnvFilter::from_default_env();
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).without_time())
            .try_init();
    }
    plugins::init_plugins(None);
    let file = flag_value(args, "--file").ok_or("usage: rynetd services --file <sub_file> --server <name> [--server-dns auto] [--timeout 8000]")?;
    let server = flag_value(args, "--server").ok_or("missing --server")?;
    let server_dns = flag_value(args, "--server-dns").unwrap_or_else(|| "auto".into());
    let timeout_ms: u64 = flag_value(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(8000).clamp(2000, 15_000);
    let mark = flag_value(args, "--mark")
        .map(|m| protect::parse_mark(&m, protect::DEFAULT_OUTBOUND_MARK))
        .unwrap_or(protect::DEFAULT_OUTBOUND_MARK);

    let text = std::fs::read_to_string(&file).map_err(|e| format!("read {file}: {e}"))?;
    let all = rv_config::parse_subscription_dial(&text).map_err(|e| format!("parse: {e}"))?;
    let prof = rv_config::find_profile(&all, &server).ok_or_else(|| format!("server {server:?} not found"))?;

    let dns_cfg = {
        let mut c = RuntimeConfig::default();
        c.server_dns = server_dns;
        c.normalized_server_dns()
    };
    if rv_net::bootstrap::configure(&dns_cfg).is_err() {
        let _ = rv_net::bootstrap::configure("auto");
    }

    let rt = build_rt()?;
    let res = rt.block_on(async move {
        rv_net::set_system_servers(system_dns);
        let prot = protect_mark(mark);
        rv_core::services::services_detailed(&prof, Some(prot), Duration::from_millis(timeout_ms)).await
    });
    let mut map = serde_json::Map::new();
    let mut details = serde_json::Map::new();
    for (name, check) in res {
        map.insert(name.to_string(), json!(check.access.name()));
        if let Some(d) = check.detail {
            details.insert(name.to_string(), json!(d));
        }
    }
    println!(
        "{}",
        serde_json::to_string(&json!({ "ok": true, "server": server, "services": map, "details": details }))
            .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let cfg_path = flag_value(args, "--config").ok_or("usage: rynetd inspect --config <runtime.json>")?;
    let text = std::fs::read_to_string(&cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RuntimeConfig = serde_json::from_str(&text).map_err(|e| format!("parse {cfg_path}: {e}"))?;
    plugins::init_plugins(Some(&cfg.plugins_dir));
    let profile = cfg.load_profile()?;
    let geo = rv_core::geo::load_dir(&cfg.geo_path());
    let sniff_skip_inbounds = cfg.sniff_skip_inbounds();
    let sniff_inbound_ports = cfg.sniff_inbound_ports();
    let sniff_excludes = cfg.build_sniff_excludes();
    let opts = Options {
        user_rules: cfg.build_user_rules(),
        routing: cfg.effective_routing_mode(),
        ipv4_only: cfg.ipv4_only,
        sub_routing: cfg.sub_routing_json(),
        dns: cfg.custom_dns.clone(),
        sniff_disabled: !cfg.sni_enabled,
        sniff_skip_inbounds: sniff_skip_inbounds.clone(),
        sniff_inbound_ports: sniff_inbound_ports.clone(),
        sniff_excludes: sniff_excludes.clone(),
        sniff_override_dest: cfg.sni_override_dest,
        block_quic_matched: cfg.quic_mode == "block_matched",
        ..Default::default()
    };
    let mut view = Engine::inspect(&profile, &geo, &opts).map_err(|e| e.to_string())?;
    let split_targets: Vec<Value> = cfg
        .split_targets()
        .into_iter()
        .map(|t| json!({ "tag": t.tag, "sub": t.sub_id, "server": t.server }))
        .collect();
    if let Value::Object(obj) = &mut view {
        obj.insert("split_targets".into(), Value::Array(split_targets));
        obj.insert(
            "sniff".into(),
            json!({
                "enabled": cfg.sni_enabled,
                "override_dest": cfg.sni_override_dest,
                "skip_inbounds": sniff_skip_inbounds,
                "inbound_ports": sniff_inbound_ports,
                "excludes_count": sniff_excludes.len(),
                "bypass_delay_ms": cfg.sniff_bypass_delay_ms,
            }),
        );
    }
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
        "reselect" => json!({ "cmd": "reselect" }),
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
        Some("services") => cmd_services(&args[1..]),
        Some("plugin") => plugins::cmd_plugin(&args[1..]),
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
