use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rv_core::engine::{RouteEvent, RouteHook};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;

use crate::auto::AutoHandle;
use crate::config::RuntimeConfig;
use crate::conn::ConnRegistry;
use crate::tproxy::SharedEngine;

const MAX_DECISIONS: usize = 200;
const MAX_LOGS: usize = 250;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionEntry {
    pub ts: u64,
    pub src: String,
    pub dst: String,
    pub domain: String,
    pub network: String,
    pub protocol: String,
    pub inbound: String,
    pub action: String,
    pub via: String,
}

#[derive(Default)]
pub struct LogBuffers {
    decisions: Mutex<VecDeque<DecisionEntry>>,
    logs: Mutex<VecDeque<String>>,
    tag_labels: Mutex<HashMap<String, String>>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl LogBuffers {
    pub fn set_tag_labels(&self, labels: HashMap<String, String>) {
        *self.tag_labels.lock().unwrap_or_else(|e| e.into_inner()) = labels;
    }

    pub fn push_decision(&self, ev: &RouteEvent) {
        let via = self
            .tag_labels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ev.via)
            .cloned()
            .unwrap_or_else(|| ev.via.clone());
        let entry = DecisionEntry {
            ts: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            src: ev.src.map(|s| s.ip().to_string()).unwrap_or_default(),
            dst: ev.dst.to_string(),
            domain: ev.domain.clone().unwrap_or_default(),
            network: ev.network.to_string(),
            protocol: ev.protocol.unwrap_or("").to_string(),
            inbound: ev.inbound.clone().unwrap_or_default(),
            action: ev.action.to_string(),
            via,
        };
        let mut q = self.decisions.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_DECISIONS {
            q.pop_front();
        }
        q.push_back(entry);
    }

    pub fn push_log(&self, line: String) {
        let mut q = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_LOGS {
            q.pop_front();
        }
        q.push_back(line);
    }

    pub fn decisions(&self, limit: usize) -> Vec<DecisionEntry> {
        let q = self.decisions.lock().unwrap_or_else(|e| e.into_inner());
        let n = limit.min(q.len());
        q.iter().rev().take(n).cloned().collect()
    }

    pub fn logs(&self, limit: usize) -> Vec<String> {
        let q = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let n = limit.min(q.len());
        q.iter().rev().take(n).cloned().collect()
    }

    pub fn clear(&self) {
        self.decisions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    #[allow(dead_code)]
    pub fn route_hook(self: &Arc<Self>) -> RouteHook {
        let buf = self.clone();
        Arc::new(move |ev: &RouteEvent| buf.push_decision(ev))
    }
}

pub struct RingLayer(pub Arc<LogBuffers>);

struct MsgVisitor(String);
impl Visit for MsgVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        } else {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(&format!("{}={value:?}", field.name()));
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        } else {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(&format!("{}={value}", field.name()));
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for RingLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let meta = event.metadata();
        let mut vis = MsgVisitor(String::new());
        event.record(&mut vis);
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.0.push_log(format!("{ts} [{}] {}: {}", meta.level(), meta.target(), vis.0));
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct DaemonState {
    pub started: Instant,
    pub cfg_path: String,
    pub cfg: RuntimeConfig,
    pub protocol: String,
    pub routing_summary: String,
    pub warnings: Vec<String>,
    pub last_sample: (Instant, u64, u64),
    pub up_bps: u64,
    pub down_bps: u64,
    pub auto_checking: bool,
    pub resolved_sub: String,
    pub resolved_sub_name: String,
    pub resolved_server: String,
    pub resolved_ms: Option<u32>,
    pub auto_alive: usize,
    pub auto_total: usize,
    pub auto_checked_at: u64,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl DaemonState {
    pub fn sample_rates(&mut self) {
        let now = Instant::now();
        let up = rv_stats::get(rv_stats::Slot::Up);
        let down = rv_stats::get(rv_stats::Slot::Down);
        let dt = now.duration_since(self.last_sample.0).as_secs_f64();
        if dt >= 0.4 {
            self.up_bps = ((up.saturating_sub(self.last_sample.1)) as f64 / dt) as u64;
            self.down_bps = ((down.saturating_sub(self.last_sample.2)) as f64 / dt) as u64;
            self.last_sample = (now, up, down);
        }
    }

    pub fn status_json(&mut self) -> Value {
        self.sample_rates();
        let rss_kb = read_rss_kb();
        let udp_st = crate::tproxy::udp_stats();
        json!({
            "running": true,
            "pid": std::process::id(),
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": self.started.elapsed().as_secs(),
            "active_sub": self.cfg.active_sub,
            "active_server": self.cfg.active_server,
            "auto_mode": self.cfg.is_auto(),
            "auto_checking": self.auto_checking,
            "auto_interval_secs": self.cfg.auto_interval_secs,
            "resolved_sub": self.resolved_sub,
            "resolved_sub_name": self.resolved_sub_name,
            "resolved_server": self.resolved_server,
            "resolved_ms": self.resolved_ms,
            "auto_alive": self.auto_alive,
            "auto_total": self.auto_total,
            "auto_checked_at": self.auto_checked_at,
            "protocol": self.protocol,
            "scope": self.cfg.scope,
            "routing_mode": self.cfg.routing_mode,
            "include_router": self.cfg.include_router,
            "sni_enabled": self.cfg.sni_enabled,
            "quic_mode": self.cfg.quic_mode,
            "bypass_ru_direct": self.cfg.bypass_ru_direct,
            "socks_enabled": self.cfg.socks_enabled,
            "socks_port": self.cfg.socks_port,
            "chain_server": self.cfg.chain_server,
            "fragment": self.cfg.fragment,
            "keepalive": self.cfg.keepalive,
            "split_rules_count": self.cfg.split_rules.iter().filter(|r| r.enabled).count(),
            "split_targets_count": self.cfg.split_targets().len(),
            "plugins_count": rv_core::plugin::list().as_array().map_or(0, |a| a.iter().filter(|p| p["enabled"] == true).count()),
            "up_bytes": rv_stats::get(rv_stats::Slot::Up),
            "down_bytes": rv_stats::get(rv_stats::Slot::Down),
            "vpn_up_bytes": rv_stats::get(rv_stats::Slot::VpnUp),
            "vpn_down_bytes": rv_stats::get(rv_stats::Slot::VpnDown),
            "direct_up_bytes": rv_stats::get(rv_stats::Slot::DirectUp),
            "direct_down_bytes": rv_stats::get(rv_stats::Slot::DirectDown),
            "up_bps": self.up_bps,
            "down_bps": self.down_bps,
            "tcp_active": rv_stats::get(rv_stats::Slot::TcpActive),
            "udp_active": rv_stats::get(rv_stats::Slot::UdpActive),
            "tcp_total": rv_stats::get(rv_stats::Slot::TcpTotal),
            "udp_dropped_rx": udp_st.dropped_rx,
            "udp_dropped_tx": udp_st.dropped_tx,
            "udp_reply_cache_sockets": udp_st.cache_sockets,
            "udp_reply_cache_hits": udp_st.cache_hits,
            "udp_reply_cache_misses": udp_st.cache_misses,
            "proxy_ok": rv_stats::get(rv_stats::Slot::ProxyOk),
            "proxy_fail": rv_stats::get(rv_stats::Slot::ProxyFail),
            "err_tls": rv_stats::get(rv_stats::Slot::ErrTls),
            "err_timeout": rv_stats::get(rv_stats::Slot::ErrTimeout),
            "err_reset": rv_stats::get(rv_stats::Slot::ErrReset),
            "rss_kb": rss_kb,
            "routing_summary": self.routing_summary,
            "warnings": self.warnings,
        })
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn read_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

#[cfg(unix)]
pub async fn serve_control(
    sock_path: String,
    engine: SharedEngine,
    state: Rc<RefCell<DaemonState>>,
    logs: Arc<LogBuffers>,
    conns: ConnRegistry,
    rebuild: Rc<dyn Fn(&RuntimeConfig) -> Result<(Rc<rv_core::engine::Engine>, String), String>>,
    auto: AutoHandle,
) -> std::io::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    if let Some(parent) = std::path::Path::new(&sock_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660));
    }
    tracing::info!("control socket ready at {sock_path}");

    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let engine = engine.clone();
        let state = state.clone();
        let logs = logs.clone();
        let conns = conns.clone();
        let rebuild = rebuild.clone();
        let auto = auto.clone();
        tokio::task::spawn_local(async move {
            let (rd, mut wr) = stream.into_split();
            let mut line = String::new();
            let mut reader = BufReader::new(rd);
            if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
                return;
            }
            let reply = handle_command(line.trim(), &engine, &state, &logs, &conns, &rebuild, &auto).await;
            let mut out = serde_json::to_string(&reply).unwrap_or_else(|_| r#"{"error":"serialize"}"#.into());
            out.push('\n');
            let _ = wr.write_all(out.as_bytes()).await;
            let _ = wr.flush().await;
        });
    }
}

#[cfg(not(unix))]
pub async fn serve_control(
    _sock_path: String,
    _engine: SharedEngine,
    _state: Rc<RefCell<DaemonState>>,
    _logs: Arc<LogBuffers>,
    _conns: ConnRegistry,
    _rebuild: Rc<dyn Fn(&RuntimeConfig) -> Result<(Rc<rv_core::engine::Engine>, String), String>>,
    _auto: AutoHandle,
) -> std::io::Result<()> {
    futures_pending().await;
    Ok(())
}

#[cfg(not(unix))]
async fn futures_pending() {
    std::future::pending::<()>().await;
}

#[cfg_attr(not(unix), allow(dead_code))]
async fn handle_command(
    raw: &str,
    engine: &SharedEngine,
    state: &Rc<RefCell<DaemonState>>,
    logs: &Arc<LogBuffers>,
    conns: &ConnRegistry,
    rebuild: &Rc<dyn Fn(&RuntimeConfig) -> Result<(Rc<rv_core::engine::Engine>, String), String>>,
    auto: &AutoHandle,
) -> Value {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => return json!({ "error": format!("bad json: {e}") }),
    };
    let cmd = req["cmd"].as_str().unwrap_or("");
    match cmd {
        "status" => state.borrow_mut().status_json(),
        "decisions" => {
            let limit = req["limit"].as_u64().unwrap_or(100).min(MAX_DECISIONS as u64) as usize;
            json!({ "decisions": logs.decisions(limit) })
        }
        "logs" => {
            let limit = req["limit"].as_u64().unwrap_or(100).min(MAX_LOGS as u64) as usize;
            json!({ "logs": logs.logs(limit) })
        }
        "clear_logs" => {
            logs.clear();
            json!({ "ok": true })
        }
        "reset_pools" => {
            rv_net::forget_lookups();
            engine.borrow().reset_pools();
            tracing::info!("network pools reset via control socket");
            json!({ "ok": true })
        }
        "reselect" => {
            if !state.borrow().cfg.is_auto() {
                return json!({ "error": "Режим автовыбора сейчас не активен" });
            }
            let rx = auto.trigger_reselect();
            match tokio::time::timeout(std::time::Duration::from_secs(15), rx).await {
                Ok(Ok(v)) => v,
                Ok(Err(_)) => json!({ "error": "автобалансер недоступен" }),
                Err(_) => json!({ "error": "Превышено время подбора сервера (15с)" }),
            }
        }
        "reload" => {
            // Complete blocking Netlink and ip(8) work before reading the
            // config. Keep the actual engine swap and invalidation atomic.
            let neighbors = match tokio::task::spawn_blocking(crate::mac::collect_lan_neighbors).await {
                Ok(map) => map,
                Err(e) => return json!({ "error": format!("neighbor refresh failed: {e}") }),
            };
            let path = req["config"].as_str().map(str::to_string).unwrap_or_else(|| state.borrow().cfg_path.clone());
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => return json!({ "error": format!("read {path}: {e}") }),
            };
            let new_cfg: RuntimeConfig = match serde_json::from_str(&text) {
                Ok(c) => c,
                Err(e) => return json!({ "error": format!("parse {path}: {e}") }),
            };
            match rebuild(&new_cfg) {
                Ok((new_engine, protocol)) => {
                    let old_cfg = state.borrow().cfg.clone();
                    let summary = new_engine.routing_summary.clone();
                    let mut warnings = new_engine.warnings.clone();
                    if let Some(reason) = new_cfg.ru_bypass_conflict_reason() {
                        tracing::warn!("{reason}");
                        warnings.push(reason);
                    }
                    if new_engine.has_balancers() {
                        let e = new_engine.clone();
                        tokio::task::spawn_local(e.watch_balancers());
                    }
                    *engine.borrow_mut() = new_engine.clone();
                    let inv = conns.invalidate_on_reload_with_neighbors(&old_cfg, &new_cfg, &new_engine, &neighbors);
                    let is_auto = new_cfg.is_auto();
                    let mut extra_cancelled = 0usize;
                    {
                        let mut st = state.borrow_mut();
                        let sub_changed = st.cfg.active_sub != new_cfg.active_sub || st.cfg.active_server != new_cfg.active_server;
                        let resolved_excluded = !st.resolved_server.is_empty()
                            && (crate::config::is_auto_skipped_server(
                                &st.resolved_sub,
                                &st.resolved_server,
                                &new_cfg.auto_skip_servers,
                            ) || (new_cfg.active_sub == crate::config::AUTO_ALL_SUB
                                && new_cfg.auto_skip_subs.iter().any(|x| x == &st.resolved_sub)));
                        st.cfg_path = path;
                        st.cfg = new_cfg;
                        st.protocol = protocol;
                        st.routing_summary = summary.clone();
                        st.warnings = warnings.clone();
                        if !is_auto || sub_changed || resolved_excluded {
                            st.resolved_sub.clear();
                            st.resolved_sub_name.clear();
                            st.resolved_server.clear();
                            st.resolved_ms = None;
                        }
                        if resolved_excluded {
                            extra_cancelled = conns.invalidate_main_proxy();
                        }
                    }
                    auto.notify_reload();
                    tracing::info!(
                        "engine hot-reloaded: {summary} (conns: cancelled={} kept_direct={} kept_other={})",
                        inv.cancelled + extra_cancelled,
                        inv.kept_direct,
                        inv.kept_other
                    );
                    json!({ "ok": true, "routing_summary": summary, "warnings": warnings })
                }
                Err(e) => json!({ "error": e }),
            }
        }
        _ => json!({ "error": format!("unknown cmd: {cmd}") }),
    }
}

#[cfg(unix)]
pub fn ctl_request(sock_path: &str, payload: &str) -> Result<String, String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(sock_path).map_err(|e| format!("connect {sock_path}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream.write_all(payload.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(b"\n").map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

#[cfg(not(unix))]
pub fn ctl_request(_sock_path: &str, _payload: &str) -> Result<String, String> {
    Err("control socket is only supported on Unix".into())
}
