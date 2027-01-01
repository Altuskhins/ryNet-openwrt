use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rv_core::engine::{Engine, Options, RoutingMode, SystemDns, TUNNEL_DNS, tunnel_dns};
use rv_net::Protect;
use rv_stats::Slot;
use serde_json::{Map, Value, json};
use tokio::runtime::Builder;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::LocalSet;

use crate::options::{flag, server_dns, text, texts};
use crate::{EngineHandler, journal, proxy};

pub const TUN_V4: (Ipv4Addr, Ipv4Addr) = (Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 2));

pub fn parse_hosts(json: &str) -> HashMap<String, Vec<IpAddr>> {
    let hosts: HashMap<String, Vec<String>> = serde_json::from_str(json).unwrap_or_default();
    hosts.into_iter().map(|(h, ips)| (h, ips.iter().filter_map(|i| i.parse::<IpAddr>().ok()).collect())).collect()
}

fn set_system_dns(to: &SystemDns, list: &Value) -> bool {
    let mut v: Vec<SocketAddr> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str()?.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    v.sort_by_key(|a| !a.is_ipv4());
    let Ok(mut s) = to.lock() else { return false };
    let changed = *s != v;
    if changed {
        *s = v;
        crate::SYSTEM_DNS_EPOCH.fetch_add(1, Ordering::Relaxed);
    }
    changed
}

pub fn block_on<F: Future>(f: F) -> Result<F::Output, String> {
    let rt = Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let r = rt.block_on(f);
    rt.shutdown_background();
    Ok(r)
}

pub struct Prepared {
    pub opts: Options,
    profile: rv_config::Profile,
    geo: rv_core::geo::GeoData,
    keep_flows: bool,
    hosts: HashMap<String, Vec<IpAddr>>,
    options: Value,
}

pub fn prepare(config: &str, profile: &str, hosts: &str, geo_dir: &str, options: &str, system_dns: &SystemDns) -> Result<Prepared, String> {
    let profiles = rv_config::parse_subscription(config).map_err(|e| e.to_string())?;
    let mut p = rv_config::find_profile(&profiles, profile).ok_or_else(|| format!("no profile `{profile}`"))?;
    let o: Value = serde_json::from_str(options).unwrap_or_default();
    rv_core::tune::Tune::from_json(&o)?.apply(&mut p)?;
    let debug = flag(&o, "debugLog");
    journal::set_file(debug.then(|| Path::new(text(&o, "logDir"))));
    if !text(&o, "fakeDnsPath").is_empty() {
        rv_core::dns::fake::persist(Path::new(text(&o, "fakeDnsPath")));
    }
    let mut opts = Options {
        user_rules: text(&o, "userRules").to_string(),
        routing: RoutingMode::from_name(text(&o, "routingMode")).unwrap_or_default(),
        sub_routing: o.get("subRouting").filter(|v| v.is_object()).cloned(),
        system_dns: system_dns.clone(),
        fake_dns: flag(&o, "fakeDns"),
        ipv4_only: flag(&o, "ipv4Only"),
        owner: None,
        on_failing: None,
        on_loop: None,
        dns: texts(&o, "dns"),
        background: flag(&o, "background"),
        proxy_hosts: texts(&o, "proxyHosts"),
        gateway: None,
    };
    let geo = rv_core::geodat::apply(&mut opts, &o["geoSources"], Path::new(geo_dir));
    if tunnel_dns(&mut p, &opts, &[]) {
        tracing::info!(target: "rv::core", "dns: none set, names go to {TUNNEL_DNS} through the tunnel, local ones to the system resolver");
    }
    Ok(Prepared { opts, profile: p, geo, keep_flows: flag(&o, "keepFlows"), hosts: parse_hosts(hosts), options: o })
}

impl Prepared {
    fn engine(&self, protect: Option<Protect>, what: &str, tun: &str) -> Result<Rc<Engine>, String> {
        let engine = Engine::new(&self.profile, &self.geo, protect, &self.opts).map_err(|e| e.to_string())?;
        server_dns(&self.options)?;
        rv_net::set_hosts(self.hosts.clone());
        set_system_dns(&self.opts.system_dns, &self.options["systemDns"]);
        for w in &engine.warnings {
            tracing::warn!("{w}");
        }
        tracing::info!(
            target: "rv::core",
            "{what} profile={:?} routing={:?}{tun} chain={} fragment={}",
            self.profile.remarks,
            self.opts.routing,
            self.profile.outbounds.iter().any(|o| o.tag.starts_with("chain-")),
            self.profile.outbound("rynet-fragment").is_some(),
        );
        tracing::info!(target: "rv::core", "routing {}", engine.routing_summary);
        Ok(Rc::new(engine))
    }
}

type Ask<Q, R> = (Q, std::sync::mpsc::Sender<R>);

#[derive(Clone)]
pub struct Resolver(mpsc::UnboundedSender<Ask<String, Option<IpAddr>>>);

impl Resolver {
    pub fn resolve(&self, name: String) -> Option<IpAddr> {
        let (reply, rx) = std::sync::mpsc::channel();
        self.0.send((name, reply)).ok()?;
        rx.recv_timeout(Duration::from_secs(10)).ok().flatten()
    }
}

#[derive(Clone, Copy, Default)]
struct Totals {
    generation: u64,
    up: u64,
    down: u64,
    tcp: u64,
    dns: u64,
}

impl Totals {
    fn now() -> Self {
        Totals {
            generation: rv_stats::get(Slot::Generation),
            up: rv_stats::get(Slot::Up),
            down: rv_stats::get(Slot::Down),
            tcp: rv_stats::get(Slot::TcpTotal),
            dns: rv_stats::get(Slot::DnsQueries),
        }
    }
}

static PREV: Mutex<Option<Totals>> = Mutex::new(None);
static RUNNING: AtomicUsize = AtomicUsize::new(0);

pub fn begin(options: &str) -> Result<(Value, u64), String> {
    let o: Value = serde_json::from_str(options).unwrap_or_default();
    server_dns(&o)?;
    if let Err(e) = rv_stats::map(Path::new(text(&o, "statsPath"))) {
        tracing::warn!("stats: {e}");
    }
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    *PREV.lock().unwrap_or_else(|e| e.into_inner()) = Some(Totals::now());
    rv_stats::reset(now_ms);
    if RUNNING.load(Ordering::SeqCst) == 0 {
        rv_core::traffic::reset();
    } else {
        rv_core::traffic::rules_changed();
    }
    Ok((o, rv_stats::get(Slot::Generation)))
}

pub struct Platform {
    pub protect: Option<Protect>,
    pub runtime: fn(&mut Builder) -> &mut Builder,
    pub on_start: Box<dyn FnOnce(&LocalSet) + Send>,
    pub on_exit: Box<dyn FnOnce(String) + Send>,
}

pub struct Core {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    network: watch::Sender<u64>,
    started: Instant,
    pub system_dns: SystemDns,
    generation: u64,
    stopping: Arc<AtomicBool>,
    reconf: mpsc::UnboundedSender<Ask<Prepared, Result<(), String>>>,
    pub resolver: Resolver,
}

impl Core {
    pub fn start(
        prepared: Prepared,
        generation: u64,
        proxy_port: u16,
        tun: impl FnOnce(watch::Receiver<u64>) -> rv_tun::Config,
        platform: Platform,
    ) -> Result<Core, String> {
        let (stop_tx, stop_rx) = oneshot::channel();
        let (net_tx, net_rx) = watch::channel(0u64);
        let mut engine_net = net_rx.clone();
        let cfg = tun(net_rx);
        let system_dns = prepared.opts.system_dns.clone();
        let dns = system_dns.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let stopping = Arc::new(AtomicBool::new(false));
        let asked = stopping.clone();
        let (reconf_tx, mut reconf_rx) = mpsc::unbounded_channel::<Ask<Prepared, Result<(), String>>>();
        let (resolve_tx, mut resolve_rx) = mpsc::unbounded_channel::<Ask<String, Option<IpAddr>>>();
        let thread = std::thread::Builder::new()
            .name("rv-core".into())
            .spawn(move || {
                let Platform { protect, runtime, on_start, on_exit } = platform;
                let local = LocalSet::new();
                on_start(&local);
                let engine = match prepared.engine(protect.clone(), "start", &format!(" mtu={} stack={:?}", cfg.mtu, cfg.stack)) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                drop(prepared);
                let rt = match runtime(Builder::new_current_thread().enable_all()).build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("runtime: {e}")));
                        return;
                    }
                };
                if engine.has_balancers() {
                    local.spawn_local(engine.clone().watch_balancers());
                }
                let eh = Rc::new(EngineHandler::new(engine).with_system_dns(dns));
                let h = eh.clone();
                local.spawn_local(async move {
                    while engine_net.changed().await.is_ok() {
                        tracing::info!(target: "rv::core", "network changed: pools reset");
                        h.reset_pools();
                        rv_core::pipe::cut_on_network_change();
                    }
                });
                let h = eh.clone();
                local.spawn_local(async move {
                    while let Some((prepared, reply)) = reconf_rx.recv().await {
                        let r = prepared.engine(protect.clone(), "reconfigure", "").map(|e| {
                            if e.has_balancers() {
                                tokio::task::spawn_local(e.clone().watch_balancers());
                            }
                            h.swap(e, prepared.keep_flows);
                        });
                        drop(prepared);
                        let _ = reply.send(r);
                    }
                });
                let h = eh.clone();
                local.spawn_local(async move {
                    while let Some((name, reply)) = resolve_rx.recv().await {
                        let e = h.current();
                        tokio::task::spawn_local(async move {
                            let r = tokio::time::timeout(Duration::from_secs(8), e.resolve_host(&name)).await;
                            let _ = reply.send(r.ok().and_then(Result::ok));
                        });
                    }
                });
                let what = if cfg.fd < 0 { format!("proxy 127.0.0.1:{proxy_port}") } else { "tun".into() };
                let ready = move |r: std::io::Result<()>| {
                    let _ = ready_tx.send(r.map_err(|e| format!("{what}: {e}")));
                };
                let r = if cfg.fd < 0 {
                    local.block_on(&rt, serve_proxy(eh, proxy_port, stop_rx, ready))
                } else {
                    local.block_on(&rt, rv_tun::run(cfg, eh, stop_rx, ready))
                };
                if let Err(e) = &r {
                    tracing::error!("tun stack: {e}");
                }
                drop(local);
                rt.shutdown_background();
                if !asked.load(Ordering::SeqCst) {
                    on_exit(r.err().map_or_else(|| rv_core::lang::t("TUN закрыт", "TUN closed").to_string(), |e| e.to_string()));
                }
            })
            .map_err(|e| e.to_string())?;
        ready_rx.recv().map_err(|_| "core thread died".to_string())??;
        RUNNING.fetch_add(1, Ordering::SeqCst);
        Ok(Core {
            stop: Some(stop_tx),
            thread: Some(thread),
            network: net_tx,
            started: Instant::now(),
            system_dns,
            generation,
            stopping,
            reconf: reconf_tx,
            resolver: Resolver(resolve_tx),
        })
    }
    pub fn stop(mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let t = if rv_stats::get(Slot::Generation) == self.generation {
            Totals::now()
        } else {
            PREV.lock().unwrap_or_else(|e| e.into_inner()).filter(|p| p.generation == self.generation).unwrap_or_default()
        };
        tracing::info!(
            target: "rv::core",
            "stop uptime_s={} up={} down={} tcp_total={} dns={}",
            self.started.elapsed().as_secs(),
            t.up,
            t.down,
            t.tcp,
            t.dns,
        );
        journal::flush();
    }

    pub fn dns_changed(&self, dns: &str) {
        set_system_dns(&self.system_dns, &serde_json::from_str(dns).unwrap_or_default());
        rv_net::forget_lookups();
    }

    pub fn network_changed(&self, dns: &str) {
        self.dns_changed(dns);
        self.network.send_modify(|n| *n += 1);
    }

    pub fn reconfigure(&self, prepared: Prepared) -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.reconf.send((prepared, tx)).map_err(|_| "core stopped".to_string())?;
        rx.recv().map_err(|_| "core stopped".to_string())?
    }
}

async fn serve_proxy(
    h: Rc<EngineHandler>,
    port: u16,
    stop: oneshot::Receiver<()>,
    ready: impl FnOnce(std::io::Result<()>),
) -> std::io::Result<()> {
    let listener = match tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
        Ok(l) => {
            ready(Ok(()));
            l
        }
        Err(e) => {
            ready(Err(std::io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
    };
    tracing::info!(target: "rv::core", "proxy listening on 127.0.0.1:{port}");
    tokio::select! {
        _ = stop => {}
        () = proxy::serve(listener, h) => {}
    }
    Ok(())
}

pub fn dial_profiles(config: &str, tune: &str) -> Result<(Vec<rv_config::Profile>, rv_core::tune::Tune), String> {
    let all = rv_config::parse_subscription_dial(config).map_err(|e| e.to_string())?;
    let tune: Value = serde_json::from_str(tune).unwrap_or_default();
    server_dns(&tune)?;
    Ok((all, rv_core::tune::Tune::from_json(&tune)?))
}

static PING_CANCEL: [rv_core::ping::Cancellation; 4] = [const { rv_core::ping::Cancellation::new() }; 4];

pub fn ping_cancel(scope: i32) -> &'static rv_core::ping::Cancellation {
    &PING_CANCEL[usize::try_from(scope).unwrap_or(0).min(PING_CANCEL.len() - 1)]
}

#[allow(clippy::too_many_arguments)]
pub fn ping(
    scope: i32,
    config: &str,
    remarks: &str,
    tune: &str,
    mode: i32,
    opts: rv_core::ping::Opts,
    protect: Option<Protect>,
    mut sink: impl FnMut(&str, i32, Option<&str>),
) -> Result<String, String> {
    let cancel = ping_cancel(scope);
    let since = cancel.ticket();
    let wanted: Vec<String> = serde_json::from_str(remarks).map_err(|e| e.to_string())?;
    let (all, tune) = dial_profiles(config, tune)?;
    let rv_core::ping::Batch { names, profiles, broken } = rv_core::ping::prepare(all, wanted, &tune);
    for (name, e) in &broken {
        sink(name, -1, Some(e));
    }
    let mut done: Vec<Option<Result<u32, String>>> = vec![None; names.len()];
    let finished = block_on(async {
        let stream = rv_core::ping::ping_stream(profiles, rv_core::ping::Mode::from_code(mode), protect, opts, |i, r| {
            done[i] = Some(r.clone());
            match r {
                Ok(ms) => sink(&names[i], *ms as i32, None),
                Err(e) => sink(&names[i], -1, Some(e)),
            }
        });
        tokio::select! {
            out = stream => Some(out),
            () = cancel.cancelled(since) => None,
        }
    })?;
    let res = finished.unwrap_or_else(|| {
        tracing::debug!("ping cancelled");
        done.into_iter().map(|r| r.unwrap_or_else(|| Err(rv_core::ping::CANCELLED.to_string()))).collect()
    });
    let map: Map<String, Value> = names
        .into_iter()
        .zip(res)
        .filter(|(_, r)| r.as_ref().err().is_none_or(|e| e != rv_core::ping::CANCELLED))
        .map(|(n, r)| (n, r.map_or_else(|e| json!(e), |ms| json!(ms))))
        .chain(broken.into_iter().map(|(n, e)| (n, json!(e))))
        .collect();
    Ok(Value::Object(map).to_string())
}

pub fn speedtest(
    config: &str,
    remarks: &str,
    tune: &str,
    protect: Option<Protect>,
    cancel: &AtomicBool,
    progress: impl FnMut(rv_core::speedtest::Phase, f64, f64),
    mut server: impl FnMut(String),
) -> Result<String, String> {
    let (all, tune) = dial_profiles(config, tune)?;
    let mut p = rv_config::find_profile(&all, remarks).ok_or_else(|| format!("no profile `{remarks}`"))?;
    tune.apply(&mut p)?;
    let r = block_on(rv_core::speedtest::run(&p, protect, cancel, progress, |s, via| {
        server(json!({ "server": s.to_json(), "via": via }).to_string());
    }))?;
    r.map(|rep| rep.to_json().to_string()).map_err(|e| rv_core::explain::explain(&e))
}

pub fn bootstrap_hosts(names: &str, mode: &str, protect: Option<Protect>) -> Result<String, String> {
    rv_net::bootstrap::configure(mode).map_err(|e| e.to_string())?;
    let names: Vec<String> = serde_json::from_str(names).map_err(|e| e.to_string())?;
    let map = block_on(async {
        let mut out = Map::new();
        for chunk in names.chunks(6) {
            let mut pending: Vec<_> =
                chunk.iter().map(|h| (h, Box::pin(rv_net::bootstrap::resolve(h, protect.as_ref(), rv_net::bootstrap::mode())))).collect();
            while !pending.is_empty() {
                let (i, result) = std::future::poll_fn(|cx| {
                    for (i, (_, f)) in pending.iter_mut().enumerate() {
                        if let std::task::Poll::Ready(v) = f.as_mut().poll(cx) {
                            return std::task::Poll::Ready((i, v));
                        }
                    }
                    std::task::Poll::Pending
                })
                .await;
                let (h, _) = pending.remove(i);
                if let Ok(ips) = result {
                    out.insert(h.clone(), json!(ips.iter().map(ToString::to_string).collect::<Vec<_>>()));
                }
            }
        }
        out
    })?;
    Ok(Value::Object(map).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_cancel_hits_only_pings_started_before_it() {
        let ms = Duration::from_millis;
        let cancel = ping_cancel(0);
        let other = ping_cancel(1).ticket();
        let early = cancel.ticket();
        let running = tokio::spawn(cancel.cancelled(early));
        tokio::time::sleep(ms(20)).await;
        assert!(!running.is_finished());
        cancel.cancel();
        tokio::time::timeout(ms(500), running).await.expect("cancel reaches a running ping").unwrap();
        let late = cancel.ticket();
        assert!(tokio::time::timeout(ms(50), cancel.cancelled(late)).await.is_err(), "a ping started after the cancel keeps going");
        assert!(tokio::time::timeout(ms(50), cancel.cancelled(early)).await.is_ok(), "a later ping does not undo the earlier cancel");
        assert!(tokio::time::timeout(ms(50), ping_cancel(1).cancelled(other)).await.is_err(), "another scope keeps going");
    }

    #[test]
    fn a_profile_that_was_only_prepared_changes_nothing() {
        let config = json!([{ "remarks": "a", "outbounds": [{ "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "192.0.2.1", "port": 443, "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }] }] } }] }]).to_string();
        let dns = SystemDns::default();
        let options = json!({ "systemDns": ["192.0.2.53"] }).to_string();
        let p = prepare(&config, "a", r#"{"only-prepared.test":["192.0.2.7"]}"#, "", &options, &dns).unwrap();
        assert!(rv_net::known_hosts("only-prepared.test").is_none());
        assert!(dns.lock().unwrap().is_empty());
        p.engine(None, "start", "").unwrap();
        assert_eq!(rv_net::known_hosts("only-prepared.test").unwrap().len(), 1);
        assert_eq!(dns.lock().unwrap().len(), 1);
        let epoch = crate::SYSTEM_DNS_EPOCH.load(Ordering::Relaxed);
        assert!(!set_system_dns(&dns, &json!(["192.0.2.53"])));
        assert!(set_system_dns(&dns, &json!(["192.0.2.54"])) && crate::SYSTEM_DNS_EPOCH.load(Ordering::Relaxed) > epoch);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn network_change_forgets_lookups() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        rv_net::bootstrap::configure("auto").unwrap();
        let tries = Arc::new(AtomicUsize::new(0));
        let t = tries.clone();
        let protect: Protect = Arc::new(move |_| {
            t.fetch_add(1, SeqCst);
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "DoH blocked in test"))
        });
        rv_net::resolve_protected("localhost", Some(&protect)).await.expect("system answer");
        let before = tries.load(SeqCst);
        assert!(before > 0, "DoH is tried first");
        rv_net::resolve_protected("localhost", Some(&protect)).await.unwrap();
        assert_eq!(tries.load(SeqCst), before, "DoH rests after the failure");
        let core = Core {
            stop: None,
            thread: None,
            network: watch::channel(0).0,
            started: Instant::now(),
            system_dns: Default::default(),
            generation: 0,
            stopping: Default::default(),
            reconf: mpsc::unbounded_channel().0,
            resolver: Resolver(mpsc::unbounded_channel().0),
        };
        core.network_changed("[\"192.0.2.53\"]");
        assert_eq!(*core.system_dns.lock().unwrap(), vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()]);
        rv_net::resolve_protected("localhost", Some(&protect)).await.unwrap();
        assert!(tries.load(SeqCst) > before, "в новой сети DoH пробуется снова");
        core.dns_changed("[\"192.0.2.54\"]");
        assert_eq!(*core.system_dns.lock().unwrap(), vec!["192.0.2.54:53".parse::<SocketAddr>().unwrap()]);
        assert_eq!(*core.network.borrow(), 1);
    }
}
