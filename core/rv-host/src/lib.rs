#[cfg(unix)]
pub mod app;
pub mod journal;
pub mod options;
pub mod proxy;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use rv_core::engine::Engine;
use rv_stats::Slot;
use rv_tun::{BoxStream, Handler, LocalBoxFuture, TcpConn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Counted<S>(pub S);

const TYPE_TXT: u16 = 16;

pub(crate) static SYSTEM_DNS_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

const SYSTEM_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

pub fn local_first(engine: &Engine, target: rv_core::engine::DnsTarget, system: SocketAddr, name: &str) -> rv_core::engine::DnsTarget {
    use rv_core::engine::{DnsHop, DnsTarget, Out};
    let first = (DnsHop::Direct(system), SYSTEM_DNS_TIMEOUT);
    if rv_core::dns::is_local_name(name) {
        return match target {
            DnsTarget::Reply(r) if !rv_core::dns::addresses(&r).into_iter().any(rv_core::dns::fake::is_fake) => DnsTarget::Reply(r),
            DnsTarget::Lookup(n) => DnsTarget::Lookup(n),
            _ => DnsTarget::Servers(vec![first]),
        };
    }
    let DnsTarget::Servers(mut hops) = target else { return target };
    if !matches!(hops.first(), Some((DnsHop::Stream(_), _))) {
        return DnsTarget::Servers(hops);
    }
    let ctx = rv_rules::RouteCtx::new(Some(name), None, 443, rv_rules::Network::Tcp);
    if !matches!(engine.route(&ctx), Out::Direct) {
        return DnsTarget::Servers(hops);
    }
    let DnsTarget::Servers(usual) = engine.dns_route(&rv_core::dns::query_for("rynet-usual.invalid", TYPE_TXT)) else {
        return DnsTarget::Servers(hops);
    };
    if usual.first().map(|h| &h.0) != hops.first().map(|h| &h.0) {
        return DnsTarget::Servers(hops);
    }
    hops.insert(0, first);
    DnsTarget::Servers(hops)
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.0).poll_read(cx, buf);
        rv_stats::add(Slot::Up, (buf.filled().len() - before) as u64);
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.0).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = r {
            rv_stats::add(Slot::Down, n as u64);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl rv_core::pipe::Local for Counted<TcpConn> {
    fn zero_copy(&self) -> bool {
        self.0.zero_copy()
    }
    fn poll_fill(&mut self, cx: &mut Context<'_>, src: Pin<&mut dyn AsyncRead>) -> Poll<io::Result<usize>> {
        let r = self.0.poll_fill(cx, src);
        if let Poll::Ready(Ok(n)) = r {
            rv_stats::add(Slot::Down, n as u64);
        }
        r
    }
    fn poll_drain(&mut self, cx: &mut Context<'_>, dst: Pin<&mut dyn AsyncWrite>) -> Poll<io::Result<usize>> {
        let r = self.0.poll_drain(cx, dst);
        if let Poll::Ready(Ok(n)) = r {
            rv_stats::add(Slot::Up, n as u64);
        }
        r
    }
}

impl rv_core::pipe::Local for Counted<tokio::net::TcpStream> {}

pub struct Plain<S>(pub S);

impl<S: AsyncRead + Unpin> AsyncRead for Plain<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Plain<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> rv_core::pipe::Local for Counted<Plain<S>> {}

pub fn count_error(e: &rv_core::Error) {
    use std::io::ErrorKind::*;
    let slot = match e {
        rv_core::Error::Tls(_) => Slot::ErrTls,
        rv_core::Error::Io(io) => match io.kind() {
            TimedOut => Slot::ErrTimeout,
            ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof => Slot::ErrReset,
            ConnectionRefused | HostUnreachable | NetworkUnreachable => Slot::ErrRefused,
            _ => Slot::ErrOther,
        },
        _ => Slot::ErrOther,
    };
    rv_stats::add(slot, 1);
}

const TC_RETRIES: usize = 16;

fn udp_dns(engine: Rc<Engine>, upstream: usize, server: SocketAddr, failed: impl FnOnce() + 'static) -> BoxStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    tokio::task::spawn_local(async move {
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        let (got_tx, mut got) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let asked = std::cell::RefCell::new(std::collections::HashMap::<u16, Vec<u8>>::new());
        let answered = std::cell::Cell::new(false);
        let session = async {
            if let Err(e) = engine
                .udp_from(None, &mut rx, &|_, data| {
                    let _ = got_tx.send(data.to_vec());
                })
                .await
            {
                tracing::debug!(target: "rv::dns", "upstream {server} udp: {e}");
            }
        };
        let reader = async {
            let mut len = [0u8; 2];
            while rd.read_exact(&mut len).await.is_ok() {
                let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                if rd.read_exact(&mut msg).await.is_err() || msg.len() < 12 {
                    return;
                }
                {
                    let mut asked = asked.borrow_mut();
                    if asked.len() >= 256 {
                        asked.clear();
                    }
                    asked.insert(u16::from_be_bytes([msg[0], msg[1]]), msg.clone());
                }
                if tx.send((server, msg)).await.is_err() {
                    return;
                }
            }
        };
        let writer = async {
            let mut retries = tokio::task::JoinSet::<Vec<u8>>::new();
            loop {
                let reply = tokio::select! {
                    r = got.recv() => match r {
                        Some(r) => r,
                        None => return,
                    },
                    Some(r) = retries.join_next(), if !retries.is_empty() => {
                        let Ok(full) = r else { continue };
                        if wr.write_all(&rv_net::dns_frame(&full)).await.is_err() {
                            return;
                        }
                        continue;
                    }
                };
                if reply.len() < 12 {
                    continue;
                }
                answered.set(true);
                let query = asked.borrow_mut().remove(&u16::from_be_bytes([reply[0], reply[1]]));
                if reply[2] & 0x02 != 0
                    && retries.len() < TC_RETRIES
                    && let Some(q) = query
                {
                    let engine = engine.clone();
                    retries.spawn_local(async move { tcp_exchange(&engine, upstream, &q).await.unwrap_or(reply) });
                    continue;
                }
                if wr.write_all(&rv_net::dns_frame(&reply)).await.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            _ = session => {}
            _ = reader => {}
            _ = writer => {}
        }
        if !answered.get() {
            failed();
        }
    });
    Box::new(theirs)
}

async fn tcp_exchange(engine: &Engine, upstream: usize, query: &[u8]) -> Option<Vec<u8>> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut s = engine.dns_stream(upstream).await.ok()?;
        rv_net::dns_tcp(&mut s, query).await.ok()
    })
    .await
    .ok()
    .flatten()
}

const KEPT_ENGINES: usize = 2;
const PING_IDLE: std::time::Duration = std::time::Duration::from_secs(10);

pub struct Flows(tokio::sync::watch::Receiver<()>);

impl Flows {
    pub async fn cut(&mut self) {
        while self.0.changed().await.is_ok() {}
    }
}

struct Serving<E> {
    engine: E,
    flows: tokio::sync::watch::Sender<()>,
}

pub struct EngineHandler {
    serving: std::cell::RefCell<Serving<Rc<Engine>>>,
    kept: std::cell::RefCell<std::collections::VecDeque<Serving<std::rc::Weak<Engine>>>>,
    generation: std::cell::Cell<u64>,
    cuts: std::cell::Cell<u64>,
    system_dns: Option<rv_core::engine::SystemDns>,
    udp_dns_failed: Rc<std::cell::RefCell<std::collections::HashSet<(u64, usize)>>>,
}

impl EngineHandler {
    pub fn new(engine: Rc<Engine>) -> Self {
        Self {
            serving: std::cell::RefCell::new(Serving { engine, flows: tokio::sync::watch::channel(()).0 }),
            kept: Default::default(),
            generation: Default::default(),
            cuts: Default::default(),
            system_dns: None,
            udp_dns_failed: Default::default(),
        }
    }

    pub fn with_system_dns(mut self, dns: rv_core::engine::SystemDns) -> Self {
        self.system_dns = Some(dns);
        self
    }

    fn system_dns(&self) -> Option<SocketAddr> {
        let v4 = self.current().ipv4_only();
        self.system_dns.as_ref()?.lock().ok()?.iter().copied().find(|a| !v4 || a.is_ipv4())
    }

    pub fn current(&self) -> Rc<Engine> {
        self.serving.borrow().engine.clone()
    }

    pub fn flow(&self) -> (Rc<Engine>, Flows) {
        let s = self.serving.borrow();
        (s.engine.clone(), Flows(s.flows.subscribe()))
    }

    pub fn swap(&self, engine: Rc<Engine>, keep_flows: bool) {
        let old = self.serving.replace(Serving { engine, flows: tokio::sync::watch::channel(()).0 });
        let mut kept = self.kept.borrow_mut();
        if keep_flows {
            old.engine.retire();
            kept.retain(|k| k.engine.strong_count() > 0);
            kept.push_back(Serving { engine: Rc::downgrade(&old.engine), flows: old.flows });
            while kept.len() > KEPT_ENGINES {
                kept.pop_front();
            }
        } else {
            kept.clear();
            rv_core::traffic::rules_changed();
            self.cuts.set(self.cuts.get() + 1);
        }
        self.generation.set(self.generation.get() + 1);
    }

    pub fn reset_pools(&self) {
        self.udp_dns_failed.borrow_mut().clear();
        self.current().reset_pools();
        self.kept.borrow().iter().filter_map(|k| k.engine.upgrade()).for_each(|e| e.reset_pools());
    }
}

impl Handler for EngineHandler {
    fn system_epoch(&self) -> u64 {
        SYSTEM_DNS_EPOCH.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn generation(&self) -> u64 {
        self.generation.get()
    }

    fn cuts(&self) -> u64 {
        self.cuts.get()
    }

    fn tcp(&self, local: TcpConn, src: SocketAddr, dst: SocketAddr) -> LocalBoxFuture<()> {
        let (engine, mut flows) = self.flow();
        Box::pin(async move {
            local.set_nodelay(true);
            rv_stats::add(Slot::TcpTotal, 1);
            let _active = rv_stats::Active::new(Slot::TcpActive);
            let closer = local.closer();
            let relay = engine.tcp_from(Counted(local), Some(src), dst);
            tokio::pin!(relay);
            tokio::select! {
                r = &mut relay => {
                    if let Err(e) = r {
                        count_error(&e);
                    }
                }
                () = flows.cut() => {
                    closer.reset();
                    tracing::debug!(target: "rv::conn", "tcp {dst} reset: server switched");
                }
            }
        })
    }

    fn forwarded(&self, tcp: bool, src: SocketAddr) {
        self.current().forwarded(tcp, src);
    }

    fn ping(&self, dst: std::net::IpAddr, name: Option<String>) -> LocalBoxFuture<rv_tun::Pong> {
        use rv_core::engine::Echo;
        let engine = self.current();
        Box::pin(async move {
            let echo = engine.echo(dst, name).await;
            if engine.echo_watch() {
                let engine = Rc::downgrade(&engine);
                tokio::task::spawn_local(async move {
                    let mut left = PING_IDLE;
                    loop {
                        tokio::time::sleep(left).await;
                        let Some(next) = engine.upgrade().and_then(|e| e.echo_idle(PING_IDLE)) else { return };
                        left = next;
                    }
                });
            }
            match echo {
                Echo::Reply => rv_tun::Pong::Reply,
                Echo::Unreachable => rv_tun::Pong::Unreachable,
                Echo::Silent => rv_tun::Pong::Silent,
            }
        })
    }

    fn dns_stream(&self, upstream: usize) -> LocalBoxFuture<std::io::Result<BoxStream>> {
        let engine = self.current();
        let key = (self.generation.get(), upstream);
        let udp = engine.dns_label(upstream).parse::<SocketAddr>().ok().filter(|&server| {
            !engine.dns_pinned(upstream)
                && !self.udp_dns_failed.borrow().contains(&key)
                && engine.udp_route(None, server).is_some_and(|class| class != 1)
        });
        let failed = self.udp_dns_failed.clone();
        let (asked, epoch) = (engine.clone(), engine.network_epoch());
        Box::pin(async move {
            match udp {
                Some(server) => Ok(udp_dns(engine, upstream, server, move || {
                    if asked.network_epoch() != epoch {
                        return;
                    }
                    tracing::debug!(target: "rv::dns", "upstream {server}: no answer over UDP through the proxy, TCP from now on");
                    failed.borrow_mut().insert(key);
                })),
                None => engine.dns_stream(upstream).await.map(|s| Box::new(s) as BoxStream),
            }
        })
    }

    fn dns_cache(&self) -> bool {
        self.current().dns_cache()
    }

    fn dns_label(&self, upstream: usize) -> String {
        self.current().dns_label(upstream)
    }

    fn dns_route(&self, query: &[u8]) -> rv_tun::DnsRoute {
        use rv_core::engine::{DnsHop, DnsTarget};
        let engine = self.current();
        let mut target = engine.dns_route(query);
        if let (Some(system), Some(q)) = (self.system_dns(), rv_core::dns::question(query)) {
            target = local_first(&engine, target, system, &q.name);
        }
        match target {
            DnsTarget::Servers(hops) => rv_tun::DnsRoute::Servers(
                hops.into_iter()
                    .map(|(hop, t)| match hop {
                        DnsHop::Direct(a) => (rv_tun::DnsHop::Direct(a), t),
                        DnsHop::Stream(i) => (rv_tun::DnsHop::Stream(i), t),
                    })
                    .collect(),
            ),
            DnsTarget::Reply(r) => rv_tun::DnsRoute::Reply(r),
            DnsTarget::Lookup(name) => rv_tun::DnsRoute::Lookup(name),
        }
    }

    fn dns_direct(&self, server: SocketAddr, msg: Vec<u8>) -> LocalBoxFuture<Option<Vec<u8>>> {
        let engine = self.current();
        Box::pin(async move { engine.dns_direct(server, &msg).await })
    }

    fn dns_lookup(&self, query: Vec<u8>, name: String) -> LocalBoxFuture<Option<Vec<u8>>> {
        let engine = self.current();
        Box::pin(async move { engine.dns_lookup(&query, &name).await })
    }

    fn udp_route(&self, src: SocketAddr, dst: SocketAddr) -> Option<u64> {
        let kept = self.kept.borrow().iter().filter_map(|k| k.engine.upgrade()).find_map(|e| e.udp_known(src, dst));
        kept.or_else(|| self.current().udp_route(Some(src), dst))
    }

    fn udp(&self, mut rx: tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>, reply: rv_tun::UdpReply) -> LocalBoxFuture<()> {
        let (engine, mut flows) = self.flow();
        Box::pin(async move {
            let app = reply.app();
            let back = |from: SocketAddr, data: &[u8]| reply.send(from, data);
            tokio::select! {
                r = engine.udp_from(Some(app), &mut rx, &back) => {
                    if let Err(e) = r {
                        tracing::debug!("udp session: {e}");
                    }
                }
                () = flows.cut() => {}
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv_core::dns::{TYPE_A, query_for};
    use rv_core::engine::{DnsHop, DnsTarget, Options, RoutingMode};

    fn engine(routing: RoutingMode, fake_dns: bool) -> Engine {
        let p = rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@192.0.2.1:443?type=tcp&security=none#t")
            .unwrap()
            .remove(0);
        let opts = Options {
            user_rules: "DOMAIN-SUFFIX,direct.example,DIRECT\nIP-CIDR,192.168.1.0/24,DIRECT".into(),
            routing,
            fake_dns,
            dns: vec!["1.1.1.1".into()],
            ..Options::default()
        };
        Engine::new(&p, &Default::default(), None, &opts).unwrap()
    }

    fn hops(e: &Engine, name: &str) -> Vec<DnsHop> {
        match local_first(e, e.dns_route(&query_for(name, TYPE_A)), SYSTEM, name) {
            DnsTarget::Servers(h) => h.into_iter().map(|(h, _)| h).collect(),
            t => panic!("{name}: {t:?}"),
        }
    }

    const SYSTEM: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)), 53);

    #[test]
    fn local_and_direct_names_ask_the_system_resolver() {
        let system = DnsHop::Direct(SYSTEM);
        for routing in [RoutingMode::Custom, RoutingMode::Subscription, RoutingMode::Global] {
            let e = engine(routing, false);
            for local in ["router.lan", "nas", "my.keenetic.net", "1.1.168.192.in-addr.arpa"] {
                assert_eq!(hops(&e, local), std::slice::from_ref(&system), "{routing:?} {local}");
            }
            for proxied in ["example.com", "direct.example.org"] {
                let h = hops(&e, proxied);
                assert!(!h.is_empty() && !h.contains(&system), "{routing:?} {proxied}: {h:?}");
            }
        }
        let e = engine(RoutingMode::Custom, false);
        let h = hops(&e, "panel.direct.example");
        assert_eq!(h[0], system);
        assert!(matches!(h[1], DnsHop::Stream(_)), "the tunnel's server stays behind it: {h:?}");
    }

    #[test]
    fn local_names_skip_an_ipv6_resolver_when_only_ipv4_is_allowed() {
        let list: Vec<SocketAddr> = vec!["[2001:4860:4860::8888]:53".parse().unwrap(), SYSTEM];
        for (ipv4_only, first) in [(true, SYSTEM), (false, list[0])] {
            let mut p =
                rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@192.0.2.1:443?type=tcp&security=none#t")
                    .unwrap()
                    .remove(0);
            let system_dns = std::sync::Arc::new(std::sync::Mutex::new(list.clone()));
            let opts = Options { routing: RoutingMode::Global, ipv4_only, system_dns: system_dns.clone(), ..Options::default() };
            rv_core::engine::tunnel_dns(&mut p, &opts, &[]);
            let h = EngineHandler::new(Rc::new(Engine::new(&p, &Default::default(), None, &opts).unwrap())).with_system_dns(system_dns);
            let rv_tun::DnsRoute::Servers(hops) = h.dns_route(&query_for("printer.lan", TYPE_A)) else { panic!() };
            assert_eq!(hops[0].0, rv_tun::DnsHop::Direct(first));
        }
    }

    #[test]
    fn fake_dns_leaves_local_names_real() {
        let e = engine(RoutingMode::Custom, true);
        let fake = |name: &str| match local_first(&e, e.dns_route(&query_for(name, TYPE_A)), SYSTEM, name) {
            DnsTarget::Reply(r) => rv_core::dns::addresses(&r).into_iter().any(rv_core::dns::fake::is_fake),
            _ => false,
        };
        assert!(fake("example.com"));
        assert!(!fake("router.lan") && hops(&e, "router.lan") == [DnsHop::Direct(SYSTEM)]);
        assert!(!fake("nas"));
        assert_eq!(hops(&e, "panel.direct.example")[0], DnsHop::Direct(SYSTEM));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn plain_dns_goes_as_udp_then_falls_back_to_tcp() {
        use rv_tun::Handler;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::task::LocalSet::new()
            .run_until(async {
                let p = rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@127.0.0.1:1?type=tcp&security=none#t")
                    .unwrap()
                    .remove(0);
                let opts = Options { routing: RoutingMode::Global, dns: vec!["1.1.1.1".into()], ..Options::default() };
                let h = EngineHandler::new(Rc::new(Engine::new(&p, &Default::default(), None, &opts).unwrap()));
                assert_eq!(h.dns_label(0), "1.1.1.1:53");
                let mut s = h.dns_stream(0).await.expect("the UDP stream opens without dialing");
                let q = query_for("a.example", TYPE_A);
                s.write_all(&rv_net::dns_frame(&q)).await.unwrap();
                let mut b = [0u8; 2];
                assert!(s.read_exact(&mut b).await.is_err(), "no proxy: the stream ends without an answer");
                tokio::task::yield_now().await;
                assert!(h.udp_dns_failed.borrow().contains(&(0, 0)));
                assert!(h.dns_stream(0).await.is_err(), "next time the engine's TCP stream, which fails to dial here");
            })
            .await;
    }

    fn global(rules: &str) -> Rc<Engine> {
        let p = rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@192.0.2.1:443?type=tcp&security=none#t")
            .unwrap()
            .remove(0);
        let opts = Options { user_rules: rules.into(), routing: RoutingMode::Custom, ..Options::default() };
        Rc::new(Engine::new(&p, &Default::default(), None, &opts).unwrap())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_planned_switch_leaves_live_connections_alone() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        async fn echoes(s: &mut TcpStream) -> bool {
            let mut b = [0u8; 4];
            let back = async { s.write_all(b"ping").await.is_ok() && s.read_exact(&mut b).await.is_ok() && b == *b"ping" };
            tokio::time::timeout(std::time::Duration::from_secs(5), back).await.unwrap()
        }
        let next = || global("IP-CIDR,127.0.0.0/8,DIRECT");
        tokio::task::LocalSet::new()
            .run_until(async move {
                let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let to = echo.local_addr().unwrap();
                tokio::task::spawn_local(async move {
                    while let Ok((mut s, _)) = echo.accept().await {
                        tokio::task::spawn_local(async move {
                            let (mut r, mut w) = s.split();
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        });
                    }
                });
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy = listener.local_addr().unwrap();
                let h = Rc::new(EngineHandler::new(next()));
                tokio::task::spawn_local(proxy::serve(listener, h.clone()));
                let open = || async move {
                    let mut s = TcpStream::connect(proxy).await.unwrap();
                    s.write_all(format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
                    let mut b = [0u8; 39];
                    s.read_exact(&mut b).await.unwrap();
                    assert!(echoes(&mut s).await);
                    s
                };
                let mut first = open().await;
                h.swap(next(), true);
                let mut second = open().await;
                h.swap(next(), true);
                assert!(echoes(&mut first).await && echoes(&mut second).await, "both servers left behind still carry their connections");
                h.swap(next(), true);
                assert!(!echoes(&mut first).await, "only the last {KEPT_ENGINES} servers are kept");
                assert!(echoes(&mut second).await);
                h.swap(next(), false);
                assert!(!echoes(&mut second).await, "a server picked by hand takes everything over at once");
            })
            .await;
    }

    #[test]
    fn a_planned_switch_keeps_udp_sessions_on_their_server() {
        use rv_tun::Handler;
        let app = |port| SocketAddr::from(([172, 19, 0, 1], port));
        let call: SocketAddr = "8.8.4.4:3478".parse().unwrap();
        let old = global("");
        let h = EngineHandler::new(old.clone());
        let before = h.udp_route(app(1000), call).unwrap();
        h.swap(global(""), true);
        assert_eq!((h.udp_route(app(1000), call), h.cuts()), (Some(before), 0));
        assert_ne!(h.udp_route(app(2000), call), Some(before), "a new session goes to the new server");
        h.swap(global(""), false);
        assert_ne!(h.udp_route(app(1000), call), Some(before));
        assert_eq!((h.cuts(), h.generation()), (1, 2));
    }

    #[test]
    fn a_server_set_for_the_name_still_decides() {
        let e = engine(RoutingMode::Smart, false);
        let h = hops(&e, "ya.ru");
        assert_ne!(h[0], DnsHop::Direct(SYSTEM), "{h:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_dns_does_not_disable_udp_on_the_next_network() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let h = EngineHandler::new(Rc::new(engine(RoutingMode::Global, false)));
                assert_eq!(h.dns_label(0), "1.1.1.1:53");
                let stream = h.dns_stream(0).await.unwrap();
                h.reset_pools();
                drop(stream);
                tokio::task::yield_now().await;
                assert!(!h.udp_dns_failed.borrow().contains(&(h.generation(), 0)));
            })
            .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn stop_releases_the_tun_during_a_ping() {
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixDatagram;
        use tokio::sync::{oneshot, watch};
        tokio::task::LocalSet::new()
            .run_until(async {
                let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = peer.local_addr().unwrap();
                let link = format!("vless://9205c503-358f-4d8d-a081-20c98eddf64a@{addr}?type=tcp&security=none#t");
                let p = rv_config::parse_subscription(&link).unwrap().remove(0);
                let opts = Options { routing: RoutingMode::Global, ..Options::default() };
                let e = Engine::new(&p, &Default::default(), None, &opts).unwrap();
                let h = Rc::new(EngineHandler::new(Rc::new(e)));
                let (tun, app) = UnixDatagram::pair().unwrap();
                let (_net, network) = watch::channel(0);
                let cfg = rv_tun::Config {
                    fd: tun.into_raw_fd(),
                    mtu: 1500,
                    network,
                    stack: rv_tun::Stack::User,
                    v4: Some(("172.19.0.1".parse().unwrap(), "172.19.0.2".parse().unwrap())),
                    v6: None,
                    tso: true,
                };
                let (stop, rx) = oneshot::channel();
                let run = tokio::task::spawn_local(rv_tun::run(cfg, h, rx, |r| r.unwrap()));
                let pkt = [69, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 172, 19, 0, 1, 192, 0, 2, 7, 8, 0, 0, 0, 0, 1, 0, 1];
                app.send(&pkt).unwrap();
                let (_pending, _) = tokio::time::timeout(std::time::Duration::from_secs(2), peer.accept()).await.unwrap().unwrap();
                let _ = stop.send(());
                run.abort();
                let _ = run.await;
                assert!(app.send(&pkt).is_err(), "the old TUN still accepts packets after end");
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn http_proxy_takes_a_query_without_a_path() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        tokio::task::LocalSet::new()
            .run_until(async {
                let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = peer.local_addr().unwrap();
                let link = format!("vless://9205c503-358f-4d8d-a081-20c98eddf64a@{addr}?type=tcp&security=none#t");
                let p = rv_config::parse_subscription(&link).unwrap().remove(0);
                let opts = Options { routing: RoutingMode::Global, ..Options::default() };
                let e = Engine::new(&p, &Default::default(), None, &opts).unwrap();
                let h = Rc::new(EngineHandler::new(Rc::new(e)));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::task::spawn_local(proxy::serve(listener, h));
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_all(b"GET http://a.example:8080?q=1 HTTP/1.1\r\nHost: a.example:8080\r\n\r\n").await.unwrap();
                let got = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    let (mut s, _) = peer.accept().await.unwrap();
                    let mut frame = Vec::new();
                    while !frame.ends_with(b"\r\n") {
                        frame.push(s.read_u8().await.unwrap());
                    }
                    let port = u16::from_be_bytes([frame[19], frame[20]]);
                    let i = frame.windows(4).position(|w| w == b"GET ").unwrap();
                    (port, String::from_utf8(frame[i..].to_vec()).unwrap())
                })
                .await
                .unwrap();
                assert_eq!(got, (8080, "GET /?q=1 HTTP/1.1\r\n".to_string()));
            })
            .await;
    }
    #[tokio::test(start_paused = true)]
    async fn blocked_pings_leave_no_timers() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let p = rv_config::parse_subscription(r#"{"remarks":"off","outbounds":[{"tag":"block","protocol":"blackhole"}]}"#)
                    .unwrap()
                    .remove(0);
                let opts = Options { routing: RoutingMode::Subscription, ..Default::default() };
                let e = Rc::new(Engine::new(&p, &Default::default(), None, &opts).unwrap());
                let h = EngineHandler::new(e.clone());
                let before = Rc::weak_count(&e);
                for _ in 0..128 {
                    let r = h.ping("192.0.2.42".parse().unwrap(), None).await;
                    assert!(matches!(r, rv_tun::Pong::Unreachable));
                }
                tokio::task::yield_now().await;
                let pending = Rc::weak_count(&e) - before;
                tokio::time::sleep(PING_IDLE + std::time::Duration::from_secs(1)).await;
                assert_eq!(Rc::weak_count(&e), before);
                assert_eq!(pending, 0);
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_new_network_gets_udp_dns_again() {
        let p = rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@127.0.0.1:1?type=tcp&security=none#t")
            .unwrap()
            .remove(0);
        tokio::task::LocalSet::new()
            .run_until(async move {
                let h = EngineHandler::new(Rc::new(Engine::new(&p, &Default::default(), None, &Options::default()).unwrap()));
                h.udp_dns_failed.borrow_mut().insert((0, 0));
                h.reset_pools();
                assert!(h.udp_dns_failed.borrow().is_empty());
            })
            .await;
    }
}
