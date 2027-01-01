use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use rv_core::engine::Engine;

pub type SharedEngine = Rc<RefCell<Rc<Engine>>>;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const UDP_REPLY_CACHE_GLOBAL_MAX: usize = 256;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const UDP_REPLY_CACHE_PER_SESSION_MAX: usize = 4;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const UDP_REPLY_CACHE_IDLE: Duration = Duration::from_secs(60);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const UDP_REPLY_CACHE_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

static UDP_DROPPED_RX: AtomicU64 = AtomicU64::new(0);
static UDP_DROPPED_TX: AtomicU64 = AtomicU64::new(0);
static UDP_REPLY_CACHE_LIVE: AtomicUsize = AtomicUsize::new(0);
static UDP_REPLY_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static UDP_REPLY_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default)]
pub struct UdpTproxyStats {
    pub dropped_rx: u64,
    pub dropped_tx: u64,
    pub cache_sockets: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

pub fn udp_stats() -> UdpTproxyStats {
    UdpTproxyStats {
        dropped_rx: UDP_DROPPED_RX.load(Relaxed),
        dropped_tx: UDP_DROPPED_TX.load(Relaxed),
        cache_sockets: UDP_REPLY_CACHE_LIVE.load(Relaxed),
        cache_hits: UDP_REPLY_CACHE_HITS.load(Relaxed),
        cache_misses: UDP_REPLY_CACHE_MISSES.load(Relaxed),
    }
}

pub fn reset_udp_stats() {
    UDP_DROPPED_RX.store(0, Relaxed);
    UDP_DROPPED_TX.store(0, Relaxed);
    UDP_REPLY_CACHE_HITS.store(0, Relaxed);
    UDP_REPLY_CACHE_MISSES.store(0, Relaxed);
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct BoundedCacheEntry<V> {
    val: V,
    last_used: Instant,
}

/// RAII reservation of a cache slot acquired BEFORE creating any OS socket or spawning a reader task.
/// If dropped without calling `BoundedReplyCache::commit`, any acquired global slot is released automatically.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SlotReservation {
    global_live: &'static AtomicUsize,
    holds_global_slot: bool,
}

impl Drop for SlotReservation {
    fn drop(&mut self) {
        if self.holds_global_slot {
            let _ = self
                .global_live
                .fetch_update(Relaxed, Relaxed, |cur| Some(cur.saturating_sub(1)));
        }
    }
}

/// Bounded per-session cache enforcing both per-session cap (`max_per_session`)
/// and a shared global cap (`global_max`) via an atomic live counter.
/// Dropping the cache automatically releases all reserved global slots.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct BoundedReplyCache<V> {
    entries: HashMap<SocketAddr, BoundedCacheEntry<V>>,
    max_per_session: usize,
    global_max: usize,
    idle: Duration,
    global_live: &'static AtomicUsize,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<V> BoundedReplyCache<V> {
    fn new(max_per_session: usize, global_max: usize, idle: Duration, global_live: &'static AtomicUsize) -> Self {
        Self {
            entries: HashMap::new(),
            max_per_session,
            global_max,
            idle,
            global_live,
        }
    }

    fn get_mut(&mut self, dst: &SocketAddr, now: Instant) -> Option<&mut V> {
        let e = self.entries.get_mut(dst)?;
        e.last_used = now;
        Some(&mut e.val)
    }

    fn touch(&mut self, dst: &SocketAddr, now: Instant) {
        if let Some(e) = self.entries.get_mut(dst) {
            e.last_used = now;
        }
    }

    fn prune_idle(&mut self, now: Instant, mut on_evict: impl FnMut(V)) -> usize {
        let idle = self.idle;
        let stale: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_used) >= idle)
            .map(|(&k, _)| k)
            .collect();
        let count = stale.len();
        for k in stale {
            if let Some(e) = self.entries.remove(&k) {
                self.release_slot();
                on_evict(e.val);
            }
        }
        count
    }

    fn remove(&mut self, dst: &SocketAddr) -> Option<V> {
        let e = self.entries.remove(dst)?;
        self.release_slot();
        Some(e.val)
    }

    /// Reserve a slot BEFORE creating a socket or spawning a reader task.
    /// Returns `None` immediately when global cap is full and this session cannot reuse an existing slot.
    fn try_reserve(&mut self, dst: SocketAddr, now: Instant, on_evict: impl FnMut(V)) -> Option<SlotReservation> {
        self.prune_idle(now, on_evict);
        if self.max_per_session == 0 || self.global_max == 0 {
            return None;
        }
        // Replacing `dst` or evicting a per-session LRU entry reuses an already-counted global slot.
        if self.entries.contains_key(&dst) || self.entries.len() >= self.max_per_session {
            return Some(SlotReservation {
                global_live: self.global_live,
                holds_global_slot: false,
            });
        }
        if self.try_acquire_slot() {
            Some(SlotReservation {
                global_live: self.global_live,
                holds_global_slot: true,
            })
        } else {
            None
        }
    }

    /// Commit a value using a previously acquired `SlotReservation`.
    fn commit(&mut self, mut res: SlotReservation, dst: SocketAddr, val: V, now: Instant, mut on_evict: impl FnMut(V)) {
        if let Some(old) = self.entries.insert(dst, BoundedCacheEntry { val, last_used: now }) {
            // Replaced existing entry for `dst`; any extra global slot held by `res` is released on drop.
            on_evict(old.val);
            return;
        }
        if self.entries.len() > self.max_per_session {
            if let Some(lru_key) = self
                .entries
                .iter()
                .filter(|(k, _)| **k != dst)
                .min_by_key(|(_, e)| e.last_used)
                .map(|(&k, _)| k)
                && let Some(ev) = self.entries.remove(&lru_key)
            {
                // Reused the evicted LRU entry's global slot; if `res` also held a slot, let `res` drop & release it.
                on_evict(ev.val);
                return;
            }
        }
        // Net count increased by 1: transfer ownership of the global slot to the cache.
        if res.holds_global_slot {
            res.holds_global_slot = false;
        } else {
            // Rare race if an entry was removed between try_reserve and commit; acquire or drop back cleanly.
            if !self.try_acquire_slot()
                && let Some(ev) = self.entries.remove(&dst)
            {
                on_evict(ev.val);
            }
        }
    }

    fn try_acquire_slot(&self) -> bool {
        self.global_live
            .fetch_update(Relaxed, Relaxed, |cur| (cur < self.global_max).then_some(cur + 1))
            .is_ok()
    }

    fn release_slot(&self) {
        let _ = self
            .global_live
            .fetch_update(Relaxed, Relaxed, |cur| Some(cur.saturating_sub(1)));
    }

    fn drain_all(&mut self, mut on_evict: impl FnMut(V)) {
        let n = self.entries.len();
        for (_, e) in self.entries.drain() {
            on_evict(e.val);
        }
        if n > 0 {
            let _ = self
                .global_live
                .fetch_update(Relaxed, Relaxed, |cur| Some(cur.saturating_sub(n)));
        }
    }
}

impl<V> Drop for BoundedReplyCache<V> {
    fn drop(&mut self) {
        let n = self.entries.len();
        self.entries.clear();
        if n > 0 {
            let _ = self
                .global_live
                .fetch_update(Relaxed, Relaxed, |cur| Some(cur.saturating_sub(n)));
        }
    }
}

/// Sends a datagram directly on a connected non-blocking UDP socket fd without relying on
/// Tokio's cached `PollEvented` write-readiness bit (which starts as `false` immediately after
/// `tokio::net::UdpSocket::from_std`, causing `try_send()` to fail with `WouldBlock` 100% of
/// the time on the first packet before the reactor polls epoll).
#[cfg(unix)]
fn send_connected_udp_fd(fd: libc::c_int, data: &[u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_DONTWAIT) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(e);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::rc::{Rc, Weak};
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::Instant;

    use rv_stats::Slot;
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use tokio::io::unix::AsyncFd;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use crate::conn::ConnRegistry;
    use crate::socks::{Counted, count_error};
    use super::{
        BoundedReplyCache, SharedEngine, UDP_DROPPED_RX, UDP_DROPPED_TX, UDP_REPLY_CACHE_GLOBAL_MAX,
        UDP_REPLY_CACHE_HITS, UDP_REPLY_CACHE_IDLE, UDP_REPLY_CACHE_LIVE, UDP_REPLY_CACHE_MISSES,
        UDP_REPLY_CACHE_PER_SESSION_MAX, UDP_REPLY_CACHE_SWEEP_INTERVAL, send_connected_udp_fd,
    };

    // Linux UAPI socket option constants (architecture-independent across glibc/musl)
    const IP_FREEBIND: libc::c_int = 15;
    const IP_TRANSPARENT: libc::c_int = 19;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IP_ORIGDSTADDR: libc::c_int = 20;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    const IPV6_ORIGDSTADDR: libc::c_int = 74;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const IPV6_FREEBIND: libc::c_int = 78;

    const MAX_UDP_SESSIONS: usize = 1024;
    const UDP_QUEUE: usize = 256;
    const UDP_SOCK_BUF: usize = 512 * 1024;

    struct CachedUdpPeer {
        sock: Rc<tokio::net::UdpSocket>,
        reader: tokio::task::JoinHandle<()>,
    }

    impl Drop for CachedUdpPeer {
        fn drop(&mut self) {
            self.reader.abort();
        }
    }

    fn setsockopt_int(fd: libc::c_int, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
        let r = unsafe { libc::setsockopt(fd, level, name, (&val as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as _) };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    pub fn bind_tcp_tproxy(v6: bool, port: u16) -> io::Result<TcpListener> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_reuse_address(true)?;
        if v6 {
            sock.set_only_v6(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)))?;
        } else {
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
            sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)))?;
        }
        sock.listen(512)?;
        sock.set_nonblocking(true)?;
        let std_l: std::net::TcpListener = sock.into();
        TcpListener::from_std(std_l)
    }

    pub async fn serve_tcp(listener: TcpListener, engine: SharedEngine, conns_reg: ConnRegistry, inbound_tag: &'static str) {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((stream, src)) = res else { continue };
                    let Ok(dst) = stream.local_addr() else { continue };
                    let _ = stream.set_nodelay(true);
                    let eng = engine.borrow().clone();
                    let mut conn_guard = conns_reg.register(src, Some(dst), false, inbound_tag);
                    conns.spawn_local(async move {
                        rv_stats::add(Slot::TcpTotal, 1);
                        let _active = rv_stats::Active::new(Slot::TcpActive);
                        tokio::select! {
                            res = eng.tcp_from_inbound(Counted(stream), Some(src), dst, Some(inbound_tag)) => {
                                if let Err(e) = res {
                                    count_error(&e);
                                    tracing::debug!(target: "rv::tproxy", "tcp {src} -> {dst} [{inbound_tag}]: {e}");
                                }
                            }
                            _ = conn_guard.cancelled() => {
                                tracing::debug!(target: "rv::tproxy", "tcp {src} -> {dst} [{inbound_tag}]: closed on reload");
                            }
                        }
                    });
                }
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    }

    pub fn bind_udp_tproxy(v6: bool, port: u16) -> io::Result<AsyncFd<OwnedFd>> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_recv_buffer_size(UDP_SOCK_BUF);
        let _ = sock.set_send_buffer_size(UDP_SOCK_BUF);
        if v6 {
            sock.set_only_v6(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)?;
            sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)))?;
        } else {
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_RECVORIGDSTADDR, 1)?;
            sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)))?;
        }
        sock.set_nonblocking(true)?;
        let raw = sock.as_raw_fd();
        std::mem::forget(sock);
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        AsyncFd::new(owned)
    }

    /// Create a persistent 4-tuple transparent UDP socket bound to `local_dst` and connected to `peer_src`.
    /// Replies go out via a direct non-blocking `send()` syscall, and subsequent client datagrams for the
    /// same 4-tuple are delivered directly to this socket by kernel `nf_tproxy`.
    fn bind_session_udp(local_dst: SocketAddr, peer_src: SocketAddr, mark: u32) -> io::Result<tokio::net::UdpSocket> {
        if local_dst.is_ipv4() != peer_src.is_ipv4() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "family mismatch"));
        }
        let domain = if local_dst.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_reuse_port(true);
        let _ = sock.set_recv_buffer_size(UDP_SOCK_BUF);
        let _ = sock.set_send_buffer_size(UDP_SOCK_BUF);
        if local_dst.is_ipv6() {
            sock.set_only_v6(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_FREEBIND, 1);
        } else {
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_FREEBIND, 1);
        }
        let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int);
        sock.set_nonblocking(true)?;
        sock.bind(&SockAddr::from(local_dst))?;
        sock.connect(&SockAddr::from(peer_src))?;
        let std_u: std::net::UdpSocket = sock.into();
        tokio::net::UdpSocket::from_std(std_u)
    }

    unsafe fn sockaddr_to_std(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match i32::from(ss.ss_family) {
            libc::AF_INET => {
                let a: &libc::sockaddr_in = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
                let port = u16::from_be(a.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let a: &libc::sockaddr_in6 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                let port = u16::from_be(a.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(ip, port, a.sin6_flowinfo, a.sin6_scope_id)))
            }
            _ => None,
        }
    }

    fn recv_tproxy_udp(fd: libc::c_int, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        unsafe {
            let mut src_storage: libc::sockaddr_storage = std::mem::zeroed();
            let mut cmsg_buf = [0u8; 128];
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_buf.len() as _;

            let n = libc::recvmsg(fd, &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let src = sockaddr_to_std(&src_storage).ok_or_else(|| io::Error::other("udp tproxy: bad src"))?;
            let mut orig_dst = None;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let c = &*cmsg;
                if c.cmsg_level == libc::SOL_IP && c.cmsg_type == IP_ORIGDSTADDR {
                    let a = &*(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in);
                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u16::from_be(a.sin_port))));
                    break;
                }
                if c.cmsg_level == libc::SOL_IPV6 && c.cmsg_type == IPV6_ORIGDSTADDR {
                    let a = &*(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6);
                    orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(a.sin6_addr.s6_addr),
                        u16::from_be(a.sin6_port),
                        a.sin6_flowinfo,
                        a.sin6_scope_id,
                    )));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            let dst = orig_dst.ok_or_else(|| io::Error::other("udp tproxy: missing IP_ORIGDSTADDR"))?;
            Ok((n as usize, src, dst))
        }
    }

    fn send_transparent_reply(from: SocketAddr, to: SocketAddr, data: &[u8], mark: u32) -> io::Result<()> {
        if from.is_ipv4() != to.is_ipv4() {
            return Ok(());
        }
        let domain = if from.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_reuse_port(true);
        let _ = sock.set_send_buffer_size(UDP_SOCK_BUF);
        if from.is_ipv6() {
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1);
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_FREEBIND, 1);
        } else {
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1);
            let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_FREEBIND, 1);
        }
        let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int);
        sock.set_nonblocking(true)?;
        sock.bind(&SockAddr::from(from))?;
        let _ = sock.send_to(data, &SockAddr::from(to))?;
        Ok(())
    }

    fn with_udp_buf<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
        thread_local! {
            static BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 65535]);
        }
        BUF.with(|b| f(&mut b.borrow_mut()))
    }

    /// Spawns a local reader loop forwarding client->remote datagrams delivered by kernel `nf_tproxy`
    /// onto a connected 4-tuple transparent UDP socket back into the session's `mpsc` channel, while
    /// refreshing the cache entry's `last_used` timestamp so active unidirectional flows stay cached.
    fn spawn_peer_reader(
        rsock: Rc<tokio::net::UdpSocket>,
        peer_dst: SocketAddr,
        tx_reader: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        cache: Weak<RefCell<BoundedReplyCache<CachedUdpPeer>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::task::spawn_local(async move {
            loop {
                if rsock.readable().await.is_err() {
                    return;
                }
                let mut got_any = false;
                for _ in 0..16 {
                    let pkt = with_udp_buf(|rbuf| match rsock.try_recv(rbuf) {
                        Ok(n) if n > 0 => Some(Ok(rbuf[..n].to_vec())),
                        Ok(_) => Some(Ok(Vec::new())),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                        Err(e) => Some(Err(e)),
                    });
                    match pkt {
                        Some(Ok(v)) if !v.is_empty() => {
                            got_any = true;
                            rv_stats::add(Slot::Up, v.len() as u64);
                            if let Err(e) = tx_reader.try_send((peer_dst, v)) {
                                match e {
                                    mpsc::error::TrySendError::Full(_) => {
                                        UDP_DROPPED_RX.fetch_add(1, Relaxed);
                                    }
                                    mpsc::error::TrySendError::Closed(_) => return,
                                }
                            }
                        }
                        Some(Ok(_)) => continue,
                        Some(Err(_)) | None => break,
                    }
                }
                if got_any && let Some(c) = cache.upgrade() {
                    c.borrow_mut().touch(&peer_dst, Instant::now());
                }
            }
        })
    }

    pub async fn serve_udp(sock: AsyncFd<OwnedFd>, engine: SharedEngine, conns_reg: ConnRegistry, inbound_tag: &'static str, reply_mark: u32) {
        let split_by_dst = inbound_tag == crate::config::INBOUND_TPROXY_RULES;
        let sessions: Rc<RefCell<HashMap<(SocketAddr, Option<SocketAddr>), mpsc::Sender<(SocketAddr, Vec<u8>)>>>> =
            Rc::new(RefCell::new(HashMap::new()));
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(mut guard) = sock.readable().await else { break };
            loop {
                match recv_tproxy_udp(sock.as_raw_fd(), &mut buf) {
                    Ok((n, src, dst)) => {
                        rv_stats::add(Slot::Up, n as u64);
                        let payload = buf[..n].to_vec();
                        let key = (src, split_by_dst.then_some(dst));
                        let existing = sessions.borrow().get(&key).filter(|tx| !tx.is_closed()).cloned();
                        if let Some(tx) = existing {
                            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send((dst, payload)) {
                                UDP_DROPPED_RX.fetch_add(1, Relaxed);
                            }
                            continue;
                        }
                        {
                            let mut map = sessions.borrow_mut();
                            map.retain(|_, tx| !tx.is_closed());
                            if map.len() >= MAX_UDP_SESSIONS {
                                UDP_DROPPED_RX.fetch_add(1, Relaxed);
                                continue;
                            }
                        }
                        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE);
                        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send((dst, payload)) {
                            UDP_DROPPED_RX.fetch_add(1, Relaxed);
                        }
                        sessions.borrow_mut().insert(key, tx.clone());
                        let sess_sock = split_by_dst.then(|| bind_session_udp(dst, src, reply_mark).ok()).flatten().map(Rc::new);
                        let tx_reader = tx.clone();
                        let tx_cache_reader = tx.clone();
                        let eng = engine.borrow().clone();
                        let sessions_ref = sessions.clone();
                        let mut conn_guard = conns_reg.register(src, split_by_dst.then_some(dst), true, inbound_tag);
                        tokio::task::spawn_local(async move {
                            let _active = rv_stats::Active::new(Slot::UdpActive);
                            let reply_sock = sess_sock.clone();
                            let reply_cache: Rc<RefCell<BoundedReplyCache<CachedUdpPeer>>> = Rc::new(RefCell::new(BoundedReplyCache::new(
                                UDP_REPLY_CACHE_PER_SESSION_MAX,
                                UDP_REPLY_CACHE_GLOBAL_MAX,
                                UDP_REPLY_CACHE_IDLE,
                                &UDP_REPLY_CACHE_LIVE,
                            )));
                            let reply_cache_cb = reply_cache.clone();
                            let reply_cache_sweep = reply_cache.clone();
                            let reply = move |from: SocketAddr, data: &[u8]| {
                                rv_stats::add(Slot::Down, data.len() as u64);
                                // 1. Fast path for tproxy-rules persistent 4-tuple socket (direct non-blocking send())
                                if let Some(ref s) = reply_sock
                                    && from == dst
                                {
                                    match send_connected_udp_fd(s.as_raw_fd(), data) {
                                        Ok(_) => return,
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                            UDP_DROPPED_TX.fetch_add(1, Relaxed);
                                            tracing::debug!(target: "rv::tproxy", "udp reply wouldblock {from} -> {src}");
                                            return;
                                        }
                                        Err(e) => {
                                            tracing::debug!(target: "rv::tproxy", "udp session send {from} -> {src}: {e}");
                                        }
                                    }
                                }
                                // 2. Bounded per-session + global reply socket cache for tproxy-proxy
                                //    - Reserve global slot BEFORE binding socket / spawning reader
                                //    - Deliver packet #1..N via direct non-blocking `send()` syscall (no Tokio readiness race)
                                //    - Periodic sweeper expires idle sockets after UDP_REPLY_CACHE_IDLE (60s)
                                if !split_by_dst && from.is_ipv4() == src.is_ipv4() {
                                    let now = Instant::now();
                                    let cached = {
                                        let mut c = reply_cache_cb.borrow_mut();
                                        c.get_mut(&from, now).map(|p| p.sock.clone())
                                    };
                                    if let Some(s) = cached {
                                        UDP_REPLY_CACHE_HITS.fetch_add(1, Relaxed);
                                        match send_connected_udp_fd(s.as_raw_fd(), data) {
                                            Ok(_) => return,
                                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                UDP_DROPPED_TX.fetch_add(1, Relaxed);
                                                return;
                                            }
                                            Err(e) => {
                                                tracing::debug!(target: "rv::tproxy", "udp cached send {from} -> {src}: {e}");
                                                let evicted = reply_cache_cb.borrow_mut().remove(&from);
                                                drop(evicted);
                                            }
                                        }
                                    } else {
                                        UDP_REPLY_CACHE_MISSES.fetch_add(1, Relaxed);
                                        // Reserve global budget BEFORE allocating any socket or reader task!
                                        let reservation = reply_cache_cb.borrow_mut().try_reserve(from, now, drop);
                                        if let Some(res) = reservation
                                            && let Ok(new_sock) = bind_session_udp(from, src, reply_mark)
                                        {
                                            let rsock = Rc::new(new_sock);
                                            match send_connected_udp_fd(rsock.as_raw_fd(), data) {
                                                Ok(_) => {
                                                    let reader = spawn_peer_reader(
                                                        rsock.clone(),
                                                        from,
                                                        tx_cache_reader.clone(),
                                                        Rc::downgrade(&reply_cache_cb),
                                                    );
                                                    let peer = CachedUdpPeer { sock: rsock, reader };
                                                    reply_cache_cb.borrow_mut().commit(res, from, peer, now, drop);
                                                    return;
                                                }
                                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                    // Keep socket cached for subsequent replies; drop this single packet cleanly
                                                    let reader = spawn_peer_reader(
                                                        rsock.clone(),
                                                        from,
                                                        tx_cache_reader.clone(),
                                                        Rc::downgrade(&reply_cache_cb),
                                                    );
                                                    let peer = CachedUdpPeer { sock: rsock, reader };
                                                    reply_cache_cb.borrow_mut().commit(res, from, peer, now, drop);
                                                    UDP_DROPPED_TX.fetch_add(1, Relaxed);
                                                    return;
                                                }
                                                Err(e) => {
                                                    // `res` drops automatically, releasing the global slot; fall back below
                                                    tracing::debug!(target: "rv::tproxy", "udp cached initial send {from} -> {src}: {e}");
                                                }
                                            }
                                        }
                                    }
                                }
                                // 3. Fallback: ephemeral transparent reply socket
                                if let Err(e) = send_transparent_reply(from, src, data, reply_mark) {
                                    UDP_DROPPED_TX.fetch_add(1, Relaxed);
                                    tracing::debug!(target: "rv::tproxy", "udp reply {from} -> {src}: {e}");
                                }
                            };
                            let read_sess = async move {
                                let Some(rsock) = sess_sock else {
                                    return std::future::pending::<()>().await;
                                };
                                loop {
                                    if rsock.readable().await.is_err() {
                                        return std::future::pending::<()>().await;
                                    }
                                    for _ in 0..16 {
                                        let pkt = with_udp_buf(|rbuf| match rsock.try_recv(rbuf) {
                                            Ok(n) if n > 0 => Some(Ok(rbuf[..n].to_vec())),
                                            Ok(_) => Some(Ok(Vec::new())),
                                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                                            Err(e) => Some(Err(e)),
                                        });
                                        match pkt {
                                            Some(Ok(v)) if !v.is_empty() => {
                                                rv_stats::add(Slot::Up, v.len() as u64);
                                                if let Err(e) = tx_reader.try_send((dst, v)) {
                                                    match e {
                                                        mpsc::error::TrySendError::Full(_) => {
                                                            UDP_DROPPED_RX.fetch_add(1, Relaxed);
                                                        }
                                                        mpsc::error::TrySendError::Closed(_) => return,
                                                    }
                                                }
                                            }
                                            Some(Ok(_)) => continue,
                                            Some(Err(_)) | None => break,
                                        }
                                    }
                                }
                            };
                            // Active idle-TTL sweeper for cached tproxy-proxy reply sockets
                            let sweep_idle = async move {
                                if split_by_dst {
                                    return std::future::pending::<()>().await;
                                }
                                let start = tokio::time::Instant::now() + UDP_REPLY_CACHE_SWEEP_INTERVAL;
                                let mut ticker = tokio::time::interval_at(start, UDP_REPLY_CACHE_SWEEP_INTERVAL);
                                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                                loop {
                                    ticker.tick().await;
                                    reply_cache_sweep.borrow_mut().prune_idle(Instant::now(), drop);
                                }
                            };
                            let res = tokio::select! {
                                r = eng.udp_from_inbound(Some(src), Some(inbound_tag), &mut rx, &reply) => r,
                                _ = read_sess => Ok(()),
                                _ = sweep_idle => Ok(()),
                                _ = conn_guard.cancelled() => {
                                    tracing::debug!(target: "rv::tproxy", "udp session {src} [{inbound_tag}]: closed on reload");
                                    Ok(())
                                }
                            };
                            if let Err(e) = res {
                                tracing::debug!(target: "rv::tproxy", "udp session {src} [{inbound_tag}]: {e}");
                            }
                            reply_cache.borrow_mut().drain_all(drop);
                            sessions_ref.borrow_mut().remove(&key);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        tracing::debug!(target: "rv::tproxy", "udp recvmsg [{inbound_tag}]: {e}");
                        guard.clear_ready();
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub async fn spawn_tproxy(
    port: u16,
    ipv4_only: bool,
    engine: SharedEngine,
    conns: crate::conn::ConnRegistry,
    inbound_tag: &'static str,
    reply_mark: u32,
) -> io::Result<Vec<tokio::task::JoinHandle<()>>> {
    let mut handles = Vec::new();
    let tcp4 = imp::bind_tcp_tproxy(false, port)?;
    handles.push(tokio::task::spawn_local(imp::serve_tcp(tcp4, engine.clone(), conns.clone(), inbound_tag)));
    let udp4 = imp::bind_udp_tproxy(false, port)?;
    handles.push(tokio::task::spawn_local(imp::serve_udp(udp4, engine.clone(), conns.clone(), inbound_tag, reply_mark)));
    if !ipv4_only {
        match imp::bind_tcp_tproxy(true, port) {
            Ok(tcp6) => handles.push(tokio::task::spawn_local(imp::serve_tcp(tcp6, engine.clone(), conns.clone(), inbound_tag))),
            Err(e) => tracing::warn!("ipv6 tcp tproxy :{port} unavailable: {e}"),
        }
        match imp::bind_udp_tproxy(true, port) {
            Ok(udp6) => handles.push(tokio::task::spawn_local(imp::serve_udp(udp6, engine.clone(), conns.clone(), inbound_tag, reply_mark))),
            Err(e) => tracing::warn!("ipv6 udp tproxy :{port} unavailable: {e}"),
        }
    }
    tracing::info!("tproxy listening on :{port} [{inbound_tag}] (ipv4_only={ipv4_only})");
    Ok(handles)
}

#[cfg(not(target_os = "linux"))]
pub async fn spawn_tproxy(
    _port: u16,
    _ipv4_only: bool,
    _engine: SharedEngine,
    _conns: crate::conn::ConnRegistry,
    _inbound_tag: &'static str,
    _reply_mark: u32,
) -> io::Result<Vec<tokio::task::JoinHandle<()>>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Linux TPROXY is only supported on Linux"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(p: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), p)
    }

    #[test]
    fn reserve_checks_global_limit_before_creation_and_releases_on_abort() {
        static TEST_LIVE: AtomicUsize = AtomicUsize::new(0);
        let t0 = Instant::now();
        let mut s1 = BoundedReplyCache::<u32>::new(4, 6, Duration::from_secs(60), &TEST_LIVE);
        let mut s2 = BoundedReplyCache::<u32>::new(4, 6, Duration::from_secs(60), &TEST_LIVE);

        for i in 0..4u16 {
            let res = s1.try_reserve(addr(1000 + i), t0 + Duration::from_millis(u64::from(i)), drop).unwrap();
            s1.commit(res, addr(1000 + i), u32::from(i), t0 + Duration::from_millis(u64::from(i)), drop);
        }
        assert_eq!(TEST_LIVE.load(Relaxed), 4);

        // 5th distinct dst in s1 reuses LRU slot without exceeding global cap
        let mut evicted = Vec::new();
        let res5 = s1.try_reserve(addr(1004), t0 + Duration::from_millis(10), |_| {}).unwrap();
        assert!(!res5.holds_global_slot);
        s1.commit(res5, addr(1004), 4, t0 + Duration::from_millis(10), |v| evicted.push(v));
        assert_eq!(evicted, vec![0]);
        assert_eq!(TEST_LIVE.load(Relaxed), 4);

        // s2 reserves slot 5 & 6; if bind fails and reservation drops uncommitted, slot is released immediately!
        let r_abort = s2.try_reserve(addr(2099), t0, drop).unwrap();
        assert_eq!(TEST_LIVE.load(Relaxed), 5);
        drop(r_abort);
        assert_eq!(TEST_LIVE.load(Relaxed), 4, "aborted reservation must release global slot");

        let r5 = s2.try_reserve(addr(2000), t0, drop).unwrap();
        s2.commit(r5, addr(2000), 10, t0, drop);
        let r6 = s2.try_reserve(addr(2001), t0, drop).unwrap();
        s2.commit(r6, addr(2001), 11, t0, drop);
        assert_eq!(TEST_LIVE.load(Relaxed), 6);

        // Global limit full: try_reserve returns None BEFORE any socket/task creation!
        assert!(s2.try_reserve(addr(2002), t0, drop).is_none());
        assert_eq!(TEST_LIVE.load(Relaxed), 6);

        // Dropping s1 frees its 4 slots immediately
        drop(s1);
        assert_eq!(TEST_LIVE.load(Relaxed), 2);
        let r7 = s2.try_reserve(addr(2002), t0, drop).unwrap();
        s2.commit(r7, addr(2002), 12, t0, drop);
        assert_eq!(TEST_LIVE.load(Relaxed), 3);

        drop(s2);
        assert_eq!(TEST_LIVE.load(Relaxed), 0);
    }

    #[test]
    fn idle_ttl_sweeper_evicts_untouched_and_keeps_touched_entries() {
        static IDLE_LIVE: AtomicUsize = AtomicUsize::new(0);
        let t0 = Instant::now();
        let mut cache = BoundedReplyCache::<u32>::new(4, 16, Duration::from_secs(30), &IDLE_LIVE);
        let r1 = cache.try_reserve(addr(3000), t0, drop).unwrap();
        cache.commit(r1, addr(3000), 1, t0, drop);
        let r2 = cache.try_reserve(addr(3001), t0, drop).unwrap();
        cache.commit(r2, addr(3001), 2, t0, drop);
        assert_eq!(IDLE_LIVE.load(Relaxed), 2);

        // Touch port 3001 at t0+20s (simulating active client->remote RX traffic)
        cache.touch(&addr(3001), t0 + Duration::from_secs(20));

        // At t0+35s, periodic sweep evicts idle 3000 and retains active 3001
        let mut evicted = Vec::new();
        assert_eq!(cache.prune_idle(t0 + Duration::from_secs(35), |v| evicted.push(v)), 1);
        assert_eq!(evicted, vec![1]);
        assert_eq!(IDLE_LIVE.load(Relaxed), 1);

        // At t0+55s, 3001 also expires if no further traffic arrives
        assert_eq!(cache.prune_idle(t0 + Duration::from_secs(55), |v| evicted.push(v)), 1);
        assert_eq!(evicted, vec![1, 2]);
        assert_eq!(IDLE_LIVE.load(Relaxed), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn first_send_immediately_after_from_std_delivers_100_of_100() {
        use std::os::fd::AsRawFd;
        let peer = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.set_nonblocking(true).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        for i in 0..100u8 {
            let std_sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            std_sock.set_nonblocking(true).unwrap();
            std_sock.connect(peer_addr).unwrap();
            let tokio_sock = tokio::net::UdpSocket::from_std(std_sock).unwrap();

            // Must deliver packet #1 immediately without waiting for an epoll write-readiness tick
            let payload = [0xaa, i];
            let sent = send_connected_udp_fd(tokio_sock.as_raw_fd(), &payload).expect("first direct send must not WouldBlock");
            assert_eq!(sent, payload.len());

            let mut buf = [0u8; 8];
            let (n, _) = peer.recv_from(&mut buf).expect("peer must receive packet #1 immediately");
            assert_eq!(&buf[..n], &payload);
        }
    }
}
