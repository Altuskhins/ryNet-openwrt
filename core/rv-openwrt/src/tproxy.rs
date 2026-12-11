use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;

use rv_core::engine::Engine;

pub type SharedEngine = Rc<RefCell<Rc<Engine>>>;

#[cfg(target_os = "linux")]
mod imp {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::rc::Rc;

    use rv_stats::Slot;
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use tokio::io::unix::AsyncFd;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use crate::conn::ConnRegistry;
    use crate::socks::{Counted, count_error};
    use super::SharedEngine;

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
    /// Replies go out via a single `send()` syscall (instead of socket+bind+close per datagram), and subsequent
    /// client datagrams for the same 4-tuple are delivered directly to this socket by kernel `nf_tproxy`.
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
                            let _ = tx.try_send((dst, payload));
                            continue;
                        }
                        {
                            let mut map = sessions.borrow_mut();
                            map.retain(|_, tx| !tx.is_closed());
                            if map.len() >= MAX_UDP_SESSIONS {
                                continue;
                            }
                        }
                        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE);
                        let _ = tx.try_send((dst, payload));
                        sessions.borrow_mut().insert(key, tx.clone());
                        let sess_sock = split_by_dst.then(|| bind_session_udp(dst, src, reply_mark).ok()).flatten().map(Rc::new);
                        let tx_reader = tx.clone();
                        let eng = engine.borrow().clone();
                        let sessions_ref = sessions.clone();
                        let mut conn_guard = conns_reg.register(src, split_by_dst.then_some(dst), true, inbound_tag);
                        tokio::task::spawn_local(async move {
                            let _active = rv_stats::Active::new(Slot::UdpActive);
                            let reply_sock = sess_sock.clone();
                            let reply = move |from: SocketAddr, data: &[u8]| {
                                rv_stats::add(Slot::Down, data.len() as u64);
                                if let Some(ref s) = reply_sock
                                    && from == dst
                                {
                                    match s.try_send(data) {
                                        Ok(_) => return,
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                            tracing::debug!(target: "rv::tproxy", "udp reply wouldblock {from} -> {src}");
                                            return;
                                        }
                                        Err(e) => {
                                            tracing::debug!(target: "rv::tproxy", "udp session send {from} -> {src}: {e}");
                                        }
                                    }
                                }
                                if let Err(e) = send_transparent_reply(from, src, data, reply_mark) {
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
                                                if tx_reader.try_send((dst, v)).is_err() && tx_reader.is_closed() {
                                                    return;
                                                }
                                            }
                                            Some(Ok(_)) => continue,
                                            Some(Err(_)) | None => break,
                                        }
                                    }
                                }
                            };
                            let res = tokio::select! {
                                r = eng.udp_from_inbound(Some(src), Some(inbound_tag), &mut rx, &reply) => r,
                                _ = read_sess => Ok(()),
                                _ = conn_guard.cancelled() => {
                                    tracing::debug!(target: "rv::tproxy", "udp session {src} [{inbound_tag}]: closed on reload");
                                    Ok(())
                                }
                            };
                            if let Err(e) = res {
                                tracing::debug!(target: "rv::tproxy", "udp session {src} [{inbound_tag}]: {e}");
                            }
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

#[allow(dead_code)]
fn _keep_types(_: SocketAddr) {}
