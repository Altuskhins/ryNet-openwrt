use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rv_net::EchoKind;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use super::moderate::{Rx, Writable};
use crate::outbound::hysteria::proto::random_u32;

const HEAD: usize = 8;
const MARK: usize = 8;

struct Line {
    kind: EchoKind,
    rx: Arc<Rx>,
}

struct State {
    ips: Vec<IpAddr>,
    seq: u16,
    out: Vec<u8>,
}

pub struct Echo {
    server: SocketAddr,
    lines: Vec<Line>,
    id: u16,
    mark: [u8; MARK],
    state: Mutex<State>,
}

impl Echo {
    pub fn new(server: SocketAddr, ips: &[IpAddr], protect: Option<&rv_net::Protect>) -> io::Result<Self> {
        let mut ips = if ips.is_empty() { vec![server.ip()] } else { ips.to_vec() };
        let (mut lines, mut failed) = (Vec::new(), None);
        for v6 in [false, true] {
            if ips.iter().any(|ip| ip.is_ipv6() == v6) {
                match rv_net::echo_socket(v6, protect) {
                    Ok((socket, kind)) => lines.push(Line { kind, rx: Arc::new(Rx::new(socket)?) }),
                    Err(e) => failed = Some(e),
                }
            }
        }
        ips.retain(|ip| lines.iter().any(|l| l.kind.v6 == ip.is_ipv6()));
        if ips.is_empty() {
            return Err(match failed {
                Some(e) if e.kind() == io::ErrorKind::PermissionDenied => io::Error::other("xicmp: no permission for icmp"),
                Some(e) => e,
                None => io::ErrorKind::AddrNotAvailable.into(),
            });
        }
        let mut mark = [0; MARK];
        mark[..4].copy_from_slice(&random_u32().to_le_bytes());
        mark[4..].copy_from_slice(&random_u32().to_le_bytes());
        let state = State { ips, seq: 1, out: Vec::new() };
        Ok(Self { server, lines, id: random_u32() as u16, mark, state: Mutex::new(state) })
    }

    fn open(&self, kind: EchoKind, d: &mut [u8]) -> usize {
        let Some(at) = kind.reply(self.id, d) else { return 0 };
        if d[at..].starts_with(&self.mark) {
            return 0;
        }
        d.copy_within(at.., 0);
        d.len() - at
    }
}

impl fmt::Debug for Echo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Echo").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Echo {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Ready(self.lines.iter().map(|l| Writable::new(l.rx.clone())).collect()))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let State { ips, seq, out } = &mut *guard;
        let at = random_u32() as usize % ips.len();
        let ip = ips[at];
        let Some(line) = self.lines.iter().find(|l| l.kind.v6 == ip.is_ipv6()) else { return Ok(()) };
        out.clear();
        out.resize(HEAD, 0);
        out.extend_from_slice(&self.mark);
        out.extend_from_slice(t.contents);
        line.kind.request(self.id, *seq, out);
        match line.rx.try_send(|s| s.send_to(out, &SocketAddr::new(ip, 0).into()).map(drop)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
            Err(e) => {
                tracing::debug!(target: "rv::quic", "xicmp send to {ip}: {e}");
                if ips.len() > 1 {
                    ips.swap_remove(at);
                }
            }
            Ok(()) => {}
        }
        *seq = seq.wrapping_add(1);
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        for line in &self.lines {
            let got = line.rx.poll_recv(cx, |s| {
                let (mut n, mut bytes) = (0, 0);
                for (buf, m) in bufs.iter_mut().zip(meta.iter_mut()) {
                    let raw = unsafe { &mut *(&mut buf[..] as *mut [u8] as *mut [MaybeUninit<u8>]) };
                    let size = match s.recv_from(raw) {
                        Ok((size, _)) => size,
                        Err(_) if n > 0 => break,
                        Err(e) => return Err(e),
                    };
                    let len = self.open(line.kind, &mut buf[..size]);
                    *m = RecvMeta { addr: self.server, len, stride: len.max(1), ecn: None, dst_ip: None };
                    n += 1;
                    bytes += size;
                }
                Ok((n, bytes))
            });
            if got.is_ready() {
                return got;
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let any: IpAddr = if self.server.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        Ok(SocketAddr::new(any, 0))
    }
}

#[derive(Debug)]
struct Ready(Vec<Writable>);

impl UdpPoller for Ready {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        for w in &mut self.0 {
            ready!(Pin::new(w).poll_writable(cx))?;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn echo(ips: &[&str]) -> Option<Echo> {
        let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        match Echo::new("127.0.0.1:443".parse().unwrap(), &ips, None) {
            Ok(e) => Some(e),
            Err(e) if e.to_string().contains("no permission") => None,
            Err(e) => panic!("{e}"),
        }
    }

    #[tokio::test]
    async fn the_answer_of_the_system_itself_is_not_data() {
        let Some(e) = echo(&[]) else { return eprintln!("icmp sockets not allowed here") };
        let t = Transmit { destination: e.server, ecn: None, contents: b"hello", segment_size: None, src_ip: None };
        let e = Arc::new(e);
        let mut ready = e.clone().create_io_poller();
        std::future::poll_fn(|cx| ready.as_mut().poll_writable(cx)).await.unwrap();
        e.try_send(&t).unwrap();
        let (mut buf, mut meta) = (vec![0; 2000], [RecvMeta::default()]);
        let got = std::future::poll_fn(|cx| e.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta));
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(5), got).await.unwrap().unwrap(), 1);
        assert_eq!((meta[0].len, meta[0].addr), (0, e.server));
        assert!(e.may_fragment() && e.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn an_address_that_cannot_be_reached_is_left() {
        let Some(e) = echo(&["127.0.0.1", "255.255.255.255"]) else { return };
        let e = Arc::new(e);
        let mut ready = e.clone().create_io_poller();
        std::future::poll_fn(|cx| ready.as_mut().poll_writable(cx)).await.unwrap();
        for _ in 0..200 {
            let t = Transmit { destination: e.server, ecn: None, contents: b"x", segment_size: None, src_ip: None };
            e.try_send(&t).unwrap();
        }
        assert_eq!(e.state.lock().unwrap().ips, ["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn replies_are_told_apart() {
        let kind = |v6| match rv_net::echo_socket(v6, None) {
            Ok((_, kind)) => Some(kind),
            Err(_) => None,
        };
        for kind in [kind(false), kind(true)].into_iter().flatten() {
            let mut d = [0; 12];
            kind.request(0x1234, 7, &mut d);
            assert_eq!((d[0], &d[4..8]), (if kind.v6 { 128 } else { 8 }, &[0x12, 0x34, 0, 7][..]));
            assert_eq!(kind.reply(0x1234, &d), None);
        }
    }
}
