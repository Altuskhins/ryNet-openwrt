mod balance;
pub mod cover;
pub mod describe;
pub mod dns;
pub mod engine;
pub mod explain;
#[cfg(feature = "router")]
pub mod fake;
pub mod geo;
pub mod geodat;
pub mod happ;
pub mod lang;
pub mod link;
pub mod outbound;
pub mod ping;
pub mod pipe;
#[cfg(feature = "plugins")]
pub mod plugin;
#[cfg(not(feature = "plugins"))]
#[path = "plugin_off.rs"]
pub mod plugin;
pub mod portroute;
pub mod procroute;
mod quic;
pub mod services;
pub mod sniff;
pub mod speedtest;
mod stage;
pub mod traffic;
pub mod transport;
pub mod tune;

pub use outbound::Proxy;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use rv_vless::Address as Destination;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

fn roots() -> rustls::RootCertStore {
    rustls::RootCertStore { roots: rv_tls::roots().to_vec() }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rv_tls::Error),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("config: {0}")]
    Config(String),
}

impl Error {
    pub(crate) fn unknown_mask(kind: &str) -> Self {
        Error::Unsupported(if lang::english() { format!("{kind} masking") } else { format!("маскировка {kind}") })
    }

    pub(crate) fn reason(self) -> String {
        match self {
            Error::Unsupported(m) => m,
            e => e.to_string(),
        }
    }
}

pub async fn relay<L>(mut local: L, mut remote: BoxStream) -> io::Result<(u64, u64)>
where
    L: pipe::Local,
{
    let mut first = vec![0u8; 16 * 1024];
    let mut up = 0u64;
    match tokio::time::timeout(Duration::from_millis(500), local.read(&mut first)).await {
        Ok(Ok(0)) => return Ok((0, 0)),
        Ok(Ok(n)) => {
            remote.write_all(&first[..n]).await?;
            up += n as u64;
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {}
    }
    remote.flush().await?;
    drop(first);
    let r = pipe::copy(&mut local, &mut remote, pipe::CONN_IDLE).await;
    match r.error {
        Some(e) => Err(e),
        None => Ok((up + r.up, r.down)),
    }
}

pub const UDP_IDLE: Duration = Duration::from_secs(300);

pub(crate) fn udp_touch(last: &mut tokio::time::Instant, idle: std::pin::Pin<&mut tokio::time::Sleep>, limit: Duration) {
    let now = tokio::time::Instant::now();
    if now - *last >= Duration::from_secs(1) {
        idle.reset(now + limit);
    }
    *last = now;
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn udp_expired(last: tokio::time::Instant, idle: std::pin::Pin<&mut tokio::time::Sleep>, limit: Duration) -> bool {
    let deadline = last + limit;
    let expired = tokio::time::Instant::now() >= deadline;
    if !expired {
        idle.reset(deadline);
    }
    expired
}

pub(crate) type Datagram = (std::net::SocketAddr, Vec<u8>);

pub(crate) struct UdpIn<'a> {
    rx: &'a mut tokio::sync::mpsc::Receiver<Datagram>,
    queued: std::collections::VecDeque<Datagram>,
    up: Option<&'a traffic::Bytes>,
    real: Option<(std::net::IpAddr, std::net::IpAddr)>,
}

impl<'a> UdpIn<'a> {
    pub(crate) fn new(rx: &'a mut tokio::sync::mpsc::Receiver<Datagram>) -> Self {
        Self { rx, queued: std::collections::VecDeque::new(), up: None, real: None }
    }

    pub(crate) fn with_extra(mut self, extra: Vec<Datagram>) -> Self {
        self.queued.extend(extra);
        self
    }

    pub(crate) fn counted(mut self, up: &'a traffic::Bytes) -> Self {
        self.up = Some(up);
        self
    }

    pub(crate) fn real(mut self, fake: std::net::IpAddr, real: std::net::IpAddr) -> Self {
        self.real = Some((fake, real));
        self
    }

    pub(crate) fn seen(&self, (mut dst, data): Datagram) -> Datagram {
        if let Some(up) = self.up {
            up.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some((fake, real)) = self.real
            && dst.ip() == fake
        {
            dst.set_ip(real);
        }
        (dst, data)
    }

    pub(crate) async fn recv(&mut self) -> Option<Datagram> {
        let d = match self.queued.pop_front() {
            Some(d) => d,
            None => self.rx.recv().await?,
        };
        Some(self.seen(d))
    }

    fn try_recv(&mut self) -> Option<Datagram> {
        let d = self.queued.pop_front().or_else(|| self.rx.try_recv().ok())?;
        Some(self.seen(d))
    }
}

pub(crate) enum UdpTurn {
    Sent(u64),
    Read(usize),
}

#[derive(Default)]
pub(crate) struct UdpOut {
    pub(crate) buf: Vec<u8>,
    pub(crate) payload: u64,
    at: usize,
    busy: bool,
    late: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl UdpOut {
    pub(crate) fn busy(&self) -> bool {
        self.busy
    }

    pub(crate) fn start(&mut self) {
        self.at = 0;
        self.busy = true;
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.payload = 0;
    }

    fn poll_send<S: AsyncWrite + Unpin + ?Sized>(&mut self, s: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        while self.at < self.buf.len() {
            match Pin::new(&mut *s).poll_write(cx, &self.buf[self.at..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => self.at += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return self.poll_late(cx),
            }
        }
        match Pin::new(s).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.busy = false;
                self.late = None;
                Poll::Ready(Ok(self.payload))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => self.poll_late(cx),
        }
    }

    fn poll_late(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        use std::future::Future;
        let late = self.late.get_or_insert_with(|| Box::pin(tokio::time::sleep(UDP_WRITE)));
        late.as_mut().poll(cx).map(|()| Err(udp_stuck()))
    }

    pub(crate) async fn turn<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        s: &mut S,
        mut read: impl FnMut(&mut S, &mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> io::Result<UdpTurn> {
        std::future::poll_fn(|cx| {
            if self.busy
                && let Poll::Ready(r) = self.poll_send(s, cx)
            {
                return Poll::Ready(r.map(UdpTurn::Sent));
            }
            read(s, cx).map(|r| r.map(UdpTurn::Read))
        })
        .await
    }
}

pub(crate) fn poll_read<S: AsyncRead + Unpin + ?Sized>(s: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut buf = tokio::io::ReadBuf::new(buf);
    Pin::new(s).poll_read(cx, &mut buf).map(|r| r.map(|()| buf.filled().len()))
}

fn udp_stuck() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "udp: server does not read")
}

pub(crate) async fn udp_write<S: tokio::io::AsyncWrite + Unpin + ?Sized>(s: &mut S, data: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    tokio::time::timeout(UDP_WRITE, async {
        s.write_all(data).await?;
        s.flush().await
    })
    .await
    .map_err(|_| udp_stuck())?
}
const UDP_WRITE: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) const UDP_BATCH: usize = 15 * 1024;

pub(crate) fn udp_drain(rx: &mut UdpIn<'_>, w: &mut Vec<u8>, mut put: impl FnMut(&mut Vec<u8>, std::net::SocketAddr, &[u8])) {
    while w.len() < UDP_BATCH {
        let Some((dst, data)) = rx.try_recv() else { break };
        put(w, dst, &data);
    }
}

pub(crate) async fn udp_setup<T, E: From<io::Error>>(f: impl std::future::Future<Output = Result<T, E>>) -> Result<T, E> {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "udp: proxy setup timeout"))?
}

thread_local! {
    static DATAGRAM: std::cell::Cell<Option<Box<[u8]>>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn with_datagram_buf<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    let mut buf = DATAGRAM.take().unwrap_or_else(|| vec![0u8; 64 * 1024].into_boxed_slice());
    let r = f(&mut buf);
    DATAGRAM.set(Some(buf));
    r
}
