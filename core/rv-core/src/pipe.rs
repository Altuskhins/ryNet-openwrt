use std::cell::Cell;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;

pub const CONN_IDLE: Duration = Duration::from_secs(300);
pub const HALF_IDLE: Duration = Duration::from_secs(5);

const BUF_MIN: usize = 4 * 1024;
const BUF_MID: usize = 8 * 1024;
const BUF_MAX: usize = 16 * 1024;
const GROW_STREAK: u8 = 2;
const SHRINK_IDLE: Duration = Duration::from_secs(20);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const IDLE_MAX: Duration = Duration::from_secs(24 * 60 * 60);
const REARM: Duration = Duration::from_secs(1);

static NETWORK: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> = std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(0));

pub const NETWORK_CHANGED: &str = "network changed";

pub fn cut_on_network_change() {
    NETWORK.send_modify(|n| *n += 1);
}

pub struct Relayed {
    pub up: u64,
    pub down: u64,
    pub idle: bool,
    pub error: Option<io::Error>,
    pub error_side: Option<Side>,
    pub eof: Option<Side>,
    pub quiet: Duration,
    pub gap: Duration,
    pub cut: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Local,
    Remote,
}

struct Activity {
    last: Cell<Instant>,
    eof: Cell<bool>,
    eof_side: Cell<Option<Side>>,
    gap: Cell<Duration>,
    waited: Cell<Duration>,
    wake: Notify,
    failed: Cell<Option<Side>>,
}

impl Activity {
    fn progress(&self, from: Side, n: usize) {
        let now = Instant::now();
        self.gap.set(self.gap.get().max(now - self.last.get()));
        if n == 0 {
            if !self.eof.replace(true) {
                self.eof_side.set(Some(from));
                if from == Side::Local {
                    self.waited.set(now - self.last.get());
                }
                self.last.set(now);
                self.wake.notify_one();
            }
        } else if now - self.last.replace(now) >= REARM {
            self.wake.notify_one();
        }
    }

    fn fail<T>(&self, side: Side, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(_)) = &r
            && self.failed.get().is_none()
        {
            self.failed.set(Some(side));
        }
        r
    }
}

pub trait Local: AsyncRead + AsyncWrite + Unpin {
    fn zero_copy(&self) -> bool {
        false
    }
    fn poll_fill(&mut self, _cx: &mut Context<'_>, _src: Pin<&mut dyn AsyncRead>) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
    fn poll_drain(&mut self, _cx: &mut Context<'_>, _dst: Pin<&mut dyn AsyncWrite>) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
}

impl Local for tokio::net::TcpStream {}
impl Local for tokio::io::DuplexStream {}

struct Remote<'a, B> {
    inner: &'a mut B,
    act: &'a Activity,
}

impl<B: AsyncRead + Unpin> AsyncRead for Remote<'_, B> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut *self.inner).poll_read(cx, buf);
        self.act.fail(Side::Remote, r)
    }
}

impl<B: AsyncWrite + Unpin> AsyncWrite for Remote<'_, B> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut *self.inner).poll_write(cx, data);
        self.act.fail(Side::Remote, r)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut *self.inner).poll_flush(cx);
        self.act.fail(Side::Remote, r)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut *self.inner).poll_shutdown(cx);
        self.act.fail(Side::Remote, r)
    }
}

struct Half {
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    full_reads: u8,
    grow_next: bool,
    last_read: Instant,
    read_done: bool,
    need_flush: bool,
    done: bool,
    amt: u64,
}

impl Half {
    fn new(_zero_copy: bool) -> Self {
        Self {
            // Lazy allocation: 0 bytes until this direction actually reads data,
            // then starts at BUF_MIN (4 KiB) and grows up to BUF_MAX (16 KiB) under sustained load.
            buf: Box::new([]),
            pos: 0,
            cap: 0,
            full_reads: 0,
            grow_next: false,
            last_read: Instant::now(),
            read_done: false,
            need_flush: false,
            done: false,
            amt: 0,
        }
    }

    fn maybe_shrink(&mut self, now: Instant) -> bool {
        if self.pos == self.cap && self.buf.len() > BUF_MIN && now.saturating_duration_since(self.last_read) >= SHRINK_IDLE {
            self.buf = vec![0u8; BUF_MIN].into_boxed_slice();
            self.full_reads = 0;
            self.grow_next = false;
            return true;
        }
        false
    }

    fn prepare_read_buf(&mut self, now: Instant) {
        if self.buf.is_empty() {
            self.buf = vec![0u8; BUF_MIN].into_boxed_slice();
            self.last_read = now;
            return;
        }
        if self.grow_next && self.buf.len() < BUF_MAX {
            let next_len = if self.buf.len() < BUF_MID { BUF_MID } else { BUF_MAX };
            self.buf = vec![0u8; next_len].into_boxed_slice();
            self.full_reads = 0;
            self.grow_next = false;
            return;
        }
        self.maybe_shrink(now);
    }

    fn note_read_size(&mut self, n: usize, now: Instant) {
        self.last_read = now;
        if n == self.buf.len() && self.buf.len() < BUF_MAX {
            self.full_reads = self.full_reads.saturating_add(1);
            if self.full_reads >= GROW_STREAK {
                self.grow_next = true;
            }
        } else if n < self.buf.len() / 2 {
            self.full_reads = 0;
        }
    }

    fn poll_copy(
        &mut self,
        cx: &mut Context<'_>,
        act: &Activity,
        (mut r, rs): (Pin<&mut dyn AsyncRead>, Side),
        (mut w, ws): (Pin<&mut dyn AsyncWrite>, Side),
    ) -> Poll<io::Result<()>> {
        loop {
            if self.done {
                return Poll::Ready(Ok(()));
            }
            if self.pos == self.cap && !self.read_done {
                let now = Instant::now();
                self.prepare_read_buf(now);
                let mut rb = ReadBuf::new(&mut self.buf);
                match act.fail(rs, r.as_mut().poll_read(cx, &mut rb)) {
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(act.fail(ws, w.as_mut().poll_flush(cx)))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        act.progress(rs, n);
                        if n == 0 {
                            self.read_done = true;
                            if self.buf.len() > BUF_MIN {
                                self.buf = Box::new([]);
                            }
                        } else {
                            self.pos = 0;
                            self.cap = n;
                            self.amt += n as u64;
                            self.note_read_size(n, Instant::now());
                        }
                    }
                }
            }
            while self.pos < self.cap {
                let n = ready!(act.fail(ws, w.as_mut().poll_write(cx, &self.buf[self.pos..self.cap])))?;
                if n == 0 {
                    act.failed.set(act.failed.get().or(Some(ws)));
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.pos += n;
                self.need_flush = true;
            }
            if self.pos == self.cap && self.read_done {
                ready!(act.fail(ws, w.as_mut().poll_flush(cx)))?;
                ready!(act.fail(ws, w.as_mut().poll_shutdown(cx)))?;
                self.done = true;
                self.buf = Box::new([]);
            }
        }
    }
}

fn poll_down_zc<A: Local, B: AsyncRead + AsyncWrite + Unpin>(
    h: &mut Half,
    cx: &mut Context<'_>,
    act: &Activity,
    local: &mut A,
    remote: &mut B,
) -> Poll<io::Result<()>> {
    loop {
        if h.done {
            return Poll::Ready(Ok(()));
        }
        if h.read_done {
            ready!(act.fail(Side::Local, Pin::new(&mut *local).poll_shutdown(cx)))?;
            h.done = true;
            continue;
        }
        let mut src = Remote { inner: &mut *remote, act };
        let n = ready!(act.fail(Side::Local, local.poll_fill(cx, Pin::<&mut Remote<'_, B>>::new(&mut src))))?;
        act.progress(Side::Remote, n);
        if n == 0 {
            h.read_done = true;
        } else {
            h.amt += n as u64;
        }
    }
}

fn poll_up_zc<A: Local, B: AsyncRead + AsyncWrite + Unpin>(
    h: &mut Half,
    cx: &mut Context<'_>,
    act: &Activity,
    local: &mut A,
    remote: &mut B,
) -> Poll<io::Result<()>> {
    loop {
        if h.done {
            return Poll::Ready(Ok(()));
        }
        let mut dst = Remote { inner: &mut *remote, act };
        if h.read_done {
            ready!(Pin::new(&mut dst).poll_flush(cx))?;
            ready!(Pin::new(&mut dst).poll_shutdown(cx))?;
            h.done = true;
            continue;
        }
        match act.fail(Side::Local, local.poll_drain(cx, Pin::<&mut Remote<'_, B>>::new(&mut dst))) {
            Poll::Pending => {
                if h.need_flush {
                    ready!(Pin::new(&mut dst).poll_flush(cx))?;
                    h.need_flush = false;
                }
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(n)) => {
                act.progress(Side::Local, n);
                if n == 0 {
                    h.read_done = true;
                } else {
                    h.amt += n as u64;
                    h.need_flush = true;
                }
            }
        }
    }
}

async fn watchdog(act: &Activity, idle: Duration) {
    loop {
        let limit = if act.eof.get() { HALF_IDLE } else { idle };
        let deadline = act.last.get() + limit;
        if Instant::now() >= deadline {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {}
            _ = act.wake.notified() => {}
        }
    }
}

pub async fn copy<A, B>(local: &mut A, remote: &mut B, idle: Duration) -> Relayed
where
    A: Local,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_until(local, remote, idle, NETWORK.subscribe()).await
}

async fn copy_until<A, B>(local: &mut A, remote: &mut B, idle: Duration, mut network: tokio::sync::watch::Receiver<u64>) -> Relayed
where
    A: Local,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let idle = idle.min(IDLE_MAX);
    let act = Activity {
        last: Cell::new(Instant::now()),
        eof: Cell::new(false),
        eof_side: Cell::new(None),
        gap: Cell::new(Duration::ZERO),
        waited: Cell::new(Duration::ZERO),
        wake: Notify::new(),
        failed: Cell::new(None),
    };
    let zc = local.zero_copy();
    let (mut up, mut down) = (Half::new(zc), Half::new(zc));
    let mut shrink_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let relay = std::future::poll_fn(|cx| {
        let u = if zc {
            poll_up_zc(&mut up, cx, &act, local, remote)
        } else {
            up.poll_copy(cx, &act, (Pin::<&mut A>::new(&mut *local), Side::Local), (Pin::<&mut B>::new(&mut *remote), Side::Remote))
        };
        if let Poll::Ready(Err(e)) = u {
            return Poll::Ready(Err(e));
        }
        let d = if zc {
            poll_down_zc(&mut down, cx, &act, local, remote)
        } else {
            down.poll_copy(cx, &act, (Pin::<&mut B>::new(&mut *remote), Side::Remote), (Pin::<&mut A>::new(&mut *local), Side::Local))
        };
        match (u, d) {
            (_, Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
            (Poll::Ready(Ok(())), Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            _ => {
                if !zc {
                    let now = Instant::now();
                    up.maybe_shrink(now);
                    down.maybe_shrink(now);
                    // Arm a single idle-shrink timer only when at least one buffer is > BUF_MIN
                    let next_deadline = [(&up), (&down)]
                        .into_iter()
                        .filter(|h| h.pos == h.cap && h.buf.len() > BUF_MIN)
                        .map(|h| h.last_read + SHRINK_IDLE)
                        .min();
                    if let Some(dl) = next_deadline {
                        let s = shrink_sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(dl)));
                        if s.deadline() != dl {
                            s.as_mut().reset(dl);
                        }
                        if s.as_mut().poll(cx).is_ready() {
                            let now2 = Instant::now();
                            up.maybe_shrink(now2);
                            down.maybe_shrink(now2);
                            shrink_sleep = None;
                        }
                    } else {
                        shrink_sleep = None;
                    }
                }
                Poll::Pending
            }
        }
    });
    network.borrow_and_update();
    let mut cut = false;
    let (idle, error) = tokio::select! {
        r = relay => (false, r.err()),
        _ = watchdog(&act, idle) => (true, None),
        _ = network.changed() => {
            cut = true;
            (false, Some(io::Error::new(io::ErrorKind::ConnectionAborted, NETWORK_CHANGED)))
        }
    };
    let error_side = error.as_ref().and(act.failed.get());
    let quiet = (Instant::now() - act.last.get()).max(act.waited.get());
    for _ in 0..if cut { 0 } else { 2 } {
        if !matches!(tokio::time::timeout(CLOSE_TIMEOUT, tokio::io::AsyncWriteExt::shutdown(&mut *remote)).await, Ok(Ok(()))) {
            break;
        }
    }
    Relayed { up: up.amt, down: down.amt, idle, error, error_side, eof: act.eof_side.get(), quiet, gap: act.gap.get(), cut }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn busy_connection_is_cut_when_network_changes() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(1024);
                let (mut remote, mut server) = tokio::io::duplex(1024);
                let net = tokio::sync::watch::Sender::new(0u64);
                let rx = net.subscribe();
                let t = tokio::task::spawn_local(async move { copy_until(&mut local, &mut remote, CONN_IDLE, rx).await });
                let mut buf = [0u8; 4];
                app.write_all(b"ping").await.unwrap();
                server.read_exact(&mut buf).await.unwrap();
                net.send_modify(|n| *n += 1);
                let r = t.await.unwrap();
                assert!(r.cut && !r.idle && r.up == 4);
                assert_eq!(r.error.map(|e| e.to_string()).as_deref(), Some(NETWORK_CHANGED));
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_connection_is_closed() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(1024);
                let (mut remote, mut server) = tokio::io::duplex(1024);
                let t = tokio::task::spawn_local(async move { copy(&mut local, &mut remote, CONN_IDLE).await });
                app.write_all(b"hi").await.unwrap();
                let mut b = [0u8; 2];
                server.read_exact(&mut b).await.unwrap();
                tokio::time::sleep(CONN_IDLE + Duration::from_secs(1)).await;
                let r = t.await.unwrap();
                assert!(r.idle);
                assert_eq!((r.up, r.down), (2, 0));
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn close_side_and_pauses_reported() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(1024);
                let (mut remote, mut server) = tokio::io::duplex(1024);
                let t = tokio::task::spawn_local(async move { copy(&mut local, &mut remote, CONN_IDLE).await });
                let mut b = [0u8; 1];
                tokio::time::sleep(Duration::from_secs(40)).await;
                server.write_all(b"x").await.unwrap();
                app.read_exact(&mut b).await.unwrap();
                tokio::time::sleep(Duration::from_secs(10)).await;
                server.shutdown().await.unwrap();
                let r = t.await.unwrap();
                assert_eq!(r.eof, Some(Side::Remote));
                assert!(r.idle, "after the server's EOF the app stays silent: half-idle close");
                assert_eq!(r.gap.as_secs(), 40);
                assert_eq!(r.quiet.as_secs(), HALF_IDLE.as_secs());
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn active_connection_survives() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(1024);
                let (mut remote, mut server) = tokio::io::duplex(1024);
                let t = tokio::task::spawn_local(async move { copy(&mut local, &mut remote, CONN_IDLE).await });
                let mut b = [0u8; 1];
                for _ in 0..10 {
                    tokio::time::sleep(CONN_IDLE / 2).await;
                    server.write_all(b"x").await.unwrap();
                    app.read_exact(&mut b).await.unwrap();
                }
                assert!(!t.is_finished());
                drop(app);
                drop(server);
                let r = t.await.unwrap();
                assert!(!r.idle);
                assert_eq!(r.down, 10);
            })
            .await;
    }

    #[tokio::test]
    async fn remote_failure_side() {
        struct Broken;
        impl AsyncRead for Broken {
            fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        impl AsyncWrite for Broken {
            fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, d: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(d.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let (_app, mut local) = tokio::io::duplex(1024);
        let r = copy(&mut local, &mut Broken, CONN_IDLE).await;
        assert_eq!(r.error.map(|e| e.kind()), Some(io::ErrorKind::ConnectionReset));
        assert_eq!(r.error_side, Some(Side::Remote));
    }

    #[tokio::test]
    async fn huge_idle_from_config_does_not_overflow() {
        let (mut app, mut local) = tokio::io::duplex(1024);
        let (mut remote, mut server) = tokio::io::duplex(1024);
        let close = async {
            tokio::task::yield_now().await;
            app.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
        };
        let (r, ()) = tokio::join!(copy(&mut local, &mut remote, Duration::from_secs(u64::MAX)), close);
        assert!(!r.idle && r.error.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_is_closed_soon() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(1024);
                let (mut remote, _server) = tokio::io::duplex(1024);
                let t = tokio::task::spawn_local(async move { copy(&mut local, &mut remote, CONN_IDLE).await });
                app.shutdown().await.unwrap();
                tokio::time::sleep(HALF_IDLE + Duration::from_secs(1)).await;
                assert!(t.await.unwrap().idle);
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn adaptive_buffer_grows_to_16k_and_shrinks_on_idle() {
        let now = Instant::now();
        let mut h = Half::new(false);
        assert_eq!(h.buf.len(), 0, "lazy start allocates 0 bytes");

        h.prepare_read_buf(now);
        assert_eq!(h.buf.len(), BUF_MIN);

        // Two consecutive full 4 KiB reads trigger growth to 8 KiB on next read
        h.note_read_size(BUF_MIN, now);
        h.prepare_read_buf(now);
        assert_eq!(h.buf.len(), BUF_MIN);
        h.note_read_size(BUF_MIN, now);
        h.prepare_read_buf(now);
        assert_eq!(h.buf.len(), BUF_MID);

        // Two consecutive full 8 KiB reads trigger growth to 16 KiB max
        h.note_read_size(BUF_MID, now);
        h.note_read_size(BUF_MID, now);
        h.prepare_read_buf(now);
        assert_eq!(h.buf.len(), BUF_MAX);

        // Caps at BUF_MAX (16 KiB)
        h.note_read_size(BUF_MAX, now);
        h.note_read_size(BUF_MAX, now);
        h.prepare_read_buf(now);
        assert_eq!(h.buf.len(), BUF_MAX);

        // Shrinks back to 4 KiB after SHRINK_IDLE silence
        tokio::time::sleep(SHRINK_IDLE + Duration::from_secs(1)).await;
        assert!(h.maybe_shrink(Instant::now()));
        assert_eq!(h.buf.len(), BUF_MIN);
    }

    #[tokio::test]
    async fn adaptive_copy_preserves_bulk_stream_integrity() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut app, mut local) = tokio::io::duplex(32 * 1024);
                let (mut remote, mut server) = tokio::io::duplex(32 * 1024);
                let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
                let expected = payload.clone();
                let relay = tokio::task::spawn_local(async move { copy(&mut local, &mut remote, CONN_IDLE).await });
                let writer = tokio::task::spawn_local(async move {
                    app.write_all(&payload).await.unwrap();
                    app.shutdown().await.unwrap();
                });
                let mut got = Vec::new();
                server.read_to_end(&mut got).await.unwrap();
                server.shutdown().await.unwrap();
                writer.await.unwrap();
                let r = relay.await.unwrap();
                assert!(r.error.is_none());
                assert_eq!(r.up, expected.len() as u64);
                assert_eq!(got, expected);
            })
            .await;
    }
}
