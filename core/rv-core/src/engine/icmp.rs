use super::*;
use crate::ping::ProbeUrl;
use tokio::io::{ReadHalf, WriteHalf};

const WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo {
    Reply,
    Unreachable,
    Silent,
}

pub(super) struct Line {
    out: Rc<Proxy>,
    epoch: u64,
    url: ProbeUrl,
    asks: tokio::sync::Mutex<WriteHalf<crate::BoxStream>>,
    answers: tokio::sync::Mutex<(ReadHalf<crate::BoxStream>, Vec<u8>)>,
    broken: Cell<bool>,
    at: Cell<Instant>,
}

struct Unfinished<'a>(Option<&'a Line>);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if let Some(line) = self.0 {
            line.broken.set(true);
        }
    }
}

impl Line {
    async fn open(out: &Rc<Proxy>, epoch: u64, url: ProbeUrl) -> Result<Rc<Line>, Error> {
        let (answers, asks) = tokio::io::split(crate::ping::held(out, &url).await?);
        let line = Line {
            out: out.clone(),
            epoch,
            url,
            asks: asks.into(),
            answers: (answers, Vec::new()).into(),
            broken: Cell::new(false),
            at: Cell::new(Instant::now()),
        };
        line.beat().await?;
        Ok(Rc::new(line))
    }

    async fn beat(&self) -> Result<(), Error> {
        let mut turn = Unfinished(Some(self));
        let mut asks = self.asks.lock().await;
        self.alive()?;
        asks.write_all(crate::ping::question(&self.url).as_bytes()).await?;
        asks.flush().await?;
        drop(asks);
        let mut answers = self.answers.lock().await;
        self.alive()?;
        let (stream, buf) = &mut *answers;
        crate::ping::next_head(stream, buf, self.url.strict).await?;
        self.at.set(Instant::now());
        turn.0 = None;
        Ok(())
    }

    fn alive(&self) -> io::Result<()> {
        if self.broken.get() { Err(io::ErrorKind::BrokenPipe.into()) } else { Ok(()) }
    }
}

impl Engine {
    pub async fn echo(&self, dst: IpAddr, name: Option<String>) -> Echo {
        let start = Instant::now();
        let fake = self.is_fake(dst);
        let name = if fake { crate::dns::fake::name_for(dst) } else { name };
        if fake && name.is_none() {
            return Echo::Unreachable;
        }
        let out = self.route(&RouteCtx::new(name.as_deref(), (!fake).then_some(dst), 443, Network::Tcp));
        let (via, r) = match &out {
            Out::Block => ("block", Err(io::ErrorKind::ConnectionRefused.into())),
            Out::Direct => ("direct", self.echo_direct(dst, name.as_deref().filter(|_| fake)).await),
            Out::Proxy(p) => ("proxy", self.echo_through(p).await),
        };
        let err = r.as_ref().err().map(ToString::to_string).unwrap_or_default();
        tracing::debug!(target: "rv::conn", "icmp {dst} via={via} ms={} err={err}", start.elapsed().as_millis());
        match r {
            Ok(()) => Echo::Reply,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported) => {
                Echo::Silent
            }
            Err(_) => Echo::Unreachable,
        }
    }

    pub(super) fn echo_reset(&self) {
        if let Ok(mut slot) = self.echo_line.try_lock()
            && let Some(line) = slot.take()
        {
            line.broken.set(true);
        }
    }

    pub fn echo_watch(&self) -> bool {
        self.echo_line.try_lock().map_or(true, |l| l.is_some()) && !self.echo_watched.replace(true)
    }

    pub fn echo_idle(&self, idle: Duration) -> Option<Duration> {
        let Ok(mut line) = self.echo_line.try_lock() else { return Some(idle) };
        let left = line.as_ref().and_then(|l| idle.checked_sub(l.at.get().elapsed())).filter(|d| !d.is_zero());
        if left.is_none() {
            *line = None;
            self.echo_watched.set(false);
        }
        left
    }

    async fn echo_direct(&self, dst: IpAddr, name: Option<&str>) -> io::Result<()> {
        let ip = match name {
            Some(name) => {
                let ips = self.resolve_addresses(name).await.map_err(|e| io::Error::other(e.to_string()))?;
                ips.into_iter().find(|ip| ip.is_ipv4() == dst.is_ipv4()).ok_or(io::ErrorKind::AddrNotAvailable)?
            }
            None => dst,
        };
        rv_net::icmp_ping(ip, self.protect.as_ref(), WAIT).await.map(|_| ())
    }

    async fn echo_through(&self, out: &Rc<Proxy>) -> io::Result<()> {
        let work = async {
            loop {
                let mut slot = self.echo_line.lock().await;
                let Some(line) = slot.clone().filter(|l| !l.broken.get() && l.epoch == self.network_epoch.get() && Rc::ptr_eq(&l.out, out))
                else {
                    *slot = None;
                    *slot = Some(self.echo_open(out).await?);
                    return Ok(());
                };
                drop(slot);
                if line.beat().await.is_ok() {
                    return Ok(());
                }
            }
        };
        match tokio::time::timeout(WAIT, work).await {
            Ok(r) => r.map_err(|e: Error| io::Error::other(e.to_string())),
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    async fn echo_open(&self, out: &Rc<Proxy>) -> Result<Rc<Line>, Error> {
        let plain = ProbeUrl::default();
        let secure = plain.https_fallback().unwrap_or_else(|| self.probe_url.clone());
        let epoch = self.network_epoch.get();
        match Line::open(out, epoch, plain).await {
            Ok(line) => Ok(line),
            Err(_) => Line::open(out, epoch, secure).await,
        }
    }
}
