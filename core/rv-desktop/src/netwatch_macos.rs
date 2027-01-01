use std::io;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use crate::netpath::{Event, Watch};
use crate::tun;

const QUIET: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(5);
const SLEPT: Duration = Duration::from_secs(10);

fn asleep() -> Duration {
    let read = |id| {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { libc::clock_gettime(id, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    read(libc::CLOCK_MONOTONIC_RAW).saturating_sub(read(libc::CLOCK_UPTIME_RAW))
}

fn listen(to: Sender<Event>) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut slept = asleep();
    let mut buf = [0u8; 2048];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 && !matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EINTR | libc::ENOBUFS)) {
            return Err(io::Error::last_os_error());
        }
        if n > 3 && matches!(libc::c_int::from(buf[3]), libc::RTM_GET | libc::RTM_MISS) {
            continue;
        }
        let now = asleep();
        let woke = now > slept + SLEPT;
        slept = now;
        if to.send(if woke { Event::Woke } else { Event::Changed }).is_err() {
            return Ok(());
        }
    }
}

pub fn start(on_change: Box<dyn Fn(bool) + Send>) {
    let (tx, rx) = channel();
    let _ = std::thread::Builder::new().name("netevents".into()).stack_size(64 << 10).spawn(move || {
        if let Err(e) = listen(tx) {
            tracing::warn!("network watch: {e}");
        }
    });
    let watch = move || {
        let now = tun::path();
        let mut online = !now.empty();
        if !online {
            on_change(false);
        }
        let mut watch = Watch::new(now);
        while let Ok(first) = rx.recv() {
            watch.note(first);
            let until = Instant::now() + LONGEST;
            while let Ok(e) = rx.recv_timeout(QUIET.min(until.saturating_duration_since(Instant::now()))) {
                watch.note(e);
            }
            let now = tun::path();
            tun::network_changed();
            let up = !now.empty();
            if watch.settle(now) || tun::lost() {
                on_change(true);
            } else if online && !up {
                on_change(false);
            }
            online = up;
        }
    };
    if let Err(e) = std::thread::Builder::new().name("netwatch".into()).spawn(watch) {
        tracing::warn!("network watch: {e}");
    }
}
