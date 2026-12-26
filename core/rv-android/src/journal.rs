use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use log::{LevelFilter, Log, Record};
use rv_host::journal::{Hooks, flush, verbose};

const FLUSH_AFTER: Duration = Duration::from_secs(3);
static DIRTY: AtomicBool = AtomicBool::new(false);
static FLUSHER: OnceLock<std::sync::mpsc::SyncSender<()>> = OnceLock::new();

fn flush_later() {
    if DIRTY.swap(true, Relaxed) {
        return;
    }
    let tx = FLUSHER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let _ = std::thread::Builder::new().name("rv-log-flush".into()).spawn(move || {
            while rx.recv().is_ok() {
                std::thread::sleep(FLUSH_AFTER);
                DIRTY.store(false, Relaxed);
                flush();
            }
        });
        tx
    });
    let _ = tx.try_send(());
}

fn logcat(r: &Record) {
    static LOGCAT: OnceLock<android_logger::AndroidLogger> = OnceLock::new();
    LOGCAT
        .get_or_init(|| {
            android_logger::AndroidLogger::new(android_logger::Config::default().with_tag("rynet").with_max_level(LevelFilter::Warn))
        })
        .log(r);
}

pub fn init() {
    rv_host::journal::init(Hooks { warn: logcat, buffered: flush_later, opened: wake_sampler });
}

static SAMPLER: tokio::sync::Notify = tokio::sync::Notify::const_new();
const MEM_EVERY: Duration = Duration::from_secs(15 * 60);
const SAMPLE_EVERY: Duration = Duration::from_secs(60);
const SAMPLE_EVERY_QUIET: Duration = Duration::from_secs(5 * 60);

fn sample_every() -> Duration {
    if rv_core::engine::quiet() { SAMPLE_EVERY_QUIET } else { SAMPLE_EVERY }
}

pub fn wake_sampler() {
    SAMPLER.notify_one();
}

pub async fn sampler() {
    let tid = unsafe { libc::gettid() };
    let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let mut last = tokio::time::Instant::now();
    let mut mem_at: Option<tokio::time::Instant> = None;
    loop {
        if !verbose() {
            SAMPLER.notified().await;
            last = tokio::time::Instant::now();
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(last + sample_every()) => {}
            _ = SAMPLER.notified() => continue,
        }
        if !verbose() {
            continue;
        }
        let now = tokio::time::Instant::now();
        last = now;
        let mem = mem_at.is_none_or(|t| now - t >= MEM_EVERY);
        if mem {
            mem_at = Some(now);
        }
        sample(tid, tick, mem);
        flush();
    }
}

pub fn sample(tid: i32, tick: u64, mem: bool) {
    use rv_stats::{Slot, get};
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat.rsplit_once(')').map(|(_, r)| r.split_whitespace().collect()).unwrap_or_default();
    let ticks = |i: usize| fields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1000 / tick;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |text: &str, key: &str| {
        text.lines().find_map(|l| l.strip_prefix(key)).map(|v| v.trim().trim_end_matches(" kB").to_string()).unwrap_or_default()
    };
    let thread = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap_or_default();
    let tstat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).unwrap_or_default();
    let tfields: Vec<&str> = tstat.rsplit_once(')').map(|(_, r)| r.split_whitespace().collect()).unwrap_or_default();
    let tticks = |i: usize| tfields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1000 / tick;
    let fds = std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0);
    if mem {
        let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
        let native_kb = unsafe { libc::mallinfo() }.uordblks as u64 / 1024;
        log::debug!(
            target: "rv::sample",
            "mem pss_kb={} private_dirty_kb={} private_clean_kb={} anon_kb={} native_kb={native_kb} err_timeout={} err_tls={} err_reset={} err_refused={} err_other={}",
            field(&rollup, "Pss:"),
            field(&rollup, "Private_Dirty:"),
            field(&rollup, "Private_Clean:"),
            field(&rollup, "Anonymous:"),
            get(Slot::ErrTimeout),
            get(Slot::ErrTls),
            get(Slot::ErrReset),
            get(Slot::ErrRefused),
            get(Slot::ErrOther),
        );
    }
    log::debug!(
        target: "rv::sample",
        "cpu_user_ms={} cpu_sys_ms={} rss_kb={} threads={} fds={} core_wakeups={} core_preempt={} tcp={} udp={} tcp_total={} dns={} up={} down={} core_user_ms={} core_sys_ms={} handshakes={} pings={} proxy_conns={} proxy_ok={} proxy_fail={} keepalive={} quiet={}",
        ticks(11),
        ticks(12),
        field(&status, "VmRSS:"),
        field(&status, "Threads:"),
        fds,
        field(&thread, "voluntary_ctxt_switches:"),
        field(&thread, "nonvoluntary_ctxt_switches:"),
        get(Slot::TcpActive),
        get(Slot::UdpActive),
        get(Slot::TcpTotal),
        get(Slot::DnsQueries),
        get(Slot::Up),
        get(Slot::Down),
        tticks(11),
        tticks(12),
        get(Slot::Handshakes),
        get(Slot::Pings),
        get(Slot::ProxyConns),
        get(Slot::ProxyOk),
        get(Slot::ProxyFail),
        get(Slot::KeepAlive),
        u8::from(rv_core::engine::quiet()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv_host::journal::set_file;

    #[test]
    fn quiet_tail_is_flushed_without_explicit_flush() {
        let dir = std::env::temp_dir().join(format!("rv-journal-tail-{}", std::process::id()));
        init();
        set_file(Some(&dir));
        log::debug!(target: "rv::conn", "last line before a kill");
        let text = || std::fs::read_to_string(dir.join("core.log")).unwrap_or_default();
        assert!(!text().contains("last line before a kill"), "buffered, not written per line");
        std::thread::sleep(FLUSH_AFTER + Duration::from_millis(700));
        assert!(text().contains("last line before a kill"), "{}", text());
        set_file(None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
