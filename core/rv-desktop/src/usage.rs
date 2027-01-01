use rv_stats::{Slot, get};
use serde_json::{Value, json};

#[derive(Default)]
struct Usage {
    rss: Option<u64>,
    own: Option<u64>,
    cpu_ms: u64,
    wakeups: Option<u64>,
    age_s: u64,
}

#[cfg(target_os = "linux")]
fn usage() -> Usage {
    let read = |name: &str| std::fs::read_to_string(format!("/proc/self/{name}")).unwrap_or_default();
    let number = |text: &str, key: &str| -> Option<u64> {
        text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':')?.split_whitespace().next()?.parse().ok())
    };
    let status = read("status");
    let stat = read("stat");
    let f: Vec<u64> = stat.rsplit(')').next().unwrap_or_default().split_whitespace().skip(1).map(|x| x.parse().unwrap_or(0)).collect();
    let field = |i: usize| f.get(i).copied().unwrap_or(0);
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let up: f64 = std::fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split_whitespace().next()?.parse().ok()).unwrap_or(0.0);
    let tasks = std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten();
    let woken = tasks.filter_map(|t| number(&std::fs::read_to_string(t.path().join("status")).ok()?, "voluntary_ctxt_switches"));
    Usage {
        rss: number(&status, "VmRSS").map(|kb| kb << 10),
        own: number(&status, "RssAnon").map(|kb| kb << 10),
        cpu_ms: (field(10) + field(11)) * 1000 / hz,
        wakeups: Some(woken.sum()),
        age_s: (up as u64).saturating_sub(field(18) / hz),
    }
}

#[cfg(windows)]
fn usage() -> Usage {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX};
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let ms = |t: FILETIME| ((t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64) / 10_000;
    unsafe {
        let me = GetCurrentProcess();
        let mut m: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        let size = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let known = GetProcessMemoryInfo(me, (&raw mut m).cast::<PROCESS_MEMORY_COUNTERS>(), size) != 0;
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut born, mut gone, mut kernel, mut user, mut now) = (zero, zero, zero, zero, zero);
        GetProcessTimes(me, &mut born, &mut gone, &mut kernel, &mut user);
        GetSystemTimeAsFileTime(&mut now);
        Usage {
            rss: known.then_some(m.WorkingSetSize as u64),
            own: known.then_some(m.PrivateUsage as u64),
            cpu_ms: ms(kernel) + ms(user),
            wakeups: None,
            age_s: ms(now).saturating_sub(ms(born)) / 1000,
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn usage() -> Usage {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
    Usage { cpu_ms: ms(r.ru_utime) + ms(r.ru_stime), ..Default::default() }
}

pub fn report() -> Value {
    let u = usage();
    let errors = [Slot::ErrTimeout, Slot::ErrTls, Slot::ErrReset, Slot::ErrRefused, Slot::ErrOther].map(get);
    json!({
        "rss": u.rss, "own": u.own, "cpuMs": u.cpu_ms, "wakeups": u.wakeups, "ageS": u.age_s,
        "tcp": get(Slot::TcpActive), "udp": get(Slot::UdpActive), "tcpTotal": get(Slot::TcpTotal), "dns": get(Slot::DnsQueries),
        "errors": errors, "up": get(Slot::Up), "down": get(Slot::Down),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn knows_its_own_process() {
        let end = std::time::Instant::now() + std::time::Duration::from_millis(60);
        while std::time::Instant::now() < end {
            std::hint::black_box(end);
        }
        let u = super::usage();
        assert!(u.rss.unwrap() > u.own.unwrap() && u.own.unwrap() > 0);
        assert!((40..60_000).contains(&u.cpu_ms));
        assert!(u.wakeups.is_some() && u.age_s < 600);
    }
}
