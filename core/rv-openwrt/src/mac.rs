use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rv_core::engine::Owner;

const RETRY_WORKER: Duration = Duration::from_secs(3);
const REFRESH_MAX_AGE: Duration = Duration::from_secs(12);
const FAST_MISS_MIN: Duration = Duration::from_millis(250);

type Neighbors = HashMap<IpAddr, String>;
type Collector = Arc<dyn Fn() -> Neighbors + Send + Sync>;

#[derive(Default)]
struct MacTableState {
    snapshot: Neighbors,
    refreshed: Option<Instant>,
    last_start: Option<Instant>,
    wake_requested: bool,
    bg_running: bool,
    shutdown: bool,
}

type Shared = Arc<(Mutex<MacTableState>, Condvar)>;

struct AsyncMacCache {
    shared: Shared,
    full: Collector,
    fast: Collector,
}

struct Running(Shared);

impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.0.lock() {
            st.bg_running = false;
        }
    }
}

impl AsyncMacCache {
    fn spawn(full: impl Fn() -> Neighbors + Send + Sync + 'static, fast: impl Fn() -> Neighbors + Send + Sync + 'static) -> Self {
        let cache = Self { shared: Shared::default(), full: Arc::new(full), fast: Arc::new(fast) };
        cache.start_worker();
        cache
    }

    fn start_worker(&self) {
        {
            let Ok(mut st) = self.shared.0.lock() else { return };
            if st.bg_running || st.shutdown || st.last_start.is_some_and(|t| t.elapsed() < RETRY_WORKER) {
                return;
            }
            st.last_start = Some(Instant::now());
            st.bg_running = true;
        }
        // The guard is dropped even if spawn fails. A later lookup can retry
        // without ever calling a collector on the single-threaded executor.
        let running = Running(self.shared.clone());
        let (fast, full) = (self.fast.clone(), self.full.clone());
        let worker = std::thread::Builder::new().name("rynet-mac".into()).spawn(move || {
            let (lock, wake) = &*running.0;
            let mut last_full = Instant::now();
            let mut last_fast = None::<Instant>;
            loop {
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                let do_full = loop {
                    if st.shutdown {
                        return;
                    }
                    let full_wait = REFRESH_MAX_AGE.saturating_sub(last_full.elapsed());
                    let fast_wait = if st.wake_requested || st.refreshed.is_none() {
                        last_fast.map_or(Duration::ZERO, |t| FAST_MISS_MIN.saturating_sub(t.elapsed()))
                    } else {
                        full_wait
                    };
                    let wait = full_wait.min(fast_wait);
                    if wait.is_zero() {
                        break full_wait.is_zero();
                    }
                    st = wake.wait_timeout(st, wait).unwrap_or_else(|e| e.into_inner()).0;
                };
                let initial = st.refreshed.is_none();
                st.wake_requested = false;
                drop(st);

                // Do all I/O outside the mutex. Publish the fast snapshot first
                // so a slow ip(8) subprocess never holds up a new client.
                let map = if do_full { full() } else { fast() };
                let now = Instant::now();
                if do_full {
                    last_full = now;
                } else if !initial {
                    last_fast = Some(now);
                }
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if do_full || st.refreshed.is_none() {
                    st.snapshot = map;
                } else {
                    st.snapshot.extend(map);
                }
                st.refreshed = Some(now);
                wake.notify_all();
            }
        });
        if let Err(e) = worker {
            tracing::warn!("mac refresher thread failed to start ({e}), will retry on lookup");
        }
    }

    fn lookup(&self, ip: IpAddr) -> Option<String> {
        let (lock, wake) = &*self.shared;
        let mut st = lock.lock().ok()?;
        let mac = st.snapshot.get(&ip).cloned();
        if !st.bg_running {
            drop(st);
            self.start_worker();
        } else if mac.is_none() && !st.wake_requested {
            st.wake_requested = true;
            wake.notify_one();
        }
        mac
    }
}

impl Drop for AsyncMacCache {
    fn drop(&mut self) {
        let (lock, wake) = &*self.shared;
        if let Ok(mut st) = lock.lock() {
            st.shutdown = true;
        }
        wake.notify_all();
    }
}

/// Non-forking neighbor collector: reads `/tmp/dhcp.leases`, `/proc/net/arp`, and (on Linux)
/// queries the kernel neighbor table directly via `NETLINK_ROUTE` `RTM_GETNEIGH` (~0.1ms, zero subprocess).
pub fn collect_fast_lan_neighbors() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    if let Ok(leases) = std::fs::read_to_string("/tmp/dhcp.leases") {
        parse_dhcp_leases(&leases, &mut map);
    }
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        parse_proc_arp(&arp, &mut map);
    }
    #[cfg(target_os = "linux")]
    collect_netlink_neighbors(&mut map);
    map
}

pub fn collect_lan_neighbors() -> HashMap<IpAddr, String> {
    let mut map = collect_fast_lan_neighbors();
    // Subprocess fallback (runs only in background thread or if netlink returned nothing for IPv6)
    if let Ok(out) = std::process::Command::new("ip").args(["-6", "neigh", "show"]).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        parse_ip_neigh(&text, &mut map);
    }
    if let Ok(out) = std::process::Command::new("ip").args(["-4", "neigh", "show"]).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        parse_ip_neigh(&text, &mut map);
    }
    map
}

/// Direct kernel `NETLINK_ROUTE` `RTM_GETNEIGH` dump for both IPv4 ARP and IPv6 NDP (zero `fork`/`exec`).
#[cfg(target_os = "linux")]
fn collect_netlink_neighbors(out: &mut HashMap<IpAddr, String>) {
    use std::net::{Ipv4Addr, Ipv6Addr};

    const RTM_NEWNEIGH: u16 = 28;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ROOT: u16 = 0x100;
    const NLM_F_MATCH: u16 = 0x200;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const NUD_INCOMPLETE: u16 = 0x01;
    const NUD_FAILED: u16 = 0x20;
    const NUD_NOARP: u16 = 0x40;

    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
        if fd < 0 {
            return;
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        if libc::bind(fd, (&sa as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) < 0 {
            libc::close(fd);
            return;
        }

        // nlmsghdr (16B) + ndmsg (12B) = 28B
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&(28u32).to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ROOT | NLM_F_MATCH).to_ne_bytes());
        req[8..12].copy_from_slice(&(1u32).to_ne_bytes());
        req[16] = libc::AF_UNSPEC as u8; // ndm_family = AF_UNSPEC (both v4 and v6)

        if libc::send(fd, req.as_ptr().cast(), req.len(), 0) < 0 {
            libc::close(fd);
            return;
        }

        let mut buf = [0u8; 16384];
        for _ in 0..32 {
            let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            let total = n as usize;
            let mut off = 0usize;
            let mut done = false;
            while off + 16 <= total {
                let nl_len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
                let nl_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if nl_len < 16 || off + nl_len > total {
                    done = true;
                    break;
                }
                if nl_type == NLMSG_DONE || nl_type == NLMSG_ERROR {
                    done = true;
                    break;
                }
                if nl_type == RTM_NEWNEIGH && nl_len >= 28 {
                    let family = buf[off + 16];
                    let state = u16::from_ne_bytes([buf[off + 24], buf[off + 25]]);
                    if state != 0 && (state & (NUD_INCOMPLETE | NUD_FAILED | NUD_NOARP)) == 0 {
                        let mut dst_ip: Option<IpAddr> = None;
                        let mut mac: Option<String> = None;
                        let mut aoff = off + 28;
                        let msg_end = off + nl_len;
                        while aoff + 4 <= msg_end {
                            let rta_len = u16::from_ne_bytes([buf[aoff], buf[aoff + 1]]) as usize;
                            let rta_type = u16::from_ne_bytes([buf[aoff + 2], buf[aoff + 3]]);
                            if rta_len < 4 || aoff + rta_len > msg_end {
                                break;
                            }
                            let val = &buf[aoff + 4..aoff + rta_len];
                            if rta_type == NDA_DST {
                                if i32::from(family) == libc::AF_INET && val.len() == 4 {
                                    dst_ip = Some(IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])));
                                } else if i32::from(family) == libc::AF_INET6 && val.len() == 16 {
                                    let arr: [u8; 16] = val.try_into().unwrap();
                                    dst_ip = Some(IpAddr::V6(Ipv6Addr::from(arr)));
                                }
                            } else if rta_type == NDA_LLADDR && val.len() == 6 {
                                if val.iter().any(|&b| b != 0) {
                                    mac = Some(format!(
                                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                        val[0], val[1], val[2], val[3], val[4], val[5]
                                    ));
                                }
                            }
                            let aligned = (rta_len + 3) & !3;
                            if aligned == 0 {
                                break;
                            }
                            aoff += aligned;
                        }
                        if let (Some(ip), Some(m)) = (dst_ip, mac) {
                            out.insert(ip, m);
                        }
                    }
                }
                let aligned = (nl_len + 3) & !3;
                if aligned == 0 {
                    break;
                }
                off += aligned;
            }
            if done {
                break;
            }
        }
        libc::close(fd);
    }
}

fn normalize_mac(s: &str) -> Option<String> {
    let m = crate::nft::valid_mac(s)?;
    if m == "00:00:00:00:00:00" {
        return None;
    }
    Some(m)
}

pub fn parse_proc_arp(text: &str, out: &mut HashMap<IpAddr, String>) {
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(ip_s) = cols.next() else { continue };
        let _hw_type = cols.next();
        let Some(flags) = cols.next() else { continue };
        let Some(mac_s) = cols.next() else { continue };
        if flags == "0x0" {
            continue;
        }
        if let (Ok(ip), Some(mac)) = (ip_s.parse::<IpAddr>(), normalize_mac(mac_s)) {
            out.insert(ip, mac);
        }
    }
}

pub fn parse_dhcp_leases(text: &str, out: &mut HashMap<IpAddr, String>) {
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let _exp = cols.next();
        let Some(mac_s) = cols.next() else { continue };
        let Some(ip_s) = cols.next() else { continue };
        if let (Ok(ip), Some(mac)) = (ip_s.parse::<IpAddr>(), normalize_mac(mac_s)) {
            out.insert(ip, mac);
        }
    }
}

/// Parse `ip neigh show` / `ip -6 neigh show` output (`<ip> [dev <if>] lladdr <mac> [router] <STATE>`).
pub fn parse_ip_neigh(text: &str, out: &mut HashMap<IpAddr, String>) {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 {
            continue;
        }
        let Ok(ip) = toks[0].parse::<IpAddr>() else { continue };
        if let Some(last) = toks.last()
            && matches!(*last, "FAILED" | "INCOMPLETE" | "NONE")
        {
            continue;
        }
        if let Some(pos) = toks.iter().position(|&t| t == "lladdr")
            && let Some(mac_s) = toks.get(pos + 1)
            && let Some(mac) = normalize_mac(mac_s)
        {
            out.insert(ip, mac);
        }
    }
}

/// Only the worker reads leases, ARP, and Netlink. Lookups signal a miss and
/// return immediately, leaving the executor free while the snapshot refreshes.
pub fn lan_mac_owner() -> Owner {
    let cache = Arc::new(AsyncMacCache::spawn(collect_lan_neighbors, collect_fast_lan_neighbors));
    Arc::new(move |_tcp: bool, src: SocketAddr, _dst: SocketAddr| cache.lookup(src.ip()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn parses_arp_dhcp_and_ipv6_neigh() {
        let mut map = HashMap::new();
        let leases = "1796199999 aa:bb:cc:dd:ee:01 192.168.1.50 phone 01:aa:bb\n1796199999 00:00:00:00:00:00 192.168.1.51 bad *\n";
        parse_dhcp_leases(leases, &mut map);
        assert_eq!(map.get(&"192.168.1.50".parse().unwrap()).map(String::as_str), Some("aa:bb:cc:dd:ee:01"));
        assert!(!map.contains_key(&"192.168.1.51".parse().unwrap()));

        let arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.60     0x1         0x2         11:22:33:44:55:66     *        br-lan
192.168.1.61     0x1         0x0         00:00:00:00:00:00     *        br-lan
";
        parse_proc_arp(arp, &mut map);
        assert_eq!(map.get(&"192.168.1.60".parse().unwrap()).map(String::as_str), Some("11:22:33:44:55:66"));
        assert!(!map.contains_key(&"192.168.1.61".parse().unwrap()));

        let neigh = "\
fd46:4ec4:ad64:0:95dd:ce5b:9055:724d dev br-lan lladdr 04:00:6E:7E:DA:37 REACHABLE
fe80::cede:4d42:5460:2225 lladdr 04:00:6e:7e:da:37 STALE
fd46:4ec4:ad64::99 dev br-lan lladdr aa:bb:cc:dd:ee:ff FAILED
fd46:4ec4:ad64::98 dev br-lan INCOMPLETE
192.168.1.111 dev br-lan lladdr 04:00:6e:7e:da:37 REACHABLE
";
        parse_ip_neigh(neigh, &mut map);
        assert_eq!(
            map.get(&"fd46:4ec4:ad64:0:95dd:ce5b:9055:724d".parse().unwrap()).map(String::as_str),
            Some("04:00:6e:7e:da:37")
        );
        assert_eq!(map.get(&"192.168.1.111".parse().unwrap()).map(String::as_str), Some("04:00:6e:7e:da:37"));
        assert!(!map.contains_key(&"fd46:4ec4:ad64::99".parse().unwrap()));
        assert!(!map.contains_key(&"fd46:4ec4:ad64::98".parse().unwrap()));
    }

    fn wait_for_mac(cache: &AsyncMacCache, ip: IpAddr) {
        let (lock, wake) = &*cache.shared;
        let (st, _) = wake.wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(3), |st| !st.snapshot.contains_key(&ip)).unwrap();
        assert!(st.snapshot.contains_key(&ip));
    }

    #[test]
    fn new_device_is_collected_off_the_lookup_thread() {
        let initial = "192.168.1.10".parse().unwrap();
        let new_ip = "192.168.1.20".parse().unwrap();
        let ready = Arc::new(AtomicBool::new(false));
        let flag = ready.clone();
        let caller = std::thread::current().id();
        let cache = AsyncMacCache::spawn(HashMap::new, move || {
            assert_ne!(std::thread::current().id(), caller);
            let mut map = HashMap::from([(initial, "aa:bb:cc:dd:ee:01".into())]);
            if flag.load(Ordering::SeqCst) {
                map.insert(new_ip, "aa:bb:cc:dd:ee:02".into());
            }
            map
        });
        wait_for_mac(&cache, initial);
        assert_eq!(cache.lookup(initial).as_deref(), Some("aa:bb:cc:dd:ee:01"));
        ready.store(true, Ordering::SeqCst);
        assert_eq!(cache.lookup(new_ip), None);
        wait_for_mac(&cache, new_ip);
        assert_eq!(cache.lookup(new_ip).as_deref(), Some("aa:bb:cc:dd:ee:02"));
    }

    #[test]
    fn missing_worker_restarts_without_inline_io() {
        let ip = "192.168.1.30".parse().unwrap();
        let caller = std::thread::current().id();
        let cache = AsyncMacCache {
            shared: Shared::default(),
            full: Arc::new(HashMap::new),
            fast: Arc::new(move || {
                assert_ne!(std::thread::current().id(), caller);
                HashMap::from([(ip, "aa:bb:cc:dd:ee:03".into())])
            }),
        };
        assert_eq!(cache.lookup(ip), None);
        wait_for_mac(&cache, ip);
        assert_eq!(cache.lookup(ip).as_deref(), Some("aa:bb:cc:dd:ee:03"));
    }
}
