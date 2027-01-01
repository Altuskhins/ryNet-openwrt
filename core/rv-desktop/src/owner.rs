use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn parse_addr(s: &str) -> Option<SocketAddr> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = match a.len() {
        8 => IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(a, 16).ok()?.swap_bytes())),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&a[i * 8..i * 8 + 8], 16).ok()?;
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            let v6 = Ipv6Addr::from(b);
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(target_os = "linux")]
fn visible(uid: &str) -> bool {
    let me = unsafe { libc::geteuid() };
    me == 0 || uid.parse() == Ok(me)
}

#[cfg(not(target_os = "linux"))]
fn visible(_: &str) -> bool {
    true
}

fn inode_of(tcp: bool, src: SocketAddr) -> Option<u64> {
    let files: [&str; 2] = if tcp { ["/proc/net/tcp", "/proc/net/tcp6"] } else { ["/proc/net/udp", "/proc/net/udp6"] };
    let mut open = None;
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for l in text.lines().skip(1) {
            let cols: Vec<&str> = l.split_whitespace().collect();
            if cols.len() <= 9 {
                continue;
            }
            let Some(at) = parse_addr(cols[1]) else { continue };
            let inode = || cols[9].parse().ok().filter(|&i| i != 0 && visible(cols[7]));
            if at == src {
                return inode();
            }
            if !tcp && open.is_none() && at.port() == src.port() && at.ip().is_unspecified() {
                open = inode();
            }
        }
    }
    open
}

const RECENT: usize = 16;

static PIDS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

fn holds(pid: u32, want: &str) -> bool {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want))
}

fn process_of(inode: u64) -> Option<String> {
    let want = format!("socket:[{inode}]");
    let mut recent = PIDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let pid = match recent.iter().position(|&p| holds(p, &want)) {
        Some(i) => recent.remove(i),
        None => std::fs::read_dir("/proc")
            .ok()?
            .flatten()
            .filter_map(|p| p.file_name().to_str()?.parse().ok())
            .find(|p| !recent.contains(p) && holds(*p, &want))?,
    };
    recent.insert(0, pid);
    recent.truncate(RECENT);
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|c| c.trim().to_string())
}

pub fn owner() -> rv_core::engine::Owner {
    std::sync::Arc::new(|tcp, src, _dst| inode_of(tcp, src).and_then(process_of))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(parse_addr("0100007F:1F90"), Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(parse_addr("0000000000000000FFFF00000100007F:0050"), Some("127.0.0.1:80".parse().unwrap()));
        assert_eq!(parse_addr("00000000000000000000000001000000:0016"), Some("[::1]:22".parse().unwrap()));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn missing_procfs_returns_no_owner() {
        if !std::path::Path::new("/proc/net/tcp").exists() {
            let addr = "127.0.0.1:8080".parse().unwrap();
            assert!(owner()(true, addr, addr).is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_an_unconnected_udp_socket() {
        let me = std::fs::read_to_string("/proc/self/comm").unwrap();
        for any in ["0.0.0.0:0", "[::]:0"] {
            let Ok(u) = std::net::UdpSocket::bind(any) else { continue };
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), u.local_addr().unwrap().port());
            assert_eq!(inode_of(false, src).and_then(process_of).as_deref(), Some(me.trim()), "{any}");
            assert_eq!(inode_of(true, src), None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_self() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let name = inode_of(true, l.local_addr().unwrap()).and_then(process_of);
        let me = std::fs::read_to_string("/proc/self/comm").unwrap();
        assert_eq!(name.as_deref(), Some(me.trim()));
        assert_eq!(PIDS.lock().unwrap().first(), Some(&std::process::id()));
        let again = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(inode_of(true, again.local_addr().unwrap()).and_then(process_of), name);
        assert_eq!(PIDS.lock().unwrap().iter().filter(|p| **p == std::process::id()).count(), 1);
        let me = unsafe { libc::geteuid() };
        assert!(visible(&me.to_string()) && visible(&(me + 1).to_string()) == (me == 0));
    }
}
