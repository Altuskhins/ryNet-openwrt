#[cfg(target_os = "linux")]
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(windows)]
use std::os::windows::io::RawSocket as RawFd;

pub const DEFAULT_OUTBOUND_MARK: u32 = 0x4000_02d0;
pub const DEFAULT_DIRECT_MARK: u32 = 0x0000_02d0;
pub const DEFAULT_TPROXY_MARK: u32 = 0x0000_0100;
/// Disjoint from DEFAULT_TPROXY_MARK (0x100) and DEFAULT_DIRECT_MARK/OUTBOUND (0x2d0) so
/// router OUTPUT routing rules never re-capture rynetd's own marked outbound sockets.
pub const DEFAULT_ROUTER_RULES_MARK: u32 = 0x0000_0400;
pub const BYPASS_MARK_MASK: u32 = 0x0000_0fff;

#[cfg(target_os = "linux")]
pub fn protect_mark(mark: u32) -> rv_net::Protect {
    Arc::new(move |fd: RawFd| {
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    })
}

#[cfg(not(target_os = "linux"))]
pub fn protect_mark(_mark: u32) -> rv_net::Protect {
    Arc::new(|_fd: RawFd| Ok(()))
}

pub fn system_dns() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for path in ["/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto", "/etc/resolv.conf"] {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines() {
            if let Some(ip) = line.trim().strip_prefix("nameserver").and_then(|v| v.trim().parse::<IpAddr>().ok())
                && !ip.is_loopback()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    if out.is_empty() {
        out.push("1.1.1.1".parse().unwrap());
        out.push("8.8.8.8".parse().unwrap());
    }
    out
}

pub fn parse_mark(s: &str, default: u32) -> u32 {
    let s = s.trim();
    if s.is_empty() {
        return default;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(default)
    } else {
        s.parse::<u32>().unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fwmark_bits_are_disjoint() {
        assert_eq!(DEFAULT_OUTBOUND_MARK & DEFAULT_TPROXY_MARK, 0);
        assert_eq!(DEFAULT_OUTBOUND_MARK & DEFAULT_ROUTER_RULES_MARK, 0);
        assert_eq!(DEFAULT_DIRECT_MARK & DEFAULT_TPROXY_MARK, 0);
        assert_eq!(DEFAULT_DIRECT_MARK & DEFAULT_ROUTER_RULES_MARK, 0);
        assert_eq!(DEFAULT_TPROXY_MARK & DEFAULT_ROUTER_RULES_MARK, 0);
        assert_eq!(DEFAULT_OUTBOUND_MARK & BYPASS_MARK_MASK, DEFAULT_DIRECT_MARK & BYPASS_MARK_MASK);
    }
}
