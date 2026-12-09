use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rv_core::engine::Owner;

const REFRESH_MIN: Duration = Duration::from_secs(5);

#[derive(Default)]
struct MacTable {
    by_ip: HashMap<IpAddr, String>,
    refreshed: Option<Instant>,
}

impl MacTable {
    fn refresh(&mut self) {
        self.refreshed = Some(Instant::now());
        let mut map = HashMap::new();
        if let Ok(leases) = std::fs::read_to_string("/tmp/dhcp.leases") {
            parse_dhcp_leases(&leases, &mut map);
        }
        if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
            parse_proc_arp(&arp, &mut map);
        }
        if !map.is_empty() {
            self.by_ip = map;
        }
    }

    fn lookup(&mut self, ip: IpAddr) -> Option<String> {
        if let Some(mac) = self.by_ip.get(&ip) {
            return Some(mac.clone());
        }
        let stale = self.refreshed.is_none_or(|t| t.elapsed() >= REFRESH_MIN);
        if stale {
            self.refresh();
            return self.by_ip.get(&ip).cloned();
        }
        None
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

/// Returns an `rv_core::engine::Owner` hook that maps LAN client source IPs to lowercase MAC addresses
/// (`"aa:bb:cc:dd:ee:ff"`) using `/proc/net/arp` and `/tmp/dhcp.leases`, enabling resilient MAC-based
/// per-server split routing even when DHCP leases rotate.
pub fn lan_mac_owner() -> Owner {
    let table = Arc::new(Mutex::new(MacTable::default()));
    {
        if let Ok(mut guard) = table.lock() {
            guard.refresh();
        }
    }
    Arc::new(move |_tcp: bool, src: SocketAddr, _dst: SocketAddr| {
        let mut guard = table.lock().ok()?;
        guard.lookup(src.ip())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arp_and_dhcp_leases() {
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
    }
}
