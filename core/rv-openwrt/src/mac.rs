use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rv_core::engine::Owner;

const REFRESH_MIN: Duration = Duration::from_secs(3);
const REFRESH_MAX_AGE: Duration = Duration::from_secs(12);

#[derive(Default)]
struct MacTable {
    by_ip: HashMap<IpAddr, String>,
    refreshed: Option<Instant>,
}

pub fn collect_lan_neighbors() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    if let Ok(leases) = std::fs::read_to_string("/tmp/dhcp.leases") {
        parse_dhcp_leases(&leases, &mut map);
    }
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        parse_proc_arp(&arp, &mut map);
    }
    // IPv6 NDP neighbors (critical for dual-stack LAN clients like Android/iOS/Windows!)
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

impl MacTable {
    fn refresh(&mut self) {
        self.refreshed = Some(Instant::now());
        let map = collect_lan_neighbors();
        if !map.is_empty() {
            self.by_ip = map;
        }
    }

    fn lookup(&mut self, ip: IpAddr) -> Option<String> {
        let age = self.refreshed.map(|t| t.elapsed());
        if age.is_none_or(|d| d >= REFRESH_MAX_AGE) {
            self.refresh();
            return self.by_ip.get(&ip).cloned();
        }
        if let Some(mac) = self.by_ip.get(&ip) {
            return Some(mac.clone());
        }
        if age.is_none_or(|d| d >= REFRESH_MIN) {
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

/// Returns an `rv_core::engine::Owner` hook that maps LAN client source IPs (both IPv4 and IPv6)
/// to lowercase MAC addresses (`"aa:bb:cc:dd:ee:ff"`) using `/tmp/dhcp.leases`, `/proc/net/arp`,
/// and `ip neigh show`, enabling resilient MAC-based per-server split routing even on dual-stack
/// devices or when DHCP leases rotate.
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
}
