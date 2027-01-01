use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::{RuntimeConfig, plain_domains_for_dnsmasq, plain_domains_for_dnsmasq_rules};
use crate::protect::{BYPASS_MARK_MASK, DEFAULT_ROUTER_RULES_MARK};

pub const NFT_TABLE: &str = "rynet";

const BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const BYPASS_V6: &[&str] = &["::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let (ip_s, pref_s) = s.split_once('/').unwrap_or((s, ""));
    let ip: IpAddr = ip_s.trim().parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            let p = if pref_s.is_empty() { 32 } else { pref_s.trim().parse::<u8>().ok()? };
            if p > 32 {
                return None;
            }
            let mask = if p == 0 { 0u32 } else { u32::MAX << (32 - p) };
            Some((IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)), p))
        }
        IpAddr::V6(v6) => {
            let p = if pref_s.is_empty() { 128 } else { pref_s.trim().parse::<u8>().ok()? };
            if p > 128 {
                return None;
            }
            let mask = if p == 0 { 0u128 } else { u128::MAX << (128 - p) };
            Some((IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)), p))
        }
    }
}

pub fn valid_mac(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase().replace('-', ":");
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return None;
    }
    Some(parts.join(":"))
}

pub fn valid_iface(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > 15 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)) {
        return None;
    }
    Some(s.to_string())
}

/// Merge overlapping/adjacent IPv4 CIDRs into minimal disjoint CIDR list (prevents nftables interval errors).
pub fn merge_v4(cidrs: &[(Ipv4Addr, u8)]) -> Vec<String> {
    let mut ranges: Vec<(u32, u32)> = cidrs
        .iter()
        .map(|&(ip, p)| {
            let mask = if p == 0 { 0u32 } else { u32::MAX << (32 - p.min(32)) };
            let lo = u32::from(ip) & mask;
            let hi = lo | !mask;
            (lo, hi)
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
            continue;
        }
        merged.push((lo, hi));
    }
    let mut out = Vec::new();
    for (mut lo, hi) in merged {
        loop {
            let max_align = if lo == 0 { 32 } else { lo.trailing_zeros() };
            let rem = (hi as u64) - (lo as u64) + 1;
            let max_size = 63 - rem.leading_zeros();
            let step_bits = max_align.min(max_size);
            let prefix = (32 - step_bits) as u8;
            out.push(format!("{}/{prefix}", Ipv4Addr::from(lo)));
            let step = 1u64 << step_bits;
            let next = (lo as u64) + step;
            if next > hi as u64 {
                break;
            }
            lo = next as u32;
        }
    }
    out
}

/// Merge overlapping/adjacent IPv6 CIDRs into minimal disjoint CIDR list.
pub fn merge_v6(cidrs: &[(Ipv6Addr, u8)]) -> Vec<String> {
    let mut ranges: Vec<(u128, u128)> = cidrs
        .iter()
        .map(|&(ip, p)| {
            let mask = if p == 0 { 0u128 } else { u128::MAX << (128 - p.min(128)) };
            let lo = u128::from(ip) & mask;
            let hi = lo | !mask;
            (lo, hi)
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
            continue;
        }
        merged.push((lo, hi));
    }
    let mut out = Vec::new();
    for (mut lo, hi) in merged {
        loop {
            let max_align = if lo == 0 { 128 } else { lo.trailing_zeros() };
            let span = hi - lo;
            let max_size = if span == u128::MAX { 128 } else { 127 - (span + 1).leading_zeros() };
            let step_bits = max_align.min(max_size);
            let prefix = (128 - step_bits) as u8;
            out.push(format!("{}/{prefix}", Ipv6Addr::from(lo)));
            if step_bits == 128 {
                break;
            }
            let step = 1u128 << step_bits;
            match lo.checked_add(step) {
                Some(next) if next <= hi => lo = next,
                _ => break,
            }
        }
    }
    out
}

fn collect_cidrs(entries: &[String], geo_dir: &std::path::Path, remote_urls: &[String]) -> (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let push_pair = |ip: IpAddr, p: u8, v4: &mut Vec<(Ipv4Addr, u8)>, v6: &mut Vec<(Ipv6Addr, u8)>| match ip {
        IpAddr::V4(a) => v4.push((a, p)),
        IpAddr::V6(a) => v6.push((a, p)),
    };
    let load_geoip = |code: &str, v4: &mut Vec<(Ipv4Addr, u8)>, v6: &mut Vec<(Ipv6Addr, u8)>| {
        let path = geo_dir.join(format!("geoip-{}.list", code.to_ascii_lowercase()));
        if let Ok(text) = std::fs::read_to_string(&path) {
            for (ip, p) in rv_core::geo::parse_cidrs(&text) {
                push_pair(ip, p, v4, v6);
            }
        }
    };
    for e in entries {
        let s = e.split('#').next().unwrap_or("").trim();
        if let Some(code) = s.to_ascii_lowercase().strip_prefix("geoip:") {
            load_geoip(code, &mut v4, &mut v6);
        } else if let Some((ip, p)) = parse_cidr(s) {
            push_pair(ip, p, &mut v4, &mut v6);
        }
    }
    for url in remote_urls {
        let u = url.trim();
        if u.starts_with("https://") || u.starts_with("http://") {
            let key = rv_rules::mihomo::rule_set_key(u);
            load_geoip(&key, &mut v4, &mut v6);
        }
    }
    (v4, v6)
}

fn nft_set(name: &str, ty: &str, flags: &str, elements: &[String]) -> String {
    if elements.is_empty() {
        format!("\tset {name} {{ type {ty}; {flags}}}\n")
    } else {
        format!("\tset {name} {{ type {ty}; {flags}elements = {{ {} }}; }}\n", elements.join(", "))
    }
}

pub fn generate_nftables(cfg: &RuntimeConfig) -> String {
    let geo_dir = cfg.geo_path();
    let (proxy_v4_raw, proxy_v6_raw) = collect_cidrs(&cfg.proxy_subnets, &geo_dir, &cfg.remote_subnet_lists);
    let (direct_v4_raw, direct_v6_raw) = collect_cidrs(&cfg.direct_subnets, &geo_dir, &[]);
    let smart_mode = cfg.scope == "all_lan" && cfg.routing_mode == "smart";
    let allow_ru = cfg.ru_bypass_conflict_reason().is_none();
    let selective_ru_bypass = cfg.bypass_ru_direct && cfg.scope != "all_lan" && allow_ru;
    let (smart_v4_raw, smart_v6_raw) = if (smart_mode && allow_ru) || selective_ru_bypass {
        collect_cidrs(&["geoip:ru".to_string()], &geo_dir, &[])
    } else {
        (Vec::new(), Vec::new())
    };

    let proxy_v4 = merge_v4(&proxy_v4_raw);
    let proxy_v6 = if cfg.ipv4_only { Vec::new() } else { merge_v6(&proxy_v6_raw) };
    let direct_v4 = merge_v4(&direct_v4_raw);
    let direct_v6 = if cfg.ipv4_only { Vec::new() } else { merge_v6(&direct_v6_raw) };
    let smart_v4 = merge_v4(&smart_v4_raw);
    let smart_v6 = if cfg.ipv4_only { Vec::new() } else { merge_v6(&smart_v6_raw) };

    let mut srv_v4_raw = Vec::new();
    let mut srv_v6_raw = Vec::new();
    for &ip in &cfg.server_ips {
        match ip {
            IpAddr::V4(a) => srv_v4_raw.push((a, 32)),
            IpAddr::V6(a) => srv_v6_raw.push((a, 128)),
        }
    }
    let srv_v4 = merge_v4(&srv_v4_raw);
    let srv_v6 = merge_v6(&srv_v6_raw);

    let mut split_ip_entries = cfg.custom_non_direct_ip_entries();
    for r in &cfg.split_rules {
        if r.enabled && r.match_kind == "ip" && r.action != "direct" {
            split_ip_entries.extend(r.entries.iter().cloned());
        }
    }
    let (split_v4_raw, split_v6_raw) = collect_cidrs(&split_ip_entries, &geo_dir, &[]);
    let split_v4 = merge_v4(&split_v4_raw);
    let split_v6 = if cfg.ipv4_only { Vec::new() } else { merge_v6(&split_v6_raw) };

    let mut dev_direct_mac = Vec::new();
    let mut dev_direct_ip4 = Vec::new();
    let mut dev_direct_ip6 = Vec::new();
    let mut dev_proxy_mac = Vec::new();
    let mut dev_proxy_ip4 = Vec::new();
    let mut dev_proxy_ip6 = Vec::new();
    let mut dev_sel_mac = Vec::new();
    let mut dev_sel_ip4 = Vec::new();
    let mut dev_sel_ip6 = Vec::new();
    let mut dev_split_mac = Vec::new();
    let mut dev_split_ip4 = Vec::new();
    let mut dev_split_ip6 = Vec::new();

    for d in &cfg.devices {
        if !d.enabled {
            continue;
        }
        let mac = valid_mac(&d.mac);
        let cidr = parse_cidr(&d.ip);
        match d.policy.as_str() {
            "direct" => {
                if let Some(m) = mac {
                    dev_direct_mac.push(m);
                }
                if let Some((IpAddr::V4(a), p)) = cidr {
                    dev_direct_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = cidr {
                    dev_direct_ip6.push((a, p));
                }
            }
            "proxy_all" => {
                if let Some(m) = mac {
                    dev_proxy_mac.push(m);
                }
                if let Some((IpAddr::V4(a), p)) = cidr {
                    dev_proxy_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = cidr {
                    dev_proxy_ip6.push((a, p));
                }
            }
            "selective" => {
                if let Some(m) = mac {
                    dev_sel_mac.push(m);
                }
                if let Some((IpAddr::V4(a), p)) = cidr {
                    dev_sel_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = cidr {
                    dev_sel_ip6.push((a, p));
                }
            }
            "server" => {
                if let Some(m) = mac {
                    dev_split_mac.push(m);
                }
                if let Some((IpAddr::V4(a), p)) = cidr {
                    dev_split_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = cidr {
                    dev_split_ip6.push((a, p));
                }
            }
            _ => {}
        }
    }
    for r in &cfg.split_rules {
        if !r.enabled {
            continue;
        }
        if r.match_kind == "device" && r.action != "direct" {
            for m in &r.macs {
                if let Some(mac) = valid_mac(m) {
                    dev_split_mac.push(mac);
                }
            }
            for ip in &r.entries {
                if let Some((IpAddr::V4(a), p)) = parse_cidr(ip) {
                    dev_split_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = parse_cidr(ip) {
                    dev_split_ip6.push((a, p));
                }
            }
        } else if r.match_kind == "domain" && r.action != "direct" {
            for m in &r.src_macs {
                if let Some(mac) = valid_mac(m) {
                    dev_sel_mac.push(mac);
                }
            }
            for ip in &r.src_ips {
                if let Some((IpAddr::V4(a), p)) = parse_cidr(ip) {
                    dev_sel_ip4.push((a, p));
                } else if let Some((IpAddr::V6(a), p)) = parse_cidr(ip) {
                    dev_sel_ip6.push((a, p));
                }
            }
        }
    }
    dev_direct_mac.sort();
    dev_direct_mac.dedup();
    dev_proxy_mac.sort();
    dev_proxy_mac.dedup();
    dev_sel_mac.sort();
    dev_sel_mac.dedup();
    dev_split_mac.sort();
    dev_split_mac.dedup();

    let lan_ifaces: Vec<String> = {
        let mut v: Vec<String> = cfg.lan_ifaces.iter().filter_map(|s| valid_iface(s)).collect();
        if v.is_empty() {
            v.push("br-lan".into());
        }
        v
    };
    let mut pre_ifaces = lan_ifaces.clone();
    if cfg.include_router && !pre_ifaces.iter().any(|x| x == "lo") {
        pre_ifaces.push("lo".into());
    }
    let pre_iface_list = pre_ifaces.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");

    let tproxy_mark = cfg.fwmark_tproxy;
    let rules_mark = DEFAULT_ROUTER_RULES_MARK;
    let out_low = cfg.effective_direct_mark() & BYPASS_MARK_MASK;
    let p_proxy = cfg.tproxy_proxy_port;
    let p_rules = cfg.tproxy_rules_port;

    let mut sni_ports: Vec<u16> = cfg.sni_ports.iter().copied().filter(|&p| p > 0).collect();
    if sni_ports.is_empty() {
        sni_ports = vec![80, 443];
    }
    sni_ports.sort_unstable();
    sni_ports.dedup();
    let sni_ports_str = sni_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");

    let mut s = format!("add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n");

    let bypass4: Vec<String> = BYPASS_V4.iter().map(|x| (*x).to_string()).collect();
    let bypass6: Vec<String> = BYPASS_V6.iter().map(|x| (*x).to_string()).collect();
    s += &nft_set("bypass4", "ipv4_addr", "flags interval; ", &bypass4);
    s += &nft_set("bypass6", "ipv6_addr", "flags interval; ", &bypass6);
    s += &nft_set("server4", "ipv4_addr", "flags interval; ", &srv_v4);
    s += &nft_set("server6", "ipv6_addr", "flags interval; ", &srv_v6);
    s += &nft_set("direct_nets4", "ipv4_addr", "flags interval; ", &direct_v4);
    s += &nft_set("direct_nets6", "ipv6_addr", "flags interval; ", &direct_v6);
    s += &nft_set("proxy_nets4", "ipv4_addr", "flags interval; ", &proxy_v4);
    s += &nft_set("proxy_nets6", "ipv6_addr", "flags interval; ", &proxy_v6);
    s += &nft_set("split_nets4", "ipv4_addr", "flags interval; ", &split_v4);
    s += &nft_set("split_nets6", "ipv6_addr", "flags interval; ", &split_v6);
    if !smart_v4.is_empty() {
        s += &nft_set("smart_direct4", "ipv4_addr", "flags interval; ", &smart_v4);
    }
    if !smart_v6.is_empty() {
        s += &nft_set("smart_direct6", "ipv6_addr", "flags interval; ", &smart_v6);
    }
    s += "\tset dns_proxy4 { type ipv4_addr; flags timeout; }\n";
    s += "\tset dns_proxy6 { type ipv6_addr; flags timeout; }\n";
    s += "\tset dns_rules4 { type ipv4_addr; flags timeout; }\n";
    s += "\tset dns_rules6 { type ipv6_addr; flags timeout; }\n";

    s += &nft_set("dev_direct_mac", "ether_addr", "", &dev_direct_mac);
    s += &nft_set("dev_direct_ip4", "ipv4_addr", "flags interval; ", &merge_v4(&dev_direct_ip4));
    s += &nft_set("dev_direct_ip6", "ipv6_addr", "flags interval; ", &merge_v6(&dev_direct_ip6));
    s += &nft_set("dev_proxy_mac", "ether_addr", "", &dev_proxy_mac);
    s += &nft_set("dev_proxy_ip4", "ipv4_addr", "flags interval; ", &merge_v4(&dev_proxy_ip4));
    s += &nft_set("dev_proxy_ip6", "ipv6_addr", "flags interval; ", &merge_v6(&dev_proxy_ip6));
    s += &nft_set("dev_sel_mac", "ether_addr", "", &dev_sel_mac);
    s += &nft_set("dev_sel_ip4", "ipv4_addr", "flags interval; ", &merge_v4(&dev_sel_ip4));
    s += &nft_set("dev_sel_ip6", "ipv6_addr", "flags interval; ", &merge_v6(&dev_sel_ip6));
    s += &nft_set("dev_split_mac", "ether_addr", "", &dev_split_mac);
    s += &nft_set("dev_split_ip4", "ipv4_addr", "flags interval; ", &merge_v4(&dev_split_ip4));
    s += &nft_set("dev_split_ip6", "ipv6_addr", "flags interval; ", &merge_v6(&dev_split_ip6));

    // TPROXY delivery chains
    s += "\n\tchain to_proxy {\n";
    s += &format!("\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:{p_proxy} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    s += &format!("\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:{p_proxy} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    if !cfg.ipv4_only {
        s += &format!("\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:{p_proxy} meta mark set meta mark | {tproxy_mark:#x} accept\n");
        s += &format!("\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to [::1]:{p_proxy} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    }
    s += "\t}\n";

    s += "\n\tchain to_rules {\n";
    s += &format!("\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:{p_rules} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    s += &format!("\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:{p_rules} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    if !cfg.ipv4_only {
        s += &format!("\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:{p_rules} meta mark set meta mark | {tproxy_mark:#x} accept\n");
        s += &format!("\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to [::1]:{p_rules} meta mark set meta mark | {tproxy_mark:#x} accept\n");
    }
    s += "\t}\n";

    // Selective chain: user split/proxy subnets & dnsmasq sets -> optional safe geoip:ru direct bypass -> SNI ports
    s += "\n\tchain selective_rules {\n";
    s += "\t\tip daddr @split_nets4 jump to_rules\n";
    s += "\t\tip daddr @dns_rules4 jump to_rules\n";
    s += "\t\tip daddr @proxy_nets4 jump to_proxy\n";
    s += "\t\tip daddr @dns_proxy4 jump to_proxy\n";
    if !cfg.ipv4_only {
        s += "\t\tip6 daddr @split_nets6 jump to_rules\n";
        s += "\t\tip6 daddr @dns_rules6 jump to_rules\n";
        s += "\t\tip6 daddr @proxy_nets6 jump to_proxy\n";
        s += "\t\tip6 daddr @dns_proxy6 jump to_proxy\n";
    }
    if selective_ru_bypass {
        if !smart_v4.is_empty() {
            s += "\t\tip daddr @smart_direct4 return\n";
        }
        if !smart_v6.is_empty() {
            s += "\t\tip6 daddr @smart_direct6 return\n";
        }
    }
    // Let kernel reply immediately with ICMP/ICMPv6 Destination Unreachable when WAN lacks a route
    // (critical on routers without IPv6 WAN so Happy Eyeballs & QUIC fall back to IPv4 instantly).
    s += "\t\tfib daddr type { unreachable, prohibit, blackhole } return\n";
    if cfg.sni_enabled {
        s += &format!("\t\ttcp dport {{ {sni_ports_str} }} jump to_rules\n");
        if cfg.quic_mode != "off" {
            s += "\t\tudp dport 443 jump to_rules\n";
        }
    }
    s += "\t}\n";

    // Prerouting hook (LAN + optional lo for router OUTPUT)
    s += "\n\tchain prerouting {\n";
    s += "\t\ttype filter hook prerouting priority mangle; policy accept;\n";
    s += "\t\tmeta l4proto != { tcp, udp } return\n";
    s += &format!("\t\tiifname != {{ {pre_iface_list} }} return\n");
    s += &format!("\t\tmeta mark & {BYPASS_MARK_MASK:#x} == {out_low:#x} return\n");
    if cfg.include_router {
        s += &format!("\t\tiifname \"lo\" meta mark & {tproxy_mark:#x} == {tproxy_mark:#x} jump to_proxy\n");
        s += &format!("\t\tiifname \"lo\" meta mark & {rules_mark:#x} == {rules_mark:#x} jump to_rules\n");
        s += "\t\tiifname \"lo\" return\n";
    }
    // Established transparent TCP sockets skip rule re-evaluation (UDP goes through tproxy so hot-reloads take effect)
    s += &format!("\t\tmeta l4proto tcp socket transparent 1 meta mark set meta mark | {tproxy_mark:#x} accept\n");
    s += "\t\tfib daddr type { local, broadcast, multicast, anycast } return\n";
    s += "\t\tip daddr @bypass4 return\n";
    s += "\t\tip6 daddr @bypass6 return\n";
    s += "\t\tip daddr @server4 return\n";
    s += "\t\tip6 daddr @server6 return\n";
    // Per-device DIRECT bypass
    s += "\t\tether saddr @dev_direct_mac return\n";
    s += "\t\tip saddr @dev_direct_ip4 return\n";
    s += "\t\tip6 saddr @dev_direct_ip6 return\n";
    // Per-device dedicated server takes priority over global direct_subnets
    // (LAN/private & VPN server IPs are already bypassed above via @bypass* and @server*)
    s += "\t\tfib daddr type { unreachable, prohibit, blackhole } return\n";
    s += "\t\tether saddr @dev_split_mac jump to_rules\n";
    s += "\t\tip saddr @dev_split_ip4 jump to_rules\n";
    s += "\t\tip6 saddr @dev_split_ip6 jump to_rules\n";
    // Explicit direct subnets
    s += "\t\tip daddr @direct_nets4 return\n";
    s += "\t\tip6 daddr @direct_nets6 return\n";
    // Split-rule destination subnets & dnsmasq nftsets -> to_rules (before dev_proxy so split rules apply to proxy_all devices too)
    s += "\t\tip daddr @split_nets4 jump to_rules\n";
    s += "\t\tip daddr @dns_rules4 jump to_rules\n";
    if !cfg.ipv4_only {
        s += "\t\tip6 daddr @split_nets6 jump to_rules\n";
        s += "\t\tip6 daddr @dns_rules6 jump to_rules\n";
    }
    // Per-device PROXY ALL
    s += "\t\tether saddr @dev_proxy_mac jump to_proxy\n";
    s += "\t\tip saddr @dev_proxy_ip4 jump to_proxy\n";
    s += "\t\tip6 saddr @dev_proxy_ip6 jump to_proxy\n";
    // Global scope dispatch
    match cfg.scope.as_str() {
        "devices_only" => {
            s += "\t\tether saddr @dev_sel_mac jump selective_rules\n";
            s += "\t\tip saddr @dev_sel_ip4 jump selective_rules\n";
            s += "\t\tip6 saddr @dev_sel_ip6 jump selective_rules\n";
        }
        "all_lan" => {
            // Optional per-device selective override even in all_lan mode
            s += "\t\tether saddr @dev_sel_mac jump selective_rules\n";
            s += "\t\tip saddr @dev_sel_ip4 jump selective_rules\n";
            s += "\t\tip6 saddr @dev_sel_ip6 jump selective_rules\n";
            if smart_mode {
                // Explicit user proxy subnets still take priority over geoip:ru direct bypass
                s += "\t\tip daddr @proxy_nets4 jump to_proxy\n";
                s += "\t\tip daddr @dns_proxy4 jump to_proxy\n";
                if !cfg.ipv4_only {
                    s += "\t\tip6 daddr @proxy_nets6 jump to_proxy\n";
                    s += "\t\tip6 daddr @dns_proxy6 jump to_proxy\n";
                }
                // Kernel-level bypass for Russian IPs (geoip:ru) -> full HWNAT speed, zero CPU overhead
                if !smart_v4.is_empty() {
                    s += "\t\tip daddr @smart_direct4 return\n";
                }
                if !smart_v6.is_empty() {
                    s += "\t\tip6 daddr @smart_direct6 return\n";
                }
            }
            s += "\t\tfib daddr type { unreachable, prohibit, blackhole } return\n";
            s += "\t\tjump to_rules\n";
        }
        _ => {
            // "selective" (default)
            s += "\t\tjump selective_rules\n";
        }
    }
    s += "\t}\n";

    // Optional router OUTPUT chain (OFF by default!)
    if cfg.include_router {
        s += "\n\tchain output {\n";
        s += "\t\ttype route hook output priority mangle; policy accept;\n";
        s += "\t\tmeta l4proto != { tcp, udp } return\n";
        s += "\t\toifname \"lo\" return\n";
        s += &format!("\t\tmeta mark & {BYPASS_MARK_MASK:#x} == {out_low:#x} return\n");
        s += "\t\tfib daddr type { local, broadcast, multicast, anycast, unreachable, prohibit, blackhole } return\n";
        s += "\t\tip daddr @bypass4 return\n";
        s += "\t\tip6 daddr @bypass6 return\n";
        s += "\t\tip daddr @server4 return\n";
        s += "\t\tip6 daddr @server6 return\n";
        s += "\t\tip daddr @direct_nets4 return\n";
        s += "\t\tip6 daddr @direct_nets6 return\n";
        s += "\t\tth dport 53 return\n";
        match cfg.scope.as_str() {
            "all_lan" => {
                if smart_mode {
                    s += &format!("\t\tip daddr @split_nets4 meta mark set meta mark | {rules_mark:#x} return\n");
                    s += &format!("\t\tip daddr @dns_rules4 meta mark set meta mark | {rules_mark:#x} return\n");
                    s += &format!("\t\tip daddr @proxy_nets4 meta mark set meta mark | {tproxy_mark:#x} return\n");
                    s += &format!("\t\tip daddr @dns_proxy4 meta mark set meta mark | {tproxy_mark:#x} return\n");
                    if !cfg.ipv4_only {
                        s += &format!("\t\tip6 daddr @split_nets6 meta mark set meta mark | {rules_mark:#x} return\n");
                        s += &format!("\t\tip6 daddr @dns_rules6 meta mark set meta mark | {rules_mark:#x} return\n");
                        s += &format!("\t\tip6 daddr @proxy_nets6 meta mark set meta mark | {tproxy_mark:#x} return\n");
                        s += &format!("\t\tip6 daddr @dns_proxy6 meta mark set meta mark | {tproxy_mark:#x} return\n");
                    }
                    if !smart_v4.is_empty() {
                        s += "\t\tip daddr @smart_direct4 return\n";
                    }
                    if !smart_v6.is_empty() {
                        s += "\t\tip6 daddr @smart_direct6 return\n";
                    }
                }
                s += &format!("\t\tmeta mark set meta mark | {rules_mark:#x}\n");
            }
            _ => {
                s += &format!("\t\tip daddr @split_nets4 meta mark set meta mark | {rules_mark:#x} return\n");
                s += &format!("\t\tip daddr @dns_rules4 meta mark set meta mark | {rules_mark:#x} return\n");
                if !cfg.ipv4_only {
                    s += &format!("\t\tip6 daddr @split_nets6 meta mark set meta mark | {rules_mark:#x} return\n");
                    s += &format!("\t\tip6 daddr @dns_rules6 meta mark set meta mark | {rules_mark:#x} return\n");
                }
                s += &format!("\t\tip daddr @proxy_nets4 meta mark set meta mark | {tproxy_mark:#x} return\n");
                s += &format!("\t\tip daddr @dns_proxy4 meta mark set meta mark | {tproxy_mark:#x} return\n");
                if !cfg.ipv4_only {
                    s += &format!("\t\tip6 daddr @proxy_nets6 meta mark set meta mark | {tproxy_mark:#x} return\n");
                    s += &format!("\t\tip6 daddr @dns_proxy6 meta mark set meta mark | {tproxy_mark:#x} return\n");
                }
                if selective_ru_bypass {
                    if !smart_v4.is_empty() {
                        s += "\t\tip daddr @smart_direct4 return\n";
                    }
                    if !smart_v6.is_empty() {
                        s += "\t\tip6 daddr @smart_direct6 return\n";
                    }
                }
                if cfg.sni_enabled {
                    s += &format!("\t\ttcp dport {{ {sni_ports_str} }} meta mark set meta mark | {rules_mark:#x} return\n");
                    if cfg.quic_mode != "off" {
                        s += &format!("\t\tudp dport 443 meta mark set meta mark | {rules_mark:#x} return\n");
                    }
                }
            }
        }
        s += "\t}\n";
    }

    s += "}\n";
    s
}

pub fn generate_dnsmasq_nftset(cfg: &RuntimeConfig) -> String {
    if !cfg.dnsmasq_nftset {
        return String::new();
    }
    let split_domains = plain_domains_for_dnsmasq_rules(cfg);
    let domains = plain_domains_for_dnsmasq(cfg);
    let mut out = String::from("# Auto-generated by rynetd — do not edit\n");
    for d in split_domains {
        if cfg.ipv4_only {
            out += &format!("nftset=/{d}/4#inet#{NFT_TABLE}#dns_rules4\n");
        } else {
            out += &format!("nftset=/{d}/4#inet#{NFT_TABLE}#dns_rules4,6#inet#{NFT_TABLE}#dns_rules6\n");
        }
    }
    for d in domains {
        if cfg.ipv4_only {
            out += &format!("nftset=/{d}/4#inet#{NFT_TABLE}#dns_proxy4\n");
        } else {
            out += &format!("nftset=/{d}/4#inet#{NFT_TABLE}#dns_proxy4,6#inet#{NFT_TABLE}#dns_proxy6\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DevicePolicy;

    #[test]
    fn merges_overlapping_v4_cidrs() {
        let input = vec![
            ("10.0.0.0".parse().unwrap(), 24),
            ("10.0.1.0".parse().unwrap(), 24),
            ("10.0.0.5".parse().unwrap(), 32),
            ("198.51.100.0".parse().unwrap(), 24),
        ];
        assert_eq!(merge_v4(&input), vec!["10.0.0.0/23", "198.51.100.0/24"]);
    }

    #[test]
    fn selective_mode_omits_output_chain_by_default() {
        let mut cfg = RuntimeConfig::default();
        cfg.proxy_subnets = vec!["91.108.56.0/22".into()];
        cfg.devices = vec![
            DevicePolicy { name: "Phone".into(), mac: "AA:BB:CC:DD:EE:FF".into(), ip: "".into(), policy: "proxy_all".into(), enabled: true, ..Default::default() },
            DevicePolicy { name: "TV".into(), mac: "11:22:33:44:55:66".into(), ip: "".into(), policy: "direct".into(), enabled: true, ..Default::default() },
        ];
        let nft = generate_nftables(&cfg);
        assert!(!nft.contains("chain output"), "router OUTPUT must be omitted by default");
        assert!(nft.contains("iifname != { \"br-lan\" } return"));
        assert!(nft.contains("91.108.56.0/22"));
        assert!(nft.contains("aa:bb:cc:dd:ee:ff"));
        assert!(nft.contains("11:22:33:44:55:66"));
        assert!(nft.contains("tcp dport { 80, 443 } jump to_rules"));
        assert!(nft.contains("udp dport 443 jump to_rules"));
        assert!(nft.contains("fib daddr type { unreachable, prohibit, blackhole } return"));
        assert!(nft.contains("meta l4proto tcp socket transparent 1"));
        assert!(nft.contains("meta mark & 0xfff == 0x2d0 return"));
    }

    #[test]
    fn devices_only_and_include_router_modes() {
        let mut cfg = RuntimeConfig::default();
        cfg.scope = "devices_only".into();
        cfg.include_router = true;
        cfg.quic_mode = "off".into();
        let nft = generate_nftables(&cfg);
        assert!(nft.contains("chain output"));
        assert!(nft.contains("iifname != { \"br-lan\", \"lo\" } return"));
        assert!(nft.contains("ether saddr @dev_sel_mac jump selective_rules"));
        assert!(!nft.contains("udp dport 443"));
    }

    #[test]
    fn validates_mac_and_dnsmasq_domains() {
        assert_eq!(valid_mac("AA-BB-CC-DD-EE-01").as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(valid_mac("bad;inject"), None);
        let mut cfg = RuntimeConfig::default();
        cfg.dnsmasq_nftset = true;
        cfg.proxy_domains = vec!["youtube.com".into(), "full:discord.gg".into(), "geosite:openai".into(), "bad/domain;rm".into()];
        let dm = generate_dnsmasq_nftset(&cfg);
        assert!(dm.contains("nftset=/youtube.com/4#inet#rynet#dns_proxy4,6#inet#rynet#dns_proxy6"));
        assert!(dm.contains("nftset=/discord.gg/4#inet#rynet#dns_proxy4,6#inet#rynet#dns_proxy6"));
        assert!(!dm.contains("geosite") && !dm.contains("rm"));
    }

    #[test]
    fn smart_ru_mode_bypasses_geoip_ru_in_nftables() {
        let dir = std::env::temp_dir().join(format!("rynet_smart_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("geoip-ru.list"), "77.88.44.0/24\n77.88.45.0/24\n2a02:6b8::/32\n").unwrap();
        let mut cfg = RuntimeConfig::default();
        cfg.scope = "all_lan".into();
        cfg.routing_mode = "smart".into();
        cfg.geo_dir = dir.to_string_lossy().into_owned();
        cfg.proxy_subnets = vec!["91.108.56.0/22".into()];
        let nft = generate_nftables(&cfg);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(nft.contains("set smart_direct4"), "missing smart_direct4 set");
        assert!(nft.contains("77.88.44.0/23"), "adjacent RU CIDRs should be merged");
        assert!(nft.contains("set smart_direct6"), "missing smart_direct6 set");
        assert!(nft.contains("ip daddr @smart_direct4 return"));
        assert!(nft.contains("ip6 daddr @smart_direct6 return"));
        assert!(nft.contains("ip daddr @proxy_nets4 jump to_proxy"));
        assert!(nft.find("ip daddr @proxy_nets4 jump to_proxy").unwrap() < nft.find("ip daddr @smart_direct4 return").unwrap());
    }

    #[test]
    fn split_rules_and_device_server_route_via_to_rules() {
        let mut cfg = RuntimeConfig::default();
        cfg.dnsmasq_nftset = true;
        cfg.devices.push(DevicePolicy {
            name: "AppleTV".into(),
            mac: "AA:BB:CC:DD:EE:11".into(),
            ip: "192.168.1.40".into(),
            policy: "server".into(),
            target_sub: "s1".into(),
            target_sub_file: "/tmp/s1.txt".into(),
            target_server: "FI-1".into(),
            enabled: true,
        });
        cfg.split_rules.push(crate::config::SplitRule {
            id: "r1".into(),
            name: "Telegram -> NL".into(),
            enabled: true,
            match_kind: "ip".into(),
            entries: vec!["91.108.56.0/22".into()],
            action: "server".into(),
            target_sub: "s1".into(),
            target_sub_file: "/tmp/s1.txt".into(),
            target_server: "NL-1".into(),
            ..Default::default()
        });
        cfg.split_rules.push(crate::config::SplitRule {
            id: "r2".into(),
            name: "OpenAI -> US".into(),
            enabled: true,
            match_kind: "domain".into(),
            entries: vec!["openai.com".into()],
            action: "server".into(),
            target_sub: "s1".into(),
            target_sub_file: "/tmp/s1.txt".into(),
            target_server: "US-1".into(),
            ..Default::default()
        });
        let nft = generate_nftables(&cfg);
        assert!(nft.contains("aa:bb:cc:dd:ee:11"));
        assert!(nft.contains("ether saddr @dev_split_mac jump to_rules"));
        assert!(nft.contains("set split_nets4"));
        assert!(nft.contains("91.108.56.0/22"));
        assert!(nft.contains("ip daddr @split_nets4 jump to_rules"));
        assert!(nft.find("ip daddr @split_nets4 jump to_rules").unwrap() < nft.find("ether saddr @dev_proxy_mac jump to_proxy").unwrap());
        let dm = generate_dnsmasq_nftset(&cfg);
        assert!(dm.contains("nftset=/openai.com/4#inet#rynet#dns_rules4"));
    }

    #[test]
    fn selective_ru_bypass_is_off_by_default_and_preserves_user_priority() {
        let dir = std::env::temp_dir().join(format!("rynet_sel_ru_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("geoip-ru.list"), "77.88.44.0/24\n2a02:6b8::/32\n").unwrap();

        // Default OFF
        let mut cfg = RuntimeConfig::default();
        cfg.geo_dir = dir.to_string_lossy().into_owned();
        cfg.proxy_subnets = vec!["91.108.56.0/22".into()];
        let nft_off = generate_nftables(&cfg);
        assert!(!nft_off.contains("smart_direct4"), "geoip:ru bypass must be OFF by default");

        // IP-only policies keep the kernel fast path.
        cfg.bypass_ru_direct = true;
        let nft_on = generate_nftables(&cfg);
        let p_split = nft_on.find("ip daddr @split_nets4 jump to_rules").unwrap();
        let p_proxy = nft_on.find("ip daddr @proxy_nets4 jump to_proxy").unwrap();
        let p_ru = nft_on.find("ip daddr @smart_direct4 return").unwrap();
        let p_sni = nft_on.find("tcp dport { 80, 443 } jump to_rules").unwrap();
        assert!(p_split < p_ru, "split/custom rules must precede geoip:ru bypass");
        assert!(p_proxy < p_ru, "user proxy_nets must override geoip:ru bypass");
        assert!(p_ru < p_sni, "geoip:ru bypass must short-circuit before SNI inspection");

        // Regression: domain BLOCK/SPLIT rule WITHOUT dnsmasq_nftset must NOT be bypassed by geoip:ru!
        let mut cfg_block = cfg.clone();
        cfg_block.dnsmasq_nftset = false;
        cfg_block.split_rules.push(crate::config::SplitRule {
            id: "b1".into(),
            name: "Block RU ads".into(),
            enabled: true,
            match_kind: "domain".into(),
            entries: vec!["ads.yandex.ru".into()],
            action: "block".into(),
            ..Default::default()
        });
        let nft_block_no_dns = generate_nftables(&cfg_block);
        assert!(
            !nft_block_no_dns.contains("ip daddr @smart_direct4 return"),
            "bypass_ru_direct must yield when domain BLOCK/SPLIT rules exist without dnsmasq_nftset"
        );

        // Even a configured DNS set can be empty (client DNS cache or DoH).
        cfg_block.dnsmasq_nftset = true;
        let nft_block_with_dns = generate_nftables(&cfg_block);
        assert!(!nft_block_with_dns.contains("@smart_direct"));
        assert!(nft_block_with_dns.contains("ip daddr @dns_rules4 jump to_rules"));
        let dm = generate_dnsmasq_nftset(&cfg_block);
        assert!(dm.contains("nftset=/ads.yandex.ru/4#inet#rynet#dns_rules4"));

        // Regression: RU domain in proxy_domains WITHOUT dnsmasq_nftset must NOT be bypassed
        let mut cfg_ru_proxy = cfg.clone();
        cfg_ru_proxy.dnsmasq_nftset = false;
        cfg_ru_proxy.proxy_domains.push("example.ru".into());
        assert!(
            !generate_nftables(&cfg_ru_proxy).contains("ip daddr @smart_direct4 return"),
            "bypass_ru_direct must yield when RU domain is in proxy_domains without dnsmasq_nftset"
        );

        // Regression: custom_rules_file IP + DOMAIN REJECT/PROXY rules
        let custom_path = dir.join("custom.rules");
        std::fs::write(&custom_path, "IP-CIDR,77.88.44.5/32,REJECT\nDOMAIN,blocked.ru,REJECT\n").unwrap();
        let mut cfg_custom = cfg.clone();
        cfg_custom.custom_rules_file = custom_path.to_string_lossy().into_owned();
        cfg_custom.dnsmasq_nftset = false;
        let nft_custom_no_dns = generate_nftables(&cfg_custom);
        assert!(nft_custom_no_dns.contains("77.88.44.5"), "custom REJECT IP must be in @split_nets4");
        assert!(
            !nft_custom_no_dns.contains("ip daddr @smart_direct4 return"),
            "bypass_ru_direct must yield when custom domain rules exist without dnsmasq_nftset"
        );

        cfg_custom.dnsmasq_nftset = true;
        let nft_custom_with_dns = generate_nftables(&cfg_custom);
        assert!(!nft_custom_with_dns.contains("@smart_direct"));
        assert!(nft_custom_with_dns.contains("ip daddr @dns_rules4 jump to_rules"));
        let dm_custom = generate_dnsmasq_nftset(&cfg_custom);
        assert!(dm_custom.contains("nftset=/blocked.ru/4#inet#rynet#dns_rules4"));

        // Regression: DOMAIN-KEYWORD in custom_rules_file disables bypass_ru_direct even WITH dnsmasq_nftset
        std::fs::write(&custom_path, "DOMAIN-KEYWORD,tracker,REJECT\n").unwrap();
        assert!(
            !generate_nftables(&cfg_custom).contains("ip daddr @smart_direct4 return"),
            "non-plain keyword rule cannot be covered by dnsmasq nftset"
        );

        let mut cdn = cfg.clone();
        cdn.include_router = true;
        for (scope, mode) in [("selective", "direct"), ("devices_only", "direct"), ("all_lan", "smart")] {
            cdn.scope = scope.into();
            cdn.routing_mode = mode.into();
            for nftset in [false, true] {
                cdn.dnsmasq_nftset = nftset;
                for dom in ["video.example.com", "geosite:example", "keyword:video"] {
                    cdn.proxy_domains = vec![dom.into()];
                    assert!(cdn.ru_bypass_conflict_reason().is_some());
                    assert!(!generate_nftables(&cdn).contains("@smart_direct"));
                }
            }
        }
        let mut remote = cfg.clone();
        remote.remote_domain_lists.push("https://example.org/list".into());
        assert!(!generate_nftables(&remote).contains("@smart_direct"));

        cfg_block.split_rules[0].entries = (1..=2049).map(|i| format!("block{i}.example.com")).collect();
        let dm = generate_dnsmasq_nftset(&cfg_block);
        assert!(dm.contains("/block2048.example.com/") && !dm.contains("/block2049.example.com/"));
        assert!(cfg_block.build_user_rules().contains("block2049.example.com"));
        assert!(!generate_nftables(&cfg_block).contains("@smart_direct"));
        let mut many = cfg.clone();
        many.dnsmasq_nftset = true;
        many.proxy_domains = (1..=4097).map(|i| format!("proxy{i}.example.com")).collect();
        let dm = generate_dnsmasq_nftset(&many);
        assert!(dm.contains("/proxy4096.example.com/") && !dm.contains("/proxy4097.example.com/"));
        assert!(!generate_nftables(&many).contains("@smart_direct"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
