use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{V4, V6};

pub const GROUP: u32 = 7590;
pub const ANCHOR: &str = "com.apple/dev.yzewe.rynet";
pub const LAN: [&str; 5] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"];
const LAN6: [&str; 3] = ["fe80::/10", "fc00::/7", "ff00::/8"];
pub const ALL: [&str; 8] = ["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"];
pub const ALL6: [&str; 9] = ["64::/16", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1"];

pub fn wall(iface: Option<&str>, kill: bool, v6: bool) -> String {
    let mut out = String::from("pass quick on lo0 all no state\n");
    let mut names = String::new();
    if let Some(i) = iface {
        out += &format!("pass quick on {i} all no state\n");
        let mut turn = |family: &str, to: IpAddr| {
            names += &format!("pass out quick route-to ({i} {to}) {family} proto {{ tcp udp }} from any to any port 53 no state\n");
        };
        turn("inet", Ipv4Addr::from(V4.1).into());
        if v6 {
            turn("inet6", Ipv6Addr::from(V6.1).into());
        }
    }
    names += "block return out quick proto { tcp udp } from any to any port 53\n";
    let own = format!("pass out quick proto {{ tcp udp }} all group {GROUP} keep state\n");
    if !kill {
        return out + &own + &names;
    }
    if iface.is_some() {
        out += "pass out quick proto { icmp icmp6 } all keep state\n";
    }
    out += &own;
    out += "pass out quick inet proto udp from any port 68 to any port 67 no state\n";
    out += "pass in quick inet proto udp from any port 67 to any port 68 no state\n";
    out += "pass out quick inet6 proto udp from any port 546 to any port 547 no state\n";
    out += "pass in quick inet6 proto udp from any port 547 to any port 546 no state\n";
    out += "pass quick inet6 proto icmp6 all icmp6-type { 133 134 135 136 137 } no state\n";
    out += &names;
    for (family, nets) in [("inet", &LAN[..]), ("inet6", &LAN6[..])] {
        let nets = nets.join(" ");
        out += &format!("pass out quick {family} from any to {{ {nets} }} no state\n");
        out += &format!("pass in quick {family} from {{ {nets} }} to any no state\n");
    }
    out += "pass out quick inet from any to 255.255.255.255 no state\n";
    out += "block return out quick all\n";
    out += "block drop in quick all\n";
    out
}

pub fn net(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    let (a, l) = (a.parse::<IpAddr>().ok()?, l.parse::<u8>().ok()?);
    (l <= if a.is_ipv4() { 32 } else { 128 }).then_some((a, l))
}

pub fn halves((a, l): (IpAddr, u8)) -> Option<[(IpAddr, u8); 2]> {
    match a {
        IpAddr::V4(v) if l < 32 => Some([(a, l + 1), (IpAddr::V4((u32::from(v) | 1 << (31 - l)).into()), l + 1)]),
        IpAddr::V6(v) if l < 128 => Some([(a, l + 1), (IpAddr::V6((u128::from(v) | 1 << (127 - l)).into()), l + 1)]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_net_splits_in_two() {
        let show = |s: &str| halves(net(s).unwrap()).map(|h| h.map(|(a, l)| format!("{a}/{l}")).join(" "));
        assert_eq!(show("192.168.1.0/24").unwrap(), "192.168.1.0/25 192.168.1.128/25");
        assert_eq!(show("fd00::/8").unwrap(), "fd00::/9 fd80::/9");
        assert_eq!(show("1.1.1.1/32"), None);
        assert!(net("1.1.1.1/33").is_none() && net("x/8").is_none());
    }

    #[test]
    fn the_tunnel_takes_every_address_but_the_first_block() {
        let size = |l: &[&str]| l.iter().map(|n| 1u128 << (32 - u32::from(net(n).unwrap().1))).sum::<u128>();
        assert_eq!(size(&ALL), (1 << 32) - (1 << 24));
        assert!(ALL.iter().chain(&ALL6).all(|n| !net(n).unwrap().0.is_unspecified()));
    }

    #[test]
    fn names_never_leave_past_the_tunnel() {
        let rules = wall(Some("utun4"), true, true);
        let at = |what: &str| rules.lines().position(|l| l.contains(what)).unwrap();
        assert!(at("on utun4") < at("port 53\n".trim()) && at("group 7590") < at("to any port 53"));
        assert!(at("to any port 53") < at("192.168.0.0/16"));
        assert!(at("route-to (utun4 172.19.0.2) inet proto") < at("block return out quick proto { tcp udp }"));
        let shut = wall(None, true, true);
        assert!(!shut.contains("utun") && !shut.contains("{ icmp icmp6 }"));
        let open = wall(Some("utun4"), false, false);
        assert!(
            open.contains("group 7590") && open.ends_with("to any port 53\n") && !open.contains("inet6") && !open.contains("quick all\n")
        );
        assert!(rules.ends_with("block return out quick all\nblock drop in quick all\n"));
    }
}
