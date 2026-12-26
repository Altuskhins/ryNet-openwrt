use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rv_core::engine::{Engine, Out, RouteEvent};
use rv_rules::{Network, RouteCtx};
use tokio::sync::watch;

use crate::config::{DevicePolicy, INBOUND_TPROXY_PROXY, RuntimeConfig, SplitRule};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Unknown,
    Direct,
    MainProxy,
    Split(String),
    Block,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReloadInvalidation {
    pub cancelled: usize,
    pub kept_direct: usize,
    pub kept_other: usize,
}

struct ActiveConn {
    src: SocketAddr,
    dst: Option<SocketAddr>,
    is_udp: bool,
    inbound: &'static str,
    domain: Option<String>,
    route: RouteKind,
    cancel: watch::Sender<bool>,
}

#[derive(Default)]
struct Inner {
    conns: HashMap<u64, ActiveConn>,
    by_src: HashMap<(bool, SocketAddr), Vec<u64>>,
}

#[derive(Clone, Default)]
pub struct ConnRegistry {
    next_id: Arc<AtomicU64>,
    inner: Arc<Mutex<Inner>>,
}

pub struct ConnGuard {
    id: u64,
    src_key: (bool, SocketAddr),
    registry: ConnRegistry,
    rx: watch::Receiver<bool>,
}

impl ConnGuard {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await
    }

    #[cfg(test)]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.conns.remove(&self.id);
        if let Some(ids) = inner.by_src.get_mut(&self.src_key) {
            ids.retain(|&i| i != self.id);
            if ids.is_empty() {
                inner.by_src.remove(&self.src_key);
            }
        }
    }
}

impl ConnRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn register(
        &self,
        src: SocketAddr,
        dst: Option<SocketAddr>,
        is_udp: bool,
        inbound: &'static str,
    ) -> ConnGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = watch::channel(false);
        let initial_route = if inbound == INBOUND_TPROXY_PROXY {
            RouteKind::MainProxy
        } else {
            RouteKind::Unknown
        };
        let src_key = (is_udp, src);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.conns.insert(
            id,
            ActiveConn {
                src,
                dst,
                is_udp,
                inbound,
                domain: None,
                route: initial_route,
                cancel: tx,
            },
        );
        inner.by_src.entry(src_key).or_default().push(id);
        ConnGuard {
            id,
            src_key,
            registry: self.clone(),
            rx,
        }
    }

    pub fn note_route(&self, ev: &RouteEvent) {
        let Some(src) = ev.src else { return };
        let is_udp = ev.network.eq_ignore_ascii_case("udp");
        let kind = match ev.action {
            "direct" => RouteKind::Direct,
            "block" => RouteKind::Block,
            _ => {
                if ev.via.starts_with("rynet-app") {
                    RouteKind::Split(ev.via.clone())
                } else {
                    RouteKind::MainProxy
                }
            }
        };

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ids) = inner.by_src.get(&(is_udp, src)).cloned() else {
            return;
        };
        let exact = ids.iter().copied().find(|id| {
            inner.conns.get(id).is_some_and(|c| c.dst == Some(ev.dst))
        });
        let target_id = exact.or_else(|| ids.last().copied());
        if let Some(id) = target_id
            && let Some(conn) = inner.conns.get_mut(&id)
        {
            conn.route = kind;
            if ev.domain.is_some() {
                conn.domain = ev.domain.clone();
            }
            if conn.dst.is_none() {
                conn.dst = Some(ev.dst);
            }
        }
    }

    /// Cancel active connections routed via the main proxy outbound (e.g. when auto-balancer
    /// switches to a faster/healthy server), while keeping direct and dedicated split-server
    /// connections completely intact.
    pub fn invalidate_main_proxy(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut cancelled = 0;
        for conn in inner.conns.values() {
            let is_main = matches!(conn.route, RouteKind::MainProxy)
                || (matches!(conn.route, RouteKind::Unknown) && conn.inbound == INBOUND_TPROXY_PROXY);
            if is_main {
                conn.cancel.send_replace(true);
                cancelled += 1;
            }
        }
        cancelled
    }

    /// Surgically cancel only connections whose routing changed across a hot-reload:
    /// - Devices whose policy or device split rule was added/removed/changed are cancelled
    ///   immediately (both IPv4 and IPv6) so their new policy takes effect right away.
    /// - Direct connections of unchanged devices are preserved unless the new engine itself
    ///   now routes that specific flow away from `Out::Direct`.
    /// - MainProxy connections are cancelled if the main server/transport changed or if the
    ///   new engine no longer routes them to proxy.
    /// - Split connections are cancelled only if their target server or split rules changed.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn invalidate_on_reload(
        &self,
        old_cfg: &RuntimeConfig,
        new_cfg: &RuntimeConfig,
        new_engine: &Engine,
    ) -> ReloadInvalidation {
        let neighbors = crate::mac::collect_lan_neighbors();
        self.invalidate_on_reload_with_neighbors(old_cfg, new_cfg, new_engine, &neighbors)
    }

    pub fn invalidate_on_reload_with_neighbors(
        &self,
        old_cfg: &RuntimeConfig,
        new_cfg: &RuntimeConfig,
        new_engine: &Engine,
        ip_to_mac: &HashMap<IpAddr, String>,
    ) -> ReloadInvalidation {
        let (changed_nets, changed_macs) = collect_changed_clients(old_cfg, new_cfg);
        let direct_device_nets_and_macs = collect_direct_devices(new_cfg);

        let main_proxy_changed = main_proxy_differs(old_cfg, new_cfg);
        let routing_rules_changed = routing_rules_differ(old_cfg, new_cfg);
        let split_rules_changed = split_rules_differ(old_cfg, new_cfg);

        let old_split_map: HashMap<String, (String, String)> = old_cfg
            .split_targets()
            .into_iter()
            .map(|t| (t.tag, (t.sub_file, t.server)))
            .collect();
        let new_split_map: HashMap<String, (String, String)> = new_cfg
            .split_targets()
            .into_iter()
            .map(|t| (t.tag, (t.sub_file, t.server)))
            .collect();

        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = ReloadInvalidation::default();

        for conn in inner.conns.values() {
            let src_ip = conn.src.ip();
            let src_mac = ip_to_mac.get(&src_ip).map(String::as_str);

            let client_changed = ip_matches_any(src_ip, &changed_nets)
                || src_mac.is_some_and(|m| changed_macs.contains(m));

            let should_cancel = if client_changed {
                true
            } else {
                match &conn.route {
                    RouteKind::Direct => {
                        if !routing_rules_changed && !split_rules_changed {
                            false
                        } else if is_direct_device(src_ip, src_mac, &direct_device_nets_and_macs) {
                            false
                        } else {
                            let ctx = RouteCtx {
                                domain: conn.domain.as_deref(),
                                ip: conn.dst.map(|d| d.ip()),
                                source_ip: Some(src_ip),
                                port: conn.dst.map_or(0, |d| d.port()),
                                network: if conn.is_udp { Network::Udp } else { Network::Tcp },
                                protocol: None,
                                inbound_tag: Some(conn.inbound),
                                process: src_mac,
                            };
                            !matches!(new_engine.route(&ctx), Out::Direct)
                        }
                    }
                    RouteKind::MainProxy => {
                        if main_proxy_changed || split_rules_changed {
                            true
                        } else if routing_rules_changed {
                            let ctx = RouteCtx {
                                domain: conn.domain.as_deref(),
                                ip: conn.dst.map(|d| d.ip()),
                                source_ip: Some(src_ip),
                                port: conn.dst.map_or(0, |d| d.port()),
                                network: if conn.is_udp { Network::Udp } else { Network::Tcp },
                                protocol: None,
                                inbound_tag: Some(conn.inbound),
                                process: src_mac,
                            };
                            !matches!(new_engine.route(&ctx), Out::Proxy(_))
                        } else {
                            false
                        }
                    }
                    RouteKind::Split(old_tag) => {
                        split_rules_changed || old_split_map.get(old_tag) != new_split_map.get(old_tag)
                    }
                    RouteKind::Block => routing_rules_changed || split_rules_changed,
                    RouteKind::Unknown => main_proxy_changed && conn.inbound == INBOUND_TPROXY_PROXY,
                }
            };

            if should_cancel {
                conn.cancel.send_replace(true);
                stats.cancelled += 1;
            } else if matches!(conn.route, RouteKind::Direct) {
                stats.kept_direct += 1;
            } else {
                stats.kept_other += 1;
            }
        }

        stats
    }
}

fn device_key(d: &DevicePolicy) -> (String, String) {
    let mac = crate::nft::valid_mac(&d.mac).unwrap_or_default();
    let ip = d.ip.trim().to_string();
    (mac, ip)
}

fn device_sig(d: &DevicePolicy) -> (bool, String, String, String) {
    (
        d.enabled,
        d.policy.trim().to_string(),
        d.target_sub_file.trim().to_string(),
        d.target_server.trim().to_string(),
    )
}

fn split_rule_sig(r: &SplitRule) -> (bool, String, Vec<String>, Vec<String>, Vec<String>, Vec<String>, String, String, String) {
    (
        r.enabled,
        r.match_kind.trim().to_string(),
        r.entries.clone(),
        r.macs.iter().filter_map(|m| crate::nft::valid_mac(m)).collect(),
        r.src_ips.clone(),
        r.src_macs.iter().filter_map(|m| crate::nft::valid_mac(m)).collect(),
        r.action.trim().to_string(),
        r.target_sub_file.trim().to_string(),
        r.target_server.trim().to_string(),
    )
}

fn push_cidr_str(s: &str, out: &mut Vec<(IpAddr, u8)>) {
    if let Some(c) = crate::nft::parse_cidr(s) {
        out.push(c);
    }
}

fn collect_changed_clients(old_cfg: &RuntimeConfig, new_cfg: &RuntimeConfig) -> (Vec<(IpAddr, u8)>, HashSet<String>) {
    let mut nets: Vec<(IpAddr, u8)> = Vec::new();
    let mut macs: HashSet<String> = HashSet::new();

    let mut old_devs: HashMap<(String, String), (bool, String, String, String)> = HashMap::new();
    for d in &old_cfg.devices {
        old_devs.insert(device_key(d), device_sig(d));
    }
    let mut new_devs: HashMap<(String, String), (bool, String, String, String)> = HashMap::new();
    for d in &new_cfg.devices {
        new_devs.insert(device_key(d), device_sig(d));
    }

    for (k, sig) in &old_devs {
        if new_devs.get(k) != Some(sig) {
            if !k.0.is_empty() {
                macs.insert(k.0.clone());
            }
            push_cidr_str(&k.1, &mut nets);
        }
    }
    for (k, sig) in &new_devs {
        if old_devs.get(k) != Some(sig) {
            if !k.0.is_empty() {
                macs.insert(k.0.clone());
            }
            push_cidr_str(&k.1, &mut nets);
        }
    }

    let old_rules: Vec<_> = old_cfg.split_rules.iter().map(split_rule_sig).collect();
    let new_rules: Vec<_> = new_cfg.split_rules.iter().map(split_rule_sig).collect();
    if old_rules != new_rules {
        for r in old_cfg.split_rules.iter().chain(new_cfg.split_rules.iter()) {
            let sig = split_rule_sig(r);
            let in_both = old_rules.contains(&sig) && new_rules.contains(&sig);
            if in_both {
                continue;
            }
            for m in r.macs.iter().chain(r.src_macs.iter()) {
                if let Some(mac) = crate::nft::valid_mac(m) {
                    macs.insert(mac);
                }
            }
            if r.match_kind == "device" {
                for e in &r.entries {
                    push_cidr_str(e, &mut nets);
                }
            }
            for ip in &r.src_ips {
                push_cidr_str(ip, &mut nets);
            }
        }
    }

    (nets, macs)
}

fn collect_direct_devices(cfg: &RuntimeConfig) -> (Vec<(IpAddr, u8)>, HashSet<String>) {
    let mut nets = Vec::new();
    let mut macs = HashSet::new();
    for d in &cfg.devices {
        if d.enabled && d.policy == "direct" {
            if let Some(m) = crate::nft::valid_mac(&d.mac) {
                macs.insert(m);
            }
            push_cidr_str(&d.ip, &mut nets);
        }
    }
    (nets, macs)
}

fn is_direct_device(ip: IpAddr, mac: Option<&str>, direct: &(Vec<(IpAddr, u8)>, HashSet<String>)) -> bool {
    ip_matches_any(ip, &direct.0) || mac.is_some_and(|m| direct.1.contains(m))
}

fn ip_matches_any(ip: IpAddr, nets: &[(IpAddr, u8)]) -> bool {
    nets.iter().any(|&(net, prefix)| match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    })
}

fn main_proxy_differs(old: &RuntimeConfig, new: &RuntimeConfig) -> bool {
    old.active_sub != new.active_sub
        || old.active_server != new.active_server
        || old.sub_file != new.sub_file
        || old.chain_sub_file != new.chain_sub_file
        || old.chain_server != new.chain_server
        || old.fragment != new.fragment
        || old.fragment_length != new.fragment_length
        || old.fragment_interval != new.fragment_interval
        || old.keepalive != new.keepalive
        || old.server_dns != new.server_dns
        || old.custom_dns != new.custom_dns
        || old.ipv4_only != new.ipv4_only
}

fn routing_rules_differ(old: &RuntimeConfig, new: &RuntimeConfig) -> bool {
    old.scope != new.scope
        || old.routing_mode != new.routing_mode
        || old.sub_routing_file != new.sub_routing_file
        || old.custom_rules_file != new.custom_rules_file
        || old.proxy_domains != new.proxy_domains
        || old.proxy_subnets != new.proxy_subnets
        || old.direct_domains != new.direct_domains
        || old.direct_subnets != new.direct_subnets
        || old.remote_domain_lists != new.remote_domain_lists
        || old.remote_subnet_lists != new.remote_subnet_lists
        || old.sni_enabled != new.sni_enabled
        || old.sni_ports != new.sni_ports
        || old.sni_override_dest != new.sni_override_dest
        || old.sniff_exclude != new.sniff_exclude
        || old.sniff_bypass_delay_ms != new.sniff_bypass_delay_ms
        || old.quic_mode != new.quic_mode
}

fn split_rules_differ(old: &RuntimeConfig, new: &RuntimeConfig) -> bool {
    let o: Vec<_> = old.split_rules.iter().filter(|r| r.enabled).map(split_rule_sig).collect();
    let n: Vec<_> = new.split_rules.iter().filter(|r| r.enabled).map(split_rule_sig).collect();
    o != n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{INBOUND_TPROXY_RULES, RuntimeConfig};
    use rv_core::engine::Options;

    fn test_engine(cfg: &RuntimeConfig) -> Engine {
        let profile = rv_config::parse_subscription(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=none#DE-1",
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        let geo = rv_rules::GeoData::default();
        let opts = Options {
            user_rules: cfg.build_user_rules(),
            routing: cfg.effective_routing_mode(),
            ..Options::default()
        };
        Engine::new(&profile, &geo, None, &opts).unwrap()
    }

    fn route_ev(src: SocketAddr, dst: SocketAddr, domain: Option<&str>, action: &'static str, via: &str) -> RouteEvent {
        RouteEvent {
            src: Some(src),
            dst,
            domain: domain.map(str::to_string),
            network: "tcp",
            protocol: Some("tls"),
            inbound: Some(INBOUND_TPROXY_RULES.into()),
            action,
            via: via.into(),
        }
    }

    #[test]
    fn device_policy_change_cancels_only_that_device_including_ipv6() {
        let reg = ConnRegistry::new();
        let pixel_v4: SocketAddr = "192.168.1.197:50001".parse().unwrap();
        let pixel_v6: SocketAddr = "[fd46:1::197]:50002".parse().unwrap();
        let pc_v4: SocketAddr = "192.168.1.50:50003".parse().unwrap();
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();

        let g_pixel_v4 = reg.register(pixel_v4, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_pixel_v6 = reg.register(pixel_v6, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_pc_direct = reg.register(pc_v4, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_pc_proxy = reg.register("192.168.1.50:50004".parse().unwrap(), Some(dst), false, INBOUND_TPROXY_RULES);

        reg.note_route(&route_ev(pixel_v4, dst, Some("2ip.ru"), "direct", "direct"));
        reg.note_route(&route_ev(pixel_v6, dst, Some("2ip.ru"), "direct", "direct"));
        reg.note_route(&route_ev(pc_v4, dst, Some("vk.com"), "direct", "direct"));
        reg.note_route(&route_ev(
            "192.168.1.50:50004".parse().unwrap(),
            dst,
            Some("openai.com"),
            "proxy",
            "proxy",
        ));

        let old_cfg = RuntimeConfig {
            active_server: "DE-1".into(),
            proxy_domains: vec!["openai.com".into()],
            ..RuntimeConfig::default()
        };
        let mut new_cfg = old_cfg.clone();
        new_cfg.devices.push(DevicePolicy {
            name: "Pixel-9".into(),
            mac: "be:03:6b:d4:75:6a".into(),
            ip: "192.168.1.197".into(),
            policy: "server".into(),
            target_sub: "sota".into(),
            target_sub_file: "/etc/rynet/subs/sota.txt".into(),
            target_server: "BG-1".into(),
            enabled: true,
        });

        let mut neighbors = HashMap::new();
        neighbors.insert("192.168.1.197".parse().unwrap(), "be:03:6b:d4:75:6a".into());
        neighbors.insert("fd46:1::197".parse().unwrap(), "be:03:6b:d4:75:6a".into());
        neighbors.insert("192.168.1.50".parse().unwrap(), "aa:bb:cc:dd:ee:01".into());

        let eng = test_engine(&new_cfg);
        let res = reg.invalidate_on_reload_with_neighbors(&old_cfg, &new_cfg, &eng, &neighbors);

        assert!(g_pixel_v4.is_cancelled(), "pixel IPv4 direct conn must be cancelled");
        assert!(g_pixel_v6.is_cancelled(), "pixel IPv6 direct conn must be cancelled via MAC");
        assert!(!g_pc_direct.is_cancelled(), "unrelated PC direct conn must stay alive");
        assert!(!g_pc_proxy.is_cancelled(), "unrelated PC proxy conn must stay alive");
        assert_eq!(res.cancelled, 2);
        assert_eq!(res.kept_direct, 1);
        assert_eq!(res.kept_other, 1);
    }

    #[test]
    fn server_switch_keeps_direct_and_split_connections_alive() {
        let reg = ConnRegistry::new();
        let pc: SocketAddr = "192.168.1.50:51001".parse().unwrap();
        let pc_vpn: SocketAddr = "192.168.1.50:51002".parse().unwrap();
        let pixel_split: SocketAddr = "192.168.1.197:51003".parse().unwrap();
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();

        let g_direct = reg.register(pc, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_proxy = reg.register(pc_vpn, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_split = reg.register(pixel_split, Some(dst), false, INBOUND_TPROXY_RULES);

        reg.note_route(&route_ev(pc, dst, Some("vk.com"), "direct", "direct"));
        reg.note_route(&route_ev(pc_vpn, dst, Some("openai.com"), "proxy", "proxy"));
        reg.note_route(&route_ev(pixel_split, dst, Some("2ip.ru"), "proxy", "rynet-app0"));

        let mut old_cfg = RuntimeConfig {
            active_server: "DE-1".into(),
            proxy_domains: vec!["openai.com".into()],
            ..RuntimeConfig::default()
        };
        old_cfg.devices.push(DevicePolicy {
            name: "Pixel-9".into(),
            mac: "be:03:6b:d4:75:6a".into(),
            ip: "192.168.1.197".into(),
            policy: "server".into(),
            target_sub: "sota".into(),
            target_sub_file: "/etc/rynet/subs/sota.txt".into(),
            target_server: "BG-1".into(),
            enabled: true,
        });
        let mut new_cfg = old_cfg.clone();
        new_cfg.active_server = "FI-1".into();

        let eng = test_engine(&new_cfg);
        let res = reg.invalidate_on_reload_with_neighbors(&old_cfg, &new_cfg, &eng, &HashMap::new());

        assert!(!g_direct.is_cancelled(), "direct conn must survive main server change");
        assert!(g_proxy.is_cancelled(), "main proxy conn must switch to new server");
        assert!(!g_split.is_cancelled(), "dedicated split server conn must survive main server change");
        assert_eq!(res.cancelled, 1);
        assert_eq!(res.kept_direct, 1);
        assert_eq!(res.kept_other, 1);
    }

    #[test]
    fn adding_proxy_domain_cancels_only_matching_direct_conn() {
        let reg = ConnRegistry::new();
        let c1: SocketAddr = "192.168.1.50:52001".parse().unwrap();
        let c2: SocketAddr = "192.168.1.50:52002".parse().unwrap();
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();

        let g_vk = reg.register(c1, Some(dst), false, INBOUND_TPROXY_RULES);
        let g_gpt = reg.register(c2, Some(dst), false, INBOUND_TPROXY_RULES);
        reg.note_route(&route_ev(c1, dst, Some("vk.com"), "direct", "direct"));
        reg.note_route(&route_ev(c2, dst, Some("chatgpt.com"), "direct", "direct"));

        let old_cfg = RuntimeConfig::default();
        let mut new_cfg = old_cfg.clone();
        new_cfg.proxy_domains = vec!["chatgpt.com".into()];

        let eng = test_engine(&new_cfg);
        let res = reg.invalidate_on_reload_with_neighbors(&old_cfg, &new_cfg, &eng, &HashMap::new());

        assert!(!g_vk.is_cancelled(), "vk.com stays direct and must not drop");
        assert!(g_gpt.is_cancelled(), "chatgpt.com moved to proxy and must reconnect");
        assert_eq!(res.cancelled, 1);
        assert_eq!(res.kept_direct, 1);
    }
}
