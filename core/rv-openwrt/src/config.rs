use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const INBOUND_TPROXY_PROXY: &str = "tproxy-proxy";
pub const INBOUND_TPROXY_RULES: &str = "tproxy-rules";
pub const INBOUND_SOCKS: &str = "socks";

pub const DEFAULT_GEO_DIR: &str = "/tmp/rynet/geo";
pub const DEFAULT_SUBS_DIR: &str = "/etc/rynet/subs";
pub const DEFAULT_PLUGINS_DIR: &str = "/etc/rynet/plugins";
pub const DEFAULT_CONTROL_SOCK: &str = "/var/run/rynet/control.sock";
pub const DEFAULT_CUSTOM_RULES: &str = "/etc/rynet/custom_rules.txt";
pub const DEFAULT_AUTO_SELECTED: &str = "/var/run/rynet/auto_selected.json";

pub const AUTO_SERVER_TAG: &str = "__auto__";
pub const AUTO_ALL_SUB: &str = "__auto_all__";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoSubSource {
    pub id: String,
    pub name: String,
    pub file: String,
    pub routing_file: String,
}

#[derive(Clone, Debug)]
pub struct AutoCandidate {
    pub sub_id: String,
    pub sub_name: String,
    pub routing_file: String,
    pub profile: rv_config::Profile,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DevicePolicy {
    pub name: String,
    pub mac: String,
    pub ip: String,
    /// "proxy_all" | "selective" | "direct" | "server" | "default"
    pub policy: String,
    pub target_sub: String,
    pub target_sub_file: String,
    pub target_server: String,
    pub enabled: bool,
}

impl Default for DevicePolicy {
    fn default() -> Self {
        Self {
            name: String::new(),
            mac: String::new(),
            ip: String::new(),
            policy: "default".into(),
            target_sub: String::new(),
            target_sub_file: String::new(),
            target_server: String::new(),
            enabled: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// "domain" | "ip" | "device"
    pub match_kind: String,
    /// Domain entries, IP/CIDR/geoip entries, or device IP/CIDR entries
    pub entries: Vec<String>,
    /// Optional MAC addresses for device rules
    pub macs: Vec<String>,
    /// Optional source device IP/CIDR restriction for domain/ip rules
    pub src_ips: Vec<String>,
    /// Optional source device MAC restriction for domain/ip rules
    pub src_macs: Vec<String>,
    /// "server" | "proxy" | "direct" | "block"
    pub action: String,
    pub target_sub: String,
    pub target_sub_file: String,
    pub target_server: String,
}

impl Default for SplitRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            match_kind: "domain".into(),
            entries: Vec::new(),
            macs: Vec::new(),
            src_ips: Vec::new(),
            src_macs: Vec::new(),
            action: "server".into(),
            target_sub: String::new(),
            target_sub_file: String::new(),
            target_server: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitTarget {
    pub tag: String,
    pub sub_id: String,
    pub sub_file: String,
    pub server: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    /// "selective" | "devices_only" | "all_lan"
    pub scope: String,
    pub include_router: bool,
    /// "direct" | "subscription" | "smart" | "global" | "custom"
    pub routing_mode: String,
    pub active_sub: String,
    pub active_server: String,
    pub sub_file: String,
    pub sub_routing_file: String,
    pub auto_interval_secs: u64,
    pub auto_margin_ms: u32,
    pub auto_transports: Vec<String>,
    pub auto_skip_subs: Vec<String>,
    pub auto_skip_servers: Vec<String>,
    pub auto_subs: Vec<AutoSubSource>,
    pub ping_mode: String,
    pub ping_url: String,
    pub ping_timeout_ms: u64,
    pub ping_parallel: usize,
    pub chain_sub_file: String,
    pub chain_server: String,
    pub lan_ifaces: Vec<String>,
    pub tproxy_proxy_port: u16,
    pub tproxy_rules_port: u16,
    pub fwmark_tproxy: u32,
    pub fwmark_outbound: u32,
    pub fwmark_direct: u32,
    pub bypass_zapret: bool,
    pub route_table: u32,
    pub sni_enabled: bool,
    pub sni_ports: Vec<u16>,
    /// "sniff" | "block_matched" | "off"
    pub quic_mode: String,
    pub sni_override_dest: bool,
    pub sniff_exclude: Vec<String>,
    pub sniff_bypass_delay_ms: u64,
    pub dnsmasq_nftset: bool,
    /// Optional kernel-level geoip:ru direct bypass in selective/devices_only mode (OFF by default).
    pub bypass_ru_direct: bool,
    pub ipv4_only: bool,
    pub keepalive: bool,
    pub socks_enabled: bool,
    pub socks_listen: String,
    pub socks_port: u16,
    pub server_dns: String,
    pub custom_dns: Vec<String>,
    pub fragment: bool,
    pub fragment_length: String,
    pub fragment_interval: String,
    pub sub_headers: String,
    pub log_level: String,
    pub geo_dir: String,
    pub plugins_dir: String,
    pub control_sock: String,
    pub custom_rules_file: String,
    pub proxy_domains: Vec<String>,
    pub proxy_subnets: Vec<String>,
    pub direct_domains: Vec<String>,
    pub direct_subnets: Vec<String>,
    pub remote_domain_lists: Vec<String>,
    pub remote_subnet_lists: Vec<String>,
    pub split_rules: Vec<SplitRule>,
    pub devices: Vec<DevicePolicy>,
    pub server_ips: Vec<IpAddr>,
    /// Short-TTL DNS answers resolved during `prepare` and handed off to `serve` to avoid a duplicate lookup.
    pub server_hosts: HashMap<String, Vec<IpAddr>>,
    pub server_hosts_ts: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            scope: "selective".into(),
            include_router: false,
            routing_mode: "direct".into(),
            active_sub: String::new(),
            active_server: String::new(),
            sub_file: String::new(),
            sub_routing_file: String::new(),
            auto_interval_secs: 300,
            auto_margin_ms: 30,
            auto_transports: Vec::new(),
            auto_skip_subs: Vec::new(),
            auto_skip_servers: Vec::new(),
            auto_subs: Vec::new(),
            ping_mode: "proxy".into(),
            ping_url: String::new(),
            ping_timeout_ms: 3500,
            ping_parallel: 8,
            chain_sub_file: String::new(),
            chain_server: String::new(),
            lan_ifaces: vec!["br-lan".into()],
            tproxy_proxy_port: 12345,
            tproxy_rules_port: 12346,
            fwmark_tproxy: crate::protect::DEFAULT_TPROXY_MARK,
            fwmark_outbound: crate::protect::DEFAULT_OUTBOUND_MARK,
            fwmark_direct: crate::protect::DEFAULT_DIRECT_MARK,
            bypass_zapret: true,
            route_table: 105,
            sni_enabled: true,
            sni_ports: vec![80, 443],
            quic_mode: "sniff".into(),
            sni_override_dest: true,
            sniff_exclude: Vec::new(),
            sniff_bypass_delay_ms: 0,
            dnsmasq_nftset: false,
            bypass_ru_direct: false,
            ipv4_only: false,
            keepalive: false,
            socks_enabled: false,
            socks_listen: "127.0.0.1".into(),
            socks_port: 10808,
            server_dns: "auto".into(),
            custom_dns: Vec::new(),
            fragment: false,
            fragment_length: "100-200".into(),
            fragment_interval: "10-20".into(),
            sub_headers: String::new(),
            log_level: "info".into(),
            geo_dir: DEFAULT_GEO_DIR.into(),
            plugins_dir: DEFAULT_PLUGINS_DIR.into(),
            control_sock: DEFAULT_CONTROL_SOCK.into(),
            custom_rules_file: DEFAULT_CUSTOM_RULES.into(),
            proxy_domains: Vec::new(),
            proxy_subnets: Vec::new(),
            direct_domains: Vec::new(),
            direct_subnets: Vec::new(),
            remote_domain_lists: Vec::new(),
            remote_subnet_lists: Vec::new(),
            split_rules: Vec::new(),
            devices: Vec::new(),
            server_ips: Vec::new(),
            server_hosts: HashMap::new(),
            server_hosts_ts: 0,
        }
    }
}

impl RuntimeConfig {
    pub fn effective_outbound_mark(&self) -> u32 {
        let base = self.fwmark_outbound & crate::protect::BYPASS_MARK_MASK;
        let base = if base == 0 { crate::protect::DEFAULT_DIRECT_MARK } else { base };
        if self.bypass_zapret { self.fwmark_outbound | 0x4000_0000 | base } else { self.fwmark_outbound & !0x4000_0000 | base }
    }

    pub fn effective_direct_mark(&self) -> u32 {
        let low = self.fwmark_direct & crate::protect::BYPASS_MARK_MASK;
        if low == 0 { crate::protect::DEFAULT_DIRECT_MARK } else { low }
    }

    pub fn effective_routing_mode(&self) -> rv_core::engine::RoutingMode {
        match self.scope.as_str() {
            "selective" | "devices_only" => rv_core::engine::RoutingMode::Direct,
            _ => rv_core::engine::RoutingMode::from_name(&self.routing_mode).unwrap_or(rv_core::engine::RoutingMode::Subscription),
        }
    }

    pub fn normalized_server_dns(&self) -> String {
        let s = self.server_dns.trim();
        if s.is_empty() {
            return "auto".into();
        }
        match s {
            "auto" | "cloudflare" | "google" | "system" => s.to_string(),
            _ if s.starts_with("custom:") => s.to_string(),
            _ => format!("custom:{s}"),
        }
    }

    pub fn custom_system_dns_addrs(&self) -> Vec<std::net::SocketAddr> {
        let mut out = Vec::new();
        for raw in &self.custom_dns {
            let s = raw.trim();
            if s.is_empty() || s.contains("://") {
                continue;
            }
            if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
                if !out.contains(&sa) {
                    out.push(sa);
                }
            } else if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
                let sa = std::net::SocketAddr::new(ip, 53);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        out
    }

    /// Deduplicated list of distinct secondary VPN servers referenced by enabled split rules
    /// or per-device server policies, mapped to `rynet-app0`, `rynet-app1`, ...
    pub fn split_targets(&self) -> Vec<SplitTarget> {
        let mut out: Vec<SplitTarget> = Vec::new();
        let mut push = |sub_id: &str, sub_file: &str, server: &str| {
            let sub_file = sub_file.trim();
            let server = server.trim();
            if sub_file.is_empty() || server.is_empty() {
                return;
            }
            if out.iter().any(|t| t.sub_file == sub_file && t.server == server) {
                return;
            }
            let tag = format!("rynet-app{}", out.len());
            out.push(SplitTarget {
                tag,
                sub_id: sub_id.trim().to_string(),
                sub_file: sub_file.to_string(),
                server: server.to_string(),
            });
        };
        for d in &self.devices {
            if d.enabled && d.policy == "server" {
                push(&d.target_sub, &d.target_sub_file, &d.target_server);
            }
        }
        for r in &self.split_rules {
            if r.enabled && r.action == "server" {
                push(&r.target_sub, &r.target_sub_file, &r.target_server);
            }
        }
        out
    }

    pub fn split_tag_for(&self, targets: &[SplitTarget], sub_file: &str, server: &str) -> Option<String> {
        let sf = sub_file.trim();
        let sv = server.trim();
        targets.iter().find(|t| t.sub_file == sf && t.server == sv).map(|t| t.tag.clone())
    }

    pub fn split_tag_labels(&self) -> HashMap<String, String> {
        self.split_targets().into_iter().map(|t| (t.tag, t.server)).collect()
    }

    pub fn has_mac_split_rules(&self) -> bool {
        self.devices.iter().any(|d| d.enabled && d.policy == "server" && crate::nft::valid_mac(&d.mac).is_some())
            || self.split_rules.iter().any(|r| {
                r.enabled
                    && (r.macs.iter().any(|m| crate::nft::valid_mac(m).is_some())
                        || r.src_macs.iter().any(|m| crate::nft::valid_mac(m).is_some()))
            })
    }

    pub fn has_domain_split_rules(&self) -> bool {
        self.split_rules.iter().any(|r| r.enabled && r.match_kind == "domain")
    }

    /// Inbounds where local SNI sniffing + 500ms first-packet buffering can be skipped completely.
    pub fn sniff_skip_inbounds(&self) -> Vec<String> {
        if !self.sni_override_dest && !self.has_domain_split_rules() {
            vec![INBOUND_TPROXY_PROXY.to_string()]
        } else {
            Vec::new()
        }
    }

    /// Per-inbound TCP port allowlists for local SNI sniffing: on `tproxy-proxy`, when sniffing is
    /// only needed for `sni_override_dest` or domain split rules, restrict sniffing to `sni_ports`
    /// so server-first protocols (SSH, SMTP, MySQL) and custom TLS ports (e.g. cloudflared :7844)
    /// dial immediately with zero 500ms wait.
    pub fn sniff_inbound_ports(&self) -> HashMap<String, Vec<u16>> {
        let mut map = HashMap::new();
        if self.sni_enabled && (self.sni_override_dest || self.has_domain_split_rules()) {
            let ports: Vec<u16> = self.sni_ports.iter().copied().filter(|&p| p > 0).collect();
            let ports = if ports.is_empty() { vec![80, 443] } else { ports };
            map.insert(INBOUND_TPROXY_PROXY.to_string(), ports);
        }
        map
    }

    pub fn build_sniff_excludes(&self) -> Vec<rv_core::engine::SniffExclude> {
        let default_delay = self.sniff_bypass_delay_ms.min(5000);
        self.sniff_exclude
            .iter()
            .filter_map(|raw| parse_sniff_exclude(raw, default_delay))
            .collect()
    }

    pub fn tune_json_with_split(&self, include_split: bool) -> Value {
        let mut v = serde_json::json!({
            "serverDns": self.normalized_server_dns(),
            "ipv4Only": self.ipv4_only,
            "keepalive": self.keepalive,
        });
        if self.fragment {
            v["fragment"] = serde_json::json!({
                "length": self.fragment_length,
                "interval": self.fragment_interval,
            });
        }
        if !self.chain_sub_file.is_empty()
            && !self.chain_server.is_empty()
            && let Ok(text) = std::fs::read_to_string(&self.chain_sub_file)
        {
            v["chain"] = serde_json::json!({
                "config": text,
                "profile": self.chain_server,
            });
        }
        if include_split {
            let targets = self.split_targets();
            if !targets.is_empty() {
                let mut cache: HashMap<String, String> = HashMap::new();
                let mut arr = Vec::with_capacity(targets.len());
                for t in targets {
                    let text = if let Some(cached) = cache.get(&t.sub_file) {
                        Some(cached.clone())
                    } else if let Ok(body) = std::fs::read_to_string(&t.sub_file) {
                        cache.insert(t.sub_file.clone(), body.clone());
                        Some(body)
                    } else {
                        tracing::warn!("split target subscription file missing: {}", t.sub_file);
                        None
                    };
                    if let Some(cfg_text) = text {
                        arr.push(serde_json::json!({
                            "config": cfg_text,
                            "profile": t.server,
                            "tag": t.tag,
                        }));
                    } else {
                        // Fail-closed: keep tag mapped to a missing profile so Tune inserts Blackhole instead of leaking
                        arr.push(serde_json::json!({
                            "config": "{}",
                            "profile": "__missing__",
                            "tag": t.tag,
                        }));
                    }
                }
                v["servers"] = Value::Array(arr);
            }
        }
        v
    }

    #[allow(dead_code)]
    pub fn tune_json(&self) -> Value {
        self.tune_json_with_split(true)
    }

    pub fn sub_routing_json(&self) -> Option<Value> {
        if self.sub_routing_file.is_empty() {
            return None;
        }
        std::fs::read_to_string(&self.sub_routing_file).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).filter(Value::is_object)
    }

    /// Translate per-server split rules, device server policies, router lists, remote lists,
    /// and optional custom Mihomo rules into `rv-rules` Mihomo syntax.
    pub fn build_user_rules(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        let targets = self.split_targets();

        // 1. User-defined per-server / split routing rules (highest priority, evaluated in order)
        for r in &self.split_rules {
            if !r.enabled {
                continue;
            }
            let target = match r.action.as_str() {
                "server" => {
                    let Some(tag) = self.split_tag_for(&targets, &r.target_sub_file, &r.target_server) else {
                        continue;
                    };
                    tag
                }
                "proxy" => "PROXY".to_string(),
                "direct" => "DIRECT".to_string(),
                "block" => "REJECT".to_string(),
                _ => continue,
            };

            let src_conds = build_src_conds(&r.src_macs, &r.src_ips);
            match r.match_kind.as_str() {
                "device" => {
                    for m in &r.macs {
                        if let Some(mac) = crate::nft::valid_mac(m) {
                            lines.push(format!("PROCESS-NAME,{mac},{target}"));
                        }
                    }
                    for entry in &r.entries {
                        if let Some(cond) = src_cidr_cond(entry) {
                            lines.push(format!("{cond},{target}"));
                        }
                    }
                }
                "ip" => {
                    for entry in &r.entries {
                        if let Some(cond) = subnet_entry_cond(entry) {
                            emit_with_src(&mut lines, &src_conds, &cond, &target);
                        }
                    }
                }
                _ => {
                    // "domain"
                    for entry in &r.entries {
                        if let Some(cond) = domain_entry_cond(entry) {
                            emit_with_src(&mut lines, &src_conds, &cond, &target);
                        }
                    }
                }
            }
        }

        // 2. Per-device dedicated server policies (from Devices tab)
        for d in &self.devices {
            if !d.enabled || d.policy != "server" {
                continue;
            }
            let Some(tag) = self.split_tag_for(&targets, &d.target_sub_file, &d.target_server) else {
                continue;
            };
            if let Some(mac) = crate::nft::valid_mac(&d.mac) {
                lines.push(format!("PROCESS-NAME,{mac},{tag}"));
            }
            if let Some(cond) = src_cidr_cond(&d.ip) {
                lines.push(format!("{cond},{tag}"));
            }
        }

        // 3. Force-proxy TPROXY port always goes via main PROXY (per-device proxy_all + proxy_subnets + dnsmasq nftset)
        lines.push(format!("INBOUND,{INBOUND_TPROXY_PROXY},PROXY"));

        // 4. Explicit direct domains & subnets take priority over generic proxy lists
        for entry in &self.direct_domains {
            if let Some(rule) = domain_entry_to_mihomo(entry, "DIRECT") {
                lines.push(rule);
            }
        }
        for entry in &self.direct_subnets {
            if let Some(rule) = subnet_entry_to_mihomo(entry, "DIRECT") {
                lines.push(rule);
            }
        }

        // 5. Generic proxy domains (SNI / Host)
        for entry in &self.proxy_domains {
            if let Some(rule) = domain_entry_to_mihomo(entry, "PROXY") {
                lines.push(rule);
            }
        }

        // 6. Remote domain lists cached in geo_dir as geosite-<key>.list
        for url in &self.remote_domain_lists {
            let u = url.trim();
            if u.starts_with("https://") || u.starts_with("http://") {
                let key = rv_rules::mihomo::rule_set_key(u);
                lines.push(format!("GEOSITE,{key},PROXY"));
            }
        }

        // 7. Generic proxy subnets
        for entry in &self.proxy_subnets {
            if let Some(rule) = subnet_entry_to_mihomo(entry, "PROXY") {
                lines.push(rule);
            }
        }

        // 8. Remote subnet lists cached in geo_dir as geoip-<key>.list
        for url in &self.remote_subnet_lists {
            let u = url.trim();
            if u.starts_with("https://") || u.starts_with("http://") {
                let key = rv_rules::mihomo::rule_set_key(u);
                lines.push(format!("GEOIP,{key},PROXY"));
            }
        }

        // 9. Optional custom raw Mihomo rules file
        if !self.custom_rules_file.is_empty()
            && let Ok(custom) = std::fs::read_to_string(&self.custom_rules_file)
        {
            for l in custom.lines() {
                let t = l.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    lines.push(t.to_string());
                }
            }
        }

        lines.join("\n")
    }

    pub fn custom_non_direct_ip_entries(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.custom_rules_file.is_empty() {
            return out;
        }
        let Ok(text) = std::fs::read_to_string(&self.custom_rules_file) else {
            return out;
        };
        for raw in text.lines() {
            let t = raw.split('#').next().unwrap_or("").trim();
            if t.is_empty() {
                continue;
            }
            let parts: Vec<&str> = t.split(',').map(str::trim).collect();
            if parts.len() < 3 {
                continue;
            }
            let action = parts[2].to_ascii_uppercase();
            if action == "DIRECT" {
                continue;
            }
            let kind = parts[0].to_ascii_uppercase();
            if matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6") {
                out.push(parts[1].to_string());
            } else if kind == "GEOIP" && !parts[1].eq_ignore_ascii_case("private") {
                out.push(format!("geoip:{}", parts[1].to_ascii_lowercase()));
            }
        }
        out
    }

    /// DNS sets can miss cached answers, third-party DNS and entries above the
    /// configured limits. No suffix can rule out a CDN address in geoip:ru.
    pub fn ru_bypass_conflict_reason(&self) -> Option<String> {
        let enabled = if self.scope == "all_lan" { self.routing_mode == "smart" } else { self.bypass_ru_direct };
        if !enabled {
            return None;
        }
        let split = self.split_rules.iter().any(|r| {
            r.enabled && r.match_kind == "domain" && r.action != "direct" && !r.entries.is_empty()
        });
        let proxy = self.proxy_domains.iter().any(|e| domain_entry_to_mihomo(e, "PROXY").is_some())
            || self.remote_domain_lists.iter().any(|u| u.trim().starts_with("https://") || u.trim().starts_with("http://"));
        let custom = !self.custom_rules_file.is_empty()
            && std::fs::read_to_string(&self.custom_rules_file).is_ok_and(|text| {
                text.lines().any(|line| {
                    let rule = line.split('#').next().unwrap_or("").trim().to_ascii_uppercase();
                    let kind = rule.split(',').next().unwrap_or("").trim();
                    !rule.rsplit(',').next().is_some_and(|act| act.trim() == "DIRECT")
                        && (kind.starts_with("DOMAIN") || matches!(kind, "GEOSITE" | "RULE-SET")
                            || (matches!(kind, "AND" | "OR" | "NOT")
                                && (rule.contains("DOMAIN") || rule.contains("GEOSITE") || rule.contains("RULE-SET"))))
                })
            });
        (split || proxy || custom).then(|| {
            "Прямой обход geoip:ru в nftables отключён для проверки доменных правил. DNS-наборы могут содержать не все адреса.".into()
        })
    }

    pub fn is_auto(&self) -> bool {
        self.active_server == AUTO_SERVER_TAG || self.active_sub == AUTO_ALL_SUB
    }

    fn apply_tune_inner(&self, profile: &mut rv_config::Profile, include_split: bool) -> Result<(), String> {
        let dns_cfg = self.normalized_server_dns();
        if let Err(e) = rv_net::bootstrap::configure(&dns_cfg) {
            tracing::warn!("invalid server_dns {dns_cfg:?}: {e}; falling back to auto");
            let _ = rv_net::bootstrap::configure("auto");
        }
        rv_core::tune::Tune::from_json(&self.tune_json_with_split(include_split))?.apply(profile)?;
        if include_split {
            // Keep long-lived streaming / AI / gRPC / SSE / QUIC connections alive during
            // 180-300s quiet pauses, even if a subscription or QUIC default uses a shorter idle.
            const MIN_STREAM_IDLE_SECS: u64 = 300;
            profile.conn_idle = Some(profile.conn_idle.unwrap_or(MIN_STREAM_IDLE_SECS).max(MIN_STREAM_IDLE_SECS));
            for ob in &mut profile.outbounds {
                if !ob.kind.is_proxy() {
                    continue;
                }
                if ob.stream.sockopt.tcp_keepalive.is_none() {
                    ob.stream.sockopt.tcp_keepalive = Some((30, 10));
                }
                if let rv_config::Network::Hysteria(ref mut hs) = ob.stream.network {
                    hs.udp_idle_timeout = hs.udp_idle_timeout.max(MIN_STREAM_IDLE_SECS as u32);
                }
                if matches!(ob.kind, rv_config::OutboundKind::Hysteria2(_)) {
                    let q = ob.stream.finalmask.quic.get_or_insert_with(Default::default);
                    q.max_idle_timeout = q.max_idle_timeout.max(MIN_STREAM_IDLE_SECS);
                    if q.keep_alive_period == 0 {
                        q.keep_alive_period = 15;
                    }
                } else if let Some(ref mut q) = ob.stream.finalmask.quic {
                    q.max_idle_timeout = q.max_idle_timeout.max(MIN_STREAM_IDLE_SECS);
                    if q.keep_alive_period == 0 {
                        q.keep_alive_period = 15;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn apply_tune(&self, profile: &mut rv_config::Profile) -> Result<(), String> {
        self.apply_tune_inner(profile, true)
    }

    pub fn apply_tune_for_probe(&self, profile: &mut rv_config::Profile) -> Result<(), String> {
        self.apply_tune_inner(profile, false)
    }

    pub fn sub_routing_json_for(&self, path: &str) -> Option<Value> {
        if path.is_empty() {
            return None;
        }
        std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).filter(Value::is_object)
    }

    /// Collect all usable (non-placeholder, supported) candidate servers for auto-best selection.
    pub fn collect_auto_candidates(&self) -> Vec<AutoCandidate> {
        let mut sources: Vec<AutoSubSource> = self.auto_subs.clone();
        if sources.is_empty() && !self.sub_file.is_empty() {
            sources.push(AutoSubSource {
                id: self.active_sub.clone(),
                name: self.active_sub.clone(),
                file: self.sub_file.clone(),
                routing_file: self.sub_routing_file.clone(),
            });
        }
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for src in sources {
            if src.file.is_empty() {
                continue;
            }
            if self.active_sub == AUTO_ALL_SUB && self.auto_skip_subs.iter().any(|x| x == &src.id) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&src.file) else { continue };
            let Ok(profiles) = rv_config::parse_subscription(&text) else { continue };
            for p in profiles {
                if rv_core::describe::is_placeholder(&p) {
                    continue;
                }
                let supported = p.main_outbound().is_some_and(|o| !matches!(o.kind, rv_config::OutboundKind::Unsupported { .. }));
                if !supported {
                    continue;
                }
                if is_auto_skipped_server(&src.id, &p.remarks, &self.auto_skip_servers) {
                    continue;
                }
                let key = (src.id.clone(), p.remarks.clone());
                if !seen.insert(key) {
                    continue;
                }
                out.push(AutoCandidate {
                    sub_id: src.id.clone(),
                    sub_name: if src.name.is_empty() { src.id.clone() } else { src.name.clone() },
                    routing_file: src.routing_file.clone(),
                    profile: p,
                });
                if out.len() >= 64 {
                    return out;
                }
            }
        }
        out
    }

    pub fn load_profile(&self) -> Result<rv_config::Profile, String> {
        if self.is_auto() {
            let candidates = self.collect_auto_candidates();
            let chosen = std::fs::read_to_string(DEFAULT_AUTO_SELECTED)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| {
                    let sid = v["sub_id"].as_str()?;
                    let srv = v["server"].as_str()?;
                    candidates.iter().find(|c| c.sub_id == sid && c.profile.remarks == srv)
                })
                .or_else(|| candidates.first())
                .ok_or_else(|| "в выбранных подписках нет рабочих серверов для автовыбора (проверьте исключения)".to_string())?;
            let mut p = chosen.profile.clone();
            self.apply_tune(&mut p)?;
            return Ok(p);
        }
        let text = std::fs::read_to_string(&self.sub_file).map_err(|e| format!("subscription file {}: {e}", self.sub_file))?;
        let profiles = rv_config::parse_subscription(&text).map_err(|e| format!("parse subscription: {e}"))?;
        let mut p = if self.active_server.is_empty() {
            profiles.into_iter().find(|p| !rv_core::describe::is_placeholder(p)).ok_or("no usable server in subscription")?
        } else {
            rv_config::find_profile(&profiles, &self.active_server).ok_or_else(|| format!("server {:?} not found", self.active_server))?
        };
        self.apply_tune(&mut p)?;
        Ok(p)
    }

    pub fn geo_path(&self) -> PathBuf {
        Path::new(&self.geo_dir).to_path_buf()
    }
}

/// Check whether a candidate server should be excluded from auto-selection.
/// Each entry in `patterns` may be:
/// - `<sub_id>::<remarks>` for an exact subscription-scoped exclusion (trimmed, case-insensitive)
/// - `<substring>` for a case-insensitive substring match against `remarks` (supports UTF-8/emoji)
/// Lines starting with `#` or blank entries are ignored.
pub fn is_auto_skipped_server(sub_id: &str, remarks: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let rem_trimmed = remarks.trim();
    let rem_lower = rem_trimmed.to_lowercase();
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() || pat.starts_with('#') {
            continue;
        }
        if let Some((p_sub, p_srv)) = pat.split_once("::") {
            let p_sub = p_sub.trim();
            let p_srv = p_srv.trim();
            if p_sub == sub_id && (p_srv == rem_trimmed || p_srv.to_lowercase() == rem_lower) {
                return true;
            }
        } else if rem_lower.contains(&pat.to_lowercase()) {
            return true;
        }
    }
    false
}

fn build_src_conds(src_macs: &[String], src_ips: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for m in src_macs {
        if let Some(mac) = crate::nft::valid_mac(m) {
            out.push(format!("PROCESS-NAME,{mac}"));
        }
    }
    for ip in src_ips {
        if let Some(c) = src_cidr_cond(ip) {
            out.push(c);
        }
    }
    out
}

fn emit_with_src(lines: &mut Vec<String>, src_conds: &[String], cond: &str, target: &str) {
    if src_conds.is_empty() {
        lines.push(format!("{cond},{target}"));
    } else {
        for sc in src_conds {
            lines.push(format!("AND,(({sc}),({cond})),{target}"));
        }
    }
}

fn src_cidr_cond(raw: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let (ip, prefix) = crate::nft::parse_cidr(s)?;
    match ip {
        IpAddr::V4(v4) => Some(format!("SRC-IP-CIDR,{v4}/{prefix}")),
        IpAddr::V6(v6) => Some(format!("SRC-IP-CIDR6,{v6}/{prefix}")),
    }
}

fn domain_entry_cond(raw: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("geosite:") {
        return (!rest.is_empty()).then(|| format!("GEOSITE,{rest}"));
    }
    if let Some(rest) = lower.strip_prefix("full:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN,{rest}"));
    }
    if let Some(rest) = lower.strip_prefix("domain:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-SUFFIX,{rest}"));
    }
    if let Some(rest) = lower.strip_prefix("keyword:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-KEYWORD,{rest}"));
    }
    if let Some(rest) = s.strip_prefix("regexp:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-REGEX,{rest}"));
    }
    let clean = lower.trim_start_matches("*.").trim_start_matches("+.").trim_start_matches('.');
    if clean.is_empty() || clean.contains(char::is_whitespace) {
        return None;
    }
    Some(format!("DOMAIN-SUFFIX,{clean}"))
}

fn subnet_entry_cond(raw: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(code) = lower.strip_prefix("geoip:") {
        return (!code.is_empty()).then(|| format!("GEOIP,{code}"));
    }
    let (ip, prefix) = crate::nft::parse_cidr(s)?;
    match ip {
        IpAddr::V4(v4) => Some(format!("IP-CIDR,{v4}/{prefix}")),
        IpAddr::V6(v6) => Some(format!("IP-CIDR6,{v6}/{prefix}")),
    }
}

pub fn domain_entry_to_mihomo(raw: &str, target: &str) -> Option<String> {
    domain_entry_cond(raw).map(|c| format!("{c},{target}"))
}

pub fn subnet_entry_to_mihomo(raw: &str, target: &str) -> Option<String> {
    subnet_entry_cond(raw).map(|c| format!("{c},{target}"))
}

fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((a, b)) = s.split_once('-') {
        let p1 = a.trim().parse::<u16>().ok()?;
        let p2 = b.trim().parse::<u16>().ok()?;
        if p1 == 0 || p2 == 0 {
            return None;
        }
        return Some((p1.min(p2), p1.max(p2)));
    }
    let p = s.parse::<u16>().ok()?;
    (p > 0).then_some((p, p))
}

/// Parse a sniff exclusion entry:
/// - `198.41.192.0/24:7844` or `198.41.192.0/24:7844@250ms`
/// - `198.41.192.0/24` or `1.2.3.4`
/// - `[2606:4700::/32]:7844` or `2606:4700::/32`
/// - `:22` or `:22-25` or `port:7844@300ms`
pub fn parse_sniff_exclude(raw: &str, default_delay_ms: u64) -> Option<rv_core::engine::SniffExclude> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let (target, delay_ms) = if let Some((lhs, rhs)) = s.rsplit_once('@') {
        let d_str = rhs.trim().trim_end_matches("ms").trim_end_matches("MS").trim();
        let d = d_str.parse::<u64>().ok()?.min(5000);
        (lhs.trim(), d)
    } else {
        (s, default_delay_ms.min(5000))
    };
    if target.is_empty() {
        return None;
    }

    // Port-only forms: ":22", ":7844-7845", "port:22"
    if let Some(rest) = target
        .strip_prefix("port:")
        .or_else(|| target.strip_prefix("PORT:"))
        .or_else(|| target.strip_prefix(':'))
    {
        if !rest.contains(':') {
            let port_range = parse_port_range(rest)?;
            return Some(rv_core::engine::SniffExclude {
                net: None,
                port_range: Some(port_range),
                delay_ms,
            });
        }
    }

    // Bracketed IPv6 with optional port: "[2606:4700::/32]:7844"
    if let Some(rest) = target.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let net = crate::nft::parse_cidr(inside)?;
        let port_range = if after.is_empty() {
            None
        } else {
            Some(parse_port_range(after.strip_prefix(':')?)?)
        };
        return Some(rv_core::engine::SniffExclude {
            net: Some(net),
            port_range,
            delay_ms,
        });
    }

    // Unbracketed IPv6 / IPv6 CIDR (contains >= 2 colons)
    if target.bytes().filter(|&b| b == b':').count() >= 2 {
        let net = crate::nft::parse_cidr(target)?;
        return Some(rv_core::engine::SniffExclude {
            net: Some(net),
            port_range: None,
            delay_ms,
        });
    }

    // IPv4 / IPv4 CIDR with optional ":port" or ":start-end"
    if let Some((ip_part, port_part)) = target.split_once(':') {
        let net = crate::nft::parse_cidr(ip_part)?;
        let port_range = parse_port_range(port_part)?;
        return Some(rv_core::engine::SniffExclude {
            net: Some(net),
            port_range: Some(port_range),
            delay_ms,
        });
    }

    let net = crate::nft::parse_cidr(target)?;
    Some(rv_core::engine::SniffExclude {
        net: Some(net),
        port_range: None,
        delay_ms,
    })
}

fn extract_plain_domain(raw: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
    let dom = s
        .strip_prefix("domain:")
        .or_else(|| s.strip_prefix("full:"))
        .or_else(|| s.strip_prefix("*."))
        .or_else(|| s.strip_prefix("+."))
        .or_else(|| s.strip_prefix('.'))
        .unwrap_or(&s);
    if !dom.is_empty()
        && !dom.contains(':')
        && dom.len() <= 253
        && dom.contains('.')
        && dom.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !dom.starts_with('.')
        && !dom.ends_with('.')
        && !dom.contains("..")
    {
        Some(dom.to_string())
    } else {
        None
    }
}

/// Extract plain domain suffixes for `dns_rules4/6` (split rules & custom non-DIRECT domain rules).
pub fn plain_domains_for_dnsmasq_rules(cfg: &RuntimeConfig) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if out.len() >= 2048 {
            return;
        }
        if let Some(d) = extract_plain_domain(raw)
            && !out.iter().any(|x| x == &d)
        {
            out.push(d);
        }
    };
    for r in &cfg.split_rules {
        if !r.enabled || r.match_kind != "domain" || r.action == "direct" {
            continue;
        }
        for e in &r.entries {
            push(e);
        }
    }
    if !cfg.custom_rules_file.is_empty()
        && let Ok(text) = std::fs::read_to_string(&cfg.custom_rules_file)
    {
        for raw in text.lines() {
            let t = raw.split('#').next().unwrap_or("").trim();
            if t.is_empty() {
                continue;
            }
            let parts: Vec<&str> = t.split(',').map(str::trim).collect();
            if parts.len() >= 3
                && !parts[2].eq_ignore_ascii_case("DIRECT")
                && (parts[0].eq_ignore_ascii_case("DOMAIN") || parts[0].eq_ignore_ascii_case("DOMAIN-SUFFIX"))
            {
                push(parts[1]);
            }
        }
    }
    out
}

/// Extract plain domain suffixes suitable for dnsmasq `dns_proxy4/6` nftset rules.
pub fn plain_domains_for_dnsmasq(cfg: &RuntimeConfig) -> Vec<String> {
    let split_doms = plain_domains_for_dnsmasq_rules(cfg);
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if out.len() >= 4096 {
            return;
        }
        if let Some(dom) = extract_plain_domain(raw)
            && !split_doms.iter().any(|x| x == &dom)
            && !out.iter().any(|x| x == &dom)
        {
            out.push(dom);
        }
    };
    for d in &cfg.proxy_domains {
        push(d);
    }
    for url in &cfg.remote_domain_lists {
        let key = rv_rules::mihomo::rule_set_key(url.trim());
        let path = cfg.geo_path().join(format!("geosite-{key}.list"));
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                push(line);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_subnet_translation() {
        assert_eq!(domain_entry_to_mihomo("youtube.com", "PROXY").as_deref(), Some("DOMAIN-SUFFIX,youtube.com,PROXY"));
        assert_eq!(domain_entry_to_mihomo("*.instagram.com # comment", "PROXY").as_deref(), Some("DOMAIN-SUFFIX,instagram.com,PROXY"));
        assert_eq!(domain_entry_to_mihomo("full:api.openai.com", "PROXY").as_deref(), Some("DOMAIN,api.openai.com,PROXY"));
        assert_eq!(domain_entry_to_mihomo("keyword:discord", "PROXY").as_deref(), Some("DOMAIN-KEYWORD,discord,PROXY"));
        assert_eq!(domain_entry_to_mihomo("geosite:youtube", "PROXY").as_deref(), Some("GEOSITE,youtube,PROXY"));
        assert_eq!(subnet_entry_to_mihomo("1.2.3.4", "PROXY").as_deref(), Some("IP-CIDR,1.2.3.4/32,PROXY"));
        assert_eq!(subnet_entry_to_mihomo("91.108.56.0/22", "PROXY").as_deref(), Some("IP-CIDR,91.108.56.0/22,PROXY"));
        assert_eq!(subnet_entry_to_mihomo("2001:67c:4e8::/48", "PROXY").as_deref(), Some("IP-CIDR6,2001:67c:4e8::/48,PROXY"));
        assert_eq!(subnet_entry_to_mihomo("geoip:telegram", "PROXY").as_deref(), Some("GEOIP,telegram,PROXY"));
    }

    #[test]
    fn outbound_mark_zapret_toggle() {
        let mut c = RuntimeConfig::default();
        c.bypass_zapret = true;
        c.fwmark_outbound = 0x2d0;
        assert_eq!(c.effective_outbound_mark(), 0x4000_02d0);
        c.bypass_zapret = false;
        assert_eq!(c.effective_outbound_mark(), 0x0000_02d0);
    }

    #[test]
    fn normalizes_custom_server_and_engine_dns() {
        let mut cfg = RuntimeConfig::default();
        assert_eq!(cfg.normalized_server_dns(), "auto");
        cfg.server_dns = "9.9.9.9, https://dns.quad9.net/dns-query".into();
        assert_eq!(cfg.normalized_server_dns(), "custom:9.9.9.9, https://dns.quad9.net/dns-query");
        assert!(rv_net::bootstrap::configure(&cfg.normalized_server_dns()).is_ok());
        cfg.custom_dns = vec!["1.1.1.1".into(), "9.9.9.9:5353".into(), "https://dns.google/dns-query".into()];
        let addrs = cfg.custom_system_dns_addrs();
        assert_eq!(addrs, vec!["1.1.1.1:53".parse().unwrap(), "9.9.9.9:5353".parse().unwrap()]);
    }

    #[test]
    fn split_rules_dedup_targets_and_translate_cleanly() {
        let mut cfg = RuntimeConfig::default();
        cfg.devices.push(DevicePolicy {
            name: "Apple TV".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            ip: "192.168.1.40".into(),
            policy: "server".into(),
            target_sub: "s1".into(),
            target_sub_file: "/tmp/s1.txt".into(),
            target_server: "FI-1".into(),
            enabled: true,
        });
        cfg.split_rules.push(SplitRule {
            id: "r1".into(),
            name: "AI".into(),
            enabled: true,
            match_kind: "domain".into(),
            entries: vec!["openai.com".into(), "claude.ai".into()],
            action: "server".into(),
            target_sub: "s2".into(),
            target_sub_file: "/tmp/s2.txt".into(),
            target_server: "US-1".into(),
            ..Default::default()
        });
        cfg.split_rules.push(SplitRule {
            id: "r2".into(),
            name: "PC YouTube -> FI-1".into(),
            enabled: true,
            match_kind: "domain".into(),
            entries: vec!["youtube.com".into()],
            src_macs: vec!["11:22:33:44:55:66".into()],
            action: "server".into(),
            target_sub: "s1".into(),
            target_sub_file: "/tmp/s1.txt".into(),
            target_server: "FI-1".into(),
            ..Default::default()
        });
        let targets = cfg.split_targets();
        assert_eq!(targets.len(), 2, "FI-1 must be deduplicated across device and split rule");
        assert_eq!(targets[0].tag, "rynet-app0");
        assert_eq!(targets[0].server, "FI-1");
        assert_eq!(targets[1].tag, "rynet-app1");
        assert_eq!(targets[1].server, "US-1");
        assert!(cfg.has_mac_split_rules());

        let mihomo = cfg.build_user_rules();
        assert!(mihomo.contains("DOMAIN-SUFFIX,openai.com,rynet-app1"));
        assert!(mihomo.contains("AND,((PROCESS-NAME,11:22:33:44:55:66),(DOMAIN-SUFFIX,youtube.com)),rynet-app0"));
        assert!(mihomo.contains("PROCESS-NAME,aa:bb:cc:dd:ee:ff,rynet-app0"));
        assert!(mihomo.contains("SRC-IP-CIDR,192.168.1.40/32,rynet-app0"));

        let tr = rv_rules::mihomo::translate(
            &mihomo,
            &rv_rules::mihomo::Targets {
                direct: "direct".into(),
                reject: "block".into(),
                proxy: "proxy".into(),
                known: vec!["rynet-app0".into(), "rynet-app1".into()],
            },
        );
        assert!(tr.warnings.is_empty(), "unexpected warnings: {:?}", tr.warnings);
        let router = rv_rules::Router::new(&serde_json::json!({ "rules": tr.rules }), &Default::default()).unwrap();
        let c1 = rv_rules::RouteCtx {
            source: Some("192.168.1.99:12345".parse().unwrap()),
            domain: Some("chatgpt.openai.com"),
            ip: None,
            port: 443,
            network: rv_rules::Network::Tcp,
            protocol: Some("tls"),
            inbound_tag: Some(INBOUND_TPROXY_RULES),
            process: None,
        };
        assert_eq!(router.route(&c1), rv_rules::Decision::Outbound("rynet-app1".into()));

        let c2 = rv_rules::RouteCtx {
            source: Some("192.168.1.77:12345".parse().unwrap()),
            domain: Some("www.youtube.com"),
            ip: None,
            port: 443,
            network: rv_rules::Network::Tcp,
            protocol: Some("tls"),
            inbound_tag: Some(INBOUND_TPROXY_RULES),
            process: Some("11:22:33:44:55:66"),
        };
        assert_eq!(router.route(&c2), rv_rules::Decision::Outbound("rynet-app0".into()));
    }

    #[test]
    fn parses_sniff_exclusions_and_computes_inbound_sniff_policy() {
        let e1 = parse_sniff_exclude("198.41.192.0/24:7844 # cloudflared", 250).unwrap();
        assert_eq!(e1.net, Some(("198.41.192.0".parse().unwrap(), 24)));
        assert_eq!(e1.port_range, Some((7844, 7844)));
        assert_eq!(e1.delay_ms, 250);

        let e2 = parse_sniff_exclude("198.41.200.0/24:7844-7845@300ms", 0).unwrap();
        assert_eq!(e2.port_range, Some((7844, 7845)));
        assert_eq!(e2.delay_ms, 300);

        let e3 = parse_sniff_exclude(":22", 250).unwrap();
        assert_eq!(e3.net, None);
        assert_eq!(e3.port_range, Some((22, 22)));
        assert_eq!(e3.delay_ms, 250);

        let e4 = parse_sniff_exclude("[2606:4700::/32]:7844@150", 0).unwrap();
        assert_eq!(e4.net, Some(("2606:4700::".parse().unwrap(), 32)));
        assert_eq!(e4.port_range, Some((7844, 7844)));
        assert_eq!(e4.delay_ms, 150);

        let e5 = parse_sniff_exclude("2606:4700::/32", 0).unwrap();
        assert_eq!(e5.net, Some(("2606:4700::".parse().unwrap(), 32)));
        assert_eq!(e5.port_range, None);

        let mut cfg = RuntimeConfig::default();
        // Default: sni_enabled=true, sni_override_dest=true -> tproxy-proxy only sniffs sni_ports
        assert!(cfg.sniff_skip_inbounds().is_empty());
        assert_eq!(cfg.sniff_inbound_ports().get(INBOUND_TPROXY_PROXY), Some(&vec![80, 443]));

        // With sni_override_dest=false and no domain split rules -> tproxy-proxy skips sniffing completely
        cfg.sni_override_dest = false;
        assert_eq!(cfg.sniff_skip_inbounds(), vec![INBOUND_TPROXY_PROXY.to_string()]);
        assert!(cfg.sniff_inbound_ports().is_empty());
    }

    #[test]
    fn auto_skip_servers_matches_exact_sub_scoped_and_substrings() {
        let pats = vec![
            "# comment line".to_string(),
            "".to_string(),
            "sub_a::🇩🇪 ⚡ DE-1 ✨".to_string(),
            "RU-1".to_string(),
            "[lte]".to_string(),
            "🇷🇺".to_string(),
        ];
        // Exact sub-scoped match
        assert!(is_auto_skipped_server("sub_a", "🇩🇪 ⚡ DE-1 ✨", &pats));
        assert!(!is_auto_skipped_server("sub_b", "🇩🇪 ⚡ DE-1 ✨", &pats));
        // Case-insensitive substring & emoji match
        assert!(is_auto_skipped_server("sub_a", "🇷🇺 ⚡ 📺 RU-1 🏴‍☠️", &pats));
        assert!(is_auto_skipped_server("sub_a", "[LTE] DE-2 ✨", &pats));
        assert!(is_auto_skipped_server("sub_sota", "🇷🇺 Russia — proxy-1", &pats));
        // Normal European server is kept
        assert!(!is_auto_skipped_server("sub_a", "🇫🇮 ⚡ FI-1 ✨", &pats));
        assert!(!is_auto_skipped_server("sub_sota", "🇩🇪 Germany — proxy-1", &pats));
        // Comments do not match
        assert!(!is_auto_skipped_server("sub_a", "# comment line", &pats));
    }
}
