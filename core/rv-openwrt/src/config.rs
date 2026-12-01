use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const INBOUND_TPROXY_PROXY: &str = "tproxy-proxy";
pub const INBOUND_TPROXY_RULES: &str = "tproxy-rules";
pub const INBOUND_SOCKS: &str = "socks";

pub const DEFAULT_GEO_DIR: &str = "/tmp/rynet/geo";
pub const DEFAULT_SUBS_DIR: &str = "/etc/rynet/subs";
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
    /// "proxy_all" | "selective" | "direct" | "default"
    pub policy: String,
    pub enabled: bool,
}

impl Default for DevicePolicy {
    fn default() -> Self {
        Self { name: String::new(), mac: String::new(), ip: String::new(), policy: "default".into(), enabled: true }
    }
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
    pub auto_subs: Vec<AutoSubSource>,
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
    pub dnsmasq_nftset: bool,
    pub ipv4_only: bool,
    pub socks_enabled: bool,
    pub socks_listen: String,
    pub socks_port: u16,
    pub server_dns: String,
    pub custom_dns: Vec<String>,
    pub fragment: bool,
    pub fragment_length: String,
    pub fragment_interval: String,
    pub log_level: String,
    pub geo_dir: String,
    pub control_sock: String,
    pub custom_rules_file: String,
    pub proxy_domains: Vec<String>,
    pub proxy_subnets: Vec<String>,
    pub direct_domains: Vec<String>,
    pub direct_subnets: Vec<String>,
    pub remote_domain_lists: Vec<String>,
    pub remote_subnet_lists: Vec<String>,
    pub devices: Vec<DevicePolicy>,
    pub server_ips: Vec<IpAddr>,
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
            auto_subs: Vec::new(),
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
            dnsmasq_nftset: false,
            ipv4_only: false,
            socks_enabled: false,
            socks_listen: "127.0.0.1".into(),
            socks_port: 10808,
            server_dns: "auto".into(),
            custom_dns: Vec::new(),
            fragment: false,
            fragment_length: "100-200".into(),
            fragment_interval: "10-20".into(),
            log_level: "info".into(),
            geo_dir: DEFAULT_GEO_DIR.into(),
            control_sock: DEFAULT_CONTROL_SOCK.into(),
            custom_rules_file: DEFAULT_CUSTOM_RULES.into(),
            proxy_domains: Vec::new(),
            proxy_subnets: Vec::new(),
            direct_domains: Vec::new(),
            direct_subnets: Vec::new(),
            remote_domain_lists: Vec::new(),
            remote_subnet_lists: Vec::new(),
            devices: Vec::new(),
            server_ips: Vec::new(),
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

    pub fn tune_json(&self) -> Value {
        let mut v = serde_json::json!({
            "serverDns": self.normalized_server_dns(),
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
        v
    }

    pub fn sub_routing_json(&self) -> Option<Value> {
        if self.sub_routing_file.is_empty() {
            return None;
        }
        std::fs::read_to_string(&self.sub_routing_file).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).filter(Value::is_object)
    }

    /// Translate router-friendly lists + remote lists + optional custom Mihomo rules into rv-rules Mihomo syntax.
    pub fn build_user_rules(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        // Force-proxy TPROXY port always goes via PROXY (per-device proxy_all + proxy_subnets + dnsmasq nftset)
        lines.push(format!("INBOUND,{INBOUND_TPROXY_PROXY},PROXY"));

        // Explicit direct domains & subnets take priority over proxy lists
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

        // Proxy domains (SNI / Host)
        for entry in &self.proxy_domains {
            if let Some(rule) = domain_entry_to_mihomo(entry, "PROXY") {
                lines.push(rule);
            }
        }

        // Remote domain lists cached in geo_dir as geosite-<key>.list
        for url in &self.remote_domain_lists {
            let u = url.trim();
            if u.starts_with("https://") || u.starts_with("http://") {
                let key = rv_rules::mihomo::rule_set_key(u);
                lines.push(format!("GEOSITE,{key},PROXY"));
            }
        }

        // Proxy subnets
        for entry in &self.proxy_subnets {
            if let Some(rule) = subnet_entry_to_mihomo(entry, "PROXY") {
                lines.push(rule);
            }
        }

        // Remote subnet lists cached in geo_dir as geoip-<key>.list
        for url in &self.remote_subnet_lists {
            let u = url.trim();
            if u.starts_with("https://") || u.starts_with("http://") {
                let key = rv_rules::mihomo::rule_set_key(u);
                lines.push(format!("GEOIP,{key},PROXY"));
            }
        }

        // Optional custom raw Mihomo rules file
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

    pub fn is_auto(&self) -> bool {
        self.active_server == AUTO_SERVER_TAG || self.active_sub == AUTO_ALL_SUB
    }

    pub fn apply_tune(&self, profile: &mut rv_config::Profile) -> Result<(), String> {
        let dns_cfg = self.normalized_server_dns();
        if let Err(e) = rv_net::bootstrap::configure(&dns_cfg) {
            tracing::warn!("invalid server_dns {dns_cfg:?}: {e}; falling back to auto");
            let _ = rv_net::bootstrap::configure("auto");
        }
        rv_core::tune::Tune::from_json(&self.tune_json())?.apply(profile)?;
        Ok(())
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
            // Prefer the last live-selected server if recorded in /var/run/rynet/auto_selected.json
            let chosen = std::fs::read_to_string(DEFAULT_AUTO_SELECTED)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| {
                    let sid = v["sub_id"].as_str()?;
                    let srv = v["server"].as_str()?;
                    candidates.iter().find(|c| c.sub_id == sid && c.profile.remarks == srv)
                })
                .or_else(|| candidates.first())
                .ok_or_else(|| "в выбранных подписках нет рабочих серверов для автовыбора".to_string())?;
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

pub fn domain_entry_to_mihomo(raw: &str, target: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("geosite:") {
        return (!rest.is_empty()).then(|| format!("GEOSITE,{rest},{target}"));
    }
    if let Some(rest) = lower.strip_prefix("full:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN,{rest},{target}"));
    }
    if let Some(rest) = lower.strip_prefix("domain:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-SUFFIX,{rest},{target}"));
    }
    if let Some(rest) = lower.strip_prefix("keyword:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-KEYWORD,{rest},{target}"));
    }
    if let Some(rest) = s.strip_prefix("regexp:") {
        return (!rest.is_empty()).then(|| format!("DOMAIN-REGEX,{rest},{target}"));
    }
    let clean = lower.trim_start_matches("*.").trim_start_matches("+.").trim_start_matches('.');
    if clean.is_empty() || clean.contains(char::is_whitespace) {
        return None;
    }
    Some(format!("DOMAIN-SUFFIX,{clean},{target}"))
}

pub fn subnet_entry_to_mihomo(raw: &str, target: &str) -> Option<String> {
    let s = raw.split('#').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(code) = lower.strip_prefix("geoip:") {
        return (!code.is_empty()).then(|| format!("GEOIP,{code},{target}"));
    }
    let (ip, prefix) = crate::nft::parse_cidr(s)?;
    match ip {
        IpAddr::V4(v4) => Some(format!("IP-CIDR,{v4}/{prefix},{target}")),
        IpAddr::V6(v6) => Some(format!("IP-CIDR6,{v6}/{prefix},{target}")),
    }
}

/// Extract plain domain suffixes suitable for dnsmasq nftset rules.
pub fn plain_domains_for_dnsmasq(cfg: &RuntimeConfig) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if out.len() >= 4096 {
            return;
        }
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
            && !out.iter().any(|x| x == dom)
        {
            out.push(dom.to_string());
        }
    };
    for d in &cfg.proxy_domains {
        push(d);
    }
    // Also include remote domain lists if already downloaded in geo_dir (capped at 4096 entries to keep dnsmasq light)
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
}
