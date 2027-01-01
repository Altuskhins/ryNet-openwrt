use super::*;

pub type DialHook = std::sync::Arc<dyn Fn(&str, bool) + Send + Sync>;

#[derive(Clone, Default)]
pub struct Gateway {
    pub fake_ip_filter: Vec<String>,
    pub on_dial: Option<DialHook>,
    pub sniff_ports: Vec<(u16, u16)>,
    pub remote_resolve: bool,
}

pub(super) struct State {
    fake_filter: Option<Router>,
    on_dial: Option<DialHook>,
    sniff_ports: Vec<(u16, u16)>,
    remote_resolve: bool,
}

impl State {
    pub(super) fn new(g: &Gateway, geo: &GeoData) -> Result<Self, Error> {
        let fake_filter = if g.fake_ip_filter.is_empty() {
            None
        } else {
            let rule = serde_json::json!({ "rules": [{ "type": "field", "domain": g.fake_ip_filter, "outboundTag": "dns" }] });
            Some(Router::new(&rule, geo).map_err(|e| Error::Config(format!("fake-ip-filter: {e}")))?)
        };
        Ok(Self { fake_filter, on_dial: g.on_dial.clone(), sniff_ports: g.sniff_ports.clone(), remote_resolve: g.remote_resolve })
    }
}

pub(super) fn sticky_index(ctx: &RouteCtx<'_>, n: usize) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    ctx.source.map(|s| s.ip()).hash(&mut h);
    match ctx.domain {
        Some(d) => {
            let d = d.trim_end_matches('.');
            let cut = d.rmatch_indices('.').nth(1).map_or(0, |(i, _)| i + 1);
            d[cut..].to_ascii_lowercase().hash(&mut h);
        }
        None => ctx.ip.hash(&mut h),
    }
    (h.finish() % n as u64) as usize
}

impl Engine {
    pub(super) fn sniffs(&self, port: u16) -> bool {
        self.gateway.as_ref().is_none_or(|g| g.sniff_ports.is_empty() || g.sniff_ports.iter().any(|(a, b)| (*a..=*b).contains(&port)))
    }

    pub(super) fn resolves_here(&self) -> bool {
        self.ipv4_only && !self.gateway.as_ref().is_some_and(|g| g.remote_resolve)
    }

    pub(super) fn gateway_fakes(&self, name: &str) -> Option<bool> {
        self.gateway.as_ref()?.fake_filter.as_ref().map(|f| !f.domain_goes_to(name, "dns"))
    }

    pub(super) fn gateway_dialed(&self, tag: &str, ok: bool) {
        if let Some(f) = self.gateway.as_ref().and_then(|g| g.on_dial.as_ref()) {
            f(tag, ok);
        }
    }

    fn managed(&self, tag: &str) -> bool {
        matches!(self.strategies.get(tag), Some(crate::balance::Strategy::Managed { .. }))
    }

    pub(super) fn failover_order(&self, tag: &str) -> Vec<(String, Rc<Proxy>)> {
        if self.managed(tag) {
            let choices = self.choices.borrow();
            let proxy = |(t, o): &(String, Out)| if let Out::Proxy(p) = o { Some((t.clone(), p.clone())) } else { None };
            return choices.get(tag).into_iter().flatten().filter_map(proxy).collect();
        }
        self.candidates.get(tag).cloned().unwrap_or_default()
    }

    pub fn explain(&self, ctx: &RouteCtx<'_>) -> (&'static str, Option<String>, Option<String>) {
        let (out, t) = self.route_tagged(ctx);
        let kind = match out {
            Out::Proxy(_) => "proxy",
            Out::Direct => "direct",
            Out::Block => "block",
        };
        (kind, t.balancer, t.last)
    }

    pub fn set_choices(&self, tag: &str, tags: &[String]) -> bool {
        if !self.managed(tag) {
            return false;
        }
        let list: Vec<_> = tags.iter().filter_map(|t| self.outs.get(t).map(|o| (t.clone(), o.clone()))).collect();
        let same = |old: &Vec<(String, Out)>| old.len() == list.len() && old.iter().zip(&list).all(|(a, b)| a.0 == b.0);
        if self.choices.borrow().get(tag).is_some_and(same) {
            return false;
        }
        self.balancers.borrow_mut().remove(tag);
        self.choices.borrow_mut().insert(tag.to_string(), list);
        self.udp_routes.borrow_mut().clear();
        true
    }

    pub async fn connect_via(&self, tag: &str, host: &str, port: u16) -> Result<BoxStream, Error> {
        let ctx = RouteCtx::new(Some(host), None, port, Network::Tcp);
        let out = if self.strategies.contains_key(tag) {
            self.balance_choice(tag, &ctx).map(|(_, o)| o).or_else(|| self.outs.get(self.fallbacks.get(tag)?).cloned())
        } else {
            self.outs.get(tag).cloned()
        };
        match out {
            Some(Out::Proxy(p)) => self.dial(&p, Address::Domain(host.to_string()), port, None).await,
            Some(Out::Direct) => {
                let ips = self.resolve_addresses(host).await?;
                Ok(Box::new(rv_net::dial_tcp_resolved(ips, port, &self.direct_dial).await?))
            }
            _ => Err(Error::Io(io::Error::new(io::ErrorKind::NotFound, format!("no usable outbound {tag}")))),
        }
    }

    pub async fn probe(&self, tag: &str, url: &crate::ping::ProbeUrl) -> Option<Duration> {
        match self.outs.get(tag)? {
            Out::Proxy(p) => crate::ping::probe_observatory(p, url).await,
            _ => None,
        }
    }
}

#[cfg(all(test, feature = "router"))]
mod tests {
    use super::*;

    fn gateway(on_dial: Option<DialHook>) -> Engine {
        let server = |tag: &str| {
            serde_json::json!({"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": "192.0.2.1", "port": 443,
                "users": [{"id": "9205c503-358f-4d8d-a081-20c98eddf64a", "encryption": "none"}]}]}})
        };
        let text = serde_json::json!({
            "outbounds": [{"tag": "REJECT", "protocol": "blackhole"}, {"tag": "DIRECT", "protocol": "freedom"}, server("Estonia"), server("Estonia 2")],
            "routing": {
                "balancers": [
                    {"tag": "ONE", "selector": ["Estonia"], "exact": true, "strategy": {"type": "managed"}},
                    {"tag": "BOTH", "selector": ["Estonia", "Estonia 2"], "exact": true, "strategy": {"type": "managed", "sticky": true}}
                ],
                "rules": [
                    {"type": "field", "sourceIP": ["192.168.1.9"], "outboundTag": "REJECT"},
                    {"type": "field", "domain": ["domain:one.test"], "balancerTag": "ONE"},
                    {"type": "field", "network": "tcp,udp", "balancerTag": "BOTH"}
                ]
            }
        });
        let p = rv_config::parse_subscription(&text.to_string()).unwrap().remove(0);
        let gateway = Gateway { fake_ip_filter: vec!["domain:lan".into()], on_dial, sniff_ports: vec![(80, 443)], remote_resolve: true };
        let opts = Options { ipv4_only: true, fake_dns: true, gateway: Some(gateway), ..Options::default() };
        Engine::new(&p, &GeoData::default(), None, &opts).unwrap()
    }

    fn ctx<'a>(source: &str, domain: Option<&'a str>, ip: Option<&str>) -> RouteCtx<'a> {
        RouteCtx {
            source: Some(format!("{source}:50000").parse().unwrap()),
            ..RouteCtx::new(domain, ip.map(|i| i.parse().unwrap()), 443, Network::Tcp)
        }
    }

    #[test]
    fn groups_take_exact_names_and_the_given_order() {
        let e = gateway(None);
        assert_eq!(e.candidates["ONE"].len(), 1);
        let last = |c: &RouteCtx<'_>| e.route_tagged(c).1.last.unwrap();
        assert_eq!(last(&ctx("192.168.1.2", Some("a.one.test"), None)), "Estonia");
        assert!(e.set_choices("ONE", &["Estonia 2".into(), "Estonia".into()]));
        assert!(!e.set_choices("ONE", &["Estonia 2".into(), "Estonia".into()]));
        assert_eq!(last(&ctx("192.168.1.2", Some("a.one.test"), None)), "Estonia 2");
        assert_eq!(e.failover_order("ONE").iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["Estonia 2", "Estonia"]);
        assert!(!e.set_choices("missing", &[]));
    }

    #[test]
    fn sticky_keeps_a_client_and_site_on_one_server() {
        let e = gateway(None);
        let last = |c: &RouteCtx<'_>| e.route_tagged(c).1.last.unwrap();
        for i in 2..40 {
            let from = format!("192.168.2.{i}");
            let first = last(&ctx(&from, Some("www.site.test"), None));
            assert_eq!(first, last(&ctx(&from, Some("CDN.site.test."), None)));
        }
        let used: std::collections::HashSet<_> = (2..40).map(|i| last(&ctx(&format!("192.168.2.{i}"), Some("site.test"), None))).collect();
        assert_eq!(used.len(), 2);
    }

    #[test]
    fn sources_lan_and_fake_filter() {
        let e = gateway(None);
        assert!(matches!(e.route(&ctx("192.168.1.9", Some("a.one.test"), None)), Out::Block));
        assert!(matches!(e.route(&ctx("192.168.1.2", None, Some("10.0.0.1"))), Out::Proxy(_)));
        assert!(e.fake_for("site.test", 0) && !e.fake_for("nas.lan", 0));
        assert!(e.sniffs(443) && !e.sniffs(25));
        assert!(!e.resolves_here());
    }

    #[test]
    fn dials_are_reported() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let to = seen.clone();
        let e = gateway(Some(std::sync::Arc::new(move |tag: &str, ok| to.lock().unwrap().push((tag.to_string(), ok)))));
        let Some(Out::Proxy(p)) = e.outs.get("Estonia 2").cloned() else { panic!() };
        e.observe_proxy(&p, None, 0);
        assert_eq!(*seen.lock().unwrap(), [("Estonia 2".to_string(), false)]);
    }
}
