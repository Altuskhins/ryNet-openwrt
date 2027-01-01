use super::*;

impl Engine {
    pub fn new(profile: &Profile, geo: &GeoData, protect: Option<Protect>, opts: &Options) -> Result<Engine, Error> {
        Self::build(profile, geo, protect, opts, false)
    }

    pub fn inspect(profile: &Profile, geo: &GeoData, opts: &Options) -> Result<Value, Error> {
        Self::build(profile, geo, None, opts, true).map(|mut e| std::mem::take(&mut e.routing_view))
    }

    fn build(profile: &Profile, geo: &GeoData, protect: Option<Protect>, opts: &Options, inspect: bool) -> Result<Engine, Error> {
        let only_v4 = opts.ipv4_only.then(|| {
            let mut p = profile.clone();
            for ob in &mut p.outbounds {
                ob.stream.sockopt.family = rv_config::Family::V4 { force: true };
            }
            p
        });
        let profile = only_v4.as_ref().unwrap_or(profile);
        let mut warnings = Vec::new();
        let _regexes = rv_rules::RegexBudget::new(REGEX_BUDGET);
        rv_net::set_own_fake(|ip| crate::dns::fake::name_for(ip).is_some());
        let direct_tag = profile
            .outbounds
            .iter()
            .find(|o| matches!(&o.kind, OutboundKind::Freedom(f) if f.fragment.is_none()))
            .map(|o| o.tag.clone())
            .unwrap_or_else(|| "direct".into());
        let block_tag = profile
            .outbounds
            .iter()
            .find(|o| matches!(o.kind, OutboundKind::Blackhole { .. }))
            .map(|o| o.tag.clone())
            .unwrap_or_else(|| "block".into());
        let proxy_tag = profile.main_outbound().map(|o| o.tag.clone()).unwrap_or_else(|| "proxy".into());
        let balancer_tag = primary_balancer(profile);
        let balancer_tags = || profile.balancers().iter().filter_map(|b| b.get("tag").and_then(Value::as_str).map(str::to_owned));
        let own = opts.user_rules.as_str();
        let named = own.split([',', '\n']).map(|t| t.trim().to_string());
        let targets = rv_rules::mihomo::Targets {
            direct: direct_tag.clone(),
            reject: block_tag.clone(),
            proxy: proxy_tag.clone(),
            known: named.filter(|t| crate::tune::pinned(t)).collect::<std::collections::HashSet<_>>().into_iter().collect(),
        };
        let mut user = rv_rules::mihomo::translate(own, &targets);
        if let Some(b) = balancer_tag.as_deref() {
            redirect_proxy_to_balancer(&mut user.rules, &proxy_tag, b);
        }
        let user_domain_targets: std::collections::HashSet<String> = user
            .rules
            .iter()
            .filter(|r| r.get("domain").is_some())
            .filter_map(|r| r.get("outboundTag").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let user_router = Router::new(&serde_json::json!({ "rules": user.rules }), geo).map_err(|e| Error::Config(e.to_string()))?;
        warnings.extend(user.warnings.iter().map(|w| format!("свои правила: {w}")));
        let mut routing = profile.routing.clone().unwrap_or_else(|| serde_json::json!({ "rules": [] }));
        let own_rules = routing.get("rules").and_then(Value::as_array).is_some_and(|r| !r.is_empty());
        let happ = opts.sub_routing.as_ref().filter(|_| opts.routing == RoutingMode::Subscription && !own_rules);
        if let Some(ds) = happ.and_then(crate::happ::domain_strategy)
            && let Some(obj) = routing.as_object_mut()
        {
            obj.insert("domainStrategy".into(), Value::String(ds));
        }
        let sub_rules: Vec<Value> = match opts.routing {
            RoutingMode::Subscription if happ.is_some() => {
                let mut r = crate::happ::rules(
                    happ.unwrap_or(&Value::Null),
                    &crate::happ::Tags { direct: &direct_tag, proxy: &proxy_tag, block: &block_tag },
                );
                if let Some(b) = balancer_tag.as_deref() {
                    redirect_proxy_to_balancer(&mut r, &proxy_tag, b);
                }
                r
            }
            RoutingMode::Subscription => routing.get("rules").and_then(Value::as_array).cloned().unwrap_or_default(),
            RoutingMode::Smart => smart_rules(SMART_DIRECT, &proxy_tag, balancer_tag.as_deref()),
            RoutingMode::Global | RoutingMode::Custom => match balancer_tag.as_deref() {
                Some(b) => vec![serde_json::json!({ "type": "field", "network": "tcp,udp", "balancerTag": b })],
                None => vec![serde_json::json!({ "type": "field", "network": "tcp,udp", "outboundTag": proxy_tag })],
            },
            RoutingMode::Direct => vec![serde_json::json!({ "type": "field", "network": "tcp,udp", "outboundTag": direct_tag })],
        };
        let source = match opts.routing {
            RoutingMode::Subscription if happ.is_some() => {
                format!("happ global_proxy={}", crate::happ::global_proxy(happ.unwrap_or(&Value::Null)))
            }
            RoutingMode::Subscription if own_rules => "config".into(),
            RoutingMode::Subscription => "none".into(),
            RoutingMode::Smart => "smart".into(),
            RoutingMode::Global | RoutingMode::Custom => "global".into(),
            RoutingMode::Direct => "direct".into(),
        };
        let last = sub_rules
            .last()
            .and_then(|r| r.get("outboundTag").or_else(|| r.get("balancerTag")))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let lan: Vec<Value> = match opts.routing {
            _ if opts.gateway.is_some() => Vec::new(),
            RoutingMode::Smart => Vec::new(),
            _ => vec![serde_json::json!({ "type": "field", "ip": LAN_RANGES, "outboundTag": direct_tag })],
        };
        let rule_count = user.rules.len() + sub_rules.len();
        let built_in = match opts.routing {
            RoutingMode::Smart => "smart",
            RoutingMode::Subscription => "subscription",
            RoutingMode::Direct => "direct",
            _ => "global",
        };
        let view_rules: Vec<Value> = if inspect {
            user.rules
                .iter()
                .map(|r| serde_json::json!({"source":"user","rule":r}))
                .chain(lan.iter().map(|r| serde_json::json!({"source":"local","rule":r})))
                .chain(sub_rules.iter().map(|r| serde_json::json!({"source":built_in,"rule":r})))
                .collect()
        } else {
            Vec::new()
        };
        let forced: Vec<Value> = if opts.routing == RoutingMode::Direct || opts.proxy_hosts.is_empty() {
            Vec::new()
        } else {
            let hosts: Vec<String> = opts.proxy_hosts.iter().map(|h| format!("full:{h}")).collect();
            vec![serde_json::json!({ "type": "field", "domain": hosts, "outboundTag": proxy_tag })]
        };
        #[cfg(feature = "plugins")]
        let plugin_rules: Vec<Value> = if opts.routing == RoutingMode::Direct {
            Vec::new()
        } else {
            let groups: std::collections::HashSet<String> = balancer_tags().collect();
            profile
                .outbounds
                .iter()
                .filter(|o| o.tag == "proxy" || o.tag.starts_with("rynet-app"))
                .filter_map(|o| {
                    let rv_config::OutboundKind::Plugin { protocol, .. } = &o.kind else { return None };
                    let routes = crate::plugin::for_protocol(protocol)?.routes();
                    if routes.is_empty() {
                        return None;
                    }
                    let target = match o.tag.split_once('~') {
                        Some((g, _)) if groups.contains(g) => g.to_string(),
                        _ => o.tag.clone(),
                    };
                    Some(serde_json::json!({ "type": "field", "ip": routes, "outboundTag": target }))
                })
                .collect()
        };
        #[cfg(not(feature = "plugins"))]
        let plugin_rules: Vec<Value> = Vec::new();
        let rules: Vec<Value> = forced.into_iter().chain(user.rules).chain(plugin_rules).chain(lan).chain(sub_rules).collect();
        if let Some(obj) = routing.as_object_mut() {
            obj.insert("rules".into(), Value::Array(rules));
        }
        let router = Router::new(&routing, geo).map_err(|e| Error::Config(e.to_string()))?;
        warnings.extend(router.warnings().iter().cloned());

        #[cfg(feature = "plugins")]
        let _building = crate::plugin::live::engine();
        let mut outs = HashMap::new();
        let mut default = None;
        let mut default_tag = "-";
        let mut broken: Vec<String> = Vec::new();
        let has_ech = |o: &&rv_config::Outbound| matches!(&o.stream.security, rv_config::Security::Tls(t) if !t.ech.is_empty());
        let ech: Vec<&str> = profile.outbounds.iter().filter(has_ech).map(|o| o.tag.as_str()).collect();
        if !ech.is_empty() {
            warnings.push(format!("ECH is not supported, the server name is sent in the clear: {}", ech.join(", ")));
        }
        for ob in &profile.outbounds {
            let out = match &ob.kind {
                k if k.is_proxy() => match Proxy::build(profile, &ob.tag, protect.clone()) {
                    Ok(p) => Some(Out::Proxy(Rc::new(p))),
                    Err(e) => {
                        warnings.push(format!("outbound {}: {e}", ob.tag));
                        broken.push(ob.tag.clone());
                        if default.is_none() {
                            default = Some(Out::Block);
                        }
                        None
                    }
                },
                OutboundKind::Freedom(f) if f.fragment.is_none() => Some(Out::Direct),
                OutboundKind::Blackhole { .. } => Some(Out::Block),
                _ => None,
            };
            if let Some(out) = out {
                if default.is_none() {
                    default = Some(out.clone());
                    default_tag = &ob.tag;
                }
                outs.insert(ob.tag.clone(), out);
            }
        }
        let default = default.ok_or_else(|| Error::Config("no usable outbound in profile".into()))?;
        let proxy_label = balancer_tag.as_deref().map(|b| format!("balancer:{b}")).unwrap_or_else(|| proxy_tag.clone());
        let routing_summary = format!("source={source} rules={rule_count} last={last} default={default_tag} proxy={proxy_label}");
        for t in broken {
            outs.entry(t).or_insert(Out::Block);
        }
        outs.entry(direct_tag).or_insert(Out::Direct);
        outs.entry(block_tag).or_insert(Out::Block);
        let smart_fallback = match outs.get(&proxy_tag) {
            Some(p @ Out::Proxy(_)) if opts.routing == RoutingMode::Smart => Some(p.clone()),
            _ => None,
        };
        let smart_fallback_balancer = balancer_tag.filter(|_| opts.routing == RoutingMode::Smart);
        if opts.routing == RoutingMode::Smart {
            outs.insert(SMART_DIRECT.into(), Out::Direct);
        }
        let servers: Vec<IpAddr> =
            profile.outbounds.iter().filter_map(|o| o.kind.server()?.0.trim_matches(['[', ']']).parse().ok()).collect();
        let direct_nets = router
            .direct_nets(|t| matches!(outs.get(t), Some(Out::Direct)))
            .into_iter()
            .filter(|&(ip, len)| (!opts.ipv4_only || ip.is_ipv4()) && bypassable(ip, len, &servers))
            .collect();

        let mut balancers = HashMap::new();
        let mut candidates = HashMap::new();
        let mut fallbacks = HashMap::new();
        let mut strategies = HashMap::new();
        let mut choices = HashMap::new();
        if let Some(bs) = profile.routing.as_ref().and_then(|r| r.get("balancers")).and_then(Value::as_array) {
            for b in bs {
                let tag = b.get("tag").and_then(Value::as_str).unwrap_or_default();
                if let Some(f) = b.get("fallbackTag").and_then(Value::as_str).filter(|f| !f.is_empty()) {
                    if profile.outbounds.iter().any(|o| o.tag == f) || balancer_tags().any(|t| t == f) {
                        fallbacks.insert(tag.to_string(), f.to_string());
                    } else {
                        tracing::warn!("balancer {tag}: fallback {f} is not in the config, its own servers are used");
                    }
                }
                let selectors: Vec<&str> =
                    b.get("selector").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                let exact = b.get("exact").and_then(Value::as_bool).unwrap_or(false);
                let pick = |t: &str| selectors.iter().any(|s| if exact { t == *s } else { t.starts_with(s) });
                let strategy = crate::balance::Strategy::parse(&b["strategy"]).map_err(Error::Config)?;
                if strategy.measured() {
                    tracing::info!(
                        "balancer {tag}: замеры при старте, при трафике и раз в {:?} (interval из observatory), пока идёт трафик",
                        probe_every(profile.observatory.as_ref())
                    );
                }
                let all: Vec<_> = profile
                    .outbounds
                    .iter()
                    .filter(|o| pick(&o.tag))
                    .filter_map(|o| outs.get(&o.tag).map(|out| (o.tag.clone(), out.clone())))
                    .collect();
                if !strategy.measured() {
                    choices.insert(tag.to_string(), all);
                }
                strategies.insert(tag.to_string(), strategy);
                let list: Vec<(String, Rc<Proxy>)> = profile
                    .outbounds
                    .iter()
                    .filter(|o| pick(&o.tag))
                    .filter_map(|o| match outs.get(&o.tag) {
                        Some(Out::Proxy(p)) => Some((o.tag.clone(), p.clone())),
                        _ => None,
                    })
                    .collect();
                if let Some((_, first)) = list.first().filter(|_| strategies[tag].measured()) {
                    balancers.insert(tag.to_string(), Out::Proxy(first.clone()));
                }
                if !list.is_empty() {
                    candidates.insert(tag.to_string(), list);
                }
            }
        }

        let happ_dns = if profile.dns.is_none() { happ.and_then(crate::happ::dns) } else { None };
        let dns_json = profile.dns.as_ref().or(happ_dns.as_ref());
        let mut dns = parse_dns(dns_json, geo, &mut warnings);
        let hosts = parse_hosts(dns_json, geo, &mut warnings);
        let mut own_dns = false;
        if !opts.dns.is_empty() {
            let own = parse_dns(Some(&serde_json::json!({ "servers": opts.dns })), geo, &mut warnings);
            if !own.is_empty() {
                dns = own;
                own_dns = true;
            }
        }
        if opts.ipv4_only {
            dns.retain(|s| {
                let host = s.up.endpoint().0;
                let v6 = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
                if v6 {
                    warnings.push(format!("dns server {host} is skipped: only IPv4 is allowed"));
                }
                !v6
            });
            for s in &mut dns {
                s.families.1 = false;
            }
        }
        let auto_dns = dns.is_empty();
        if auto_dns {
            own_dns = false;
            dns.push(DnsServer {
                definition: serde_json::json!("localhost"),
                outbound: None,
                up: Upstream::System,
                local: true,
                domains: None,
                skip_fallback: false,
                final_query: false,
                timeout: DNS_TIMEOUT,
                families: (true, true),
                expected: None,
                unexpected: None,
            });
        }
        if opts.routing == RoutingMode::Smart && !dns.iter().any(|s| s.domains.is_some()) {
            let rule = serde_json::json!({ "rules": [
                { "type": "field", "domain": SMART_DIRECT_DOMAINS, "outboundTag": "dns" }
            ] });
            if let (Ok(addr), Ok(domains)) = (SMART_RU_DNS.parse(), Router::new(&rule, geo)) {
                dns.insert(
                    0,
                    DnsServer {
                        definition: serde_json::json!({"address":SMART_RU_DNS,"domains":SMART_DIRECT_DOMAINS,"skipFallback":true}),
                        outbound: None,
                        up: Upstream::Udp(addr),
                        local: false,
                        domains: Some(domains),
                        skip_fallback: true,
                        final_query: false,
                        timeout: DNS_TIMEOUT,
                        families: (true, true),
                        expected: None,
                        unexpected: None,
                    },
                );
            }
        }
        for ob in profile.outbounds.iter().filter(|ob| ob.kind.is_proxy() && user_domain_targets.contains(&ob.tag)) {
            dns.push(DnsServer {
                definition: serde_json::json!({"address":"100.100.100.100","outboundTag":ob.tag,"finalQuery":true,"skipFallback":true}),
                up: Upstream::Udp("100.100.100.100:53".parse().unwrap()),
                outbound: Some(ob.tag.clone()),
                local: false,
                domains: None,
                skip_fallback: true,
                final_query: true,
                timeout: DNS_TIMEOUT,
                families: (true, true),
                expected: None,
                unexpected: None,
            });
        }
        let direct_protect = opts.direct_protect.clone().or_else(|| protect.clone());
        let mut dns_through = HashMap::new();
        let proxied = |tag: &String| strategies.contains_key(tag) || matches!(outs.get(tag), Some(Out::Proxy(_)));
        if auto_dns || !own_dns && user_domain_targets.iter().any(proxied) {
            let tags: std::collections::BTreeSet<_> =
                user_domain_targets.iter().chain([&proxy_tag]).filter(|t| proxied(t)).cloned().collect();
            for tag in tags {
                dns_through.insert(tag.clone(), dns.len());
                dns.push(DnsServer {
                    definition: serde_json::json!({"address":TUNNEL_DNS,"outboundTag":tag,"finalQuery":true,"skipFallback":true}),
                    up: Upstream::Udp(DEFAULT_DNS.parse().unwrap()),
                    outbound: Some(tag),
                    local: false,
                    domains: None,
                    skip_fallback: true,
                    final_query: true,
                    timeout: DNS_TIMEOUT,
                    families: (true, !opts.ipv4_only),
                    expected: None,
                    unexpected: None,
                });
            }
        }
        let direct_dial = DialOptions {
            family: if opts.ipv4_only { rv_net::Family::V4 { force: true } } else { rv_net::Family::Any },
            tcp_no_delay: true,
            protect: direct_protect.clone(),
            ..Default::default()
        };
        let no_udp443 = profile
            .outbounds
            .iter()
            .filter(|o| o.reject_udp443)
            .filter_map(|o| match outs.get(&o.tag) {
                Some(Out::Proxy(p)) => Some(Rc::as_ptr(p)),
                _ => None,
            })
            .collect();
        let gateway = opts.gateway.as_ref().map(|g| gateway::State::new(g, geo)).transpose()?;
        let dns_flag = |k: &str| profile.dns.as_ref().and_then(|d| d.get(k)).and_then(Value::as_bool).unwrap_or(false);
        let warnings = join_missing(warnings);
        let routing_view = if inspect {
            serde_json::json!({
                "version":1,
                "mode": match opts.routing { RoutingMode::Smart => "smart", RoutingMode::Subscription => "subscription", RoutingMode::Global => "global", RoutingMode::Custom => "custom", RoutingMode::Direct => "direct" },
                "source": source.split(' ').next().unwrap_or("none"),
                "rules":view_rules,
                "domainStrategy":routing.get("domainStrategy").and_then(Value::as_str).unwrap_or("AsIs"),
                "defaultRoute":default_tag,
                "balancers":profile.routing.as_ref().and_then(|r| r.get("balancers")).cloned().unwrap_or_else(|| serde_json::json!([])),
                "outbounds":profile.outbounds.iter().map(|o| serde_json::json!({"tag":o.tag,"kind":crate::describe::outbound_kind(o)})).collect::<Vec<_>>(),
                "ipv4Only":opts.ipv4_only,
                "warnings":warnings,
                "smartDirect":(opts.routing == RoutingMode::Smart).then(|| serde_json::json!({"tag":SMART_DIRECT,"fallbackTag":proxy_tag,"retryAfterSeconds":SMART_DIRECT_TTL.as_secs(),"connectTimeoutMs":SMART_DIRECT_TRY.as_millis()})),
                "dns": {"policy":dns_json, "override":opts.dns,
                    "servers":dns.iter().map(|s| serde_json::json!({"definition":s.definition,"address":s.up.to_string(), "outboundTag":s.outbound, "local":s.local,
                        "skipFallback":s.skip_fallback,"finalQuery":s.final_query,"ipv4":s.families.0,"ipv6":s.families.1,"timeoutMs":s.timeout.as_millis()})).collect::<Vec<_>>()}
            })
        } else {
            Value::Null
        };
        let mut probed: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut reached: Vec<&str> = routing
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|r| [r.get("balancerTag"), r.get("outboundTag")])
            .flatten()
            .filter_map(Value::as_str)
            .chain(dns.iter().filter_map(|s| s.outbound.as_deref()))
            .collect();
        while let Some(tag) = reached.pop() {
            if candidates.contains_key(tag) && probed.insert(tag.to_string()) {
                reached.extend(fallbacks.get(tag).map(String::as_str));
            }
        }
        let owner = opts.owner.clone();
        let owner_routes = router.uses_process();
        let own_name = owner.as_ref().and_then(|_| std::env::current_exe().ok()?.file_name()?.to_str().map(str::to_string));
        Ok(Engine {
            router,
            user_router,
            auto_dns,
            guard_dns: auto_dns || !user_domain_targets.is_empty(),
            dns_through,
            main_tag: proxy_tag,
            known: profile.outbounds.iter().map(|o| o.tag.clone()).collect(),
            outs,
            default,
            balancers: RefCell::new(balancers),
            strategies,
            choices: RefCell::new(choices),
            round_robin: RefCell::new(HashMap::new()),
            health: RefCell::new(HashMap::new()),
            network_epoch: std::cell::Cell::new(0),
            cancel_setup: tokio::sync::Notify::new(),
            probe_every: probe_every(profile.observatory.as_ref()),
            burst_window: burst_window(profile.observatory.as_ref()),
            background: opts.background,
            balancer_used: std::cell::Cell::new(false),
            balancer_wake: Rc::new(tokio::sync::Notify::new()),
            probe_url: {
                let o = profile.observatory.as_ref();
                let burst = o.is_some_and(|o| o.get("pingConfig").is_some());
                let url = if burst {
                    o.and_then(|o| o.get("pingConfig")?.get("destination"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("https://connectivitycheck.gstatic.com/generate_204")
                } else {
                    o.and_then(|o| o.get("probeURL"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("https://www.google.com/generate_204")
                };
                crate::ping::ProbeUrl::parse(url).ok_or_else(|| Error::Config("observatory: invalid probe URL".into()))?
            },
            probed,
            candidates,
            fallbacks,
            no_udp443,
            loopbacks: profile
                .outbounds
                .iter()
                .filter_map(|o| match &o.kind {
                    OutboundKind::Loopback { inbound_tag } => Some((o.tag.clone(), inbound_tag.clone())),
                    _ => None,
                })
                .collect(),
            dns,
            default_tag: if default_tag == "-" {
                profile.outbounds.first().map(|o| o.tag.clone()).unwrap_or_default()
            } else {
                default_tag.to_string()
            },
            http_blocks: profile
                .outbounds
                .iter()
                .filter(|o| matches!(o.kind, OutboundKind::Blackhole { http: true }))
                .map(|o| o.tag.clone())
                .collect(),
            dns_reject_non_ip: profile.outbounds.iter().any(|o| matches!(o.kind, OutboundKind::Dns { reject_non_ip: true, .. })),
            dns_block_types: profile
                .outbounds
                .iter()
                .flat_map(|o| match &o.kind {
                    OutboundKind::Dns { block_types, .. } => block_types.clone(),
                    _ => Vec::new(),
                })
                .collect(),
            no_fallback: dns_flag("disableFallback"),
            no_fallback_if_match: dns_flag("disableFallbackIfMatch"),
            hosts,
            no_cache: profile.dns.as_ref().and_then(|d| d.get("disableCache")).and_then(Value::as_bool).unwrap_or(false),
            dns_families: if opts.ipv4_only { (true, false) } else { dns_families(dns_json) },
            ipv4_only: opts.ipv4_only,
            system_dns: opts.system_dns.clone(),
            fake_all: opts.fake_dns,
            real: RefCell::new(HashMap::new()),
            lookups: RefCell::new(HashMap::new()),
            protect,
            direct_protect,
            direct_dial,
            sniff_disabled: opts.sniff_disabled,
            sniff_skip_inbounds: opts.sniff_skip_inbounds.clone(),
            sniff_inbound_ports: opts.sniff_inbound_ports.clone(),
            sniff_excludes: opts.sniff_excludes.clone(),
            sniff_override_dest: opts.sniff_override_dest,
            block_quic_matched: opts.block_quic_matched,
            on_route: opts.on_route.clone(),
            owner,
            owner_routes,
            udp_owners: RefCell::new(HashMap::new()),
            udp_owners_sweep: std::cell::Cell::new(UDP_SWEEP_MIN),
            forwarded: RefCell::new(Default::default()),
            udp_routes: RefCell::new(HashMap::new()),
            conn_idle: profile.conn_idle.map_or(crate::pipe::CONN_IDLE, Duration::from_secs),
            smart_fallback,
            smart_fallback_balancer,
            direct_failed: RefCell::new(HashMap::new()),
            refused: RefCell::new(HashMap::new()),
            refused_hits: RefCell::new(HashMap::new()),
            empty_hits: RefCell::new(HashMap::new()),
            refused_held: std::cell::Cell::new(0),
            dial_fails: RefCell::new(HashMap::new()),
            stalls: RefCell::new(HashMap::new()),
            detours: RefCell::new(HashMap::new()),
            fail_lines: RefCell::new(HashMap::new()),
            own_name,
            servers: profile.outbounds.iter().filter_map(|o| o.kind.server()).map(|(a, p)| (a.to_string(), p)).collect(),
            proxy_alive: std::cell::Cell::new(None),
            on_failing: opts.on_failing.clone(),
            on_loop: opts.on_loop.clone(),
            own_hosts: opts.proxy_hosts.clone(),
            retired: Cell::new(false),
            fail_streak: std::cell::Cell::new(0),
            fail_since: std::cell::Cell::new(None),
            fail_signaled: std::cell::Cell::new(0),
            recovering: std::cell::Cell::new(None),
            warnings,
            routing_summary,
            routing_view,
            direct_nets,
            gateway,
            echo_line: Default::default(),
            echo_watched: Default::default(),
        })
    }
}

fn join_missing(warnings: Vec<String>) -> Vec<String> {
    let (mut out, mut names) = (Vec::new(), Vec::<String>::new());
    for w in warnings {
        match w.strip_prefix("missing ").and_then(|m| m.strip_suffix("; value skipped")?.split_once(" data for ")) {
            Some((_, name)) if names.iter().any(|n| n == name) => {}
            Some((_, name)) => names.push(name.to_string()),
            None => out.push(w),
        }
    }
    if !names.is_empty() {
        out.push(format!("missing geo data for {}; values skipped", names.join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn ech_in_a_config_is_not_dropped_silently() {
        let link = "trojan://pw@a.example:443?sni=a.example&ech=AAAA#A";
        let p = rv_config::parse_subscription(link).unwrap().remove(0);
        let e = super::Engine::new(&p, &Default::default(), None, &Default::default()).unwrap();
        assert!(e.warnings.iter().any(|w| w.starts_with("ECH is not supported")), "{:?}", e.warnings);
        assert!(crate::link::share_link(p.main_outbound().unwrap(), "A").unwrap().contains("ech=AAAA"));
    }

    #[test]
    fn missing_geo_data_is_one_line() {
        let w = |s: &str| s.to_string();
        let all = vec![
            w("missing GeoSite data for ads; value skipped"),
            w("rule 1: other"),
            w("missing GeoIP data for ru; value skipped"),
            w("missing GeoSite data for ads; value skipped"),
        ];
        assert_eq!(super::join_missing(all), ["rule 1: other", "missing geo data for ads, ru; values skipped"]);
    }
}
