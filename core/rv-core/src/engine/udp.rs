use super::*;

const UDP_ROUTES_MAX: usize = 1024;
const UDP_OWNER_MISS_TTL: Duration = Duration::from_millis(500);
const UDP_ROUTE_MISS_TTL: Duration = Duration::from_millis(500);

fn prune_udp<K: Copy + Eq + std::hash::Hash, V>(cache: &mut HashMap<K, (V, Instant)>, now: Instant, ttl: Duration, limit: usize) {
    cache.retain(|_, (_, at)| now - *at < ttl);
    if cache.len() < limit {
        return;
    }
    let mut ages: Vec<_> = cache.iter().map(|(&key, (_, at))| (key, *at)).collect();
    let count = (limit / 8).max(1);
    ages.select_nth_unstable_by_key(count - 1, |(_, at)| *at);
    for (key, _) in ages.into_iter().take(count) {
        cache.remove(&key);
    }
}

impl Engine {
    pub(super) fn udp_process(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<String> {
        let key = src.filter(|_| self.owner.is_some())?;
        let now = Instant::now();
        if let Some((p, at)) = self.udp_owners.borrow().get(&key) {
            let ttl = if p.is_some() { UDP_OWNER_TTL } else { UDP_OWNER_MISS_TTL };
            if now.saturating_duration_since(*at) < ttl {
                return p.clone();
            }
        }
        let p = self.process(false, src, dst);
        self.remember_udp_owner(key, p.clone(), now);
        p
    }

    fn remember_udp_owner(&self, key: SocketAddr, p: Option<String>, now: Instant) {
        let prev = self.udp_owners.borrow().get(&key).map(|(p, _)| p.clone());
        let mut owners = self.udp_owners.borrow_mut();
        if owners.len() >= self.udp_owners_sweep.get() {
            prune_udp(&mut owners, now, UDP_OWNER_TTL, UDP_OWNERS_MAX);
            self.udp_owners_sweep.set((2 * owners.len()).clamp(UDP_SWEEP_MIN, UDP_OWNERS_MAX));
        }
        let changed = prev.is_some_and(|old| old != p);
        owners.insert(key, (p, now));
        drop(owners);
        if changed {
            self.udp_routes.borrow_mut().retain(|(s, _), _| *s != Some(key));
        }
    }

    pub fn udp_allowed(&self, dst: SocketAddr) -> bool {
        self.udp_route(None, dst).is_some()
    }

    pub fn udp_route(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<u64> {
        if self.ipv4_only && dst.is_ipv6() {
            return None;
        }
        let now = Instant::now();
        // If an owner hook is configured and the cached owner for `src` is currently unresolved (`None`),
        // use the short miss TTL for `udp_routes` too so newly-discovered LAN devices re-evaluate promptly.
        let unresolved_owner = self.owner.is_some()
            && src.is_some_and(|s| self.udp_owners.borrow().get(&s).is_none_or(|(p, _)| p.is_none()));
        let route_ttl = if unresolved_owner { UDP_ROUTE_MISS_TTL } else { UDP_ROUTE_TTL };
        let mut held = None;
        if let Some((r, at)) = self.udp_routes.borrow_mut().get_mut(&(src, dst)) {
            let age = now.saturating_duration_since(*at);
            if age < route_ttl && !r.as_ref().is_some_and(|r| r.stale) {
                if !unresolved_owner {
                    *at = now;
                }
                return r.as_ref().map(|r| r.key);
            }
            if !unresolved_owner {
                held = r.as_ref().filter(|_| age < crate::UDP_IDLE).map(|r| r.picked.clone());
            }
        }
        let r = self.udp_route_uncached(src, dst, held.as_deref());
        let key = r.as_ref().map(|r| r.key);
        let mut routes = self.udp_routes.borrow_mut();
        if routes.len() >= UDP_ROUTES_MAX {
            prune_udp(&mut routes, now, UDP_ROUTE_TTL, UDP_ROUTES_MAX);
        }
        routes.insert((src, dst), (r, now));
        key
    }

    pub fn udp_known(&self, src: SocketAddr, dst: SocketAddr) -> Option<u64> {
        let mut routes = self.udp_routes.borrow_mut();
        let (route, at) = routes.get_mut(&(Some(src), dst)).filter(|(_, at)| at.elapsed() < crate::UDP_IDLE)?;
        *at = Instant::now();
        route.as_ref().map(|r| r.key)
    }

    pub(super) fn udp_recheck(&self) {
        self.udp_routes.borrow_mut().retain(|_, (r, _)| match r {
            Some(r) => {
                r.stale = true;
                true
            }
            None => false,
        });
    }

    fn udp_ended(&self, src: Option<SocketAddr>, dst: SocketAddr, failed: bool) {
        let mut routes = self.udp_routes.borrow_mut();
        let key = routes.get(&(src, dst)).and_then(|(r, _)| r.as_ref()).map(|r| r.key);
        if self.retired.get() {
            routes.retain(|(s, _), (r, _)| *s != src || r.as_ref().map(|r| r.key) != key);
        } else if failed {
            routes.remove(&(src, dst));
        }
    }

    fn udp_picked(&self, src: Option<SocketAddr>, dst: SocketAddr) -> Option<Rc<(Out, Trace)>> {
        self.udp_routes.borrow().get(&(src, dst)).and_then(|(r, _)| r.as_ref()).map(|r| r.picked.clone())
    }

    fn udp_route_uncached(&self, src: Option<SocketAddr>, dst: SocketAddr, held: Option<&(Out, Trace)>) -> Option<UdpRoute> {
        let fake = self.is_fake(dst.ip());
        let name = fake.then(|| crate::dns::fake::name_for(dst.ip())).flatten();
        let process = self.udp_process(src, dst);
        if process.as_deref() == Some(OUTSIDE_APP) {
            return None;
        }
        if !fake && self.udp_loop(process.as_deref(), dst) {
            tracing::debug!(target: "rv::conn", "udp {dst}: {OWN_LOOP}");
            return None;
        }
        let mut ctx = udp_ctx(src, dst, fake, process.as_deref());
        ctx.domain = name.as_deref();
        let picked = Rc::new(self.route_kept(&ctx, held));
        let class = match &picked.0 {
            Out::Proxy(p) if dst.port() == 443 && self.no_udp443.contains(&Rc::as_ptr(p)) => return None,
            Out::Proxy(p) if p.udp_allowed(dst.port()) => Rc::as_ptr(p) as u64,
            Out::Proxy(_) | Out::Block => return None,
            Out::Direct => 1,
        };
        let key = if fake {
            use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
            (1 << 63)
                | BuildHasherDefault::<DefaultHasher>::default().hash_one((
                    dst.ip(),
                    class,
                    self.router.needs_ip_lookup(&ctx).then(|| dst.port()),
                ))
        } else {
            class
        };
        Some(UdpRoute { key, picked, stale: false })
    }

    pub(super) fn udp_session_out(&self, src: Option<SocketAddr>, dst: SocketAddr, process: Option<&str>) -> (Out, Trace) {
        match self.udp_picked(src, dst) {
            Some(picked) => (*picked).clone(),
            None => self.route_tagged(&udp_ctx(src, dst, false, process)),
        }
    }

    pub async fn udp(&self, rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>, reply: &dyn Fn(SocketAddr, &[u8])) -> Result<(), Error> {
        self.udp_from(None, rx, reply).await
    }

    pub async fn udp_from(
        &self,
        src: Option<SocketAddr>,
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        self.udp_from_inbound(src, None, rx, reply).await
    }

    pub async fn udp_from_inbound(
        &self,
        src: Option<SocketAddr>,
        inbound_tag: Option<&str>,
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let Some(first) = rx.recv().await else {
            return Ok(());
        };
        let t0 = Instant::now();
        let dst = first.0;
        if self.ipv4_only && dst.is_ipv6() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 is disabled").into());
        }
        let mut process = self.udp_process(src, dst);
        let needs_owner = self.needs_inbound_owner(src, inbound_tag);
        if process.is_none() && needs_owner {
            process = self.retry_inbound_owner(false, src, dst).await;
            if let (Some(key), Some(name)) = (src, process.as_ref()) {
                self.remember_udp_owner(key, Some(name.clone()), Instant::now());
            }
        }
        if process.as_deref() == Some(OUTSIDE_APP) {
            tracing::debug!(target: "rv::conn", "drop udp {dst}: app outside the vpn");
            return Ok(());
        }
        if self.is_fake(dst.ip()) {
            let r = self.udp_fake(first, rx, reply, process.as_deref(), src).await;
            self.udp_ended(src, dst, r.is_err());
            return r;
        }
        let (do_sniff, _) = self.sniff_decision(dst, inbound_tag);
        let mut quic_sni = (do_sniff && dst.port() == 443).then(|| crate::sniff::sniff_quic(&first.1)).flatten();
        let mut extra: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        if do_sniff && dst.port() == 443 && quic_sni.is_none() && crate::sniff::is_quic_initial(&first.1) {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(25);
            while extra.len() < 2 {
                let Ok(Some(pkt)) = tokio::time::timeout_at(deadline, rx.recv()).await else {
                    break;
                };
                extra.push(pkt);
                let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + extra.len());
                refs.push(&first.1);
                for (d, b) in &extra {
                    if *d == dst {
                        refs.push(b);
                    }
                }
                if let Some(sni) = crate::sniff::sniff_quic_packets(&refs) {
                    quic_sni = Some(sni);
                    break;
                }
            }
        }
        let sni = quic_sni.as_deref();
        let route = self.inbound_udp_route(src, dst, inbound_tag, sni, process.as_deref()).await;
        if !needs_owner || process.is_some() || matches!(route.0, Out::Block) {
            return self.run_udp_route(src, inbound_tag, sni, process.as_deref(), route, first, extra, rx, reply, t0).await;
        }

        // Only unresolved tagged sessions need a gate. Recheck before forwarding
        // the next packet, regardless of which TPROXY socket received it.
        let old_class = udp_class(&route.0);
        let (tx, mut inner) = mpsc::channel(1);
        let forward = async {
            let mut retry_at = t0 + UDP_OWNER_MISS_TTL;
            let mut resolved = false;
            while let Some(pkt) = rx.recv().await {
                if !resolved && Instant::now() >= retry_at {
                    retry_at = Instant::now() + UDP_OWNER_MISS_TTL;
                    if let Some(name) = self.udp_process(src, pkt.0) {
                        if name == OUTSIDE_APP {
                            return None;
                        }
                        let host = sni.filter(|_| pkt.0 == dst);
                        let next = self.inbound_udp_route(src, pkt.0, inbound_tag, host, Some(&name)).await;
                        if udp_class(&next.0) != old_class {
                            return Some((pkt, name, next, host));
                        }
                        resolved = true;
                    }
                }
                if tx.send(pkt).await.is_err() {
                    break;
                }
            }
            // Let the session drain any queued datagram on orderly shutdown.
            drop(tx);
            std::future::pending().await
        };
        let changed = tokio::select! {
            result = Box::pin(self.run_udp_route(src, inbound_tag, sni, None, route, first, extra, &mut inner, reply, t0)) => return result,
            changed = forward => changed,
        };
        let Some((pkt, name, next, host)) = changed else { return Ok(()) };
        // Drop the previous route before delivering the triggering datagram.
        self.run_udp_route(src, inbound_tag, host, Some(&name), next, pkt, Vec::new(), rx, reply, Instant::now()).await
    }

    async fn inbound_udp_route(
        &self,
        src: Option<SocketAddr>,
        dst: SocketAddr,
        inbound_tag: Option<&str>,
        quic_sni: Option<&str>,
        process: Option<&str>,
    ) -> (Out, Trace) {
        let (mut out, trace) = if quic_sni.is_some() || inbound_tag.is_some() {
            let mut ctx = udp_ctx(src, dst, false, process);
            ctx.domain = quic_sni;
            ctx.protocol = quic_sni.as_ref().map(|_| "quic");
            ctx.inbound_tag = inbound_tag;
            Box::pin(self.route_async(&ctx)).await
        } else {
            self.udp_session_out(src, dst, process)
        };
        if quic_sni.is_some()
            && let Out::Proxy(ref p) = out
            && (self.block_quic_matched || self.no_udp443.contains(&Rc::as_ptr(p)))
        {
            out = Out::Block;
        }
        (out, trace)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_udp_route(
        &self,
        src: Option<SocketAddr>,
        inbound_tag: Option<&str>,
        quic_sni: Option<&str>,
        process: Option<&str>,
        (out, trace): (Out, Trace),
        first: (SocketAddr, Vec<u8>),
        extra: Vec<(SocketAddr, Vec<u8>)>,
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
        t0: Instant,
    ) -> Result<(), Error> {
        let dst = first.0;
        let served = main_proxy(&out, trace.last.as_deref()).then(|| std::cell::Cell::new(false));
        let site = quic_sni.map(str::to_owned).unwrap_or_else(|| dst.ip().to_string());
        let counted = self.counted(process.unwrap_or_default(), &site, target(&out, &trace));
        let mut rx = crate::UdpIn::new(rx).counted(&counted).with_extra(extra);
        let first = rx.seen(first);
        let seen = |from: SocketAddr, data: &[u8]| {
            counted.fetch_add(data.len() as u64, Relaxed);
            if let Some(s) = &served {
                s.set(true);
            }
            reply(from, data)
        };
        let via = trace.path;
        self.emit_route(src, dst, quic_sni, "udp", quic_sni.as_ref().map(|_| "quic"), inbound_tag, &out, &via);
        let r = match out {
            Out::Block => Ok(()),
            Out::Proxy(p) => p.udp_relay(src, first, &mut rx, &seen).await,
            Out::Direct => direct_udp(first, &mut rx, &seen, self.direct_protect.as_ref()).await.map_err(Error::Io),
        };
        self.udp_ended(src, dst, r.is_err());
        if let Some(s) = served {
            note_served(s.get());
        }
        tracing::debug!(
            target: "rv::conn",
            "udp {dst} via={via} ms={} err={}",
            t0.elapsed().as_millis(),
            r.as_ref().err().map(ToString::to_string).unwrap_or_default(),
        );
        r
    }

    async fn udp_fake(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
        process: Option<&str>,
        source: Option<SocketAddr>,
    ) -> Result<(), Error> {
        let t0 = Instant::now();
        let fake = first.0;
        let name =
            crate::dns::fake::name_for(fake.ip()).ok_or_else(|| Error::Io(io::Error::other(format!("fakedns: unknown address {fake}"))))?;
        let mut ctx = udp_ctx(source, fake, true, process);
        ctx.domain = Some(&name);
        let held = self.udp_picked(source, fake);
        let (out, trace) = Box::pin(self.route_held(&ctx, held.as_deref())).await;
        let counted = self.counted(process.unwrap_or_default(), &name, target(&out, &trace));
        let via = trace.path;
        if matches!(out, Out::Block) {
            counted.fetch_add(first.1.len() as u64, Relaxed);
            return Ok(());
        }
        let real = self.resolve_real(&name).await?;
        let mut rx = crate::UdpIn::new(rx).counted(&counted).real(fake.ip(), real);
        let first = rx.seen(first);
        let served = main_proxy(&out, trace.last.as_deref()).then(|| std::cell::Cell::new(false));
        let back = |from: SocketAddr, data: &[u8]| {
            counted.fetch_add(data.len() as u64, Relaxed);
            if let Some(s) = &served {
                s.set(true);
            }
            reply(if from.ip() == real { SocketAddr::new(fake.ip(), from.port()) } else { from }, data)
        };
        let r = match out {
            Out::Proxy(p) => p.udp_relay(source, first, &mut rx, &back).await,
            _ => direct_udp(first, &mut rx, &back, self.direct_protect.as_ref()).await.map_err(Error::Io),
        };
        if let Some(s) = served {
            note_served(s.get());
        }
        tracing::debug!(
            target: "rv::conn",
            "udp {fake} host={name} real={real} via={via} ms={} err={}",
            t0.elapsed().as_millis(),
            r.as_ref().err().map(ToString::to_string).unwrap_or_default(),
        );
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_entries_make_room_without_evicting_live_owners() {
        let now = Instant::now();
        let mut owners = HashMap::from([(1, ("old", now - UDP_OWNER_TTL)), (2, ("current", now))]);
        prune_udp(&mut owners, now, UDP_OWNER_TTL, 2);
        assert_eq!(owners, HashMap::from([(2, ("current", now))]));
    }

    #[test]
    fn full_cache_keeps_recent_entries_even_with_tied_timestamps() {
        let now = Instant::now();
        for (limit, ttl) in [(UDP_ROUTES_MAX, UDP_ROUTE_TTL), (UDP_OWNERS_MAX, UDP_OWNER_TTL)] {
            let mut cache: HashMap<_, _> = (0..limit).map(|key| (key, ((), now - ttl / 2))).collect();
            cache.insert(0, ((), now));
            prune_udp(&mut cache, now, ttl, limit);
            assert!(cache.contains_key(&0));
            assert_eq!(cache.len(), limit - limit / 8);
        }
    }

    #[tokio::test]
    async fn active_tagged_udp_rechecks_unknown_owner_before_forwarding() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let ready = std::sync::Arc::new(AtomicBool::new(false));
        let flag = ready.clone();
        let opts = Options {
            owner: Some(std::sync::Arc::new(move |_, _, _| flag.load(Ordering::SeqCst).then(|| "aa:bb:cc:dd:ee:ff".into()))),
            routing: RoutingMode::Direct,
            user_rules: "PROCESS-NAME,aa:bb:cc:dd:ee:ff,REJECT".into(),
            ..Default::default()
        };
        let raw = r#"{"outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,
             "users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]}},
            {"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]}"#;
        let profile = rv_config::parse_subscription(raw).unwrap().remove(0);
        let eng = Engine::new(&profile, &GeoData::default(), None, &opts).unwrap();
        let src = "192.168.1.77:54321".parse().unwrap();
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        tx.send((dst, vec![1])).await.unwrap();
        let session = eng.udp_from_inbound(Some(src), Some("tproxy-rules"), &mut rx, &|_, _| {});
        tokio::pin!(session);
        let mut buf = [0; 8];
        let limit = Duration::from_secs(3);
        tokio::select! {
            r = &mut session => panic!("session ended before the first datagram: {r:?}"),
            got = tokio::time::timeout(limit, listener.recv_from(&mut buf)) => assert_eq!(got.unwrap().unwrap().0, 1),
        }
        assert_eq!(buf[0], 1);
        ready.store(true, Ordering::SeqCst);
        tokio::time::sleep(UDP_OWNER_MISS_TTL + Duration::from_millis(40)).await;
        tx.send((dst, vec![2])).await.unwrap();
        tokio::time::timeout(limit, &mut session).await.expect("REJECT should close this session").unwrap();
        assert_eq!(listener.try_recv_from(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(eng.udp_process(Some(src), dst).as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn udp_owner_miss_is_not_negatively_cached_for_full_ttl() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicBool, Ordering};

        let ready = std::sync::Arc::new(AtomicBool::new(false));
        let ready_cb = ready.clone();
        let owner: Owner = std::sync::Arc::new(move |_tcp, _src, _dst| {
            ready_cb.load(Ordering::SeqCst).then(|| "aa:bb:cc:dd:ee:ff".to_string())
        });
        let raw = r#"{
            "outbounds": [
                { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "1.1.1.1", "port": 443, "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] } },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ]
        }"#;
        let profile = rv_config::parse_subscription(raw).unwrap().remove(0);
        let opts = Options {
            user_rules: "PROCESS-NAME,aa:bb:cc:dd:ee:ff,PROXY".into(),
            routing: RoutingMode::Direct,
            owner: Some(owner),
            ..Default::default()
        };
        let eng = Engine::new(&profile, &GeoData::default(), None, &opts).unwrap();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), 54321);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);

        // Initial miss resolves as Direct (class = 1)
        assert_eq!(eng.udp_process(Some(src), dst), None);
        assert_eq!(eng.udp_route(Some(src), dst), Some(1));

        // Case A: udp_process resolves first -> must invalidate stale Direct route in udp_routes
        ready.store(true, Ordering::SeqCst);
        let past = Instant::now() - UDP_OWNER_MISS_TTL - Duration::from_millis(10);
        for (_, at) in eng.udp_owners.borrow_mut().values_mut() {
            *at = past;
        }
        for (_, at) in eng.udp_routes.borrow_mut().values_mut() {
            *at = past;
        }

        assert_eq!(eng.udp_process(Some(src), dst).as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        let route_after = eng.udp_route(Some(src), dst);
        assert_ne!(route_after, Some(1), "resolved MAC owner must switch UDP route away from Direct promptly");
        assert!(route_after.is_some());

        // Case B: udp_route called directly after miss TTL expires (without prior udp_process)
        let src2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 78)), 54322);
        ready.store(false, Ordering::SeqCst);
        assert_eq!(eng.udp_route(Some(src2), dst), Some(1));
        ready.store(true, Ordering::SeqCst);
        let past2 = Instant::now() - UDP_ROUTE_MISS_TTL - Duration::from_millis(10);
        for (k, (_, at)) in eng.udp_owners.borrow_mut().iter_mut() {
            if *k == src2 {
                *at = past2;
            }
        }
        for ((s, _), (_, at)) in eng.udp_routes.borrow_mut().iter_mut() {
            if *s == Some(src2) {
                *at = past2;
            }
        }
        let route2 = eng.udp_route(Some(src2), dst);
        assert_ne!(route2, Some(1), "udp_route must expire unresolved-owner Direct cache at miss TTL");
        assert!(route2.is_some());
    }
}
