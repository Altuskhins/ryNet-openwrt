use super::*;

impl Engine {
    pub async fn tcp<S: crate::pipe::Local>(&self, local: S, dst: SocketAddr) -> Result<(), Error> {
        self.tcp_from(local, None, dst).await
    }

    pub async fn tcp_from<S: crate::pipe::Local>(&self, local: S, src: Option<SocketAddr>, dst: SocketAddr) -> Result<(), Error> {
        self.tcp_from_inbound(local, src, dst, None).await
    }

    pub async fn tcp_from_inbound<S: crate::pipe::Local>(
        &self,
        mut local: S,
        src: Option<SocketAddr>,
        dst: SocketAddr,
        inbound_tag: Option<&str>,
    ) -> Result<(), Error> {
        if self.ipv4_only && dst.is_ipv6() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 is disabled").into());
        }
        let mut process = self.process(true, src, dst);
        if process.is_none() && self.needs_inbound_owner(src, inbound_tag) {
            process = self.retry_inbound_owner(true, src, dst).await;
        }
        if process.as_deref() == Some(OUTSIDE_APP) {
            tracing::debug!(target: "rv::conn", "drop tcp {dst}: app outside the vpn");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "app outside the vpn").into());
        }
        let t0 = Instant::now();
        let (do_sniff, first_pkt_delay_ms) = self.sniff_decision(dst, inbound_tag);
        let do_sniff = do_sniff && self.sniffs(dst.port());
        let (first, n, sniffed) = if do_sniff {
            let mut first = vec![0u8; 16 * 1024 + 5];
            let sniff_until = tokio::time::Instant::now() + Duration::from_millis(500);
            let mut n = match tokio::time::timeout_at(sniff_until, local.read(&mut first)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => 0,
            };
            while n > 0 && n < first.len() && crate::sniff::need_more(&first[..n]) {
                match tokio::time::timeout_at(sniff_until, local.read(&mut first[n..])).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(m)) => n += m,
                    Ok(Err(e)) => return Err(e.into()),
                }
            }
            first.truncate(n);
            first.shrink_to_fit();
            let sniffed = crate::sniff::sniff(&first);
            (first, n, sniffed)
        } else {
            (Vec::new(), 0, crate::sniff::Sniffed::default())
        };
        let fake = self.is_fake(dst.ip());
        let fake_name = if fake { crate::dns::fake::name_for(dst.ip()) } else { None };
        if fake && fake_name.is_none() {
            return Err(Error::Io(io::Error::other(format!("fakedns: unknown address {dst}"))));
        }
        let domain = fake_name.or(sniffed.domain);
        let ctx = RouteCtx {
            source: src,
            domain: domain.as_deref(),
            ip: (!fake).then(|| dst.ip()),
            port: dst.port(),
            network: Network::Tcp,
            protocol: sniffed.protocol,
            inbound_tag,
            process: process.as_deref(),
        };
        let cancelled = self.cancel_setup.notified();
        tokio::pin!(cancelled);
        let moved = || Error::Io(io::Error::new(io::ErrorKind::NetworkDown, crate::pipe::NETWORK_CHANGED));
        let (out, trace) = tokio::select! {
            biased;
            () = &mut cancelled => return Err(moved()),
            picked = Box::pin(self.route_async(&ctx)) => picked,
        };
        let via = trace.path.as_str();
        self.emit_route(src, dst, domain.as_deref(), "tcp", sniffed.protocol, inbound_tag, &out, via);
        if matches!(out, Out::Block) && trace.last.as_ref().is_some_and(|t| self.http_blocks.contains(t)) {
            let _ = local.write_all(HTTP_403).await;
            let _ = local.flush().await;
        }
        let host = domain.clone().unwrap_or_default();
        let (app, site) = (process.as_deref().unwrap_or_default(), if host.is_empty() { dst.ip().to_string() } else { host.clone() });
        let counted = self.counted(app, &site, target(&out, &trace));
        let smart = if trace.last.as_deref() == Some(SMART_DIRECT) {
            self.smart_fallback_balancer
                .as_deref()
                .and_then(|b| self.balance_choice(b, &ctx))
                .and_then(|(_, o)| match o {
                    Out::Proxy(p) => Some(p),
                    _ => None,
                })
                .or_else(|| match &self.smart_fallback {
                    Some(Out::Proxy(p)) => Some(p.clone()),
                    _ => None,
                })
        } else {
            None
        };
        let looped = self.tcp_loop(process.as_deref(), &host, dst);
        let direct_key = if host.is_empty() { dst.ip().to_string() } else { host.clone() };
        let refused_key = refused_key(trace.last.as_deref(), &host, dst);
        let fell_back = std::cell::Cell::new(false);
        let refused_log = std::cell::Cell::new(None::<Option<u32>>);
        let app_key = || format!("{}|{refused_key}", process.as_deref().unwrap_or_default());
        let stall_app = process.as_deref().filter(|p| !p.is_empty());
        let stalled = stall_app.is_some_and(|a| self.stalled(a, Instant::now()));
        let nameless = (smart.is_some() && host.is_empty())
            .then(|| stall_app.map(str::to_owned).or_else(|| src.map(|s| s.ip().to_string())))
            .flatten();
        let is_direct = matches!(out, Out::Direct);
        let is_proxy = main_proxy(&out, trace.last.as_deref()) && !looped;
        let pending = std::cell::Cell::new(None::<Rc<Proxy>>);
        let mut setup = None;
        let mut idle = false;
        let mut bytes = (n as u64, 0);
        let mut ends = (None, Duration::ZERO, Duration::ZERO);
        let r: Result<(), Error> = async {
            let setup_io = async {
                if looped {
                    crate::stage::set("held");
                    self.refused_hold(REFUSED_HOLD).await;
                    return Err(Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, OWN_LOOP)));
                }
                let held = async |e: Error| {
                    if dial_held(&e) {
                        crate::stage::set("held");
                        self.refused_hold(self.refused_hit(&app_key(), Instant::now()).0).await;
                    }
                    e
                };
                let mut remote: crate::BoxStream = match out {
                    Out::Block => return Ok(None),
                    Out::Direct => {
                        let name = host.as_str();
                        let direct = |opts: DialOptions| async move {
                            if fake { crate::stage::set("dns"); }
                            let ips = if fake { self.resolve_addresses(name).await? } else { vec![dst.ip()] };
                            crate::stage::set("tcp");
                            let e = match rv_net::dial_tcp_resolved(ips, dst.port(), &opts).await {
                                Err(e) if !fake && dst.is_ipv6() && !name.is_empty() && no_route(&e) => e,
                                r => return r,
                            };
                            let v4 = self.resolve_query(name, crate::dns::TYPE_A).await.unwrap_or_default();
                            if v4.is_empty() {
                                return Err(e);
                            }
                            tracing::debug!(target: "rv::conn", "direct {dst} host={name}: no ipv6 here, going over ipv4");
                            rv_net::dial_tcp_resolved(v4, dst.port(), &opts).await
                        };
                        match &smart {
                            None => Box::new(direct(self.direct_dial.clone()).await?),
                            Some(p) => {
                                let quick = DialOptions { timeout: Some(SMART_DIRECT_TRY), ..self.direct_dial.clone() };
                                let detour = || self.detour_allowed(nameless.as_deref(), Instant::now());
                                let tried = if !stalled && self.direct_failed_recently(&direct_key) && detour() {
                                    None
                                } else {
                                    match direct(quick).await {
                                        Err(e) if !stalled && direct_blocked(&e) && detour() => {
                                            let held = self.remember_direct_failure(direct_key.clone(), Instant::now());
                                            tracing::debug!(target: "rv::conn", "direct {dst} host={host} failed: {e}; via proxy for {}s", held.as_secs());
                                            None
                                        }
                                        Ok(s) => {
                                            self.direct_failed.borrow_mut().remove(&direct_key);
                                            Some(Ok(s))
                                        }
                                        r => Some(r),
                                    }
                                };
                                match tried {
                                    Some(r) => Box::new(r?),
                                    None => {
                                        fell_back.set(true);
                                        let dest = if fake && self.resolves_here() { Address::from_ip(self.resolve_real(&host).await?) }
                                            else if fake { Address::Domain(host.clone()) } else { Address::from_ip(dst.ip()) };
                                        crate::stage::set("connect");
                                        match self.dial(p, dest, dst.port(), Some(&pending)).await {
                                            Ok(s) => s,
                                            Err(e) => return Err(held(e).await),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Out::Proxy(p) => {
                        let dest = match (fake, domain) {
                            (true, Some(d)) if self.resolves_here() => Address::from_ip(self.resolve_real(&d).await?),
                            (true, Some(d)) => Address::Domain(d),
                            (false, Some(d)) if self.sniff_override_dest => Address::Domain(d),
                            _ => Address::from_ip(dst.ip()),
                        };
                        if is_proxy && self.refused_now(&refused_key) {
                            let (hold, log) = self.refused_hit(&app_key(), Instant::now());
                            refused_log.set(Some(log));
                            crate::stage::set("refused");
                            self.refused_hold(hold).await;
                            return Err(Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, REFUSED_RECENTLY)));
                        }
                        if is_proxy && stalled && stall_app.is_some_and(|a| !self.stall_dial(a, Instant::now())) {
                            crate::stage::set("held");
                            self.refused_hold(REFUSED_HOLD).await;
                            return Err(Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, STALL_HELD)));
                        }
                        if is_proxy && let Some(hold) = self.empty_hold(&app_key(), Instant::now()) {
                            crate::stage::set("held");
                            self.refused_hold(hold).await;
                        }
                        let (started, epoch) = (Instant::now(), self.network_epoch.get());
                        match self.dial(&p, dest.clone(), dst.port(), Some(&pending)).await {
                            Ok(s) => { self.observe_proxy(&p, Some(started.elapsed()), epoch); s }
                            Err(e) => {
                                if !dial_held(&e) { self.observe_proxy(&p, None, epoch); }
                                if is_proxy && !offline(&e) { self.note_proxy(false); }
                                let r = match trace.balancer.as_deref() {
                                    Some(tag) => self.failover(tag, &p, dest, dst.port(), e, Some(&pending)).await,
                                    None => Err(e),
                                };
                                match r {
                                    Ok(s) => s,
                                    Err(e) => return Err(held(e).await),
                                }
                            }
                        }
                    }
                };
                crate::stage::set("send");
                if !first.is_empty() {
                    remote.write_all(&first).await?;
                }
                remote.flush().await?;
                if !is_direct && first.is_empty() && first_pkt_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(first_pkt_delay_ms.min(5000))).await;
                }
                Ok::<_, Error>(Some(remote))
            };
            let stage = Rc::new(std::cell::Cell::new("connect"));
            let setup_result = tokio::select! {
                biased;
                () = &mut cancelled => return Err(moved()),
                result = tokio::time::timeout(SETUP_TIMEOUT, Box::pin(crate::stage::scope(stage.clone(), setup_io))) => result,
            };
            let Some(mut remote) = setup_result
                .map_err(|_| {
                    if let Some(p) = pending.take() { self.dial_done(&p, false, Instant::now()); }
                    if is_proxy && stage.get() != "send" { self.note_proxy(false); }
                    Error::Io(io::Error::new(io::ErrorKind::TimedOut, format!("connection setup timed out at {}", stage.get())))
                })??
            else {
                return Ok(());
            };
            setup = Some(t0.elapsed());
            let (upload, download) = route_slots(is_direct, fell_back.get());
            rv_stats::add(upload, first.len() as u64);
            counted.fetch_add(first.len() as u64, Relaxed);
            if fell_back.get() {
                crate::traffic::moved(app, &site, "proxy");
            }
            drop(first);
            let relay_t0 = Instant::now();
            let proxied = is_proxy || fell_back.get();
            let got = || {
                if proxied {
                    self.proxy_alive.set(Some(Instant::now()));
                    self.note_proxy(true);
                }
            };
            let r = crate::pipe::copy(&mut local, &mut FirstData { inner: &mut remote, bytes: &counted, upload, download, on: Some(got) }, self.conn_idle).await;
            idle = r.idle;
            let sent = r.up + n as u64;
            bytes = (sent, r.down);
            ends = (r.eof, r.quiet, r.gap);
            if r.cut {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, crate::pipe::NETWORK_CHANGED).into());
            }
            let side = match r.error_side {
                Some(crate::pipe::Side::Local) => "app",
                Some(crate::pipe::Side::Remote) if is_direct && !fell_back.get() => "site",
                Some(crate::pipe::Side::Remote) => "server",
                None => "",
            };
            if is_proxy {
                let now = Instant::now();
                note_served(r.down > 0);
                let empty = empty_close(&r, sent, relay_t0.elapsed());
                let refused = refusal(&r, empty);
                let alive = self.proxy_alive.get().is_some_and(|t| now.saturating_duration_since(t) < PROXY_ALIVE);
                self.note_refused(&refused_key, refused);
                if r.down > 0 {
                    self.empty_clear(&refused_key);
                } else {
                    if empty {
                        refused_log.set(Some(self.empty_hit(&app_key(), now)));
                    }
                    if !alive && sent > 0 && !r.idle && (empty || refused.is_some()) {
                        self.note_proxy(false);
                    }
                }
            }
            if smart.is_some() && is_direct && !fell_back.get() && direct_silent(&r, sent, relay_t0.elapsed()) {
                let held = self.remember_direct_failure(direct_key.clone(), Instant::now());
                tracing::debug!(target: "rv::conn", "direct {dst} host={host} silent for {}ms; via proxy for {}s", relay_t0.elapsed().as_millis(), held.as_secs());
            }
            if fell_back.get()
                && let Some(who) = &nameless
                && (r.down > 0 || unanswered(&r, sent))
            {
                self.detour_note(who, r.down > 0, Instant::now());
            }
            if proxied && let Some(app) = stall_app {
                if r.down > 0 {
                    self.stall_note(app, true, Instant::now());
                } else if stall(&r, sent) {
                    self.stall_note(app, false, Instant::now());
                }
            }
            r.error.map_or(Ok(()), |e| Err(if side.is_empty() { e } else { io::Error::new(e.kind(), format!("{side}: {e}")) }.into()))
        }
        .await;
        if is_proxy
            && setup.is_none()
            && let Err(e) = &r
            && !offline(e)
        {
            note_setup_failed();
        }
        if refused_log.get().is_none()
            && bytes.1 == 0
            && let Err(e) = &r
        {
            let key = format!("{}|{via}{}|{e}", process.as_deref().unwrap_or_default(), if fell_back.get() { ">proxy" } else { "" });
            refused_log.set(Some(streak_hit(&mut self.fail_lines.borrow_mut(), &key, Instant::now(), FAIL_LINES_FREE).1));
        }
        let repeats = match refused_log.get() {
            Some(None) => return r,
            Some(Some(n)) if n > 0 => format!(" repeats={n}"),
            _ => String::new(),
        };
        tracing::debug!(
            target: "rv::conn",
            "tcp {dst} host={host} via={via}{} app={} setup_ms={} ms={} up={} down={} idle={idle} eof={} quiet_ms={} gap_ms={}{repeats} err={}",
            if fell_back.get() { ">proxy" } else { "" },
            process.as_deref().unwrap_or_default(),
            setup.map_or(-1, |d| d.as_millis() as i64),
            t0.elapsed().as_millis(),
            bytes.0,
            bytes.1,
            match ends.0 { Some(crate::pipe::Side::Local) => "app", Some(crate::pipe::Side::Remote) => "server", None => "-" },
            ends.1.as_millis(),
            ends.2.as_millis(),
            r.as_ref().err().map(ToString::to_string).unwrap_or_default(),
        );
        r
    }
}
