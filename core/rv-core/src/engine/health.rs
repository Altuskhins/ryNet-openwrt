use super::*;

impl Engine {
    pub(super) fn note_proxy(&self, ok: bool) {
        self.note_proxy_at(ok, Instant::now());
    }

    pub fn retire(&self) {
        self.retired.set(true);
    }

    pub(super) fn reset_failure_window(&self) {
        self.fail_streak.set(0);
        self.fail_since.set(None);
        self.fail_signaled.set(0);
    }

    pub(super) fn note_proxy_at(&self, ok: bool, now: Instant) {
        if self.retired.get() {
            return;
        }
        if ok {
            self.reset_failure_window();
            self.note_recovery();
            return;
        }
        self.recovering.set(self.recovering.get().map(|_| 0));
        let n = self.fail_streak.get() + 1;
        self.fail_streak.set(n);
        let since = self.fail_since.get().unwrap_or(now);
        self.fail_since.set(Some(since));
        let last = self.fail_signaled.get();
        let due = if last == 0 { n >= FAILING_STREAK && now.duration_since(since) >= FAILING_SPAN } else { n >= last + FAILING_STREAK * 4 };
        if due && let Some(f) = &self.on_failing {
            self.fail_signaled.set(n);
            tracing::info!(target: "rv::core", "server failing: {n} connections in a row over {}s", now.duration_since(since).as_secs());
            self.recovering.set(Some(0));
            f(true);
        }
    }

    fn note_recovery(&self) {
        let Some(good) = self.recovering.get().map(|n| n + 1) else { return };
        if good < RECOVERED_STREAK {
            self.recovering.set(Some(good));
            return;
        }
        self.recovering.set(None);
        tracing::info!(target: "rv::core", "server answers again");
        if let Some(f) = &self.on_failing {
            f(false);
        }
    }

    pub(super) fn dial_allowed(&self, p: &Rc<Proxy>, now: Instant) -> bool {
        let mut m = self.dial_fails.borrow_mut();
        let Some(f) = m.get_mut(&Rc::as_ptr(p)) else { return true };
        let Some(until) = f.until else { return true };
        if now < until || f.probe.is_some_and(|t| now.saturating_duration_since(t) < SETUP_TIMEOUT) {
            return false;
        }
        f.probe = Some(now);
        true
    }

    pub(super) fn dial_done(&self, p: &Rc<Proxy>, ok: bool, now: Instant) {
        let mut m = self.dial_fails.borrow_mut();
        let key = Rc::as_ptr(p);
        if ok {
            if m.remove(&key).is_some_and(|f| f.until.is_some()) {
                tracing::info!(target: "rv::core", "server dials work again");
            }
            return;
        }
        let f = m.entry(key).or_insert(DialFails { n: 0, since: now, until: None, backoff: Duration::ZERO, probe: None });
        f.n += 1;
        if f.until.is_some_and(|u| now < u) {
            return;
        }
        if f.until.is_none() && (f.n < DIAL_FAILS || now.saturating_duration_since(f.since) < DIAL_FAIL_SPAN) {
            return;
        }
        f.backoff = if f.until.is_none() { DIAL_BACKOFF } else { (f.backoff * 2).min(DIAL_BACKOFF_MAX) };
        f.until = Some(now + f.backoff);
        f.probe = None;
        tracing::info!(target: "rv::core", "server dials failing: {} in a row over {}s, next try in {}s", f.n, now.saturating_duration_since(f.since).as_secs(), f.backoff.as_secs());
    }

    pub(super) async fn dial(
        &self,
        p: &Rc<Proxy>,
        dest: Address,
        port: u16,
        pending: Option<&std::cell::Cell<Option<Rc<Proxy>>>>,
    ) -> Result<BoxStream, Error> {
        if self.ipv4_only && matches!(dest, Address::Ipv6(_)) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 is disabled").into());
        }
        let now = Instant::now();
        if !self.dial_allowed(p, now) {
            return Err(Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, DIAL_HELD)));
        }
        struct Probe<'a>(&'a RefCell<HashMap<*const Proxy, DialFails>>, *const Proxy, Instant);
        impl Drop for Probe<'_> {
            fn drop(&mut self) {
                if let Some(f) = self.0.borrow_mut().get_mut(&self.1)
                    && f.probe == Some(self.2)
                {
                    f.probe = None;
                }
            }
        }
        let _probe = Probe(&self.dial_fails, Rc::as_ptr(p), now);
        if let Some(c) = pending {
            c.set(Some(p.clone()));
        }
        let r = tokio::select! {
            biased;
            () = self.cancel_setup.notified() => Err(Error::Io(io::Error::new(io::ErrorKind::NetworkDown, crate::pipe::NETWORK_CHANGED))),
            r = p.connect(dest, port) => r,
        };
        if let Some(c) = pending {
            c.set(None);
        }
        if !r.as_ref().err().is_some_and(offline) {
            self.dial_done(p, r.is_ok(), Instant::now());
        }
        r
    }

    pub(super) fn stalled(&self, app: &str, now: Instant) -> bool {
        self.stalls.borrow().get(app).is_some_and(|s| s.streak >= STALL_FREE && now.saturating_duration_since(s.last) < STALL_GAP)
    }

    pub(super) fn stall_note(&self, app: &str, got: bool, now: Instant) {
        let mut m = self.stalls.borrow_mut();
        if got {
            m.remove(app);
            return;
        }
        if m.len() >= 256 && !m.contains_key(app) {
            m.retain(|_, s| now.saturating_duration_since(s.last) < STALL_GAP);
            if m.len() >= 256 {
                m.clear();
            }
        }
        let s = m.entry(app.to_string()).or_insert(Stalls { streak: 0, last: now, next: now });
        s.streak = if now.saturating_duration_since(s.last) < STALL_GAP { s.streak + 1 } else { 1 };
        s.last = now;
        if s.streak == STALL_FREE {
            tracing::info!(target: "rv::core", "app {app}: {STALL_FREE} connections in a row got no reply via the server, its new ones are limited");
        }
    }

    pub(super) fn stall_dial(&self, app: &str, now: Instant) -> bool {
        let mut m = self.stalls.borrow_mut();
        let Some(s) = m.get_mut(app) else { return true };
        let next = s.next.max(now);
        if next > now + STALL_BURST {
            return false;
        }
        s.next = next + STALL_DIAL;
        true
    }

    pub(super) fn detour_allowed(&self, who: Option<&str>, now: Instant) -> bool {
        let mut m = self.detours.borrow_mut();
        let Some(s) = who.and_then(|w| m.get_mut(w)) else { return true };
        if s.streak < DETOUR_FREE {
            return true;
        }
        if now < s.next {
            return false;
        }
        s.next = now + DETOUR_RETRY;
        true
    }

    pub(super) fn detour_note(&self, who: &str, got: bool, now: Instant) {
        let mut m = self.detours.borrow_mut();
        if got {
            m.remove(who);
            return;
        }
        if m.len() >= 256 && !m.contains_key(who) {
            m.retain(|_, s| now.saturating_duration_since(s.last) < SMART_DIRECT_TTL);
            if m.len() >= 256 {
                m.clear();
            }
        }
        let s = m.entry(who.to_string()).or_insert(Stalls { streak: 0, last: now, next: now });
        s.streak += 1;
        s.last = now;
        if s.streak >= DETOUR_FREE {
            s.next = now + DETOUR_RETRY;
        }
        if s.streak == DETOUR_FREE {
            tracing::info!(target: "rv::core", "app {who}: {DETOUR_FREE} addresses in a row are silent both directly and via the server, its next ones stay direct");
        }
    }

    fn own_app(&self, process: Option<&str>) -> bool {
        let (Some(own), Some(p)) = (self.own_name.as_deref(), process) else { return false };
        p == own || (p.len() == 15 && own.starts_with(p))
    }

    fn at_server(&self, dst: SocketAddr, any_port: bool) -> bool {
        self.servers.iter().any(|(a, port)| {
            (any_port || *port == dst.port()) && (a.parse::<IpAddr>().is_ok_and(|ip| ip == dst.ip()) || rv_net::host_has(a, dst.ip()))
        })
    }

    fn server_silent(&self) -> bool {
        self.proxy_alive.get().is_none_or(|t| t.elapsed() >= PROXY_ALIVE && !self.dial_fails.borrow().is_empty())
    }

    fn detoured(&self, dst: SocketAddr) -> bool {
        self.on_loop.as_ref().is_some_and(|f| f(dst.ip()))
    }

    pub(super) fn tcp_loop(&self, process: Option<&str>, host: &str, dst: SocketAddr) -> bool {
        let at = self.at_server(dst, false);
        if self.own_app(process) {
            let own = at || self.servers.iter().any(|(a, port)| a == host && *port == dst.port());
            if at {
                self.detoured(dst);
            }
            return own;
        }
        at && self.server_silent() && self.detoured(dst)
    }

    pub(super) fn udp_loop(&self, process: Option<&str>, dst: SocketAddr) -> bool {
        if !self.at_server(dst, true) {
            return false;
        }
        let own = self.own_app(process);
        let detoured = (own || self.server_silent()) && self.detoured(dst);
        own || detoured
    }

    pub(super) fn refused_now(&self, key: &str) -> bool {
        self.refused.borrow().get(key).and_then(|r| r.until).is_some_and(|u| Instant::now() < u)
    }

    pub(super) fn refused_hit(&self, key: &str, now: Instant) -> (Duration, Option<u32>) {
        let (streak, log) = streak_hit(&mut self.refused_hits.borrow_mut(), key, now, 0);
        ((REFUSED_HOLD * (streak + 1)).min(REFUSED_HOLD_MAX), log)
    }

    pub(super) fn empty_hit(&self, key: &str, now: Instant) -> Option<u32> {
        streak_hit(&mut self.empty_hits.borrow_mut(), key, now, EMPTY_FREE).1
    }

    pub(super) fn empty_hold(&self, key: &str, now: Instant) -> Option<Duration> {
        let m = self.empty_hits.borrow();
        let h = m.get(key)?;
        (now.saturating_duration_since(h.last) < REFUSED_STREAK_GAP && h.streak + 1 >= EMPTY_FREE)
            .then(|| (REFUSED_HOLD * (h.streak + 2 - EMPTY_FREE)).min(REFUSED_HOLD_MAX))
    }

    pub(super) fn empty_clear(&self, refused_key: &str) {
        let mut m = self.empty_hits.borrow_mut();
        if !m.is_empty() {
            m.retain(|k, _| !k.split_once('|').is_some_and(|(_, rest)| rest == refused_key));
        }
    }

    pub(super) async fn refused_hold(&self, hold: Duration) {
        let held = self.refused_held.get();
        if held >= REFUSED_HELD_MAX {
            return;
        }
        self.refused_held.set(held + 1);
        struct Release<'a>(&'a std::cell::Cell<usize>);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get().saturating_sub(1));
            }
        }
        let _release = Release(&self.refused_held);
        tokio::time::sleep(hold).await;
    }

    pub(super) fn note_refused(&self, key: &str, strikes: Option<u8>) {
        let mut m = self.refused.borrow_mut();
        let Some(strikes) = strikes else {
            m.remove(key);
            return;
        };
        let now = Instant::now();
        if !self.proxy_alive.get().is_some_and(|t| now - t < PROXY_ALIVE) {
            return;
        }
        if m.len() >= 256 && !m.contains_key(key) {
            m.retain(|_, r| r.until.is_some_and(|u| now < u));
            if m.len() >= 256 {
                m.clear();
            }
        }
        let r = m.entry(key.to_string()).or_insert(Refused { strikes: 0, until: None, ttl: REFUSED_TTL });
        r.strikes += 1;
        if r.strikes >= strikes {
            match r.until {
                Some(u) if now < u => {}
                Some(_) => {
                    r.ttl = (r.ttl * 2).min(REFUSED_TTL_MAX);
                    r.until = Some(now + r.ttl);
                }
                None => r.until = Some(now + r.ttl),
            }
            r.strikes = strikes - 1;
        }
    }

    pub(super) fn direct_failed_recently(&self, key: &str) -> bool {
        self.direct_failed.borrow().get(key).is_some_and(|(at, ttl)| at.elapsed() < *ttl)
    }

    pub(super) fn remember_direct_failure(&self, key: String, now: Instant) -> Duration {
        let mut m = self.direct_failed.borrow_mut();
        let past = |at: Instant| now.saturating_duration_since(at);
        if m.len() >= 256 {
            m.retain(|_, (at, ttl)| past(*at) < *ttl);
            if m.len() >= 256 {
                m.clear();
            }
        }
        let ttl = match m.get(&key) {
            Some((at, ttl)) if past(*at) < *ttl => return *ttl,
            Some((_, ttl)) => (*ttl * 2).min(SMART_DIRECT_TTL_MAX),
            None => SMART_DIRECT_TTL,
        };
        m.insert(key, (now, ttl));
        ttl
    }
}
