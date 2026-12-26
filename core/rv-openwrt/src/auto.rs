use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use rv_core::engine::{Engine, Failing};
use rv_core::ping::Mode;
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::config::{AutoCandidate, DEFAULT_AUTO_SELECTED, RuntimeConfig};
use crate::control::DaemonState;
use crate::protect::protect_mark;
use crate::sub::now_secs;
use crate::tproxy::SharedEngine;

const REASON_NONE: u8 = 0;
const REASON_PERIODIC: u8 = 1;
const REASON_FAILOVER: u8 = 2;
const REASON_RESELECT: u8 = 3;
const REASON_RELOAD: u8 = 4;

const PROBE_OVERALL_CAP: Duration = Duration::from_secs(12);
const FAILOVER_DEBOUNCE_SECS: u64 = 15;
#[cfg(test)]
const HYSTERESIS_MIN_MS: u32 = 25;
const HYSTERESIS_PCT: u32 = 75; // switch only if new_ms <= cur_ms * 75% AND cur_ms - new_ms >= margin_ms

pub type CandidateBuilder = Rc<dyn Fn(&RuntimeConfig, &AutoCandidate) -> Result<(Rc<Engine>, String), String>>;

#[derive(Clone)]
pub struct AutoHandle {
    wake: Arc<Notify>,
    reason: Arc<AtomicU8>,
    last_fail_ts: Arc<AtomicU64>,
    waiters: Rc<RefCell<Vec<oneshot::Sender<Value>>>>,
}

impl AutoHandle {
    pub fn new() -> Self {
        Self {
            wake: Arc::new(Notify::new()),
            reason: Arc::new(AtomicU8::new(REASON_NONE)),
            last_fail_ts: Arc::new(AtomicU64::new(0)),
            waiters: Rc::new(RefCell::new(Vec::new())),
        }
    }

    /// Hook passed into `rv_core::engine::Options::on_failing` for instant live failover.
    pub fn failing_hook(&self) -> Failing {
        let wake = self.wake.clone();
        let reason = self.reason.clone();
        let last_fail = self.last_fail_ts.clone();
        Arc::new(move |failing: bool| {
            if !failing {
                return;
            }
            let now = now_secs();
            let prev = last_fail.load(Ordering::Relaxed);
            if now.saturating_sub(prev) < FAILOVER_DEBOUNCE_SECS {
                return;
            }
            last_fail.store(now, Ordering::Relaxed);
            let _ = reason.fetch_max(REASON_FAILOVER, Ordering::AcqRel);
            wake.notify_one();
        })
    }

    pub fn notify_reload(&self) {
        self.reason.store(REASON_RELOAD, Ordering::Release);
        self.wake.notify_one();
    }

    pub fn trigger_reselect(&self) -> oneshot::Receiver<Value> {
        let (tx, rx) = oneshot::channel();
        self.waiters.borrow_mut().push(tx);
        let _ = self.reason.fetch_max(REASON_RESELECT, Ordering::AcqRel);
        self.wake.notify_one();
        rx
    }

    fn flush_waiters(&self, reply: &Value) {
        let list: Vec<_> = self.waiters.borrow_mut().drain(..).collect();
        for tx in list {
            let _ = tx.send(reply.clone());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickOutcome {
    pub idx: usize,
    pub ms: u32,
    pub switched: bool,
    pub alive: usize,
}

/// Choose the winning candidate index with anti-flapping hysteresis.
/// - `force`: always pick the lowest-RTT candidate (startup / manual reselect).
/// - `failover`: prefer switching away from `current_idx` if any other candidate is alive.
#[cfg(test)]
pub fn pick_winner(
    results: &[Option<u32>],
    current_idx: Option<usize>,
    force: bool,
    failover: bool,
) -> Option<PickOutcome> {
    pick_winner_with(results, current_idx, force, failover, HYSTERESIS_MIN_MS, &[])
}

pub fn pick_winner_with(
    results: &[Option<u32>],
    current_idx: Option<usize>,
    force: bool,
    failover: bool,
    margin_ms: u32,
    preferred: &[bool],
) -> Option<PickOutcome> {
    let alive_list: Vec<(usize, u32)> = results
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.map(|ms| (i, ms)))
        .collect();
    let alive = alive_list.len();
    if alive == 0 {
        return None;
    }

    let pref_alive: Vec<(usize, u32)> = if preferred.len() == results.len() && preferred.iter().any(|&p| p) {
        alive_list.iter().copied().filter(|&(i, _)| preferred[i]).collect()
    } else {
        Vec::new()
    };
    let pool = if pref_alive.is_empty() { &alive_list } else { &pref_alive };

    let best_overall = pool.iter().copied().min_by_key(|&(_, ms)| ms)?;
    let best_alt = current_idx
        .and_then(|cur| pool.iter().copied().filter(|&(i, _)| i != cur).min_by_key(|&(_, ms)| ms))
        .or_else(|| current_idx.and_then(|cur| alive_list.iter().copied().filter(|&(i, _)| i != cur).min_by_key(|&(_, ms)| ms)));

    if failover {
        if let Some((idx, ms)) = best_alt {
            return Some(PickOutcome { idx, ms, switched: true, alive });
        }
        let (idx, ms) = best_overall;
        return Some(PickOutcome { idx, ms, switched: current_idx != Some(idx), alive });
    }

    if force || current_idx.is_none() {
        let (idx, ms) = best_overall;
        return Some(PickOutcome { idx, ms, switched: current_idx != Some(idx), alive });
    }

    let cur = current_idx.unwrap();
    let Some(cur_ms) = results.get(cur).copied().flatten() else {
        let (idx, ms) = best_overall;
        return Some(PickOutcome { idx, ms, switched: idx != cur, alive });
    };

    let (best_idx, best_ms) = best_overall;
    if best_idx == cur {
        return Some(PickOutcome { idx: cur, ms: cur_ms, switched: false, alive });
    }

    // If current server is NOT in preferred transports while a preferred one is alive, switch.
    if !pref_alive.is_empty() && !preferred.get(cur).copied().unwrap_or(false) {
        return Some(PickOutcome { idx: best_idx, ms: best_ms, switched: true, alive });
    }

    let min_ms = margin_ms.max(10);
    let much_faster = cur_ms.saturating_sub(best_ms) >= min_ms
        && (best_ms as u64) * 100 <= (cur_ms as u64) * (HYSTERESIS_PCT as u64);
    if much_faster {
        Some(PickOutcome { idx: best_idx, ms: best_ms, switched: true, alive })
    } else {
        Some(PickOutcome { idx: cur, ms: cur_ms, switched: false, alive })
    }
}

async fn probe_candidates(cfg: &RuntimeConfig, candidates: &[AutoCandidate]) -> Vec<Option<u32>> {
    let n = candidates.len();
    let mut results = vec![None; n];
    if n == 0 {
        return results;
    }
    let dns_cfg = cfg.normalized_server_dns();
    let _ = rv_net::bootstrap::configure(&dns_cfg);

    let mode = match cfg.ping_mode.to_ascii_lowercase().as_str() {
        "tcp" => Mode::Tcp,
        "icmp" => Mode::Icmp,
        _ => Mode::Proxy,
    };
    let timeout = Duration::from_millis(cfg.ping_timeout_ms.clamp(1500, 10_000));
    let parallel = cfg.ping_parallel.clamp(2, 24);
    let custom_url = (!cfg.ping_url.trim().is_empty())
        .then(|| rv_core::ping::ProbeUrl::parse(cfg.ping_url.trim()))
        .flatten();
    let custom_url = Rc::new(custom_url);

    let protect = protect_mark(cfg.effective_outbound_mark());
    let sem = Rc::new(Semaphore::new(parallel));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, Option<u32>)>();

    let mut handles = Vec::with_capacity(n);
    for (idx, cand) in candidates.iter().enumerate() {
        let mut prof = cand.profile.clone();
        if cfg.apply_tune_for_probe(&mut prof).is_err() {
            let _ = tx.send((idx, None));
            continue;
        }
        let sem_c = sem.clone();
        let tx_c = tx.clone();
        let prot_c = protect.clone();
        let url_c = custom_url.clone();
        handles.push(tokio::task::spawn_local(async move {
            let _permit = sem_c.acquire().await.ok();
            let r = match url_c.as_ref() {
                Some(u) => rv_core::ping::ping_url(&prof, mode, Some(prot_c), timeout, u).await.ok(),
                None => rv_core::ping::ping_with(&prof, mode, Some(prot_c), timeout).await.ok(),
            };
            let _ = tx_c.send((idx, r));
        }));
    }
    drop(tx);

    let collect = async {
        let mut got = 0usize;
        while got < n {
            let Some((idx, r)) = rx.recv().await else { break };
            results[idx] = r;
            got += 1;
        }
    };
    let _ = tokio::time::timeout(PROBE_OVERALL_CAP, collect).await;
    for h in handles {
        h.abort();
    }
    results
}

fn persist_selected(sub_id: &str, server: &str) {
    let payload = json!({ "sub_id": sub_id, "server": server, "ts": now_secs() });
    if let Some(p) = std::path::Path::new(DEFAULT_AUTO_SELECTED).parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let tmp = format!("{DEFAULT_AUTO_SELECTED}.tmp");
    if std::fs::write(&tmp, payload.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, DEFAULT_AUTO_SELECTED);
    }
}

pub fn clear_persisted_selected() {
    let _ = std::fs::remove_file(DEFAULT_AUTO_SELECTED);
}

pub async fn run_auto_loop(
    handle: AutoHandle,
    shared: SharedEngine,
    state: Rc<RefCell<DaemonState>>,
    conns: crate::conn::ConnRegistry,
    builder: CandidateBuilder,
) {
    let mut initial = true;
    loop {
        let reason = if initial {
            initial = false;
            REASON_RESELECT
        } else {
            let interval = {
                let st = state.borrow();
                if st.cfg.is_auto() && st.cfg.auto_interval_secs > 0 {
                    Some(Duration::from_secs(st.cfg.auto_interval_secs.max(30)))
                } else {
                    None
                }
            };
            let pending = handle.reason.swap(REASON_NONE, Ordering::AcqRel);
            if pending != REASON_NONE {
                pending
            } else if let Some(dur) = interval {
                tokio::select! {
                    _ = handle.wake.notified() => handle.reason.swap(REASON_NONE, Ordering::AcqRel).max(REASON_RESELECT),
                    _ = tokio::time::sleep(dur) => REASON_PERIODIC,
                }
            } else {
                handle.wake.notified().await;
                handle.reason.swap(REASON_NONE, Ordering::AcqRel).max(REASON_RESELECT)
            }
        };

        let cfg = state.borrow().cfg.clone();
        if !cfg.is_auto() {
            {
                let mut st = state.borrow_mut();
                st.auto_checking = false;
                st.resolved_sub.clear();
                st.resolved_sub_name.clear();
                st.resolved_server.clear();
                st.resolved_ms = None;
                st.auto_alive = 0;
                st.auto_total = 0;
            }
            clear_persisted_selected();
            handle.flush_waiters(&json!({ "error": "Режим автовыбора сейчас не активен" }));
            continue;
        }

        let candidates = cfg.collect_auto_candidates();
        if candidates.is_empty() {
            state.borrow_mut().auto_checking = false;
            handle.flush_waiters(&json!({ "error": "Нет доступных серверов для автовыбора" }));
            continue;
        }

        let current_idx = {
            let st = state.borrow();
            if st.resolved_server.is_empty() {
                None
            } else {
                candidates.iter().position(|c| c.sub_id == st.resolved_sub && c.profile.remarks == st.resolved_server)
            }
        };

        state.borrow_mut().auto_checking = true;
        let force = reason == REASON_RESELECT || current_idx.is_none();
        let failover = reason == REASON_FAILOVER;
        let reason_label = match reason {
            REASON_FAILOVER => "failover",
            REASON_RESELECT => "reselect",
            REASON_RELOAD => "reload",
            _ => "periodic",
        };

        let results = probe_candidates(&cfg, &candidates).await;

        // If config changed while probing, discard stale probe and re-run cleanly.
        let still_same = {
            let st = state.borrow();
            st.cfg.is_auto()
                && st.cfg.active_sub == cfg.active_sub
                && st.cfg.active_server == cfg.active_server
                && st.cfg.auto_skip_subs == cfg.auto_skip_subs
                && st.cfg.auto_skip_servers == cfg.auto_skip_servers
        };
        if !still_same {
            state.borrow_mut().auto_checking = false;
            continue;
        }

        let total = candidates.len();
        let now = now_secs();
        let preferred: Vec<bool> = if cfg.auto_transports.is_empty() {
            Vec::new()
        } else {
            candidates
                .iter()
                .map(|c| {
                    let k = rv_core::describe::kind(&c.profile).to_ascii_lowercase();
                    cfg.auto_transports.iter().any(|want| k.contains(&want.trim().to_ascii_lowercase()))
                })
                .collect()
        };
        let margin_ms = if cfg.auto_margin_ms == 0 { 30 } else { cfg.auto_margin_ms };
        match pick_winner_with(&results, current_idx, force, failover, margin_ms, &preferred) {
            Some(win) => {
                let cand = &candidates[win.idx];
                let need_swap = win.switched || state.borrow().resolved_server.is_empty();
                let mut swap_err: Option<String> = None;
                if need_swap {
                    match builder(&cfg, cand) {
                        Ok((new_eng, protocol)) => {
                            let summary = new_eng.routing_summary.clone();
                            let warnings = new_eng.warnings.clone();
                            if new_eng.has_balancers() {
                                let e = new_eng.clone();
                                tokio::task::spawn_local(e.watch_balancers());
                            }
                            *shared.borrow_mut() = new_eng;
                            if win.switched {
                                let dropped = conns.invalidate_main_proxy();
                                if dropped > 0 {
                                    tracing::info!("auto switch: refreshed {dropped} main-proxy connection(s), direct/split untouched");
                                }
                            }
                            let mut st = state.borrow_mut();
                            st.protocol = protocol;
                            st.routing_summary = summary;
                            st.warnings = warnings;
                            st.resolved_sub = cand.sub_id.clone();
                            st.resolved_sub_name = cand.sub_name.clone();
                            st.resolved_server = cand.profile.remarks.clone();
                            st.resolved_ms = Some(win.ms);
                            st.auto_alive = win.alive;
                            st.auto_total = total;
                            st.auto_checked_at = now;
                            st.auto_checking = false;
                            persist_selected(&cand.sub_id, &cand.profile.remarks);
                            tracing::info!(
                                "auto-balancer ({reason_label}): selected {:?} [{}] ({} ms, {}/{total} alive)",
                                cand.profile.remarks,
                                cand.sub_name,
                                win.ms,
                                win.alive
                            );
                        }
                        Err(e) => {
                            tracing::warn!("auto-balancer failed to build {:?}: {e}", cand.profile.remarks);
                            state.borrow_mut().auto_checking = false;
                            swap_err = Some(e);
                        }
                    }
                } else {
                    let mut st = state.borrow_mut();
                    st.resolved_ms = Some(win.ms);
                    st.auto_alive = win.alive;
                    st.auto_total = total;
                    st.auto_checked_at = now;
                    st.auto_checking = false;
                    tracing::debug!(
                        "auto-balancer ({reason_label}): keeping {:?} ({} ms, {}/{total} alive)",
                        cand.profile.remarks,
                        win.ms,
                        win.alive
                    );
                }

                let reply = match swap_err {
                    Some(e) => json!({ "error": e }),
                    None => json!({
                        "ok": true,
                        "resolved_sub": cand.sub_id,
                        "resolved_sub_name": cand.sub_name,
                        "resolved_server": cand.profile.remarks,
                        "resolved_ms": win.ms,
                        "switched": need_swap,
                        "alive": win.alive,
                        "total": total,
                    }),
                };
                handle.flush_waiters(&reply);
            }
            None => {
                {
                    let mut st = state.borrow_mut();
                    st.auto_alive = 0;
                    st.auto_total = total;
                    st.auto_checked_at = now;
                    st.auto_checking = false;
                }
                tracing::warn!("auto-balancer ({reason_label}): 0/{total} candidates answered");
                handle.flush_waiters(&json!({ "error": format!("Ни один из {total} серверов не ответил на пинг") }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_fastest_and_applies_hysteresis() {
        // Initial selection picks lowest ms
        let r = vec![Some(140), Some(65), None, Some(90)];
        let w = pick_winner(&r, None, false, false).unwrap();
        assert_eq!((w.idx, w.ms, w.switched, w.alive), (1, 65, true, 3));

        // Periodic check: 65ms vs 55ms (only 10ms / 15% faster) -> stays on current (no flapping!)
        let r2 = vec![Some(55), Some(65), Some(100)];
        let w2 = pick_winner(&r2, Some(1), false, false).unwrap();
        assert_eq!((w2.idx, w2.ms, w2.switched), (1, 65, false));

        // Periodic check: 160ms vs 60ms (100ms & 62% faster) -> switches!
        let r3 = vec![Some(60), Some(160), Some(100)];
        let w3 = pick_winner(&r3, Some(1), false, false).unwrap();
        assert_eq!((w3.idx, w3.ms, w3.switched), (0, 60, true));

        // Current died -> switches immediately even if only alternative is slower
        let r4 = vec![Some(220), None];
        let w4 = pick_winner(&r4, Some(1), false, false).unwrap();
        assert_eq!((w4.idx, w4.ms, w4.switched), (0, 220, true));

        // Failover prefers alternative over currently failing server
        let r5 = vec![Some(95), Some(60)];
        let w5 = pick_winner(&r5, Some(1), false, true).unwrap();
        assert_eq!((w5.idx, w5.ms, w5.switched), (0, 95, true));

        // Forced reselect ignores hysteresis
        let w6 = pick_winner(&r2, Some(1), true, false).unwrap();
        assert_eq!((w6.idx, w6.ms, w6.switched), (0, 55, true));

        // Preferred transport picks alive preferred server even if non-preferred is slightly faster
        let r7 = vec![Some(40), Some(70), Some(90)];
        let pref = vec![false, true, false];
        let w7 = pick_winner_with(&r7, None, false, false, 30, &pref).unwrap();
        assert_eq!((w7.idx, w7.ms), (1, 70));
    }
}
