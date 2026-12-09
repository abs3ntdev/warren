//! Adaptive upstream scoreboard: EWMA latency / error / timeout / divergence per upstream,
//! circuit breaker (eject after K consecutive failures, half-open probe after a cool-off),
//! `fastest_n` selection and answer-consistency sampling.
//!
//! State is process-global (keyed by upstream label) like the connection pool, so it
//! survives config reloads for upstreams that stay configured.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;
use serde::Serialize;

use warren_config::{UpstreamConfig, UpstreamStrategy};

/// EWMA smoothing factor for each new observation.
const ALPHA: f64 = 0.1;
/// Latency assumed for upstreams without samples (ms); low so new upstreams get tried.
const UNKNOWN_MS: f64 = 1.0;
/// Maximum time a half-open probe slot may remain held before auto-resetting.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

#[derive(Debug, Clone)]
struct Stats {
    latency_ms: Option<f64>,
    error_rate: f64,
    timeout_rate: f64,
    divergence_rate: f64,
    queries: u64,
    failures: u64,
    consecutive_failures: u32,
    /// Start of the current failure streak (set on its first failure, cleared on success).
    failing_since: Option<Instant>,
    state: BreakerState,
    open_until: Option<Instant>,
    /// When a half-open probe started; others skip this upstream until it resolves or times out.
    probing_since: Option<Instant>,
    ejections: u64,
    divergences: u64,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            latency_ms: None,
            error_rate: 0.0,
            timeout_rate: 0.0,
            divergence_rate: 0.0,
            queries: 0,
            failures: 0,
            consecutive_failures: 0,
            failing_since: None,
            state: BreakerState::Closed,
            open_until: None,
            probing_since: None,
            ejections: 0,
            divergences: 0,
        }
    }
}

impl Stats {
    /// Lower is better: latency inflated by error, timeout and divergence rates.
    fn score(&self) -> f64 {
        self.latency_ms.unwrap_or(UNKNOWN_MS)
            * (1.0 + 5.0 * self.error_rate + 5.0 * self.timeout_rate + 3.0 * self.divergence_rate)
    }
}

fn ewma(old: f64, x: f64) -> f64 {
    old + ALPHA * (x - old)
}

/// One upstream's row for `warren upstreams` / metrics.
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamRow {
    pub upstream: String,
    pub state: BreakerState,
    pub score: f64,
    pub latency_ms: Option<f64>,
    pub error_rate: f64,
    pub timeout_rate: f64,
    pub divergence_rate: f64,
    pub queries: u64,
    pub failures: u64,
    pub consecutive_failures: u32,
    pub ejections: u64,
    pub divergences: u64,
}

#[derive(Default)]
pub struct Scoreboard {
    stats: Mutex<HashMap<String, Stats>>,
    divergence_total: AtomicU64,
}

pub fn board() -> &'static Scoreboard {
    static B: OnceLock<Scoreboard> = OnceLock::new();
    B.get_or_init(Default::default)
}

fn cfg_slot() -> &'static ArcSwap<UpstreamConfig> {
    static C: OnceLock<ArcSwap<UpstreamConfig>> = OnceLock::new();
    C.get_or_init(|| ArcSwap::from_pointee(UpstreamConfig::default()))
}

/// Install routing / breaker settings (called on config load and reload).
pub fn configure(cfg: &UpstreamConfig) {
    cfg_slot().store(Arc::new(cfg.clone()));
}

/// Share the live [`UpstreamConfig`] without deep-cloning it on every cache miss.
pub fn config_arc() -> Arc<UpstreamConfig> {
    cfg_slot().load_full()
}

pub fn config() -> UpstreamConfig {
    (**cfg_slot().load()).clone()
}

/// Cheap thread-safe xorshift; good enough for sampling / exploration.
pub fn rand_f64() -> f64 {
    static S: AtomicU64 = AtomicU64::new(0);
    let mut x = S.load(Ordering::Relaxed);
    if x == 0 {
        x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            | 1;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    S.store(x, Ordering::Relaxed);
    (x >> 11) as f64 / (1u64 << 53) as f64
}

impl Scoreboard {
    pub fn record_ok(&self, label: &str, elapsed: Duration) {
        let ms = elapsed.as_secs_f64() * 1e3;
        let recovered = {
            let mut m = self.stats.lock().unwrap();
            let s = match m.get_mut(label) {
                Some(s) => s,
                None => m.entry(label.to_string()).or_default(),
            };
            s.queries += 1;
            s.latency_ms = Some(s.latency_ms.map_or(ms, |l| ewma(l, ms)));
            s.error_rate = ewma(s.error_rate, 0.0);
            s.timeout_rate = ewma(s.timeout_rate, 0.0);
            s.consecutive_failures = 0;
            s.failing_since = None;
            s.probing_since = None;
            let was = s.state;
            s.state = BreakerState::Closed;
            s.open_until = None;
            was != BreakerState::Closed
        };
        if recovered {
            tracing::info!(upstream = label, "upstream recovered, circuit closed");
            if warren_observability::alerts::any_active() {
                warren_observability::alerts::resolved(&format!("upstream-ejected:{label}"));
            }
        }
    }

    pub fn record_err(&self, label: &str, timeout: bool, cfg: &UpstreamConfig) {
        let ejected = {
            let mut m = self.stats.lock().unwrap();
            let s = match m.get_mut(label) {
                Some(s) => s,
                None => m.entry(label.to_string()).or_default(),
            };
            s.queries += 1;
            s.failures += 1;
            s.error_rate = ewma(s.error_rate, (!timeout) as u8 as f64);
            s.timeout_rate = ewma(s.timeout_rate, timeout as u8 as f64);
            s.consecutive_failures += 1;
            if s.failing_since.is_none() {
                s.failing_since = Some(Instant::now());
            }
            s.probing_since = None;
            let trip = cfg.eject_after > 0
                && (s.state == BreakerState::HalfOpen
                    || (s.state == BreakerState::Closed
                        && s.consecutive_failures >= cfg.eject_after));
            if trip {
                s.state = BreakerState::Open;
                s.open_until = Some(Instant::now() + Duration::from_secs(cfg.eject_secs.max(1)));
                s.ejections += 1;
            }
            trip.then_some(s.consecutive_failures)
        };
        if let Some(n) = ejected {
            tracing::warn!(
                upstream = label,
                consecutive_failures = n,
                "upstream ejected (circuit open)"
            );
            warren_observability::alerts::fire(
                format!("upstream-ejected:{label}"),
                format!("Upstream {label} ejected"),
                format!(
                    "{label} failed {n} times in a row; ejected for {}s, then probed",
                    cfg.eject_secs
                ),
                warren_observability::alerts::Priority::High,
            );
        }
    }

    pub fn state(&self, label: &str) -> BreakerState {
        self.stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(label)
            .map_or(BreakerState::Closed, |s| s.state)
    }

    pub fn divergence_total(&self) -> u64 {
        self.divergence_total.load(Ordering::Relaxed)
    }

    fn record_consistency(&self, label: &str, diverged: bool) {
        let mut m = self.stats.lock().unwrap();
        let s = match m.get_mut(label) {
            Some(s) => s,
            None => m.entry(label.to_string()).or_default(),
        };
        s.divergence_rate = ewma(s.divergence_rate, diverged as u8 as f64);
        if diverged {
            s.divergences += 1;
        }
    }

    /// `/health`: `Some(reason)` when every upstream in `labels` (at least one) has failed at
    /// least `min_failures` times in a row and has had no success for `down_secs`.
    /// Upstreams never queried count as up. Read-only, never called on the query path.
    pub fn all_down(
        &self,
        labels: &[String],
        min_failures: u32,
        down_secs: u64,
        now: Instant,
    ) -> Option<String> {
        if labels.is_empty() {
            return None;
        }
        let m = self.stats.lock().unwrap();
        let down = |l: &String| {
            m.get(l).is_some_and(|s| {
                s.consecutive_failures >= min_failures.max(1)
                    && s.failing_since
                        .is_some_and(|t| now.saturating_duration_since(t).as_secs() >= down_secs)
            })
        };
        labels.iter().all(down).then(|| {
            format!(
                "all {} upstreams failing (>= {} consecutive failures, no success for >= {}s)",
                labels.len(),
                min_failures.max(1),
                down_secs
            )
        })
    }

    /// Rows for `labels` (configured order), unknown upstreams included with defaults.
    pub fn rows(&self, labels: &[String]) -> Vec<UpstreamRow> {
        let m = self.stats.lock().unwrap();
        let def = Stats::default();
        labels
            .iter()
            .map(|l| {
                let s = m.get(l).unwrap_or(&def);
                UpstreamRow {
                    upstream: l.clone(),
                    state: s.state,
                    score: s.score(),
                    latency_ms: s.latency_ms,
                    error_rate: s.error_rate,
                    timeout_rate: s.timeout_rate,
                    divergence_rate: s.divergence_rate,
                    queries: s.queries,
                    failures: s.failures,
                    consecutive_failures: s.consecutive_failures,
                    ejections: s.ejections,
                    divergences: s.divergences,
                }
            })
            .collect()
    }

    /// Prometheus text for every upstream seen so far.
    pub fn render(&self, o: &mut String) {
        let labels: Vec<String> = {
            let m = self.stats.lock().unwrap();
            let mut v: Vec<_> = m.keys().cloned().collect();
            v.sort();
            v
        };
        let rows = self.rows(&labels);
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(
            o,
            "# HELP warren_upstream_score Upstream routing score (EWMA latency ms weighted by error/timeout/divergence; lower is better).\n# TYPE warren_upstream_score gauge"
        );
        for r in &rows {
            let _ = writeln!(
                o,
                "warren_upstream_score{{upstream=\"{}\"}} {:.3}",
                esc(&r.upstream),
                r.score
            );
        }
        let _ = writeln!(
            o,
            "# HELP warren_upstream_state Circuit breaker state (1 for the current state).\n# TYPE warren_upstream_state gauge"
        );
        for r in &rows {
            for st in [
                BreakerState::Closed,
                BreakerState::Open,
                BreakerState::HalfOpen,
            ] {
                let _ = writeln!(
                    o,
                    "warren_upstream_state{{upstream=\"{}\",state=\"{}\"}} {}",
                    esc(&r.upstream),
                    st.as_str(),
                    (r.state == st) as u8
                );
            }
        }
        let _ = writeln!(
            o,
            "# HELP warren_upstream_divergence_total Sampled queries where an upstream's answer disagreed with the majority.\n# TYPE warren_upstream_divergence_total counter"
        );
        let _ = writeln!(
            o,
            "warren_upstream_divergence_total {}",
            self.divergence_total()
        );
    }

    #[cfg(test)]
    pub fn reset(&self, label: &str) {
        self.stats.lock().unwrap().remove(label);
    }
}

/// Releases a half-open probe slot if the probing task is aborted, panics, or completes
/// without calling [`Scoreboard::record_ok`] / [`Scoreboard::record_err`].
pub(super) struct ProbeGuard {
    label: Arc<str>,
    started_at: Instant,
    active: bool,
}

impl ProbeGuard {
    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut m = board().stats.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get_mut(self.label.as_ref())
            && s.state == BreakerState::HalfOpen
            && s.probing_since == Some(self.started_at)
        {
            s.probing_since = None;
        }
    }
}

/// Evaluate circuit admission under an already-held scoreboard lock.
/// Returns `(admitted, acquired_half_open_probe)`.
fn admit_locked(s: &mut Stats, now: Instant) -> (bool, bool) {
    match s.state {
        BreakerState::Closed => (true, false),
        BreakerState::Open if s.open_until.is_some_and(|t| now >= t) => {
            s.state = BreakerState::HalfOpen;
            s.probing_since = Some(now);
            (true, true)
        }
        BreakerState::Open => (false, false),
        BreakerState::HalfOpen => {
            let expired = s
                .probing_since
                .is_none_or(|t| now.saturating_duration_since(t) >= PROBE_TIMEOUT);
            if expired {
                s.probing_since = Some(now);
                (true, true)
            } else {
                (false, false)
            }
        }
    }
}

fn select_inner<S: AsRef<str>>(
    labels: &[S],
    cfg: &UpstreamConfig,
    strategy: UpstreamStrategy,
    now: Instant,
) -> Vec<(usize, Option<Instant>)> {
    let b = board();
    let mut m = b.stats.lock().unwrap_or_else(|e| e.into_inner());
    let mut admitted: Vec<(usize, bool, f64)> = Vec::with_capacity(labels.len());
    for (i, label) in labels.iter().enumerate() {
        let label = label.as_ref();
        let (ok, probed, base_score) = match m.get_mut(label) {
            Some(s) => {
                let (ok, probed) = admit_locked(s, now);
                (ok, probed, s.score())
            }
            None => (true, false, UNKNOWN_MS),
        };
        if ok {
            admitted.push((i, probed, base_score));
        }
    }
    if admitted.is_empty() {
        return (0..labels.len()).map(|i| (i, None)).collect();
    }
    if strategy == UpstreamStrategy::FastestN {
        let n = cfg.fastest_n.max(1);
        if admitted.len() > n {
            let mut scored: Vec<(f64, usize, bool)> = admitted
                .iter()
                .map(|&(i, probed, base)| {
                    (base * super::dnssec::penalty(labels[i].as_ref()), i, probed)
                })
                .collect();
            scored.sort_by(|a, c| a.0.total_cmp(&c.0).then(a.1.cmp(&c.1)));
            let mut pick: Vec<(usize, Option<Instant>)> = scored[..n]
                .iter()
                .map(|&(_, i, probed)| (i, probed.then_some(now)))
                .collect();
            let rest = &scored[n..];
            let explored = if rand_f64() < cfg.explore && !rest.is_empty() {
                let j = ((rand_f64() * rest.len() as f64) as usize).min(rest.len() - 1);
                pick.push((rest[j].1, rest[j].2.then_some(now)));
                Some(j)
            } else {
                None
            };
            // Release half-open probe slots we admitted but will not use (under the same lock).
            for (idx, &(_, i, probed)) in rest.iter().enumerate() {
                if probed
                    && explored != Some(idx)
                    && let Some(s) = m.get_mut(labels[i].as_ref())
                    && s.probing_since == Some(now)
                {
                    s.probing_since = None;
                }
            }
            return pick;
        }
    }
    admitted
        .into_iter()
        .map(|(i, probed, _)| (i, probed.then_some(now)))
        .collect()
}

/// Indices of the upstreams to query for this request, per `strategy`.
/// Ejected upstreams are skipped; if every upstream is ejected all are used (fail open).
pub fn select(labels: &[String], cfg: &UpstreamConfig) -> Vec<usize> {
    select_inner(labels, cfg, cfg.strategy, Instant::now())
        .into_iter()
        .map(|(i, _)| i)
        .collect()
}

/// Same as [`select`], attaching a [`ProbeGuard`] for any half-open probe slot acquired.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn select_with_probes<S: AsRef<str>>(
    labels: &[S],
    cfg: &UpstreamConfig,
) -> Vec<(usize, Option<ProbeGuard>)> {
    select_with_probes_strategy(labels, cfg, cfg.strategy)
}

/// Same as [`select_with_probes`] with an explicit strategy override (avoids cloning `cfg`).
pub(super) fn select_with_probes_strategy<S: AsRef<str>>(
    labels: &[S],
    cfg: &UpstreamConfig,
    strategy: UpstreamStrategy,
) -> Vec<(usize, Option<ProbeGuard>)> {
    select_inner(labels, cfg, strategy, Instant::now())
        .into_iter()
        .map(|(i, started_at)| {
            let guard = started_at.map(|started_at| ProbeGuard {
                label: Arc::from(labels[i].as_ref()),
                started_at,
                active: true,
            });
            (i, guard)
        })
        .collect()
}

/// Coarse answer signature, tolerant of CDN variance (different IPs, order, TTLs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Signature {
    pub rcode: u16,
    pub has_answer: bool,
    pub types: Vec<u16>,
    /// Any A/AAAA answer is 0.0.0.0 / :: (typical filtering sinkhole).
    pub null_ip: bool,
}

impl Signature {
    pub fn of(m: &Message) -> Self {
        let mut types: Vec<u16> = m
            .answers
            .iter()
            .map(|r| u16::from(r.record_type()))
            .collect();
        types.sort_unstable();
        types.dedup();
        let null_ip = m.answers.iter().any(|r| match &r.data {
            RData::A(a) => a.0.is_unspecified(),
            RData::AAAA(a) => a.0.is_unspecified(),
            _ => false,
        });
        Self {
            rcode: u16::from(m.metadata.response_code),
            has_answer: !m.answers.is_empty(),
            types,
            null_ip,
        }
    }

    /// Looks like filtering / hijack: NXDOMAIN or sinkhole IP.
    fn blocked_like(&self) -> bool {
        self.null_ip || self.rcode == u16::from(ResponseCode::NXDomain)
    }
}

/// Compare signatures of successful answers. Returns labels that diverge from the majority.
/// Needs a strict majority (or, with two answers, one normal answer vs one blocked-like).
pub fn divergent(results: &[(String, Signature)]) -> Vec<String> {
    if results.len() < 2 {
        return vec![];
    }
    let mut counts: BTreeMap<&Signature, usize> = BTreeMap::new();
    for (_, s) in results {
        *counts.entry(s).or_default() += 1;
    }
    if counts.len() == 1 {
        return vec![];
    }
    let (maj, n) = counts
        .iter()
        .max_by_key(|(_, n)| **n)
        .map(|(s, n)| (*s, *n))
        .unwrap();
    if n * 2 > results.len() {
        return results
            .iter()
            .filter(|(_, s)| s != maj)
            .map(|(l, _)| l.clone())
            .collect();
    }
    // No majority: flag only blocked-like answers when some upstream answered normally.
    if results
        .iter()
        .any(|(_, s)| s.has_answer && !s.blocked_like())
    {
        return results
            .iter()
            .filter(|(_, s)| s.blocked_like())
            .map(|(l, _)| l.clone())
            .collect();
    }
    vec![]
}

/// Apply a consistency sample: update rates, counters and alert on divergence.
pub fn apply_sample(qname: &str, results: &[(String, Signature)]) -> Vec<String> {
    let b = board();
    let bad = divergent(results);
    for (l, _) in results {
        b.record_consistency(l, bad.contains(l));
    }
    for l in &bad {
        b.divergence_total.fetch_add(1, Ordering::Relaxed);
        let sig = &results.iter().find(|(x, _)| x == l).unwrap().1;
        let what = if sig.null_ip {
            "a 0.0.0.0/:: sinkhole"
        } else if sig.rcode == u16::from(ResponseCode::NXDomain) {
            "NXDOMAIN"
        } else {
            "a different answer"
        };
        tracing::warn!(upstream = %l, name = qname, "upstream answer diverges: {what}");
        warren_observability::alerts::fire(
            format!("upstream-diverged:{l}"),
            format!("Upstream {l} diverges"),
            format!(
                "{l} returned {what} for {qname} while other upstreams disagree (possible filtering or hijack)"
            ),
            warren_observability::alerts::Priority::High,
        );
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Name, Record, rdata::A};

    fn msg(rcode: ResponseCode, ips: &[&str]) -> Message {
        let mut m = Message::response(1, hickory_proto::op::OpCode::Query);
        m.metadata.response_code = rcode;
        for ip in ips {
            m.answers.push(Record::from_rdata(
                Name::from_ascii("x.test.").unwrap(),
                60,
                RData::A(A(ip.parse().unwrap())),
            ));
        }
        m
    }

    fn sig(rcode: ResponseCode, ips: &[&str]) -> Signature {
        Signature::of(&msg(rcode, ips))
    }

    #[test]
    fn signatures_tolerate_cdn_variance() {
        assert_eq!(
            sig(ResponseCode::NoError, &["1.2.3.4", "5.6.7.8"]),
            sig(ResponseCode::NoError, &["9.9.9.9"])
        );
        assert_ne!(
            sig(ResponseCode::NoError, &["1.2.3.4"]),
            sig(ResponseCode::NXDomain, &[])
        );
        assert!(sig(ResponseCode::NoError, &["0.0.0.0"]).null_ip);
    }

    #[test]
    fn divergence_majority_and_pairs() {
        let ok = sig(ResponseCode::NoError, &["1.1.1.1"]);
        let ok2 = sig(ResponseCode::NoError, &["2.2.2.2"]);
        let nx = sig(ResponseCode::NXDomain, &[]);
        let sink = sig(ResponseCode::NoError, &["0.0.0.0"]);
        let r = |v: Vec<(&str, Signature)>| {
            v.into_iter()
                .map(|(l, s)| (l.to_string(), s))
                .collect::<Vec<_>>()
        };
        assert!(divergent(&r(vec![("a", ok.clone()), ("b", ok2.clone())])).is_empty());
        assert_eq!(
            divergent(&r(vec![
                ("a", ok.clone()),
                ("b", ok2.clone()),
                ("c", nx.clone())
            ])),
            vec!["c"]
        );
        assert_eq!(
            divergent(&r(vec![("a", ok.clone()), ("b", sink.clone())])),
            vec!["b"]
        );
        assert_eq!(
            divergent(&r(vec![("a", nx.clone()), ("b", ok.clone())])),
            vec!["a"]
        );
        // Both NXDOMAIN-ish and nothing normal: no verdict.
        assert!(divergent(&r(vec![("a", nx.clone()), ("b", sink.clone())])).is_empty());
    }

    #[test]
    fn breaker_ejects_and_half_open_probe() {
        let b = board();
        let cfg = UpstreamConfig {
            eject_after: 3,
            eject_secs: 1,
            ..Default::default()
        };
        let l = "test://breaker";
        b.reset(l);
        let labels = vec![l.to_string(), "test://other".to_string()];
        for _ in 0..2 {
            b.record_err(l, true, &cfg);
        }
        assert_eq!(b.state(l), BreakerState::Closed);
        b.record_err(l, false, &cfg);
        assert_eq!(b.state(l), BreakerState::Open);
        assert_eq!(select(&labels, &cfg), vec![1], "ejected upstream skipped");
        // Cool-off elapsed: exactly one probe admitted.
        b.stats.lock().unwrap().get_mut(l).unwrap().open_until = Some(Instant::now());
        assert_eq!(select(&labels, &cfg), vec![0, 1]);
        assert_eq!(b.state(l), BreakerState::HalfOpen);
        assert_eq!(
            select(&labels, &cfg),
            vec![1],
            "second probe blocked while first in flight"
        );
        // Probe fails -> open again immediately.
        b.record_err(l, true, &cfg);
        assert_eq!(b.state(l), BreakerState::Open);
        b.stats.lock().unwrap().get_mut(l).unwrap().open_until = Some(Instant::now());
        assert_eq!(select(&labels, &cfg), vec![0, 1]);
        b.record_ok(l, Duration::from_millis(5));
        assert_eq!(b.state(l), BreakerState::Closed);
        let row = &b.rows(&labels)[0];
        assert_eq!((row.ejections, row.consecutive_failures), (2, 0));
    }

    #[test]
    fn all_down_needs_every_upstream_failing_long_enough() {
        let b = board();
        let cfg = UpstreamConfig {
            eject_after: 0,
            ..Default::default()
        };
        let labels = vec!["test://down-a".to_string(), "test://down-b".to_string()];
        for l in &labels {
            b.reset(l);
        }
        let now = Instant::now();
        assert_eq!(
            b.all_down(&[], 3, 0, now),
            None,
            "no upstreams: not degraded"
        );
        assert_eq!(b.all_down(&labels, 3, 0, now), None, "never queried: up");
        for _ in 0..3 {
            b.record_err(&labels[0], true, &cfg);
        }
        assert_eq!(
            b.all_down(&labels, 3, 0, Instant::now()),
            None,
            "one upstream still up"
        );
        for _ in 0..2 {
            b.record_err(&labels[1], false, &cfg);
        }
        assert_eq!(
            b.all_down(&labels, 3, 0, Instant::now()),
            None,
            "below min_failures"
        );
        b.record_err(&labels[1], false, &cfg);
        assert!(
            b.all_down(&labels, 3, 0, Instant::now())
                .unwrap()
                .contains("all 2 upstreams")
        );
        assert_eq!(
            b.all_down(&labels, 3, 30, Instant::now()),
            None,
            "streak younger than down_secs"
        );
        let later = Instant::now() + Duration::from_secs(31);
        assert!(b.all_down(&labels, 3, 30, later).is_some());
        b.record_ok(&labels[1], Duration::from_millis(5));
        assert_eq!(
            b.all_down(&labels, 3, 30, later),
            None,
            "a success clears the streak"
        );
    }

    #[test]
    fn fastest_n_picks_best_scores() {
        let b = board();
        let labels: Vec<String> = (0..4).map(|i| format!("test://fast{i}")).collect();
        for (i, l) in labels.iter().enumerate() {
            b.reset(l);
            for _ in 0..5 {
                b.record_ok(l, Duration::from_millis(10 * (4 - i as u64)));
            }
        }
        let cfg = UpstreamConfig {
            strategy: UpstreamStrategy::FastestN,
            fastest_n: 2,
            explore: 0.0,
            ..Default::default()
        };
        assert_eq!(select(&labels, &cfg), vec![3, 2]);
        // Errors push an upstream down the ranking.
        for _ in 0..10 {
            b.record_err(
                &labels[3],
                false,
                &UpstreamConfig {
                    eject_after: 0,
                    ..Default::default()
                },
            );
        }
        assert_eq!(select(&labels, &cfg), vec![2, 1]);
        let cfg = UpstreamConfig {
            explore: 1.0,
            ..cfg
        };
        assert_eq!(select(&labels, &cfg).len(), 3, "exploration adds one more");
        let all = UpstreamConfig {
            strategy: UpstreamStrategy::RaceAll,
            ..cfg
        };
        assert_eq!(select(&labels, &all), vec![0, 1, 2, 3]);
    }

    #[test]
    fn sample_counts_and_metrics() {
        let before = board().divergence_total();
        let res = vec![
            (
                "test://s1".to_string(),
                sig(ResponseCode::NoError, &["1.1.1.1"]),
            ),
            (
                "test://s2".to_string(),
                sig(ResponseCode::NoError, &["0.0.0.0"]),
            ),
        ];
        assert_eq!(apply_sample("ads.example", &res), vec!["test://s2"]);
        assert!(board().divergence_total() > before);
        let mut o = String::new();
        board().render(&mut o);
        assert!(
            o.contains("warren_upstream_state{upstream=\"test://s2\",state=\"closed\"} 1"),
            "{o}"
        );
        assert!(
            o.contains("warren_upstream_score{upstream=\"test://s1\"}"),
            "{o}"
        );
        assert!(o.contains("warren_upstream_divergence_total "), "{o}");
    }

    #[test]
    fn half_open_probe_releases_on_guard_drop_and_timeout() {
        let b = board();
        let cfg = UpstreamConfig {
            eject_after: 1,
            eject_secs: 1,
            ..Default::default()
        };
        let l = "test://probe-guard";
        b.reset(l);
        let labels = vec![l.to_string(), "test://probe-other".to_string()];
        b.record_err(l, true, &cfg);
        assert_eq!(b.state(l), BreakerState::Open);
        b.stats.lock().unwrap().get_mut(l).unwrap().open_until = Some(Instant::now());

        // Acquire probe guard, then drop it (simulating task abort/panic).
        let picked = select_with_probes(&labels, &cfg);
        assert_eq!(picked.len(), 2);
        assert!(picked[0].1.is_some());
        assert_eq!(
            select(&labels, &cfg),
            vec![1],
            "second probe blocked while guard is held"
        );
        drop(picked);
        assert_eq!(
            select(&labels, &cfg),
            vec![0, 1],
            "dropping ProbeGuard must release the half-open probe slot"
        );

        // Even without a guard, a stale probe past PROBE_TIMEOUT auto-recovers.
        assert_eq!(select(&labels, &cfg), vec![1]);
        let expired = Instant::now() + PROBE_TIMEOUT;
        let recovered: Vec<usize> = select_inner(&labels, &cfg, cfg.strategy, expired)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            recovered,
            vec![0, 1],
            "stale half-open probe must recover after PROBE_TIMEOUT"
        );
    }
}
