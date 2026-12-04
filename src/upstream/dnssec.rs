//! Background upstream DNSSEC validation check (`upstream.dnssec_check`). Never on the query path.
//!
//! Every `interval_secs` each configured upstream is asked, directly (not through the race, so
//! the routing scoreboard is untouched), for:
//! - each `names` entry (signed zones) with DO=1: a validating resolver sets AD;
//! - each `bad_names` entry (deliberately broken signatures): a validating resolver answers SERVFAIL.
//!
//! Result per upstream: `validates` = true (all good names AD and all bad names SERVFAIL),
//! false (any definite failure), or unknown (no usable answers, e.g. timeouts). An upstream that
//! validated before and now does not logs a warning and is flagged `regressed` until it validates
//! again. With `penalize`, non-validating upstreams get their routing score multiplied by
//! `penalty` (lower is better, so they are picked less under `fastest_n`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::Upstream;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DnssecCheckConfig {
    pub enabled: bool,
    /// Seconds between checks (default 600).
    #[serde(alias = "interval")]
    pub interval_secs: u64,
    /// Seconds after start before the first check (default 30).
    pub initial_delay_secs: u64,
    /// Signed names a validating upstream must answer with AD=1.
    pub names: Vec<String>,
    /// Names with broken signatures a validating upstream must answer SERVFAIL.
    pub bad_names: Vec<String>,
    /// Per-query timeout in ms.
    pub timeout_ms: u64,
    /// Multiply the routing score of non-validating upstreams by `penalty` (default off).
    pub penalize: bool,
    pub penalty: f64,
}

impl Default for DnssecCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 600,
            initial_delay_secs: 30,
            names: vec!["isc.org.".into(), "ietf.org.".into()],
            bad_names: vec!["dnssec-failed.org.".into()],
            timeout_ms: 3000,
            penalize: false,
            penalty: 3.0,
        }
    }
}

/// Per-upstream result (`dnssec` field of `/api/v1/upstreams` rows).
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct DnssecStatus {
    /// true / false, null = unknown (not checked yet or no usable answers).
    pub validates: Option<bool>,
    /// Unix seconds of the last check.
    pub checked_at: Option<u64>,
    /// Human-readable outcome per probe name.
    pub detail: String,
    /// Validated before, does not now.
    pub regressed: bool,
    /// Ever validated.
    #[serde(skip)]
    ever_validated: bool,
}

#[derive(Default)]
struct State {
    map: RwLock<HashMap<String, DnssecStatus>>,
    /// Any upstream currently penalized (skips the map lookup on the score path).
    any_penalty: AtomicBool,
    penalty_bits: AtomicU64,
    regressions: AtomicU64,
    checks: AtomicU64,
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Status for `label` (unknown if never checked).
pub fn status(label: &str) -> DnssecStatus {
    state()
        .map
        .read()
        .unwrap()
        .get(label)
        .cloned()
        .unwrap_or_default()
}

/// Score multiplier for `label` (1.0 unless `penalize` is on and it does not validate).
#[inline]
pub fn penalty(label: &str) -> f64 {
    let s = state();
    if !s.any_penalty.load(Ordering::Relaxed) {
        return 1.0;
    }
    match s.map.read().unwrap().get(label) {
        Some(st) if st.validates == Some(false) => {
            f64::from_bits(s.penalty_bits.load(Ordering::Relaxed))
        }
        _ => 1.0,
    }
}

/// Outcome of one probe.
#[derive(Debug, PartialEq)]
enum Probe {
    Pass,
    Fail(String),
    Unknown(String),
}

fn probe_req(name: &str) -> anyhow::Result<Message> {
    let mut m = Message::query();
    m.metadata.id = rand::random_id();
    m.metadata.recursion_desired = true;
    m.metadata.authentic_data = true;
    m.add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
    let mut e = Edns::new();
    e.set_dnssec_ok(true);
    e.set_max_payload(1232);
    m.edns = Some(e);
    Ok(m)
}

mod rand {
    pub fn random_id() -> u16 {
        (crate::upstream::score::rand_f64() * 65535.0) as u16
    }
}

async fn ask(u: &Upstream, name: &str, timeout: Duration) -> Result<Message, String> {
    let req = probe_req(name).map_err(|e| format!("{e}"))?;
    match tokio::time::timeout(timeout, u.query(&req)).await {
        Ok(Ok(m)) => Ok(m),
        Ok(Err(e)) => Err(format!("{e:#}")),
        Err(_) => Err("timeout".into()),
    }
}

fn judge_good(name: &str, r: Result<Message, String>) -> Probe {
    match r {
        Err(e) => Probe::Unknown(format!("{name}: {e}")),
        Ok(m) if m.metadata.response_code == ResponseCode::NoError && m.metadata.authentic_data => {
            Probe::Pass
        }
        Ok(m) if m.metadata.response_code == ResponseCode::NoError => {
            Probe::Fail(format!("{name}: no AD bit"))
        }
        Ok(m) => Probe::Fail(format!("{name}: {}", m.metadata.response_code)),
    }
}

fn judge_bad(name: &str, r: Result<Message, String>) -> Probe {
    match r {
        Err(e) => Probe::Unknown(format!("{name}: {e}")),
        Ok(m) if m.metadata.response_code == ResponseCode::ServFail => Probe::Pass,
        Ok(m) => Probe::Fail(format!(
            "{name}: {} instead of SERVFAIL (bogus answer accepted)",
            m.metadata.response_code
        )),
    }
}

/// Check one upstream: `(validates, detail)`.
async fn check_one(u: &Upstream, cfg: &DnssecCheckConfig) -> (Option<bool>, String) {
    let t = Duration::from_millis(cfg.timeout_ms);
    let mut probes = vec![];
    for n in &cfg.names {
        probes.push(judge_good(n, ask(u, n, t).await));
    }
    for n in &cfg.bad_names {
        probes.push(judge_bad(n, ask(u, n, t).await));
    }
    let fails: Vec<&str> = probes
        .iter()
        .filter_map(|p| {
            if let Probe::Fail(d) = p {
                Some(d.as_str())
            } else {
                None
            }
        })
        .collect();
    let unknown: Vec<&str> = probes
        .iter()
        .filter_map(|p| {
            if let Probe::Unknown(d) = p {
                Some(d.as_str())
            } else {
                None
            }
        })
        .collect();
    if !fails.is_empty() {
        (Some(false), fails.join("; "))
    } else if unknown.is_empty() && !probes.is_empty() {
        (
            Some(true),
            format!(
                "AD on {} signed name(s), SERVFAIL on {} bogus name(s)",
                cfg.names.len(),
                cfg.bad_names.len()
            ),
        )
    } else if unknown.is_empty() {
        (None, "no probes".into())
    } else {
        (None, unknown.join("; "))
    }
}

pub(crate) fn record(
    label: &str,
    validates: Option<bool>,
    detail: String,
    cfg: &DnssecCheckConfig,
) {
    let s = state();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut m = s.map.write().unwrap();
    let st = m.entry(label.to_string()).or_default();
    match validates {
        Some(true) => {
            st.ever_validated = true;
            st.regressed = false;
        }
        Some(false) if st.ever_validated && !st.regressed => {
            st.regressed = true;
            s.regressions.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(upstream = label, %detail, "upstream stopped validating DNSSEC");
        }
        _ => {}
    }
    // Unknown (e.g. a timeout) keeps the last definite verdict.
    if validates.is_some() || st.validates.is_none() {
        st.validates = validates;
    }
    st.checked_at = Some(now);
    st.detail = detail;
    s.penalty_bits
        .store(cfg.penalty.max(1.0).to_bits(), Ordering::Relaxed);
    let any = cfg.penalize && m.values().any(|v| v.validates == Some(false));
    s.any_penalty.store(any, Ordering::Relaxed);
}

/// One full round over `upstreams` (also used by tests).
pub async fn check_all(upstreams: &[Upstream], cfg: &DnssecCheckConfig) {
    let rounds = upstreams
        .iter()
        .map(|u| async move { (u.label(), check_one(u, cfg).await) });
    for (label, (v, d)) in futures::future::join_all(rounds).await {
        record(&label, v, d, cfg);
    }
    state().checks.fetch_add(1, Ordering::Relaxed);
}

/// Background loop; reads the live config each round, so reloads apply at the next tick.
pub async fn run(resolver: crate::pipeline::Resolver, mut stop: watch::Receiver<bool>) {
    let first = resolver.config().upstream.dnssec_check.initial_delay_secs;
    let mut wait = Duration::from_secs(first);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        let cfg = resolver.config();
        let dc = cfg.upstream.dnssec_check.clone();
        wait = Duration::from_secs(dc.interval_secs.max(1));
        if !dc.enabled {
            state().any_penalty.store(false, Ordering::Relaxed);
            continue;
        }
        let ups: Vec<Upstream> = cfg
            .upstream
            .servers
            .iter()
            .filter_map(|s| Upstream::parse_with_bootstrap(s, &cfg.upstream.bootstrap_servers).ok())
            .collect();
        check_all(&ups, &dc).await;
    }
}

/// Prometheus text.
pub fn render(o: &mut String) {
    use std::fmt::Write;
    let s = state();
    let m = s.map.read().unwrap();
    let mut rows: Vec<_> = m.iter().collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let _ = writeln!(
        o,
        "# HELP warren_upstream_dnssec_validates Upstream DNSSEC validation (1 validates, 0 does not, -1 unknown).\n# TYPE warren_upstream_dnssec_validates gauge"
    );
    for (l, st) in &rows {
        let v = match st.validates {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        };
        let _ = writeln!(
            o,
            "warren_upstream_dnssec_validates{{upstream=\"{}\"}} {v}",
            esc(l)
        );
    }
    let _ = writeln!(
        o,
        "# HELP warren_upstream_dnssec_regressed 1 if the upstream validated before and does not now.\n# TYPE warren_upstream_dnssec_regressed gauge"
    );
    for (l, st) in &rows {
        let _ = writeln!(
            o,
            "warren_upstream_dnssec_regressed{{upstream=\"{}\"}} {}",
            esc(l),
            st.regressed as u8
        );
    }
    let _ = writeln!(
        o,
        "# HELP warren_upstream_dnssec_last_check_timestamp_seconds Unix time of the last DNSSEC check.\n# TYPE warren_upstream_dnssec_last_check_timestamp_seconds gauge"
    );
    for (l, st) in &rows {
        let _ = writeln!(
            o,
            "warren_upstream_dnssec_last_check_timestamp_seconds{{upstream=\"{}\"}} {}",
            esc(l),
            st.checked_at.unwrap_or(0)
        );
    }
    let _ = writeln!(
        o,
        "# HELP warren_upstream_dnssec_regressions_total Times an upstream stopped validating DNSSEC.\n# TYPE warren_upstream_dnssec_regressions_total counter\nwarren_upstream_dnssec_regressions_total {}",
        s.regressions.load(Ordering::Relaxed)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(rc: ResponseCode, ad: bool) -> Result<Message, String> {
        let mut m = Message::query();
        m.metadata.response_code = rc;
        m.metadata.authentic_data = ad;
        Ok(m)
    }

    #[test]
    fn judging() {
        assert_eq!(
            judge_good("a", resp(ResponseCode::NoError, true)),
            Probe::Pass
        );
        assert!(matches!(
            judge_good("a", resp(ResponseCode::NoError, false)),
            Probe::Fail(_)
        ));
        assert!(matches!(
            judge_good("a", Err("timeout".into())),
            Probe::Unknown(_)
        ));
        assert_eq!(
            judge_bad("b", resp(ResponseCode::ServFail, false)),
            Probe::Pass
        );
        assert!(matches!(
            judge_bad("b", resp(ResponseCode::NoError, false)),
            Probe::Fail(_)
        ));
    }

    #[test]
    fn regression_and_penalty() {
        let cfg = DnssecCheckConfig {
            penalize: true,
            penalty: 4.0,
            ..Default::default()
        };
        let l = "udp://192.0.2.77:53";
        record(l, Some(true), "ok".into(), &cfg);
        assert_eq!(penalty(l), 1.0);
        record(l, None, "timeout".into(), &cfg);
        assert_eq!(
            status(l).validates,
            Some(true),
            "unknown keeps last verdict"
        );
        record(l, Some(false), "no AD".into(), &cfg);
        let st = status(l);
        assert!(st.regressed && st.validates == Some(false) && st.checked_at.is_some());
        assert_eq!(penalty(l), 4.0);
        record(l, Some(true), "ok".into(), &cfg);
        assert!(!status(l).regressed);
        assert_eq!(penalty(l), 1.0);
        assert_eq!(status("udp://never.checked:53").validates, None);
    }
}
