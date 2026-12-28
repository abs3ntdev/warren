use std::{collections::HashSet, fs, io::Read, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use warren_dns_data::querylog::LocalQueryLog;
use warren_observability::{events::now_ms, metrics::Metrics};

use super::{Health, Parity, Status};

const LIMIT: usize = 64;
const BURST: u64 = 5;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Traffic {
    servfail: u64,
    local_success: u64,
    external_success: u64,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Totals {
    traffic: Traffic,
    queries: u64,
    suppressed: u64,
    coalesced: u64,
    failures: u64,
    timeouts: u64,
}

impl Totals {
    pub fn read(metrics: &Metrics, retry: &Value) -> Self {
        let failures = &warren_upstream::diagnostics()["failures"];
        let mut totals = Self {
            suppressed: retry["suppressed"].as_u64().unwrap(),
            coalesced: metrics.upstream_coalesced_total(),
            failures: failures
                .as_object()
                .unwrap()
                .values()
                .filter_map(Value::as_u64)
                .sum(),
            timeouts: failures["timeout"].as_u64().unwrap(),
            ..Default::default()
        };
        for ((stage, action), n) in metrics.decision_counts() {
            totals.queries += n;
            let counts = &mut totals.traffic;
            match (stage.as_str(), action.as_str()) {
                (_, "servfail" | "server failure") => counts.servfail += n,
                ("rewrite" | "authoritative", "answer" | "nodata" | "noerror" | "no error") => {
                    counts.local_success += n
                }
                ("upstream", "noerror" | "no error" | "answer") => counts.external_success += n,
                _ => {}
            }
        }
        totals
    }
}

impl Traffic {
    fn delta(self, old: Self) -> Self {
        Self {
            servfail: self.servfail.saturating_sub(old.servfail),
            local_success: self.local_success.saturating_sub(old.local_success),
            external_success: self.external_success.saturating_sub(old.external_success),
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Retry {
    qps: f64,
    repeated_pairs: Option<usize>,
    clients: Option<usize>,
    // Percentage of upstream-stage SERVFAIL decisions attributed to timeouts.
    timeout_pct: Option<f64>,
    suppressed: u64,
    coalesced: u64,
    outage: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Affected {
    domains: usize,
    clients: usize,
    truncated: bool,
}

// Search only in failure windows. The local ring already excludes/anonymizes;
// search sorts matching entries, so skip oversized rings even with a page cap.
fn affected(log: &LocalQueryLog, since: u64, until: u64) -> Option<(Affected, usize)> {
    if !log.enabled() || log.len() > 100_000 {
        return None;
    }
    let page = log.search(&json!({"since":since,"until":until,"result":"error","limit":512}));
    let mut domains = HashSet::new();
    let mut clients = HashSet::new();
    let mut seen = HashSet::new();
    let mut repeated = HashSet::new();
    for row in page["rows"].as_array()? {
        if row["rcode"] == 2
            || matches!(row["action"].as_str(), Some("servfail" | "server failure"))
        {
            let pair = (row["client"].as_str()?, row["name"].as_str()?);
            clients.insert(pair.0);
            domains.insert(pair.1);
            if !seen.insert(pair) {
                repeated.insert(pair);
            }
        }
    }
    Some((
        Affected {
            domains: domains.len(),
            clients: clients.len(),
            truncated: !page["next_cursor"].is_null(),
        },
        repeated.len(),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Role {
    Master,
    Backup,
    Fault,
    Stop,
}

impl Role {
    fn parse(state: &str) -> Option<Self> {
        match state {
            "MASTER" => Some(Self::Master),
            "BACKUP" => Some(Self::Backup),
            "FAULT" => Some(Self::Fault),
            "STOP" => Some(Self::Stop),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(super) struct Context {
    since_ms: u64,
    sampled_at_ms: u64,
    vrrp: Option<Role>,
    pub(super) health: Health,
    traffic: Traffic,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry: Option<Retry>,
    affected: Option<Affected>,
    #[serde(default)]
    missing_peers: bool,
    peers_checked: usize,
    peers_down: usize,
    peers_drifted: usize,
    peers_unhealthy: usize,
    parity: Status,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    VrrpTransition,
    ServfailBurst,
    RetryStorm,
    MissingPeers,
    UpstreamError,
    UpstreamLatency,
    Provider,
    Peer,
    Drift,
    RewriteMismatch,
}

impl Context {
    fn conditions(&self) -> [(Kind, bool); 9] {
        let burst = self.traffic.servfail >= BURST;
        // Coalescing is also normal on successful cache misses. Require failure
        // volume and evidence of retries, not just a high query rate.
        let storm = self.retry.is_some_and(|r| {
            r.suppressed >= BURST
                || (burst && (r.suppressed > 0 || r.repeated_pairs.unwrap_or(0) > 0))
        });
        [
            (Kind::ServfailBurst, burst),
            (Kind::RetryStorm, storm),
            (Kind::MissingPeers, self.missing_peers),
            (Kind::UpstreamError, self.health.failing()),
            (Kind::UpstreamLatency, self.health.slow()),
            (Kind::Provider, self.health.providers_unhealthy != 0),
            (
                Kind::Peer,
                self.peers_down != 0 || self.peers_unhealthy != 0,
            ),
            (Kind::Drift, self.peers_drifted != 0),
            (Kind::RewriteMismatch, self.parity == Status::Mismatch),
        ]
    }

    pub(super) fn degraded(&self) -> bool {
        matches!(self.vrrp, Some(Role::Fault | Role::Stop))
            || self.conditions().iter().any(|(_, bad)| *bad)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Incident {
    kind: Kind,
    started_at_ms: u64,
    recovered_at_ms: Option<u64>,
    previous_vrrp: Option<Role>,
    context: Context,
}

pub(super) struct Recorder {
    path: PathBuf,
    dirty: bool,
    pub incidents: Vec<Incident>,
    totals: Totals,
    last: Context,
}

impl Recorder {
    pub fn new(dir: PathBuf, metrics: &Metrics, retry: &Value) -> Self {
        let path = dir.join("incidents.json");
        let mut data = Vec::new();
        let mut incidents: Vec<Incident> = fs::File::open(&path)
            .ok()
            .and_then(|f| f.take(128 * 1024).read_to_end(&mut data).ok())
            .and_then(|_| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        incidents.truncate(LIMIT);
        let vrrp = metrics
            .current_vrrp_state()
            .as_deref()
            .and_then(Role::parse);
        Self {
            path,
            dirty: false,
            incidents,
            totals: Totals::read(metrics, retry),
            last: Context {
                sampled_at_ms: now_ms(),
                vrrp,
                ..Default::default()
            },
        }
    }

    fn start(&mut self, kind: Kind, context: Context) {
        let transition = kind == Kind::VrrpTransition;
        self.incidents.insert(
            0,
            Incident {
                kind,
                started_at_ms: context.sampled_at_ms,
                recovered_at_ms: transition.then_some(context.sampled_at_ms),
                previous_vrrp: if transition { self.last.vrrp } else { None },
                context,
            },
        );
        if self.incidents.len() > LIMIT {
            // Keep ongoing incidents even during a VRRP flap.
            let oldest = self
                .incidents
                .iter()
                .rposition(|i| i.recovered_at_ms.is_some())
                .unwrap_or(LIMIT);
            self.incidents.remove(oldest);
        }
        self.dirty = true;
    }

    pub fn transition(&mut self, now: u64, state: &str) {
        let role = Role::parse(state);
        if role.is_some() && self.last.vrrp != role {
            self.start(
                Kind::VrrpTransition,
                Context {
                    sampled_at_ms: now,
                    vrrp: role,
                    ..self.last
                },
            );
            self.last.vrrp = role;
        }
    }

    pub fn external_recovered(&self, totals: Totals) -> bool {
        let window = totals.traffic.delta(self.totals.traffic);
        window.external_success > 0 && window.servfail == 0
    }

    pub fn observe(
        &mut self,
        now: u64,
        health: Health,
        parity: &Parity,
        totals: Totals,
        missing_peers: bool,
        log: &LocalQueryLog,
    ) -> Context {
        let old = self.totals;
        let since_ms = self.last.sampled_at_ms;
        let elapsed = now.saturating_sub(since_ms);
        let traffic = totals.traffic.delta(old.traffic);
        let suppressed = totals.suppressed.saturating_sub(old.suppressed);
        let failures = totals.failures.saturating_sub(old.failures);
        let impact = if traffic.servfail > 0 || suppressed > 0 {
            affected(log, since_ms, now)
        } else {
            None
        };
        let ctx = Context {
            since_ms,
            sampled_at_ms: now,
            vrrp: self.last.vrrp,
            health,
            traffic,
            retry: Some(Retry {
                qps: if elapsed == 0 {
                    0.0
                } else {
                    totals.queries.saturating_sub(old.queries) as f64 * 1000.0 / elapsed as f64
                },
                repeated_pairs: impact.map(|(_, n)| n),
                clients: impact.map(|(a, _)| a.clients),
                timeout_pct: (failures > 0).then(|| {
                    100.0 * totals.timeouts.saturating_sub(old.timeouts) as f64 / failures as f64
                }),
                suppressed,
                coalesced: totals.coalesced.saturating_sub(old.coalesced),
                outage: health.outage,
            }),
            affected: impact.map(|(a, _)| a),
            missing_peers,
            peers_checked: parity.peers.len(),
            peers_down: parity.peers.iter().filter(|p| !p.reachable).count(),
            peers_drifted: parity
                .peers
                .iter()
                .filter(|p| p.drift == Some(true))
                .count(),
            peers_unhealthy: parity
                .peers
                .iter()
                .filter_map(|p| p.health)
                .filter(|h| h.failing() || h.slow() || h.providers_unhealthy != 0)
                .count(),
            parity: parity.status,
        };
        for (kind, bad) in ctx.conditions() {
            let open = self
                .incidents
                .iter_mut()
                .find(|i| i.kind == kind && i.recovered_at_ms.is_none());
            if bad && open.is_none() {
                self.start(kind, ctx);
            } else if !bad && let Some(i) = open {
                // A failed check isn't evidence of recovery.
                if match kind {
                    Kind::RewriteMismatch => !matches!(ctx.parity, Status::Match | Status::TtlOnly),
                    Kind::Drift => ctx.peers_checked == 0 || ctx.peers_down > 0,
                    Kind::Peer => {
                        ctx.peers_checked == 0
                            || (i.context.peers_unhealthy > 0
                                && parity.peers.iter().any(|p| p.health.is_none()))
                    }
                    _ => false,
                } {
                    continue;
                }
                i.recovered_at_ms = Some(now);
                self.dirty = true;
            }
        }
        self.last = ctx;
        self.totals = totals;
        ctx
    }

    pub fn persist(&mut self) {
        if !self.dirty {
            return;
        }
        let tmp = self.path.with_extension("json.tmp");
        let save = || -> std::io::Result<()> {
            fs::create_dir_all(self.path.parent().unwrap())?;
            fs::write(&tmp, serde_json::to_vec(&self.incidents)?)?;
            fs::rename(&tmp, &self.path)
        };
        match save() {
            Ok(()) => self.dirty = false,
            Err(e) => tracing::warn!("cannot save DNS incidents: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warren_observability::events::Stage;

    #[test]
    fn burst_uses_both_actions_but_only_counts_visible_clients_and_names() {
        let dir =
            std::env::temp_dir().join(format!("warren-burst-{}-{}", std::process::id(), now_ms()));
        let metrics = Metrics::default();
        let counters = json!({"suppressed": 10});
        let mut r = Recorder::new(dir.clone(), &metrics, &counters);
        let log = LocalQueryLog::in_memory(&warren_config::LocalQueryLogConfig {
            enabled: true,
            anonymize_client_ip: true,
            exclude_domains: vec!["hidden.test".into()],
            ..Default::default()
        });
        let now = now_ms();
        metrics.upstream_coalesced();
        metrics.query_fields(Some(Stage::Cache), "hit", None, 1, Default::default());
        r.observe(
            now,
            Health::default(),
            &Parity::default(),
            Totals::read(&metrics, &counters),
            false,
            &log,
        );
        for (i, name) in [
            "hidden.test",
            "one.test",
            "two.test",
            "one.test",
            "one.test",
        ]
        .iter()
        .enumerate()
        {
            let action = if i % 2 == 0 {
                "servfail"
            } else {
                "server failure"
            };
            metrics.query_fields(Some(Stage::Upstream), action, None, 1, Default::default());
            log.record(serde_json::from_value(json!({"timestamp_ms":now,"qname":name,
                "client":format!("192.0.2.{i}"),"qtype":1,"rcode":2,"decision":format!("upstream:{action}")})).unwrap());
        }
        metrics.query_fields(Some(Stage::Rewrite), "answer", None, 1, Default::default());
        metrics.query_fields(
            Some(Stage::Upstream),
            "noerror",
            None,
            1,
            Default::default(),
        );
        metrics.upstream_coalesced();
        let ctx = r.observe(
            now + 5000,
            Health::default(),
            &Parity::default(),
            Totals::read(&metrics, &counters),
            false,
            &log,
        );
        assert!(ctx.degraded());
        assert_eq!(
            (
                ctx.traffic.servfail,
                ctx.traffic.local_success,
                ctx.traffic.external_success
            ),
            (5, 1, 1)
        );
        let impact = ctx.affected.unwrap();
        assert_eq!((impact.domains, impact.clients), (2, 1));
        let retry = ctx.retry.unwrap();
        assert_eq!((retry.qps, retry.coalesced, retry.suppressed), (1.4, 1, 0));
        assert_eq!((retry.repeated_pairs, retry.clients), (Some(1), Some(1)));
        for n in 0..80 {
            r.transition(now + 5001 + n, if n % 2 == 0 { "MASTER" } else { "BACKUP" });
        }
        r.persist();
        let text = fs::read_to_string(dir.join("incidents.json")).unwrap();
        assert!(!text.contains(".test") && !text.contains("192.0.2"));
        // Mix an older context without retry/peer/outage fields into real history.
        let mut history: Vec<Value> = serde_json::from_str(&text).unwrap();
        let legacy = &mut history.last_mut().unwrap()["context"];
        legacy.as_object_mut().unwrap().remove("retry");
        legacy.as_object_mut().unwrap().remove("missing_peers");
        legacy["health"].as_object_mut().unwrap().remove("outage");
        fs::write(
            dir.join("incidents.json"),
            serde_json::to_vec(&history).unwrap(),
        )
        .unwrap();
        let mut restored = Recorder::new(dir.clone(), &metrics, &counters);
        assert_eq!(restored.incidents.len(), 64);
        assert!(restored.incidents[0].previous_vrrp == Some(Role::Master));
        assert!(restored.incidents.last().unwrap().recovered_at_ms.is_none());
        restored.observe(
            now + 10_000,
            Health::default(),
            &Parity::default(),
            Totals::read(&metrics, &counters),
            false,
            &log,
        );
        let burst = restored.incidents.last().unwrap();
        assert!(burst.kind == Kind::ServfailBurst);
        assert_eq!(burst.recovered_at_ms, Some(now + 10_000));
        let storm = restored
            .incidents
            .iter()
            .find(|i| i.kind == Kind::RetryStorm)
            .unwrap();
        assert_eq!(storm.context.retry.unwrap().repeated_pairs, Some(1));
        assert_eq!(storm.recovered_at_ms, Some(now + 10_000));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_peers_and_outage_recover_independently_without_a_query_log() {
        let dir = std::env::temp_dir().join(format!(
            "warren-signals-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let metrics = Metrics::default();
        let log = LocalQueryLog::in_memory(&warren_config::LocalQueryLogConfig {
            enabled: false,
            ..Default::default()
        });
        let mut r = Recorder::new(dir, &metrics, &json!({"suppressed": 20}));
        let now = now_ms();
        let parity = Parity {
            status: Status::Disabled,
            ..Default::default()
        };
        let mut totals = Totals::read(&metrics, &json!({"suppressed": 25}));
        totals.failures += 5;
        totals.timeouts += 3;
        let ctx = r.observe(now, Health::default(), &parity, totals, false, &log);
        let retry = ctx.retry.unwrap();
        assert_eq!((retry.suppressed, retry.timeout_pct), (5, Some(60.0)));
        assert_eq!((retry.clients, retry.repeated_pairs), (None, None));
        assert!(r.incidents[0].kind == Kind::RetryStorm);
        let ctx = r.observe(now + 1, Health::default(), &parity, totals, true, &log);
        assert!(ctx.degraded());
        assert_eq!(ctx.retry.unwrap().timeout_pct, None);
        assert_eq!(r.incidents[1].recovered_at_ms, Some(now + 1));
        assert!(r.incidents[0].kind == Kind::MissingPeers);
        let down = Health {
            outage: true,
            ..Default::default()
        };
        let ctx = r.observe(now + 2, down, &parity, totals, false, &log);
        assert!(ctx.degraded() && ctx.retry.unwrap().outage);
        assert!(r.incidents[0].kind == Kind::UpstreamError);
        assert_eq!(r.incidents[1].recovered_at_ms, Some(now + 2));
        assert!(
            !r.observe(now + 3, Health::default(), &parity, totals, false, &log)
                .degraded()
        );
    }
}
