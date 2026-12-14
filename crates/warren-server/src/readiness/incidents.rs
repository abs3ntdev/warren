use std::{collections::HashSet, fs, io::Read, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use warren_dns_data::querylog::LocalQueryLog;
use warren_observability::{events::now_ms, metrics::Metrics};

use super::{Health, Parity, Status};

const LIMIT: usize = 64;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Traffic {
    servfail: u64,
    local_success: u64,
    external_success: u64,
}

impl Traffic {
    fn read(metrics: &Metrics) -> Self {
        let mut counts = Self::default();
        for ((stage, action), n) in metrics.decision_counts() {
            match (stage.as_str(), action.as_str()) {
                (_, "servfail" | "server failure") => counts.servfail += n,
                ("rewrite" | "authoritative", "answer" | "nodata" | "noerror" | "no error") => {
                    counts.local_success += n
                }
                ("upstream", "noerror" | "no error" | "answer") => counts.external_success += n,
                _ => {}
            }
        }
        counts
    }

    fn delta(self, old: Self) -> Self {
        Self {
            servfail: self.servfail.saturating_sub(old.servfail),
            local_success: self.local_success.saturating_sub(old.local_success),
            external_success: self.external_success.saturating_sub(old.external_success),
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Affected {
    domains: usize,
    clients: usize,
    truncated: bool,
}

// Search only on burst onset. The local ring already excludes/anonymizes;
// search sorts matching entries, so skip oversized rings even with a page cap.
fn affected(log: &LocalQueryLog, since: u64, until: u64) -> Option<Affected> {
    if !log.enabled() || log.len() > 100_000 {
        return None;
    }
    let page = log.search(&json!({"since":since,"until":until,"limit":512}));
    let mut domains = HashSet::new();
    let mut clients = HashSet::new();
    for row in page["rows"].as_array()? {
        if row["rcode"] == 2
            || matches!(row["action"].as_str(), Some("servfail" | "server failure"))
        {
            domains.insert(row["name"].as_str()?);
            clients.insert(row["client"].as_str()?);
        }
    }
    Some(Affected {
        domains: domains.len(),
        clients: clients.len(),
        truncated: !page["next_cursor"].is_null(),
    })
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
    health: Health,
    traffic: Traffic,
    affected: Option<Affected>,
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
    UpstreamError,
    UpstreamLatency,
    Provider,
    Peer,
    Drift,
    RewriteMismatch,
}

impl Context {
    fn conditions(&self) -> [(Kind, bool); 7] {
        [
            (Kind::ServfailBurst, self.traffic.servfail >= 5),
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
    totals: Traffic,
    last: Context,
}

impl Recorder {
    pub fn new(dir: PathBuf, metrics: &Metrics) -> Self {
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
            totals: Traffic::read(metrics),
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

    pub fn observe(
        &mut self,
        now: u64,
        health: Health,
        parity: &Parity,
        metrics: &Metrics,
        log: &LocalQueryLog,
    ) -> Context {
        let totals = Traffic::read(metrics);
        let mut ctx = Context {
            since_ms: self.last.sampled_at_ms,
            sampled_at_ms: now,
            vrrp: self.last.vrrp,
            health,
            traffic: totals.delta(self.totals),
            affected: None,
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
                if kind == Kind::ServfailBurst {
                    ctx.affected = affected(log, ctx.since_ms, now);
                }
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
        let mut r = Recorder::new(dir.clone(), &metrics);
        let log = LocalQueryLog::in_memory(&warren_config::LocalQueryLogConfig {
            enabled: true,
            anonymize_client_ip: true,
            exclude_domains: vec!["hidden.test".into()],
            ..Default::default()
        });
        let now = now_ms();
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
        let ctx = r.observe(
            now + 1,
            Health::default(),
            &Parity::default(),
            &metrics,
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
        for n in 0..80 {
            r.transition(now + 2 + n, if n % 2 == 0 { "MASTER" } else { "BACKUP" });
        }
        r.persist();
        let text = fs::read_to_string(dir.join("incidents.json")).unwrap();
        assert!(!text.contains(".test") && !text.contains("192.0.2"));
        let mut restored = Recorder::new(dir.clone(), &metrics);
        assert_eq!(restored.incidents.len(), 64);
        assert!(restored.incidents[0].previous_vrrp == Some(Role::Master));
        assert!(restored.incidents.last().unwrap().recovered_at_ms.is_none());
        restored.observe(
            now + 100,
            Health::default(),
            &Parity::default(),
            &metrics,
            &log,
        );
        let burst = restored.incidents.last().unwrap();
        assert!(burst.kind == Kind::ServfailBurst);
        assert_eq!(burst.recovered_at_ms, Some(now + 100));
        fs::remove_dir_all(dir).unwrap();
    }
}
