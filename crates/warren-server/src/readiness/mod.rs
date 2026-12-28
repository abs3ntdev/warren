//! Passive failover assessment. Sampling, log aggregation and persistence run
//! on the blocking pool. Management reads never start a check or touch DNS.
mod incidents;
mod parity;

use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use warren_config::{Config, UpstreamMode};
use warren_observability::{events, metrics};
use warren_upstream::{Upstream, score};

use crate::Server;
use incidents::{Context, Incident, Recorder, Totals};
use parity::{Parity, Status};

#[derive(Default)]
pub struct Readiness {
    report: ArcSwap<Report>,
    parity: ArcSwap<Parity>,
}

impl Readiness {
    pub fn snapshot(&self) -> Arc<Report> {
        self.report.load_full()
    }
}

#[derive(Default, Serialize)]
pub struct Report {
    status: Verdict,
    ready: bool,
    current: Context,
    parity: Arc<Parity>,
    incidents: Vec<Incident>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    #[default]
    Unknown,
    Disabled,
    Degraded,
    Ready,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Health {
    providers: usize,
    providers_unhealthy: usize,
    upstreams: usize,
    upstreams_failing: usize,
    all_down: bool,
    max_latency_ms: Option<f64>,
    max_error_rate: Option<f64>,
    #[serde(default)]
    outage: bool,
    #[serde(skip)]
    fallback_queries: u64,
    #[serde(skip)]
    fallback_idle: bool,
}

impl Health {
    fn collect(server: &Server, cfg: &Config, recovered: bool, outage: bool) -> Self {
        let providers = server.providers.snapshot();
        let label = |s: &String| Upstream::parse(s).ok().map(|u| u.label());
        let mut labels = Vec::new();
        if cfg.upstream.mode == UpstreamMode::Forward {
            labels.extend(cfg.upstream.servers.iter().filter_map(label));
        }
        let primary = labels.len();
        labels.extend(cfg.upstream.fallback_servers.iter().filter_map(label));
        let board = score::board();
        let rows = board.rows(&labels);
        // The scoreboard's EWMAs and breaker state do not age without queries.
        // A clean external window retires idle fallback scores until the tier
        // is tried again. Local/cache hits alone cannot establish recovery.
        let last = server.readiness.report.load().current.health;
        let fallback_queries = rows[primary..].iter().map(|r| r.queries).sum();
        let fallback_idle = fallback_queries == last.fallback_queries
            && (last.fallback_idle || (recovered && !outage));
        let active = if fallback_idle { primary } else { rows.len() };
        let rows = &rows[..active];
        Self {
            outage,
            fallback_queries,
            fallback_idle,
            providers: providers.len(),
            providers_unhealthy: providers.values().filter(|p| p.state != "ok").count(),
            upstreams: labels.len(),
            upstreams_failing: rows
                .iter()
                .filter(|r| {
                    r.consecutive_failures >= cfg.health.upstream_failures.max(1)
                        || r.state != score::BreakerState::Closed
                })
                .count(),
            all_down: board
                .all_down(
                    &labels[..active],
                    cfg.health.upstream_failures,
                    cfg.health.upstream_down_secs,
                    Instant::now(),
                )
                .is_some(),
            max_latency_ms: rows.iter().filter_map(|r| r.latency_ms).reduce(f64::max),
            max_error_rate: rows
                .iter()
                .filter(|r| r.queries > 0)
                .map(|r| r.error_rate + r.timeout_rate)
                .reduce(f64::max),
        }
    }

    fn slow(self) -> bool {
        self.max_latency_ms.is_some_and(|l| l >= 500.0)
    }

    fn failing(self) -> bool {
        self.outage
            || self.all_down
            || self.upstreams_failing != 0
            || self.max_error_rate.is_some_and(|r| r >= 0.5)
    }
}

impl Server {
    fn sample(&self, recorder: &mut Recorder) {
        let generation = self.reload_generation();
        let cfg = self.resolver.config();
        let now = events::now_ms();
        let mut parity = self.readiness.parity.load_full();
        if cfg.cluster.peers.is_empty() {
            parity = Arc::new(Parity {
                status: Status::Disabled,
                ..Default::default()
            });
        } else if parity.generation != generation
            || parity.checked_at_ms.is_some_and(|t| {
                now.saturating_sub(t) > cfg.cluster.interval_secs.max(10).saturating_mul(3000)
            })
        {
            parity = Arc::default();
        }
        let retry = self.resolver.retry_diagnostics();
        let totals = Totals::read(metrics::global(), &retry);
        let health = Health::collect(
            self,
            &cfg,
            recorder.external_recovered(totals),
            retry["outage"] == true,
        );
        let current = recorder.observe(
            now,
            health,
            &parity,
            totals,
            self.sync.missing_peers(),
            &self.querylog,
        );
        let status = if current.degraded() {
            Verdict::Degraded
        } else if parity.status == Status::Disabled {
            Verdict::Disabled
        } else if parity.status == Status::Unknown {
            Verdict::Unknown
        } else {
            Verdict::Ready
        };
        self.readiness.report.store(Arc::new(Report {
            ready: matches!(status, Verdict::Ready),
            status,
            current,
            parity,
            incidents: recorder.incidents.clone(),
        }));
        recorder.persist();
    }
}

pub(crate) async fn run(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    let mut rx = events::bus().subscribe();
    let dir = server.resolver.config().server.state_dir;
    let retry = server.resolver.retry_diagnostics();
    let mut recorder =
        tokio::task::spawn_blocking(move || Recorder::new(dir, metrics::global(), &retry))
            .await
            .expect("load readiness history");
    let mut timer = tokio::time::interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.changed() => {
                let _ = tokio::task::spawn_blocking(move || recorder.persist()).await;
                return;
            }
            event = rx.recv() => {
                if let Ok(e) = event && e.kind == events::EventKind::VrrpState {
                    recorder.transition(e.timestamp_ms, &e.subject);
                }
            }
            _ = timer.tick() => {
                let server = server.clone();
                recorder = tokio::task::spawn_blocking(move || {
                    server.sample(&mut recorder);
                    recorder
                }).await.expect("readiness sampler");
            }
        }
    }
}
