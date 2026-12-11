//! WASM background hook dispatch: `query-log.batch` and `events.on`.
//!
//! The non-WASM ring buffer, drain thread, [`Tagger`], and [`LogSinks`] live in
//! [`warren_dns_data::log_sinks`]; server event bus and record types live in [`warren_observability::events`].
//! This module adapts WASM plugins to [`PluginLogSink`] and forwards [`ServerEvent`]s to
//! `events.on`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc};

use super::hot::HotPlugin;
use super::hot::ex::events::{Event, EventKind as WitEventKind};
use super::hot::ex::query_log::QueryEvent;
use super::hot::ex::query_log_ext::TaggedEvent;
pub use warren_dns_data::log_sinks::{LogSinks, Tagger};
pub use warren_observability::events::{
    EventKind, Inline, LogRecord, PluginLogSink, PluginQueryEvent, PluginTaggedEvent, ServerEvent,
    SseEvent, TAG_SEARCH_LEAK, TAG_SYSTEM, bus, emit, now_ms,
};

/// Runtime for background plugin work (query-log dispatch and batches), so WASM batch
/// processing never occupies the workers that serve DNS. Two threads, built on first use.
pub(crate) fn bg_runtime() -> &'static tokio::runtime::Handle {
    static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("warren-plugin-bg")
            .enable_all()
            .build()
            .expect("plugin bg runtime")
    });
    RT.handle()
}

fn to_wit_tagged(ev: PluginTaggedEvent) -> TaggedEvent {
    let e = ev.event;
    TaggedEvent {
        event: QueryEvent {
            timestamp_ms: e.timestamp_ms,
            client: e.client,
            name: e.name,
            qtype: e.qtype,
            rcode: e.rcode,
            answers: e.answers,
            decision: e.decision,
            rule: e.rule,
            group: e.group,
            latency_us: e.latency_us,
        },
        tags: ev.tags,
    }
}

fn to_wit_event(ev: &ServerEvent) -> Event {
    let kind = match ev.kind {
        EventKind::VrrpState => WitEventKind::VrrpState,
        EventKind::ListUpdateFailed => WitEventKind::ListUpdateFailed,
        EventKind::UpstreamFailed => WitEventKind::UpstreamFailed,
        EventKind::ConfigReloaded => WitEventKind::ConfigReloaded,
        EventKind::PluginBreakerOpen => WitEventKind::PluginBreakerOpen,
        EventKind::ProviderFailed => WitEventKind::ProviderFailed,
    };
    Event {
        kind,
        subject: ev.subject.clone(),
        detail: ev.detail.clone(),
        timestamp_ms: ev.timestamp_ms,
    }
}

#[derive(Clone)]
pub struct LogSink {
    pub plugin: String,
    tx: mpsc::Sender<TaggedEvent>,
    dropped: Arc<AtomicU64>,
    pending: Arc<Pending>,
}

// Shared by dispatcher and worker. Count queued, buffered and in-flight events, but
// not completed batches (including those safely spooled or already counted as lost).
struct Pending {
    plugin: String,
    events: AtomicU64,
}

impl Drop for Pending {
    fn drop(&mut self) {
        let n = *self.events.get_mut();
        if n != 0 {
            tracing::warn!(plugin = %self.plugin, dropped = n, "log worker stopped with pending events");
            warren_observability::metrics::global().plugin_log_failed(&self.plugin, n);
        }
    }
}

impl PluginLogSink for LogSink {
    fn plugin_name(&self) -> &str {
        &self.plugin
    }

    fn try_send(&self, event: PluginTaggedEvent) -> bool {
        let Ok(permit) = self.tx.try_reserve() else {
            return false;
        };
        self.pending.events.fetch_add(1, Ordering::Relaxed);
        permit.send(to_wit_tagged(event));
        true
    }

    fn record_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn prepare_log(
    p: Arc<super::runtime::Loaded>,
    hot: &HotPlugin,
    state_dir: &std::path::Path,
) -> (Arc<dyn PluginLogSink>, impl Future<Output = ()> + use<>) {
    let cfg = hot.cfg.hooks.log.clone();
    let (tx, mut rx) = mpsc::channel::<TaggedEvent>(cfg.queue);
    let pending = Arc::new(Pending {
        plugin: hot.cfg.name.clone(),
        events: AtomicU64::new(0),
    });
    let sink: Arc<dyn PluginLogSink> = Arc::new(LogSink {
        plugin: hot.cfg.name.clone(),
        tx,
        dropped: Default::default(),
        pending: pending.clone(),
    });
    let state_dir = state_dir.to_owned();
    let worker = async move {
        let Some(hot) = p.v2() else { return };
        let mut spool = (cfg.spool_max_mb > 0).then(|| {
            super::spool::Spool::open(
                &hot.cfg.name,
                state_dir
                    .join("plugins")
                    .join(&hot.cfg.name)
                    .join("log-spool.jsonl"),
                cfg.spool_max_mb << 20,
            )
        });
        let mut buf: Vec<TaggedEvent> = Vec::with_capacity(cfg.batch_size);
        let flush = Duration::from_millis(cfg.flush_ms);
        let retry = Duration::from_secs(cfg.spool_retry_secs.max(1));
        let mut next_retry_at: Option<tokio::time::Instant> = None;
        loop {
            // Wait for the first event, then gather until batch_size or flush interval. With a
            // pending spool, wake at `next_retry_at` to retry replay even when idle.
            let first = if spool.as_ref().is_some_and(|s| !s.is_empty()) {
                let wait_until =
                    next_retry_at.unwrap_or_else(|| tokio::time::Instant::now() + retry);
                match tokio::time::timeout_at(wait_until, rx.recv()).await {
                    Ok(e) => e.map(Some),
                    Err(_) => Some(None),
                }
            } else {
                rx.recv().await.map(Some)
            };
            match first {
                Some(Some(e)) => buf.push(e),
                Some(None) => {}
                None => return,
            }
            if !buf.is_empty() {
                let deadline = tokio::time::Instant::now() + flush;
                while buf.len() < cfg.batch_size {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(e)) => buf.push(e),
                        Ok(None) | Err(_) => break,
                    }
                }
            }
            // Spooled events go first so rows arrive in order, rate-limited to at most once
            // per `spool_retry_secs` during an outage even under continuous live DNS traffic.
            let now = tokio::time::Instant::now();
            let replayed = match spool.as_mut() {
                Some(s) if !s.is_empty() => {
                    if next_retry_at.is_none_or(|t| now >= t) {
                        let ok = s
                            .replay(cfg.batch_size, |b| async move {
                                let tagged: Vec<TaggedEvent> = b
                                    .into_iter()
                                    .map(|(event, tags)| TaggedEvent { event, tags })
                                    .collect();
                                hot.log_batch_tagged(&tagged).await
                            })
                            .await
                            .is_ok();
                        if ok {
                            next_retry_at = None;
                            true
                        } else {
                            next_retry_at = Some(tokio::time::Instant::now() + retry);
                            false
                        }
                    } else {
                        false
                    }
                }
                _ => {
                    next_retry_at = None;
                    true
                }
            };
            if buf.is_empty() {
                continue;
            }
            let n = buf.len();
            let batch = std::mem::replace(&mut buf, Vec::with_capacity(cfg.batch_size));
            let res = if !replayed {
                Err("spool replay pending".to_string())
            } else {
                hot.log_batch_tagged(&batch)
                    .await
                    .map_err(|e| format!("{e:#}"))
            };
            if let Err(e) = res {
                match spool.as_mut().map(|s| s.append_tagged(&batch, &e)) {
                    Some(Ok(())) => {
                        if replayed {
                            next_retry_at = Some(tokio::time::Instant::now() + retry);
                            tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "log.batch of {n} events failed (spooled): {e}");
                        }
                    }
                    other => {
                        let why = match other {
                            Some(Err(io)) => format!("{e}; spool write failed: {io}"),
                            _ => e,
                        };
                        tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "log.batch of {n} events failed (dropped): {why}");
                        warren_observability::metrics::global()
                            .plugin_log_failed(&hot.cfg.name, n as u64);
                    }
                }
            }
            pending.events.fetch_sub(n as u64, Ordering::Relaxed);
        }
    };
    (sink, worker)
}

pub(crate) fn start_events(p: Arc<super::runtime::Loaded>) -> tokio::task::JoinHandle<()> {
    let mut rx = bus().subscribe();
    bg_runtime().spawn(async move {
        let Some(hot) = p.v2() else { return };
        loop {
            match rx.recv().await {
                Ok(e) => {
                    let wit = to_wit_event(&e);
                    if let Err(err) = hot.on_event(&wit).await {
                        tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "events.on failed: {err:#}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "events.on lagging, {n} events dropped");
                    warren_observability::metrics::global().plugin_events_dropped(&hot.cfg.name, n);
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    })
}
