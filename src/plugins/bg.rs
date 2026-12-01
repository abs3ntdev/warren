//! Background hook dispatch: `query-log.batch` and `events.on`.
//!
//! The query path only does a non-blocking `try_send` into a bounded per-plugin queue
//! (`hooks.log.queue`); a full queue drops the event and counts it in
//! `warren_plugin_log_dropped_total{plugin}`. One task per plugin drains the queue in batches
//! of `hooks.log.batch_size`, flushing at least every `hooks.log.flush_ms`.
//!
//! Server events go through a global broadcast channel; each plugin exporting `events`
//! has a task that forwards them (lagging receivers drop and count, never block).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc};

use super::hot::ex::events::{Event, EventKind};
use super::hot::ex::query_log::QueryEvent;
use super::hot::HotPlugin;

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Senders for every plugin exporting `query-log` (swapped on reload).
#[derive(Clone, Default)]
pub struct LogSinks(Arc<std::sync::RwLock<Arc<Vec<LogSink>>>>);

#[derive(Clone)]
pub struct LogSink {
    pub plugin: String,
    tx: mpsc::Sender<QueryEvent>,
    dropped: Arc<AtomicU64>,
}

impl LogSinks {
    pub fn is_empty(&self) -> bool {
        self.0.read().unwrap().is_empty()
    }

    /// Non-blocking fan-out. `make` is only called when at least one sink exists.
    pub fn send(&self, make: impl FnOnce() -> QueryEvent) {
        let sinks = self.0.read().unwrap().clone();
        if sinks.is_empty() {
            return;
        }
        let ev = make();
        for s in sinks.iter() {
            if s.tx.try_send(ev.clone()).is_err() {
                s.dropped.fetch_add(1, Ordering::Relaxed);
                crate::metrics::global().plugin_log_dropped(&s.plugin);
            }
        }
    }

    pub(crate) fn set(&self, v: Vec<LogSink>) {
        *self.0.write().unwrap() = Arc::new(v);
    }
}

/// Start the batching task for one plugin. The task ends when the sender is dropped
/// (plugin removed / replaced) or the returned handle is aborted.
pub(crate) fn start_log(p: Arc<crate::plugins::runtime::Loaded>, hot: &HotPlugin) -> (LogSink, tokio::task::JoinHandle<()>) {
    let cfg = hot.cfg.hooks.log.clone();
    let (tx, mut rx) = mpsc::channel::<QueryEvent>(cfg.queue);
    let sink = LogSink { plugin: hot.cfg.name.clone(), tx, dropped: Default::default() };
    let task = tokio::spawn(async move {
        let Some(hot) = p.v2() else { return };
        let mut buf: Vec<QueryEvent> = Vec::with_capacity(cfg.batch_size);
        let flush = Duration::from_millis(cfg.flush_ms);
        loop {
            // Wait for the first event, then gather until batch_size or flush interval.
            match rx.recv().await {
                Some(e) => buf.push(e),
                None => return,
            }
            let deadline = tokio::time::Instant::now() + flush;
            while buf.len() < cfg.batch_size {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(e)) => buf.push(e),
                    Ok(None) | Err(_) => break,
                }
            }
            let n = buf.len();
            if let Err(e) = hot.log_batch(&buf).await {
                tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "log.batch of {n} events failed (dropped): {e:#}");
                crate::metrics::global().plugin_log_failed(&hot.cfg.name, n as u64);
            }
            buf.clear();
        }
    });
    (sink, task)
}

/// Global server event bus.
pub fn bus() -> &'static broadcast::Sender<Event> {
    static BUS: LazyLock<broadcast::Sender<Event>> = LazyLock::new(|| broadcast::channel(1024).0);
    &BUS
}

/// Emit a server event (cheap no-op when nobody listens). Upstream failures are rate
/// limited to one event per upstream per 10 s.
pub fn emit(kind: EventKind, subject: impl Into<String>, detail: impl Into<String>) {
    let b = bus();
    if b.receiver_count() == 0 {
        return;
    }
    let subject = subject.into();
    if kind == EventKind::UpstreamFailed {
        static LAST: LazyLock<Mutex<std::collections::HashMap<String, u64>>> = LazyLock::new(Default::default);
        let now = now_ms();
        let mut m = LAST.lock().unwrap();
        if m.get(&subject).is_some_and(|t| now.saturating_sub(*t) < 10_000) {
            return;
        }
        m.insert(subject.clone(), now);
    }
    let _ = b.send(Event { kind, subject, detail: detail.into(), timestamp_ms: now_ms() });
}

pub(crate) fn start_events(p: Arc<crate::plugins::runtime::Loaded>) -> tokio::task::JoinHandle<()> {
    let mut rx = bus().subscribe();
    tokio::spawn(async move {
        let Some(hot) = p.v2() else { return };
        loop {
            match rx.recv().await {
                Ok(e) => {
                    if let Err(err) = hot.on_event(&e).await {
                        tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "events.on failed: {err:#}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(target: "warren::plugin", plugin = %hot.cfg.name, "events.on lagging, {n} events dropped");
                    crate::metrics::global().plugin_events_dropped(&hot.cfg.name, n);
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    })
}
