//! Background hook dispatch: `query-log.batch` and `events.on`.
//!
//! The query path only does a non-blocking `try_send` into a bounded per-plugin queue
//! (`hooks.log.queue`); a full queue drops the event and counts it in
//! `warren_plugin_log_dropped_total{plugin}`. One task per plugin drains the queue in batches
//! of `hooks.log.batch_size`, flushing at least every `hooks.log.flush_ms`.
//!
//! Server events go through a global broadcast channel; each plugin exporting `events`
//! has a task that forwards them (lagging receivers drop and count, never block).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc};

use super::hot::HotPlugin;
use super::hot::ex::events::{Event, EventKind};
use super::hot::ex::query_log::QueryEvent;
use super::hot::ex::query_log_ext::TaggedEvent;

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

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lightweight event broadcast over the authenticated `GET /api/v1/events` SSE stream.
#[derive(Clone, Debug)]
pub struct SseEvent {
    pub event: &'static str,
    pub data: String,
}

/// Senders for every plugin exporting `query-log` (swapped on reload).
///
/// Query path: one relaxed atomic load when no plugin exports `query-log`. Otherwise a
/// fixed-size [`LogRecord`] (name, rule, group in inline buffers, up to 8 answer IPs; no heap
/// allocation, no `String`s, no tokio wakeup) is pushed onto this thread's lock-free ring
/// (`ArrayQueue`, never contended by other query threads). A full ring drops the record
/// (counted per plugin as `queue_full`). One global low-priority drain thread empties all rings
/// every 5 ms, builds each `QueryEvent` once and hands it to the plugins' batching tasks.
#[derive(Clone)]
pub struct LogSinks(Arc<LogShared>);

impl Default for LogSinks {
    fn default() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        Self(Arc::new(LogShared {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            active: Default::default(),
            sinks: Default::default(),
            tagger: Default::default(),
            local: Default::default(),
            privacy: Default::default(),
            sse: Default::default(),
        }))
    }
}

struct LogShared {
    id: u32,
    active: std::sync::atomic::AtomicBool,
    sinks: arc_swap::ArcSwap<Vec<LogSink>>,
    /// Event tags (`stats.system`, search leaks), applied on the drain thread only.
    tagger: arc_swap::ArcSwap<Tagger>,
    /// Optional built-in local query log ring buffer.
    local: arc_swap::ArcSwap<Option<Arc<crate::querylog::LocalQueryLog>>>,
    /// Privacy filter applied on the drain thread before dispatching to local or plugin logs.
    privacy: arc_swap::ArcSwap<crate::querylog::PrivacyFilter>,
    /// Optional SSE broadcast sender (`GET /api/v1/events`), serialized only when subscribed.
    sse: arc_swap::ArcSwap<Option<broadcast::Sender<SseEvent>>>,
}

impl LogShared {
    fn is_consuming(&self) -> bool {
        !self.sinks.load().is_empty()
            || self
                .local
                .load()
                .as_ref()
                .as_ref()
                .is_some_and(|l| l.enabled())
            || self
                .sse
                .load()
                .as_ref()
                .as_ref()
                .is_some_and(|tx| tx.receiver_count() > 0)
    }
}

/// Tag bits of `query-log-ext` (`wit/v0.2`): system traffic.
pub const TAG_SYSTEM: u32 = 1;
/// Tag bit: `<public fqdn>.<local search suffix>` (search-domain leak).
pub const TAG_SEARCH_LEAK: u32 = 2;

/// Computes `query-log-ext` tags from config. Runs on the drain thread, never per query.
#[derive(Default, Clone)]
pub struct Tagger {
    clients: Vec<ipnet::IpNet>,
    domains: Vec<String>,
    /// `search_leaks.suffixes` (normalized).
    leak_suffixes: Vec<String>,
    /// `blocking.adaptive_ttl` counter: fed every blocked record (drain thread only).
    adaptive: Option<Arc<crate::blocking::adaptive::Adaptive>>,
}

impl Tagger {
    pub fn new(cfg: &crate::config::Config) -> Self {
        let n = |v: &[String]| {
            v.iter()
                .map(|d| crate::rewrite::normalize(d))
                .filter(|d| !d.is_empty())
                .collect()
        };
        Self {
            clients: cfg.stats.system.clients.clone(),
            domains: n(&cfg.stats.system.domains),
            leak_suffixes: crate::search_leak::normalize_suffixes(&cfg.search_leaks.suffixes),
            adaptive: None,
        }
    }

    /// Attach the adaptive-TTL counter when `blocking.adaptive_ttl` is enabled.
    pub fn with_adaptive(
        mut self,
        a: &Arc<crate::blocking::adaptive::Adaptive>,
        cfg: &crate::config::Config,
    ) -> Self {
        if cfg
            .blocking
            .adaptive_ttl
            .as_ref()
            .is_some_and(|a| a.enabled)
        {
            self.adaptive = Some(a.clone());
        }
        self
    }

    /// Drain thread: count blocked answers for the adaptive TTL.
    fn observe(&self, r: &LogRecord) {
        if let Some(a) = &self.adaptive
            && matches!(
                r.stage,
                Some(crate::pipeline::Stage::Blocking | crate::pipeline::Stage::TempRules)
            )
            && r.rcode == Some(3)
        {
            a.observe(r.client, r.name.as_str(), r.timestamp_ms);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
            && self.domains.is_empty()
            && self.leak_suffixes.is_empty()
            && self.adaptive.is_none()
    }

    /// `stats.system` match (client CIDR or name suffix).
    pub fn is_system(&self, client: std::net::IpAddr, name: &str) -> bool {
        self.clients.iter().any(|n| n.contains(&client))
            || self
                .domains
                .iter()
                .any(|d| crate::rewrite::in_zone(name, d))
    }

    pub fn tags(&self, client: std::net::IpAddr, name: &str) -> u32 {
        let mut t = 0;
        if self.is_system(client, name) {
            t |= TAG_SYSTEM;
        }
        if !self.leak_suffixes.is_empty()
            && crate::search_leak::leaked(name, &self.leak_suffixes).is_some()
        {
            t |= TAG_SEARCH_LEAK;
        }
        t
    }
}

/// Fixed-capacity inline UTF-8 string (truncated on a char boundary).
#[derive(Clone, Copy)]
pub struct Inline<const N: usize> {
    len: u16,
    buf: [u8; N],
}

impl<const N: usize> Inline<N> {
    #[inline]
    pub fn new(s: &str) -> Self {
        let mut n = s.len().min(N);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let mut buf = [0u8; N];
        buf[..n].copy_from_slice(&s.as_bytes()[..n]);
        Self { len: n as u16, buf }
    }
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
}

/// What the query path copies: plain fixed-size data, no heap.
#[derive(Clone, Copy)]
pub struct LogRecord {
    sink: u32,
    pub timestamp_ms: u64,
    pub latency_us: u32,
    pub qtype: u16,
    /// RCODE, `None` when dropped.
    pub rcode: Option<u16>,
    pub client: std::net::IpAddr,
    pub stage: Option<crate::pipeline::Stage>,
    pub name: Inline<255>,
    pub decision: Inline<24>,
    pub rule: Option<Inline<96>>,
    pub group: Option<Inline<48>>,
    pub answers_n: u8,
    pub answers: [std::net::IpAddr; 8],
    /// Pipeline-emitted query-log tags (e.g. `TAG_WOULD_BLOCK`).
    pub tags: u32,
}

impl LogRecord {
    /// Build from the pipeline result (answers: first 8 A/AAAA addresses).
    #[inline]
    pub fn new(
        trace: &crate::pipeline::Trace,
        out: &crate::pipeline::Outcome,
        qtype: u16,
        latency_us: u32,
    ) -> Self {
        let decided = trace
            .decided_by
            .and_then(|d| trace.steps.iter().rev().find(|s| s.stage == d));
        let mut answers = [std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED); 8];
        let mut answers_n = 0u8;
        let rcode = out.view().map(|m| {
            for a in m.answers.iter().filter_map(|r| r.data.ip_addr()).take(8) {
                answers[answers_n as usize] = a;
                answers_n += 1;
            }
            u16::from(m.metadata.response_code)
        });
        Self {
            sink: 0,
            timestamp_ms: now_ms(),
            latency_us,
            qtype,
            rcode,
            client: trace.client,
            stage: trace.decided_by,
            name: Inline::new(&trace.name),
            decision: Inline::new(decided.map(|s| s.decision.as_str()).unwrap_or("none")),
            rule: decided.and_then(|s| s.rule.as_deref()).map(Inline::new),
            group: trace.group.as_deref().map(Inline::new),
            answers_n,
            answers,
            tags: trace.tags,
        }
    }
}

/// Per-thread ring capacity (records are ~470 bytes: ~470 KiB per query thread).
const RING: usize = 1024;

struct Ring {
    q: crossbeam_queue::ArrayQueue<LogRecord>,
}

fn rings() -> &'static Mutex<Vec<Arc<Ring>>> {
    static R: LazyLock<Mutex<Vec<Arc<Ring>>>> = LazyLock::new(Default::default);
    &R
}

/// Live `LogSinks` by id, for routing drained records (several servers can share a process in tests).
fn registry() -> &'static Mutex<std::collections::HashMap<u32, std::sync::Weak<LogShared>>> {
    static R: LazyLock<Mutex<std::collections::HashMap<u32, std::sync::Weak<LogShared>>>> =
        LazyLock::new(Default::default);
    &R
}

thread_local! {
    static MY_RING: Arc<Ring> = {
        let r = Arc::new(Ring { q: crossbeam_queue::ArrayQueue::new(RING) });
        rings().lock().unwrap().push(r.clone());
        r
    };
}

impl LogSinks {
    /// True when at least one plugin exports `query-log` (one relaxed load).
    #[inline]
    pub fn is_active(&self) -> bool {
        self.0.active.load(Ordering::Relaxed)
    }

    /// Non-blocking, allocation-free hand-off. `make` runs only when a log plugin is loaded.
    #[inline]
    pub fn send(&self, make: impl FnOnce() -> LogRecord) {
        if !self.is_active() {
            return;
        }
        let mut r = make();
        r.sink = self.0.id;
        // On a full ring the rejected record comes back in `Err`; it is plain data, just drop it.
        let full = MY_RING.with(|ring| ring.q.push(r).is_err());
        if full {
            for s in self.0.sinks.load().iter() {
                s.dropped.fetch_add(1, Ordering::Relaxed);
                crate::metrics::global().plugin_log_dropped(&s.plugin);
            }
        } else if DRAIN_PARKED.load(Ordering::SeqCst) {
            wake_drainer();
        }
    }

    /// Replace the event tagger (config load / reload).
    pub fn set_tagger(&self, t: Tagger) {
        self.0.tagger.store(Arc::new(t));
    }

    /// Attach or detach the built-in local query log ring buffer.
    pub fn set_local(&self, local: Option<Arc<crate::querylog::LocalQueryLog>>) {
        self.0.local.store(Arc::new(local));
        self.refresh_active();
    }

    /// Attach the SSE broadcast sender (`GET /api/v1/events`).
    pub fn set_sse(&self, tx: broadcast::Sender<SseEvent>) {
        self.0.sse.store(Arc::new(Some(tx)));
        self.refresh_active();
    }

    /// Replace the privacy filter (applied on the drain thread before local or plugin logging).
    pub fn set_privacy(&self, p: crate::querylog::PrivacyFilter) {
        self.0.privacy.store(Arc::new(p));
    }

    /// Recompute the hot-path `active` flag (e.g. after toggling `LocalQueryLog::reconfigure`).
    pub fn refresh_active(&self) {
        let active = self.0.is_consuming();
        if active {
            registry()
                .lock()
                .unwrap()
                .insert(self.0.id, Arc::downgrade(&self.0));
            start_drainer();
        }
        self.0.active.store(active, Ordering::Relaxed);
        if active {
            wake_drainer();
        }
    }

    pub(crate) fn set(&self, v: Vec<LogSink>) {
        self.0.sinks.store(Arc::new(v));
        self.refresh_active();
    }
}

impl Drop for LogShared {
    fn drop(&mut self) {
        if let Ok(mut r) = registry().lock() {
            r.remove(&self.id);
        }
    }
}

static DRAIN_THREAD: OnceLock<std::thread::Thread> = OnceLock::new();
static DRAIN_PARKED: AtomicBool = AtomicBool::new(false);

fn wake_drainer() {
    if DRAIN_PARKED.swap(false, Ordering::AcqRel)
        && let Some(t) = DRAIN_THREAD.get()
    {
        t.unpark();
    }
}

fn start_drainer() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let handle = std::thread::Builder::new()
            .name("warren-log-drain".into())
            .spawn(drain_loop)
            .expect("spawn log drain thread");
        let _ = DRAIN_THREAD.set(handle.thread().clone());
    });
}

struct DrainTarget {
    sinks: Arc<Vec<LogSink>>,
    tagger: Arc<Tagger>,
    local: Option<Arc<crate::querylog::LocalQueryLog>>,
    privacy: Arc<crate::querylog::PrivacyFilter>,
    sse: Option<broadcast::Sender<SseEvent>>,
}

impl DrainTarget {
    fn is_consuming(&self) -> bool {
        !self.sinks.is_empty()
            || self.local.as_ref().is_some_and(|l| l.enabled())
            || self.sse.as_ref().is_some_and(|tx| tx.receiver_count() > 0)
    }
}

/// Apply the configured [`PrivacyFilter`](crate::querylog::PrivacyFilter) to a drained record.
/// Returns `false` when the record must be dropped from query logging.
fn apply_privacy(rec: &mut LogRecord, privacy: &crate::querylog::PrivacyFilter) -> bool {
    if privacy.is_noop() {
        return true;
    }
    if privacy.should_skip(rec.client, rec.name.as_str()) {
        return false;
    }
    let anon = privacy.anonymize(rec.client);
    if anon != rec.client {
        rec.client = anon;
    }
    true
}

/// Drain every ring on a low-priority thread; parks when idle instead of spinning at 200 Hz.
fn drain_loop() {
    // Lowest scheduling priority so draining never competes with query threads.
    #[cfg(target_os = "linux")]
    unsafe {
        unsafe extern "C" {
            fn nice(inc: i32) -> i32;
        }
        nice(19);
    }
    let mut sinks: std::collections::HashMap<u32, DrainTarget> = Default::default();
    let mut idle_passes: u32 = 0;
    let mut next_sse_id: u64 = 1;
    loop {
        sinks.clear();
        for (id, w) in registry().lock().unwrap().iter() {
            if let Some(sh) = w.upgrade() {
                let local = sh.local.load_full().as_ref().clone();
                let sse = sh.sse.load_full().as_ref().clone();
                sinks.insert(
                    *id,
                    DrainTarget {
                        sinks: sh.sinks.load_full(),
                        tagger: sh.tagger.load_full(),
                        local,
                        privacy: sh.privacy.load_full(),
                        sse,
                    },
                );
            }
        }
        let all: Vec<Arc<Ring>> = {
            let mut r = rings().lock().unwrap();
            // Threads that exited leave an empty ring with only our reference.
            r.retain(|x| Arc::strong_count(x) > 1 || !x.q.is_empty());
            r.clone()
        };
        let mut drained = 0usize;
        for ring in &all {
            // Bounded per pass so one busy ring cannot starve the others.
            for _ in 0..RING {
                let Some(mut rec) = ring.q.pop() else { break };
                drained += 1;
                let Some(target) = sinks.get(&rec.sink).filter(|t| t.is_consuming()) else {
                    continue;
                };
                let mut tags = rec.tags;
                if !target.tagger.is_empty() {
                    target.tagger.observe(&rec);
                    tags |= target.tagger.tags(rec.client, rec.name.as_str());
                }
                if !apply_privacy(&mut rec, &target.privacy) {
                    continue;
                }
                if let Some(local) = &target.local
                    && local.enabled()
                {
                    local.record(crate::querylog::LocalQueryEvent::from_log_record(
                        &rec, tags,
                    ));
                }
                if let Some(tx) = &target.sse
                    && tx.receiver_count() > 0
                {
                    let id = next_sse_id;
                    next_sse_id = next_sse_id.wrapping_add(1);
                    let _ = tx.send(SseEvent {
                        event: "query",
                        data: to_sse_query_json(&rec, tags, id),
                    });
                }
                if !target.sinks.is_empty() {
                    let mut ev = Some(to_event(&rec));
                    for (i, s) in target.sinks.iter().enumerate() {
                        let event = if i + 1 == target.sinks.len() {
                            ev.take().expect("last target")
                        } else {
                            ev.as_ref().expect("event").clone()
                        };
                        if s.tx.try_send(TaggedEvent { event, tags }).is_err() {
                            s.dropped.fetch_add(1, Ordering::Relaxed);
                            crate::metrics::global().plugin_log_dropped(&s.plugin);
                        }
                    }
                }
            }
        }
        if drained > 0 {
            idle_passes = 0;
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let has_sinks = sinks.values().any(DrainTarget::is_consuming);
        if !has_sinks {
            DRAIN_PARKED.store(true, Ordering::SeqCst);
            let now_has_sinks = registry()
                .lock()
                .unwrap()
                .values()
                .any(|w| w.upgrade().is_some_and(|sh| sh.is_consuming()));
            let any_pending = rings().lock().unwrap().iter().any(|x| !x.q.is_empty());
            if !now_has_sinks && !any_pending {
                std::thread::park();
            }
            DRAIN_PARKED.store(false, Ordering::Relaxed);
            idle_passes = 0;
        } else {
            idle_passes = idle_passes.saturating_add(1);
            if idle_passes < 2 {
                std::thread::sleep(Duration::from_millis(5));
            } else {
                DRAIN_PARKED.store(true, Ordering::SeqCst);
                let any_pending = rings().lock().unwrap().iter().any(|x| !x.q.is_empty());
                if !any_pending {
                    std::thread::park_timeout(Duration::from_secs(1));
                }
                DRAIN_PARKED.store(false, Ordering::Relaxed);
            }
        }
    }
}

fn to_sse_query_json(r: &LogRecord, tags: u32, id: u64) -> String {
    let stage = r
        .stage
        .map(crate::pipeline::Stage::as_str)
        .unwrap_or("none");
    let action = r.decision.as_str();
    let decision = format!("{stage}:{action}");
    let (_, _, result) = crate::querylog::classify(&decision, r.rcode);
    let qname = crate::rewrite::normalize(r.name.as_str());
    let upstream = if stage == "upstream" {
        r.rule.as_ref().map(Inline::as_str)
    } else {
        None
    };
    let answers: Vec<String> = r.answers[..r.answers_n as usize]
        .iter()
        .map(|a| a.to_string())
        .collect();
    let ts = jiff::Timestamp::from_millisecond(r.timestamp_ms as i64)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
    let rule = r.rule.as_ref().map(Inline::as_str);
    let group = r.group.as_ref().map(Inline::as_str);
    serde_json::json!({
        "id": id,
        "ts": ts,
        "client": r.client.to_string(),
        "name": qname,
        "qname": qname,
        "qtype": r.qtype,
        "rcode": r.rcode,
        "stage": stage,
        "action": action,
        "decision": decision,
        "result": result,
        "rule": rule,
        "group": group,
        "upstream": upstream,
        "answer": answers,
        "answers": answers,
        "duration_us": r.latency_us,
        "latency_us": r.latency_us,
        "system": (tags & TAG_SYSTEM) != 0,
        "tags": tags,
    })
    .to_string()
}

fn to_event(r: &LogRecord) -> QueryEvent {
    let stage = r
        .stage
        .map(crate::pipeline::Stage::as_str)
        .unwrap_or("none");
    QueryEvent {
        timestamp_ms: r.timestamp_ms,
        client: r.client.to_string(),
        name: r.name.as_str().to_string(),
        qtype: r.qtype,
        rcode: r.rcode,
        answers: r.answers[..r.answers_n as usize]
            .iter()
            .map(|a| a.to_string())
            .collect(),
        decision: format!("{stage}:{}", r.decision.as_str()),
        rule: r.rule.map(|x| x.as_str().to_string()),
        group: r.group.map(|x| x.as_str().to_string()),
        latency_us: r.latency_us,
    }
}

#[derive(Clone)]
pub struct LogSink {
    pub plugin: String,
    tx: mpsc::Sender<TaggedEvent>,
    dropped: Arc<AtomicU64>,
}

pub(crate) fn start_log(
    p: Arc<crate::plugins::runtime::Loaded>,
    hot: &HotPlugin,
    state_dir: &std::path::Path,
) -> (LogSink, tokio::task::JoinHandle<()>) {
    let cfg = hot.cfg.hooks.log.clone();
    let (tx, mut rx) = mpsc::channel::<TaggedEvent>(cfg.queue);
    let sink = LogSink {
        plugin: hot.cfg.name.clone(),
        tx,
        dropped: Default::default(),
    };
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
    let task = bg_runtime().spawn(async move {
        let Some(hot) = p.v2() else { return };
        let mut buf: Vec<TaggedEvent> = Vec::with_capacity(cfg.batch_size);
        let flush = Duration::from_millis(cfg.flush_ms);
        let retry = Duration::from_secs(cfg.spool_retry_secs.max(1));
        let mut next_retry_at: Option<tokio::time::Instant> = None;
        loop {
            // Wait for the first event, then gather until batch_size or flush interval. With a
            // pending spool, wake at `next_retry_at` to retry replay even when idle.
            let pending = spool.as_ref().is_some_and(|s| !s.is_empty());
            let first = if pending {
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
                        crate::metrics::global().plugin_log_failed(&hot.cfg.name, n as u64);
                    }
                }
            }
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
        static LAST: LazyLock<Mutex<std::collections::HashMap<String, u64>>> =
            LazyLock::new(Default::default);
        let now = now_ms();
        let mut m = LAST.lock().unwrap();
        if m.get(&subject)
            .is_some_and(|t| now.saturating_sub(*t) < 10_000)
        {
            return;
        }
        m.insert(subject.clone(), now);
    }
    let _ = b.send(Event {
        kind,
        subject,
        detail: detail.into(),
        timestamp_ms: now_ms(),
    });
}

pub(crate) fn start_events(p: Arc<crate::plugins::runtime::Loaded>) -> tokio::task::JoinHandle<()> {
    let mut rx = bus().subscribe();
    bg_runtime().spawn(async move {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagger_marks_system_clients_and_domains() {
        let cfg = crate::config::Config::from_jsonc(r#"{"stats": {"system": {"clients": ["127.0.0.1/32", "192.168.0.229/32"], "domains": ["Warren-Health.asdf.cafe."]}}}"#, "t").unwrap();
        let t = Tagger::new(&cfg);
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(t.tags(ip("127.0.0.1"), "example.com"), TAG_SYSTEM);
        assert_eq!(
            t.tags(ip("192.168.0.5"), "warren-health.asdf.cafe"),
            TAG_SYSTEM
        );
        assert_eq!(
            t.tags(ip("192.168.0.5"), "x.warren-health.asdf.cafe"),
            TAG_SYSTEM
        );
        assert_eq!(t.tags(ip("192.168.0.5"), "asdf.cafe"), 0);
        assert_eq!(t.tags(ip("192.168.0.5"), "notwarren-health.asdf.cafe"), 0);
        assert!(Tagger::new(&crate::config::Config::default()).is_empty());
        let cfg =
            crate::config::Config::from_jsonc(r#"{"search_leaks": {"suffixes": ["lan"]}}"#, "t")
                .unwrap();
        let t = Tagger::new(&cfg);
        assert_eq!(
            t.tags(ip("192.168.0.5"), "o1.ingest.us.sentry.io.lan"),
            TAG_SEARCH_LEAK
        );
        assert_eq!(t.tags(ip("192.168.0.5"), "printer.lan"), 0);
    }

    fn sample_record(client: &str, name: &str, tags: u32) -> LogRecord {
        let trace = crate::pipeline::Trace {
            name: name.into(),
            qtype: "A".into(),
            client: client.parse().unwrap(),
            group: Some("lan".into()),
            steps: vec![crate::pipeline::TraceStep {
                stage: crate::pipeline::Stage::Upstream,
                decision: "answer".into(),
                rule: Some("1.1.1.1".into()),
                detail: None,
            }],
            decided_by: Some(crate::pipeline::Stage::Upstream),
            tags,
        };
        LogRecord::new(&trace, &crate::pipeline::Outcome::Drop, 1, 120)
    }

    #[test]
    fn privacy_filter_skips_and_anonymizes_log_records() {
        let filter = crate::querylog::PrivacyFilter::new(
            vec!["10.0.0.5/32".parse().unwrap()],
            vec!["secret.local".into()],
            true,
        );
        let mut r_client = sample_record("10.0.0.5", "example.com", 0);
        assert!(!apply_privacy(&mut r_client, &filter));

        let mut r_domain = sample_record("192.168.1.42", "api.secret.local", 0);
        assert!(!apply_privacy(&mut r_domain, &filter));

        let mut r_keep = sample_record(
            "192.168.1.42",
            "api.example.com",
            crate::pipeline::TAG_WOULD_BLOCK,
        );
        assert_eq!(r_keep.tags, crate::pipeline::TAG_WOULD_BLOCK);
        assert!(apply_privacy(&mut r_keep, &filter));
        assert_eq!(
            r_keep.client,
            "192.168.1.0".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn drain_delivers_to_local_querylog_without_wasm_plugins() {
        let cfg = crate::config::LocalQueryLogConfig {
            enabled: true,
            max_entries: 64,
            persist: false,
            exclude_clients: vec!["10.9.9.9/32".parse().unwrap()],
            exclude_domains: vec!["private.lan".into()],
            anonymize_client_ip: true,
        };
        let ql = Arc::new(crate::querylog::LocalQueryLog::in_memory(&cfg));
        let sinks = LogSinks::default();
        assert!(!sinks.is_active());
        sinks.set_privacy(crate::querylog::PrivacyFilter::from_config(&cfg));
        sinks.set_local(Some(ql.clone()));
        assert!(sinks.is_active());

        // Excluded by client, excluded by domain, and kept with TAG_WOULD_BLOCK.
        sinks.send(|| sample_record("10.9.9.9", "example.com", 0));
        sinks.send(|| sample_record("192.168.5.12", "sub.private.lan", 0));
        sinks.send(|| {
            sample_record(
                "192.168.5.12",
                "shadow.example.com",
                crate::pipeline::TAG_WOULD_BLOCK,
            )
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while ql.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        sinks.set_local(None);
        assert!(!sinks.is_active());
        assert_eq!(ql.len(), 1);
        let res = ql.search(&serde_json::json!({ "limit": 10 }));
        let rows = res["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["client"], "192.168.5.0");
        assert_eq!(rows[0]["name"], "shadow.example.com");
    }
}
