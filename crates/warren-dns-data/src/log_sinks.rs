//! Non-WASM query-log ring buffer, drain thread, tagger, and hot-plugin set.
//!
//! Decouples `pipeline` from `wasmtime` / `plugins`: query threads push fixed-size
//! [`LogRecord`] values into lock-free thread-local rings, and one low-priority drain thread
//! applies [`Tagger`] and [`PrivacyFilter`] before fanning out to the local query log, SSE
//! subscribers, and any registered [`PluginLogSink`] implementations.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use arc_swap::{ArcSwap, Guard};
use tokio::sync::broadcast;

use crate::querylog::{LocalQueryEvent, LocalQueryLog, PrivacyFilter};
use warren_config::Config;
use warren_observability::events::{
    HotPlugin, Inline, LogRecord, PluginLogSink, PluginQueryEvent, PluginTaggedEvent, SseEvent,
    Stage, TAG_SEARCH_LEAK, TAG_SYSTEM,
};

/// Hot plugins in pipeline order (config order), swapped atomically on reload.
#[derive(Clone, Default)]
pub struct HotSet {
    hooks: Arc<ArcSwap<Vec<Arc<dyn HotPlugin>>>>,
    has_hooks: Arc<AtomicBool>,
    /// `query-log` sinks (fed by the pipeline after each response).
    pub logs: LogSinks,
}

impl HotSet {
    /// Fast empty check (single relaxed atomic load, zero `Arc` refcount traffic).
    #[inline]
    pub fn is_empty_fast(&self) -> bool {
        !self.has_hooks.load(Ordering::Relaxed)
    }

    /// Wait-free borrowed snapshot guard (no `RwLock`, no `Arc` refcount RMW).
    #[inline]
    pub fn load(&self) -> Guard<Arc<Vec<Arc<dyn HotPlugin>>>> {
        self.hooks.load()
    }

    /// Wait-free owned snapshot for one query (empty when no hot plugins).
    #[inline]
    pub fn get(&self) -> Arc<Vec<Arc<dyn HotPlugin>>> {
        self.hooks.load_full()
    }

    pub fn set(&self, v: Vec<Arc<dyn HotPlugin>>) {
        let non_empty = !v.is_empty();
        self.hooks.store(Arc::new(v));
        self.has_hooks.store(non_empty, Ordering::Release);
    }
}

/// Senders for every plugin exporting `query-log` (swapped on reload).
///
/// Query path: one relaxed atomic load when no plugin exports `query-log`. Otherwise a
/// fixed-size [`LogRecord`] (name, rule, group in inline buffers, up to 8 answer IPs; no heap
/// allocation, no `String`s, no tokio wakeup) is pushed onto this thread's lock-free ring
/// (`ArrayQueue`, never contended by other query threads). A full ring drops the record
/// (counted per plugin as `queue_full`). One global low-priority drain thread empties all rings
/// every 5 ms, builds each event once and hands it to the registered sinks.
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
    active: AtomicBool,
    sinks: arc_swap::ArcSwap<Vec<Arc<dyn PluginLogSink>>>,
    /// Event tags (`stats.system`, search leaks), applied on the drain thread only.
    tagger: arc_swap::ArcSwap<Tagger>,
    /// Optional built-in local query log ring buffer.
    local: arc_swap::ArcSwap<Option<Arc<LocalQueryLog>>>,
    /// Privacy filter applied on the drain thread before dispatching to local or plugin logs.
    privacy: arc_swap::ArcSwap<PrivacyFilter>,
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

/// Computes `query-log-ext` tags from config. Runs on the drain thread, never per query.
#[derive(Default, Clone)]
pub struct Tagger {
    clients: Vec<ipnet::IpNet>,
    domains: Vec<String>,
    /// `search_leaks.suffixes` (normalized).
    leak_suffixes: Vec<String>,
    /// `blocking.adaptive_ttl` counter: fed every blocked record (drain thread only).
    adaptive: Option<Arc<crate::adaptive::Adaptive>>,
}

impl Tagger {
    pub fn new(cfg: &Config) -> Self {
        let n = |v: &[String]| {
            v.iter()
                .map(|d| warren_config::normalize(d))
                .filter(|d| !d.is_empty())
                .collect()
        };
        Self {
            clients: cfg.stats.system.clients.clone(),
            domains: n(&cfg.stats.system.domains),
            leak_suffixes: warren_config::search_leak::normalize_suffixes(
                &cfg.search_leaks.suffixes,
            ),
            adaptive: None,
        }
    }

    /// Attach the adaptive-TTL counter when `blocking.adaptive_ttl` is enabled.
    pub fn with_adaptive(mut self, a: &Arc<crate::adaptive::Adaptive>, cfg: &Config) -> Self {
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
            && matches!(r.stage, Some(Stage::Blocking | Stage::TempRules))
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
        self.clients.iter().any(|n| n.contains(&client)) || self.is_system_domain(name)
    }

    pub fn is_system_domain(&self, name: &str) -> bool {
        self.domains.iter().any(|d| warren_config::in_zone(name, d))
    }

    pub fn tags(&self, client: std::net::IpAddr, name: &str) -> u32 {
        let mut t = 0;
        if self.is_system(client, name) {
            t |= TAG_SYSTEM;
        }
        if !self.leak_suffixes.is_empty()
            && warren_config::search_leak::leaked(name, &self.leak_suffixes).is_some()
        {
            t |= TAG_SEARCH_LEAK;
        }
        t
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

    /// Non-blocking, allocation-free hand-off. `make` runs only when a log consumer is active.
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
                s.record_dropped();
                warren_observability::metrics::global().plugin_log_dropped(s.plugin_name());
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
    pub fn set_local(&self, local: Option<Arc<LocalQueryLog>>) {
        self.0.local.store(Arc::new(local));
        self.refresh_active();
    }

    /// Attach the SSE broadcast sender (`GET /api/v1/events`).
    pub fn set_sse(&self, tx: broadcast::Sender<SseEvent>) {
        self.0.sse.store(Arc::new(Some(tx)));
        self.refresh_active();
    }

    /// Replace the privacy filter (applied on the drain thread before local or plugin logging).
    pub fn set_privacy(&self, p: PrivacyFilter) {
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

    /// Replace registered plugin log sinks.
    pub fn set(&self, v: Vec<Arc<dyn PluginLogSink>>) {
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
    sinks: Arc<Vec<Arc<dyn PluginLogSink>>>,
    tagger: Arc<Tagger>,
    local: Option<Arc<LocalQueryLog>>,
    privacy: Arc<PrivacyFilter>,
    sse: Option<broadcast::Sender<SseEvent>>,
}

impl DrainTarget {
    fn is_consuming(&self) -> bool {
        !self.sinks.is_empty()
            || self.local.as_ref().is_some_and(|l| l.enabled())
            || self.sse.as_ref().is_some_and(|tx| tx.receiver_count() > 0)
    }
}

/// Apply the configured [`PrivacyFilter`] to a drained record.
/// Returns `false` when the record must be dropped from query logging.
fn apply_privacy(rec: &mut LogRecord, privacy: &PrivacyFilter) -> bool {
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
                    local.record(LocalQueryEvent::from_log_record(&rec, tags));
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
                        if !s.try_send(PluginTaggedEvent { event, tags }) {
                            s.record_dropped();
                            warren_observability::metrics::global()
                                .plugin_log_dropped(s.plugin_name());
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
    let stage = r.stage.map(Stage::as_str).unwrap_or("none");
    let action = r.decision.as_str();
    let decision = format!("{stage}:{action}");
    let (_, _, result) = crate::querylog::classify(&decision, r.rcode);
    let qname = warren_config::normalize(r.name.as_str());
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

fn to_event(r: &LogRecord) -> PluginQueryEvent {
    let stage = r.stage.map(Stage::as_str).unwrap_or("none");
    PluginQueryEvent {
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

#[cfg(test)]
mod tests {
    use super::*;
    use warren_observability::events::{TAG_WOULD_BLOCK, Trace, TraceStep};

    #[test]
    fn tagger_marks_system_clients_and_domains() {
        let cfg = Config::from_jsonc(
            r#"{"stats": {"system": {"clients": ["127.0.0.1/32", "192.168.0.229/32"], "domains": ["Warren-Health.asdf.cafe."]}}}"#,
            "t",
        )
        .unwrap();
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
        assert!(Tagger::new(&Config::default()).is_empty());
        let cfg = Config::from_jsonc(r#"{"search_leaks": {"suffixes": ["lan"]}}"#, "t").unwrap();
        let t = Tagger::new(&cfg);
        assert_eq!(
            t.tags(ip("192.168.0.5"), "o1.ingest.us.sentry.io.lan"),
            TAG_SEARCH_LEAK
        );
        assert_eq!(t.tags(ip("192.168.0.5"), "printer.lan"), 0);
    }

    fn sample_record(client: &str, name: &str, tags: u32) -> LogRecord {
        let trace = Trace {
            name: name.into(),
            qtype: "A".into(),
            client: client.parse().unwrap(),
            group: Some("lan".into()),
            steps: vec![TraceStep {
                stage: Stage::Upstream,
                decision: "answer".into(),
                rule: Some("1.1.1.1".into()),
                detail: None,
            }],
            decided_by: Some(Stage::Upstream),
            tags,
        };
        LogRecord::from_trace(
            &trace,
            None,
            [std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED); 8],
            0,
            1,
            120,
        )
    }

    #[test]
    fn privacy_filter_skips_and_anonymizes_log_records() {
        let filter = PrivacyFilter::new(
            vec!["10.0.0.5/32".parse().unwrap()],
            vec!["secret.local".into()],
            true,
        );
        let mut r_client = sample_record("10.0.0.5", "example.com", 0);
        assert!(!apply_privacy(&mut r_client, &filter));

        let mut r_domain = sample_record("192.168.1.42", "api.secret.local", 0);
        assert!(!apply_privacy(&mut r_domain, &filter));

        let mut r_keep = sample_record("192.168.1.42", "api.example.com", TAG_WOULD_BLOCK);
        assert_eq!(r_keep.tags, TAG_WOULD_BLOCK);
        assert!(apply_privacy(&mut r_keep, &filter));
        assert_eq!(
            r_keep.client,
            "192.168.1.0".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn drain_delivers_to_local_querylog_without_wasm_plugins() {
        let cfg = warren_config::LocalQueryLogConfig {
            enabled: true,
            max_entries: 64,
            persist: false,
            exclude_clients: vec!["10.9.9.9/32".parse().unwrap()],
            exclude_domains: vec!["private.lan".into()],
            anonymize_client_ip: true,
        };
        let ql = Arc::new(LocalQueryLog::in_memory(&cfg));
        let sinks = LogSinks::default();
        assert!(!sinks.is_active());
        sinks.set_privacy(PrivacyFilter::from_config(&cfg));
        sinks.set_local(Some(ql.clone()));
        assert!(sinks.is_active());

        // Excluded by client, excluded by domain, and kept with TAG_WOULD_BLOCK.
        sinks.send(|| sample_record("10.9.9.9", "example.com", 0));
        sinks.send(|| sample_record("192.168.5.12", "sub.private.lan", 0));
        sinks.send(|| sample_record("192.168.5.12", "shadow.example.com", TAG_WOULD_BLOCK));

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

    #[test]
    fn hot_set_fast_empty_and_wait_free_load() {
        use futures::future::BoxFuture;
        use warren_config::plugins::FailurePolicy;
        use warren_observability::events::{
            BlockDecision, FilterDecision, HotResult, PluginQuery, PluginResponse, ResolveDecision,
        };

        struct DummyHook;
        impl HotPlugin for DummyHook {
            fn name(&self) -> &str {
                "dummy"
            }
            fn failure_policy(&self) -> FailurePolicy {
                FailurePolicy::FailOpen
            }
            fn has_post(&self) -> bool {
                false
            }
            fn filter<'a>(
                &'a self,
                _: &'a PluginQuery,
            ) -> BoxFuture<'a, HotResult<FilterDecision>> {
                Box::pin(async { HotResult::Skipped })
            }
            fn resolve<'a>(
                &'a self,
                _: &'a PluginQuery,
            ) -> BoxFuture<'a, HotResult<ResolveDecision>> {
                Box::pin(async { HotResult::Skipped })
            }
            fn block<'a>(&'a self, _: &'a PluginQuery) -> BoxFuture<'a, HotResult<BlockDecision>> {
                Box::pin(async { HotResult::Skipped })
            }
            fn post<'a>(
                &'a self,
                _: &'a PluginQuery,
                _: &'a PluginResponse,
            ) -> BoxFuture<'a, HotResult<Option<PluginResponse>>> {
                Box::pin(async { HotResult::Skipped })
            }
        }

        let set = HotSet::default();
        assert!(set.is_empty_fast());
        assert!(set.load().is_empty());
        assert!(set.get().is_empty());

        set.set(vec![Arc::new(DummyHook)]);
        assert!(!set.is_empty_fast());
        assert_eq!(set.load().len(), 1);
        assert_eq!(set.get().len(), 1);
        assert_eq!(set.load()[0].name(), "dummy");

        set.set(Vec::new());
        assert!(set.is_empty_fast());
        assert!(set.load().is_empty());
        assert!(set.get().is_empty());
    }
}
