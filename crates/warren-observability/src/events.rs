//! Core observability, tracing, server-event bus, encrypted-client tracker, and plugin-hook
//! abstraction types.
//!
//! Kept lightweight and free of `wasmtime`, `pipeline`, `upstream`, `cache`, and `api`
//! dependencies so every subsystem can emit events, trace decisions, and share hook contracts
//! without circular dependencies.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::broadcast;

use warren_config::plugins::FailurePolicy;

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Pipeline trace types (re-exported by `crate::pipeline`)
// ---------------------------------------------------------------------------

/// Query-log tag bit 3: query matched a shadow / audit-mode blocklist (would have been blocked).
pub const TAG_WOULD_BLOCK: u32 = 1 << 2;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Acl,
    TempRules,
    Authoritative,
    Rewrite,
    Forwarder,
    Blocking,
    Cache,
    Upstream,
    Rebinding,
    /// A WASM plugin hook (`rule` = `plugin:<name>:<hook>`).
    Plugin,
}

impl Stage {
    /// Snake-case name (same as the serde form).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acl => "acl",
            Self::TempRules => "temp_rules",
            Self::Authoritative => "authoritative",
            Self::Rewrite => "rewrite",
            Self::Forwarder => "forwarder",
            Self::Blocking => "blocking",
            Self::Cache => "cache",
            Self::Upstream => "upstream",
            Self::Rebinding => "rebinding",
            Self::Plugin => "plugin",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceStep {
    pub stage: Stage,
    /// Short verdict: `pass`, `drop`, `answer`, `nxdomain`, `hit`, `stale`, ...
    pub decision: String,
    /// Rule/list/upstream that matched, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Trace {
    pub name: String,
    pub qtype: String,
    pub client: IpAddr,
    pub group: Option<String>,
    pub steps: Vec<TraceStep>,
    /// Stage that produced the final answer.
    pub decided_by: Option<Stage>,
    /// Bitmask of query-log tags emitted during pipeline evaluation (e.g. [`TAG_WOULD_BLOCK`]).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tags: u32,
}

impl Trace {
    pub fn step(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: Option<String>,
        detail: Option<String>,
    ) {
        self.steps.push(TraceStep {
            stage,
            decision: decision.into(),
            rule,
            detail,
        });
    }

    pub fn decide(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: Option<String>,
        detail: Option<String>,
    ) {
        self.step(stage, decision, rule, detail);
        self.decided_by = Some(stage);
    }

    #[inline(always)]
    pub fn step_if<const TRACE: bool>(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: impl FnOnce() -> Option<String>,
        detail: impl FnOnce() -> Option<String>,
    ) {
        if TRACE {
            self.step(stage, decision, rule(), detail());
        }
    }

    #[inline(always)]
    pub fn decide_if<const TRACE: bool>(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: impl FnOnce() -> Option<String>,
        detail: impl FnOnce() -> Option<String>,
    ) {
        let detail = if TRACE { detail() } else { None };
        self.decide(stage, decision, rule(), detail);
    }
}

// ---------------------------------------------------------------------------
// Transport & encrypted-client onboarding tracker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

impl Transport {
    pub const ALL: [Transport; 5] = [Self::Udp, Self::Tcp, Self::Dot, Self::Doh, Self::Doq];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }
}

const MAX_SEEN: usize = 4096;

/// Last encrypted connection per client, recorded once per connection by the TLS listeners.
#[derive(Default)]
struct Seen {
    // [dot, doh, doq]: (last unix secs, connections)
    map: HashMap<IpAddr, [(u64, u64); 3]>,
}

fn seen_table() -> &'static Mutex<Seen> {
    static S: OnceLock<Mutex<Seen>> = OnceLock::new();
    S.get_or_init(Mutex::default)
}

fn seen_slot(p: Transport) -> Option<usize> {
    match p {
        Transport::Dot => Some(0),
        Transport::Doh => Some(1),
        Transport::Doq => Some(2),
        _ => None,
    }
}

const SEEN_SLOTS: [Transport; 3] = [Transport::Dot, Transport::Doh, Transport::Doq];

/// Record a new encrypted connection from `ip` (called per connection, not per query).
pub fn seen(ip: IpAddr, p: Transport) {
    let Some(i) = seen_slot(p) else { return };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        c => c,
    };
    seen_table().lock().unwrap().record(ip, i, unix_now());
}

impl Seen {
    fn record(&mut self, ip: IpAddr, slot: usize, now: u64) {
        if self.map.len() >= MAX_SEEN && !self.map.contains_key(&ip) {
            // Evict the least recently seen client (O(n) only when full, n <= MAX_SEEN).
            if let Some(k) = self
                .map
                .iter()
                .min_by_key(|(_, v)| v.iter().map(|x| x.0).max().unwrap_or(0))
                .map(|(k, _)| *k)
            {
                self.map.remove(&k);
            }
        }
        let e = &mut self.map.entry(ip).or_default()[slot];
        e.0 = now;
        e.1 += 1;
    }
}

#[derive(Debug, Serialize, JsonSchema, PartialEq)]
pub struct ProtocolSeen {
    /// `dot`, `doh` or `doq`.
    pub protocol: String,
    /// Unix seconds of the last connection.
    pub last_seen: u64,
    /// Connections since the server started (not queries: one DoT/DoH connection carries many).
    pub count: u64,
}

fn protos_since(v: &[(u64, u64); 3], since: u64) -> Vec<ProtocolSeen> {
    let mut o: Vec<ProtocolSeen> = SEEN_SLOTS
        .iter()
        .zip(v)
        .filter(|(_, (t, _))| *t > 0 && *t >= since)
        .map(|(p, (t, n))| ProtocolSeen {
            protocol: p.as_str().into(),
            last_seen: *t,
            count: *n,
        })
        .collect();
    o.sort_by_key(|p| std::cmp::Reverse(p.last_seen));
    o
}

/// Encrypted protocols seen for `ip` since `since` (unix seconds), newest first.
pub fn seen_for(ip: IpAddr, since: u64) -> Vec<ProtocolSeen> {
    let s = seen_table().lock().unwrap();
    s.map
        .get(&ip)
        .map(|v| protos_since(v, since))
        .unwrap_or_default()
}

/// All recently seen encrypted clients since `since` (unix seconds).
pub fn seen_recent(since: u64) -> Vec<(IpAddr, Vec<ProtocolSeen>)> {
    let s = seen_table().lock().unwrap();
    s.map
        .iter()
        .filter_map(|(ip, v)| {
            let protocols = protos_since(v, since);
            (!protocols.is_empty()).then_some((*ip, protocols))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Global server event bus
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    VrrpState,
    ListUpdateFailed,
    UpstreamFailed,
    ConfigReloaded,
    PluginBreakerOpen,
    ProviderFailed,
}

#[derive(Debug, Clone)]
pub struct ServerEvent {
    pub kind: EventKind,
    pub subject: String,
    pub detail: String,
    pub timestamp_ms: u64,
}

type EventListener = Box<dyn Fn(&ServerEvent) + Send + Sync>;

fn listeners() -> &'static RwLock<Vec<EventListener>> {
    static L: LazyLock<RwLock<Vec<EventListener>>> = LazyLock::new(Default::default);
    &L
}

/// Register a synchronous process-wide listener invoked whenever [`emit`] fires.
pub fn register_listener(f: impl Fn(&ServerEvent) + Send + Sync + 'static) {
    listeners().write().unwrap().push(Box::new(f));
}

/// Global server event broadcast channel.
pub fn bus() -> &'static broadcast::Sender<ServerEvent> {
    static BUS: LazyLock<broadcast::Sender<ServerEvent>> =
        LazyLock::new(|| broadcast::channel(1024).0);
    &BUS
}

/// Emit a server event (cheap no-op when nobody listens). Upstream failures are rate
/// limited to one event per upstream per 10 s.
pub fn emit(kind: EventKind, subject: impl Into<String>, detail: impl Into<String>) {
    let b = bus();
    let has_listeners = !listeners().read().unwrap().is_empty();
    if b.receiver_count() == 0 && !has_listeners {
        return;
    }
    let subject = subject.into();
    if kind == EventKind::UpstreamFailed {
        static LAST: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Default::default);
        let now = now_ms();
        let mut m = LAST.lock().unwrap();
        if m.get(&subject)
            .is_some_and(|t| now.saturating_sub(*t) < 10_000)
        {
            return;
        }
        m.insert(subject.clone(), now);
    }
    let ev = ServerEvent {
        kind,
        subject,
        detail: detail.into(),
        timestamp_ms: now_ms(),
    };
    if has_listeners {
        for f in listeners().read().unwrap().iter() {
            f(&ev);
        }
    }
    if b.receiver_count() > 0 {
        let _ = b.send(ev);
    }
}

// ---------------------------------------------------------------------------
// Query-log & SSE types + PluginLogSink trait
// ---------------------------------------------------------------------------

/// Tag bits of `query-log-ext` (`wit/v0.2`): system traffic.
pub const TAG_SYSTEM: u32 = 1;
/// Tag bit: `<public fqdn>.<local search suffix>` (search-domain leak).
pub const TAG_SEARCH_LEAK: u32 = 2;

/// Lightweight event broadcast over the authenticated `GET /api/v1/events` SSE stream.
#[derive(Clone, Debug)]
pub struct SseEvent {
    pub event: &'static str,
    pub data: String,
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
    pub sink: u32,
    pub timestamp_ms: u64,
    pub latency_us: u32,
    pub qtype: u16,
    /// RCODE, `None` when dropped.
    pub rcode: Option<u16>,
    pub client: IpAddr,
    pub stage: Option<Stage>,
    pub name: Inline<255>,
    pub decision: Inline<24>,
    pub rule: Option<Inline<96>>,
    pub group: Option<Inline<48>>,
    pub answers_n: u8,
    pub answers: [IpAddr; 8],
    /// Pipeline-emitted query-log tags (e.g. `TAG_WOULD_BLOCK`).
    pub tags: u32,
}

impl LogRecord {
    /// Build from a [`Trace`] plus extracted answer IPs and RCODE.
    #[inline]
    pub fn from_trace(
        trace: &Trace,
        rcode: Option<u16>,
        answers: [IpAddr; 8],
        answers_n: u8,
        qtype: u16,
        latency_us: u32,
    ) -> Self {
        let decided = trace
            .decided_by
            .and_then(|d| trace.steps.iter().rev().find(|s| s.stage == d));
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

/// Plain, WIT-free mirror of a `query-log` event delivered to plugin log sinks.
#[derive(Debug, Clone)]
pub struct PluginQueryEvent {
    pub timestamp_ms: u64,
    pub client: String,
    pub name: String,
    pub qtype: u16,
    pub rcode: Option<u16>,
    pub answers: Vec<String>,
    pub decision: String,
    pub rule: Option<String>,
    pub group: Option<String>,
    pub latency_us: u32,
}

/// Plain, WIT-free mirror of a `query-log-ext` tagged event.
#[derive(Debug, Clone)]
pub struct PluginTaggedEvent {
    pub event: PluginQueryEvent,
    pub tags: u32,
}

/// Non-blocking sink fed by the log drain thread for each `query-log` plugin.
pub trait PluginLogSink: Send + Sync {
    fn plugin_name(&self) -> &str;
    /// Enqueue `event` without blocking; returns `false` when the sink's queue is full or closed.
    fn try_send(&self, event: PluginTaggedEvent) -> bool;
    /// Record an event dropped before reaching `try_send` (e.g. per-thread ring full).
    fn record_dropped(&self);
}

// ---------------------------------------------------------------------------
// Hot-hook plugin trait & plain WIT-free DTOs (used by `pipeline`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PluginQuery {
    pub name: String,
    pub qtype: u16,
    pub client: String,
    pub group: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PluginDnsRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone)]
pub struct PluginResponse {
    pub rcode: u16,
    pub answers: Vec<PluginDnsRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Allow,
    Drop,
    Refuse,
    Rcode(u16),
}

#[derive(Debug, Clone)]
pub enum ResolveDecision {
    Pass,
    Answer(PluginResponse),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDecision {
    Pass,
    Allow,
    Block,
}

#[derive(Debug)]
pub enum HotResult<T> {
    /// Plugin doesn't export this hook, or its filters skipped this query.
    Skipped,
    Ok(T),
    Failed {
        error: String,
        policy: FailurePolicy,
    },
}

/// Object-safe hot-path plugin interface implemented by WASM plugins in `plugins`.
pub trait HotPlugin: Send + Sync {
    fn name(&self) -> &str;
    fn failure_policy(&self) -> FailurePolicy;
    fn has_post(&self) -> bool;
    fn filter<'a>(&'a self, q: &'a PluginQuery) -> BoxFuture<'a, HotResult<FilterDecision>>;
    fn resolve<'a>(&'a self, q: &'a PluginQuery) -> BoxFuture<'a, HotResult<ResolveDecision>>;
    fn block<'a>(&'a self, q: &'a PluginQuery) -> BoxFuture<'a, HotResult<BlockDecision>>;
    fn post<'a>(
        &'a self,
        q: &'a PluginQuery,
        r: &'a PluginResponse,
    ) -> BoxFuture<'a, HotResult<Option<PluginResponse>>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_table_is_bounded() {
        let mut t = Seen::default();
        for i in 0..(MAX_SEEN as u32 + 10) {
            t.record(
                IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i)),
                0,
                1000 + i as u64,
            );
        }
        assert_eq!(t.map.len(), MAX_SEEN);
        // Oldest entries were evicted, newest stayed.
        assert!(
            !t.map
                .contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000)))
        );
        assert!(t.map.contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(
            0x0b00_0000 + MAX_SEEN as u32 + 9
        ))));
    }
}
