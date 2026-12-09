//! Prometheus metrics in the text exposition format, served on `/metrics`.
//!
//! The registry is a process-wide global so any module can record without
//! plumbing handles around: `metrics::global().upstream_ok(..)`.
//! Gauges derived from live state (cache, lists) are computed at scrape time
//! from the [`Resolver`].

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::pipeline::{Resolver, Trace};

/// Latency buckets in seconds.
const BUCKETS: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

#[derive(Default, Clone)]
struct SpoolMetric {
    events: u64,
    bytes: u64,
    spooled: u64,
    replayed: u64,
}

#[derive(Default, Clone)]
struct Histogram {
    counts: [u64; BUCKETS.len()],
    sum: f64,
    count: u64,
}

impl Histogram {
    fn observe(&mut self, secs: f64) {
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                self.counts[i] += 1;
            }
        }
        self.sum += secs;
        self.count += 1;
    }

    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let sep = if labels.is_empty() { "" } else { "," };
        for (i, b) in BUCKETS.iter().enumerate() {
            let _ = writeln!(
                out,
                "{name}_bucket{{{labels}{sep}le=\"{b}\"}} {}",
                self.counts[i]
            );
        }
        let _ = writeln!(
            out,
            "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {}",
            self.count
        );
        let braces = if labels.is_empty() {
            String::new()
        } else {
            format!("{{{labels}}}")
        };
        let _ = writeln!(out, "{name}_sum{braces} {}", self.sum);
        let _ = writeln!(out, "{name}_count{braces} {}", self.count);
    }
}

/// Calls of one plugin hook since start (`GET /plugins` `calls`).
#[derive(Debug, Clone, Default, serde::Serialize, schemars::JsonSchema)]
pub struct PluginCallStats {
    pub hook: String,
    pub calls: u64,
    /// error + timeout + fuel results.
    pub errors: u64,
    /// Calls skipped by the plugin's filters before entering WASM.
    pub filtered: u64,
    pub avg_ms: f64,
}

/// Per-provider values read at scrape time.
#[derive(Debug, Clone, Default)]
pub struct ProviderMetric {
    pub name: String,
    pub up: bool,
    pub last_success_unix: Option<u64>,
    /// `fetched_at` of the on-disk snapshot loaded at startup.
    pub cached_at_unix: Option<u64>,
}

#[derive(Default, Clone)]
pub struct ListMeta {
    pub last_success: Option<u64>,
    pub failures: u64,
    pub last_ok: bool,
}

/// Number of query shards. Threads are assigned round-robin, so with up to this many worker
/// threads every shard lock is effectively uncontended.
const SHARDS: usize = 64;

/// Per-shard query counters. The key is `stage\0action\0group\0qtype` so lookups can borrow a
/// reusable thread-local buffer (no allocation once a label set has been seen).
#[derive(Default)]
struct QueryShard {
    queries: HashMap<Box<str>, u64>,
    /// Non-cumulative bucket counts per [`Source`] (index `BUCKETS.len()` = above the last bound).
    buckets: [[u64; BUCKETS.len() + 1]; Source::ALL.len()],
    sum: [f64; Source::ALL.len()],
}

/// Where a query's answer came from, for the end-to-end latency breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Cache,
    /// Local rewrite / view answer.
    Local,
    /// Blocklist, group or temp-rule block.
    Blocked,
    /// Upstream or conditional forwarder.
    Upstream,
    /// Dropped by ACL, answered by a plugin, or undecided.
    Other,
}

impl Source {
    pub const ALL: [Source; 5] = [
        Self::Cache,
        Self::Local,
        Self::Blocked,
        Self::Upstream,
        Self::Other,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Local => "local",
            Self::Blocked => "blocked",
            Self::Upstream => "upstream",
            Self::Other => "other",
        }
    }
    pub fn of(stage: Option<crate::pipeline::Stage>) -> Self {
        use crate::pipeline::Stage::*;
        match stage {
            Some(Cache) => Self::Cache,
            Some(Authoritative | Rewrite) => Self::Local,
            Some(Blocking | TempRules) => Self::Blocked,
            Some(Upstream | Forwarder | Rebinding) => Self::Upstream,
            _ => Self::Other,
        }
    }
}

/// Raw (non-cumulative) bucket counts plus sum for one source.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RawHist {
    pub buckets: [u64; BUCKETS.len() + 1],
    pub sum: f64,
}

impl RawHist {
    pub fn count(&self) -> u64 {
        self.buckets.iter().sum()
    }
    fn add(&mut self, o: &RawHist) {
        for (a, b) in self.buckets.iter_mut().zip(o.buckets.iter()) {
            *a += b;
        }
        self.sum += o.sum;
    }
    /// `self - o` (saturating), for deltas between two cumulative snapshots.
    pub fn delta(&self, o: &RawHist) -> RawHist {
        let mut d = RawHist {
            sum: (self.sum - o.sum).max(0.0),
            ..Default::default()
        };
        for i in 0..d.buckets.len() {
            d.buckets[i] = self.buckets[i].saturating_sub(o.buckets[i]);
        }
        d
    }
    /// Quantile `q` (0..=1) in milliseconds, linearly interpolated within the bucket.
    /// Observations above the last bound report the last bound. `None` when empty.
    pub fn quantile_ms(&self, q: f64) -> Option<f64> {
        let n = self.count();
        if n == 0 {
            return None;
        }
        let rank = (q.clamp(0.0, 1.0) * n as f64).max(1.0);
        let mut acc = 0u64;
        for (i, c) in self.buckets.iter().enumerate() {
            if *c == 0 {
                continue;
            }
            if (acc + c) as f64 >= rank {
                if i >= BUCKETS.len() {
                    return Some(BUCKETS[BUCKETS.len() - 1] * 1000.0);
                }
                let lo = if i == 0 { 0.0 } else { BUCKETS[i - 1] };
                let frac = (rank - acc as f64) / *c as f64;
                return Some((lo + (BUCKETS[i] - lo) * frac) * 1000.0);
            }
            acc += c;
        }
        Some(BUCKETS[BUCKETS.len() - 1] * 1000.0)
    }
    pub fn summary(&self) -> LatencySummary {
        let count = self.count();
        LatencySummary {
            count,
            mean_ms: (count > 0).then(|| self.sum * 1000.0 / count as f64),
            p50_ms: self.quantile_ms(0.50),
            p95_ms: self.quantile_ms(0.95),
            p99_ms: self.quantile_ms(0.99),
        }
    }
}

/// Percentiles (ms, bucket-interpolated) over a set of queries.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, schemars::JsonSchema)]
pub struct LatencySummary {
    pub count: u64,
    pub mean_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
}

/// One sparkline point: queries answered during the `LATENCY_SAMPLE_SECS` window ending at `ts`.
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct LatencyPoint {
    /// Unix seconds (window end).
    pub ts: u64,
    #[serde(flatten)]
    pub latency: LatencySummary,
}

/// End-to-end latency of every answered query (cache, local, blocked, upstream).
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct QueryLatency {
    /// Since server start.
    pub total: LatencySummary,
    /// Since server start, keyed by answer source: `cache`, `local`, `blocked`, `upstream`, `other`.
    pub by_source: BTreeMap<String, LatencySummary>,
    /// Oldest first, one point per `LATENCY_SAMPLE_SECS` (60 s), up to `LATENCY_POINTS` (60).
    pub series: Vec<LatencyPoint>,
}

pub const LATENCY_SAMPLE_SECS: u64 = 60;
pub const LATENCY_POINTS: usize = 60;

/// Cache-line padded so neighbouring shards don't false-share.
#[repr(align(128))]
#[derive(Default)]
struct Padded(Mutex<QueryShard>);

/// (stage, action, group, qtype) -> count, merged across shards at scrape time.
type QueryCounts = BTreeMap<(String, String, String, String), u64>;

fn shard_index() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local!(static IDX: usize = NEXT.fetch_add(1, Ordering::Relaxed) % SHARDS);
    IDX.with(|i| *i)
}

pub(crate) fn stage_name(s: crate::pipeline::Stage) -> &'static str {
    use crate::pipeline::Stage::*;
    match s {
        Acl => "acl",
        TempRules => "temp_rules",
        Authoritative => "authoritative",
        Rewrite => "rewrite",
        Forwarder => "forwarder",
        Blocking => "blocking",
        Cache => "cache",
        Upstream => "upstream",
        Rebinding => "rebinding",
        Plugin => "plugin",
    }
}

/// Map arbitrary DNS RR type names to a bounded label set so QTYPE-spray attacks cannot explode
/// Prometheus cardinality.
fn normalize_qtype(raw: &str) -> &'static str {
    if raw.is_empty() {
        return "none";
    }
    match raw {
        "A" => "A",
        "AAAA" => "AAAA",
        "CNAME" => "CNAME",
        "HTTPS" => "HTTPS",
        "SVCB" => "SVCB",
        "TXT" => "TXT",
        "MX" => "MX",
        "NS" => "NS",
        "PTR" => "PTR",
        "SOA" => "SOA",
        "SRV" => "SRV",
        "CAA" => "CAA",
        "DNSKEY" => "DNSKEY",
        "DS" => "DS",
        "RRSIG" => "RRSIG",
        "NSEC" => "NSEC",
        "NSEC3" => "NSEC3",
        "NSEC3PARAM" => "NSEC3PARAM",
        "NAPTR" => "NAPTR",
        "TLSA" => "TLSA",
        "SSHFP" => "SSHFP",
        "ANY" => "ANY",
        "OPT" => "OPT",
        "SPF" => "SPF",
        "LOC" => "LOC",
        "HINFO" => "HINFO",
        "RP" => "RP",
        "AFSDB" => "AFSDB",
        "DNAME" => "DNAME",
        "SMIMEA" => "SMIMEA",
        "OPENPGPKEY" => "OPENPGPKEY",
        "CSYNC" => "CSYNC",
        "ZONEMD" => "ZONEMD",
        _ => "OTHER",
    }
}

fn raw_to_histogram(raw: &RawHist) -> Histogram {
    let mut h = Histogram {
        sum: raw.sum,
        ..Default::default()
    };
    let mut acc = 0;
    for (i, n) in raw.buckets.iter().enumerate() {
        acc += n;
        if i < BUCKETS.len() {
            h.counts[i] = acc;
        }
    }
    h.count = acc;
    h
}

/// Owned 2-string map key supporting zero-allocation borrowed `(&str, &str)` lookups.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PairKey(Box<str>, Box<str>);

trait PairRef {
    fn pair(&self) -> (&str, &str);
}

impl PairRef for PairKey {
    fn pair(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl PairRef for (&str, &str) {
    fn pair(&self) -> (&str, &str) {
        *self
    }
}

impl<'a> Borrow<dyn PairRef + 'a> for PairKey {
    fn borrow(&self) -> &(dyn PairRef + 'a) {
        self
    }
}

impl PartialEq for dyn PairRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.pair() == other.pair()
    }
}

impl Eq for dyn PairRef + '_ {}

impl PartialOrd for dyn PairRef + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn PairRef + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.pair().cmp(&other.pair())
    }
}

/// Owned 3-string map key supporting zero-allocation borrowed `(&str, &str, &str)` lookups.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TripleKey(Box<str>, Box<str>, Box<str>);

trait TripleRef {
    fn triple(&self) -> (&str, &str, &str);
}

impl TripleRef for TripleKey {
    fn triple(&self) -> (&str, &str, &str) {
        (&self.0, &self.1, &self.2)
    }
}

impl TripleRef for (&str, &str, &str) {
    fn triple(&self) -> (&str, &str, &str) {
        *self
    }
}

impl<'a> Borrow<dyn TripleRef + 'a> for TripleKey {
    fn borrow(&self) -> &(dyn TripleRef + 'a) {
        self
    }
}

impl PartialEq for dyn TripleRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.triple() == other.triple()
    }
}

impl Eq for dyn TripleRef + '_ {}

impl PartialOrd for dyn TripleRef + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn TripleRef + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.triple().cmp(&other.triple())
    }
}

fn bump_str(map: &RwLock<BTreeMap<Box<str>, AtomicU64>>, key: &str, delta: u64) {
    if let Some(c) = map.read().unwrap().get(key) {
        c.fetch_add(delta, Ordering::Relaxed);
        return;
    }
    let mut w = map.write().unwrap();
    if let Some(c) = w.get(key) {
        c.fetch_add(delta, Ordering::Relaxed);
    } else {
        w.insert(key.into(), AtomicU64::new(delta));
    }
}

fn bump_pair(map: &RwLock<BTreeMap<PairKey, AtomicU64>>, a: &str, b: &str, delta: u64) {
    let k: &dyn PairRef = &(a, b);
    if let Some(c) = map.read().unwrap().get(k) {
        c.fetch_add(delta, Ordering::Relaxed);
        return;
    }
    let mut w = map.write().unwrap();
    if let Some(c) = w.get(k) {
        c.fetch_add(delta, Ordering::Relaxed);
    } else {
        w.insert(PairKey(a.into(), b.into()), AtomicU64::new(delta));
    }
}

fn bump_triple(
    map: &RwLock<BTreeMap<TripleKey, AtomicU64>>,
    a: &str,
    b: &str,
    c: &str,
    delta: u64,
) {
    let k: &dyn TripleRef = &(a, b, c);
    if let Some(cnt) = map.read().unwrap().get(k) {
        cnt.fetch_add(delta, Ordering::Relaxed);
        return;
    }
    let mut w = map.write().unwrap();
    if let Some(cnt) = w.get(k) {
        cnt.fetch_add(delta, Ordering::Relaxed);
    } else {
        w.insert(
            TripleKey(a.into(), b.into(), c.into()),
            AtomicU64::new(delta),
        );
    }
}

fn observe_str(map: &RwLock<BTreeMap<Box<str>, Mutex<Histogram>>>, key: &str, secs: f64) {
    if let Some(h) = map.read().unwrap().get(key) {
        h.lock().unwrap().observe(secs);
        return;
    }
    let mut w = map.write().unwrap();
    if let Some(h) = w.get(key) {
        h.lock().unwrap().observe(secs);
    } else {
        let mut h = Histogram::default();
        h.observe(secs);
        w.insert(key.into(), Mutex::new(h));
    }
}

fn observe_pair(map: &RwLock<BTreeMap<PairKey, Mutex<Histogram>>>, a: &str, b: &str, secs: f64) {
    let k: &dyn PairRef = &(a, b);
    if let Some(h) = map.read().unwrap().get(k) {
        h.lock().unwrap().observe(secs);
        return;
    }
    let mut w = map.write().unwrap();
    if let Some(h) = w.get(k) {
        h.lock().unwrap().observe(secs);
    } else {
        let mut h = Histogram::default();
        h.observe(secs);
        w.insert(PairKey(a.into(), b.into()), Mutex::new(h));
    }
}

fn snapshot_atomic_map<K: Clone>(map: &RwLock<BTreeMap<K, AtomicU64>>) -> Vec<(K, u64)> {
    map.read()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
        .collect()
}

fn snapshot_hist_map<K: Clone>(map: &RwLock<BTreeMap<K, Mutex<Histogram>>>) -> Vec<(K, Histogram)> {
    map.read()
        .unwrap()
        .iter()
        .map(|(k, h)| (k.clone(), h.lock().unwrap().clone()))
        .collect()
}

#[derive(Default, Clone)]
struct State {
    lists: BTreeMap<String, ListMeta>,
    peers: BTreeMap<String, (bool, bool)>,
    vrrp_state: Option<String>,
    /// (plugin, reason) -> events: queue_full, batch_failed, events_lagged, spool_full.
    plugin_dropped: BTreeMap<PairKey, u64>,
    /// plugin -> query-log spool counters.
    plugin_spool: BTreeMap<String, SpoolMetric>,
    plugin_breaker_trips: BTreeMap<String, u64>,
}

pub struct Metrics {
    /// Cold-path metadata (lists, peers, vrrp, spool, breaker trips).
    state: Mutex<State>,
    /// Per-query hot path: sharded by thread so `query()` never takes a global lock.
    query_shards: Box<[Padded]>,
    /// Hot-path upstream & plugin counters: shared read-lock + atomic increment, zero steady-state allocations.
    upstream_errors: RwLock<BTreeMap<Box<str>, AtomicU64>>,
    upstream_latency: RwLock<BTreeMap<Box<str>, Mutex<Histogram>>>,
    upstream_conns_opened: RwLock<BTreeMap<Box<str>, AtomicU64>>,
    upstream_conns_reused: RwLock<BTreeMap<Box<str>, AtomicU64>>,
    plugin_calls: RwLock<BTreeMap<TripleKey, AtomicU64>>,
    plugin_xcalls: RwLock<BTreeMap<TripleKey, AtomicU64>>,
    plugin_latency: RwLock<BTreeMap<PairKey, Mutex<Histogram>>>,
    plugin_skips: RwLock<BTreeMap<PairKey, AtomicU64>>,
    blocking_shadow_hits: RwLock<BTreeMap<PairKey, AtomicU64>>,
    alerts_sent: AtomicU64,
    alerts_suppressed: AtomicU64,
    /// Lock-free: bumped on the cache-miss path for every waiter that joined an in-flight fetch.
    upstream_coalesced: AtomicU64,
    /// Client requests by transport protocol, indexed by [`Transport`].
    transports: [AtomicU64; Transport::ALL.len()],
    /// (last cumulative total, sparkline points). Touched only by the sampler and scrapes.
    latency_series: Mutex<(RawHist, std::collections::VecDeque<LatencyPoint>)>,
}

/// Client-facing DNS transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl Default for Metrics {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            query_shards: (0..SHARDS).map(|_| Padded::default()).collect(),
            upstream_errors: RwLock::default(),
            upstream_latency: RwLock::default(),
            upstream_conns_opened: RwLock::default(),
            upstream_conns_reused: RwLock::default(),
            plugin_calls: RwLock::default(),
            plugin_xcalls: RwLock::default(),
            plugin_latency: RwLock::default(),
            plugin_skips: RwLock::default(),
            blocking_shadow_hits: RwLock::default(),
            alerts_sent: AtomicU64::new(0),
            alerts_suppressed: AtomicU64::new(0),
            upstream_coalesced: Default::default(),
            transports: Default::default(),
            latency_series: Mutex::default(),
        }
    }
}

pub fn global() -> &'static Metrics {
    static M: OnceLock<Metrics> = OnceLock::new();
    M.get_or_init(Metrics::default)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Escape a Prometheus label value.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Metrics {
    /// Record one served query from its pipeline trace.
    pub fn query(&self, trace: &Trace, elapsed: Duration) {
        thread_local!(static KEY: RefCell<String> = const { RefCell::new(String::new()) });
        let stage = trace.decided_by.map(stage_name).unwrap_or("none");
        let action = trace
            .decided_by
            .and_then(|d| trace.steps.iter().rev().find(|s| s.stage == d))
            .map(|s| s.decision.as_str())
            .unwrap_or("none");
        let group = trace.group.as_deref().unwrap_or("none");
        let qtype = normalize_qtype(&trace.qtype);
        let secs = elapsed.as_secs_f64();
        let bucket = BUCKETS.partition_point(|b| *b < secs);
        let src = Source::of(trace.decided_by) as usize;
        KEY.with_borrow_mut(|key| {
            key.clear();
            for (i, part) in [stage, action, group, qtype].into_iter().enumerate() {
                if i > 0 {
                    key.push('\0');
                }
                key.push_str(part);
            }
            let mut sh = self.query_shards[shard_index()].0.lock().unwrap();
            match sh.queries.get_mut(key.as_str()) {
                Some(n) => *n += 1,
                None => {
                    sh.queries.insert(key.as_str().into(), 1);
                }
            }
            sh.buckets[src][bucket] += 1;
            sh.sum[src] += secs;
        });
    }

    /// Merge the query shards in a single pass into sorted label counts, one cumulative total
    /// histogram, and per-source raw histograms.
    fn query_snapshot(&self) -> (QueryCounts, Histogram, [RawHist; Source::ALL.len()]) {
        let mut queries = BTreeMap::new();
        let mut by_source = [RawHist::default(); Source::ALL.len()];
        for sh in self.query_shards.iter() {
            let sh = sh.0.lock().unwrap();
            for (k, n) in &sh.queries {
                let mut it = k.split('\0').map(String::from);
                let key = (
                    it.next().unwrap_or_default(),
                    it.next().unwrap_or_default(),
                    it.next().unwrap_or_default(),
                    it.next().unwrap_or_default(),
                );
                *queries.entry(key).or_default() += n;
            }
            for (i, o) in by_source.iter_mut().enumerate() {
                o.add(&RawHist {
                    buckets: sh.buckets[i],
                    sum: sh.sum[i],
                });
            }
        }
        let mut total_raw = RawHist::default();
        for h in &by_source {
            total_raw.add(h);
        }
        (queries, raw_to_histogram(&total_raw), by_source)
    }

    /// Cumulative raw histograms per [`Source`] (indexed like `Source::ALL`), merged across shards.
    pub fn latency_by_source(&self) -> [RawHist; Source::ALL.len()] {
        let mut out = [RawHist::default(); Source::ALL.len()];
        for sh in self.query_shards.iter() {
            let sh = sh.0.lock().unwrap();
            for (i, o) in out.iter_mut().enumerate() {
                o.add(&RawHist {
                    buckets: sh.buckets[i],
                    sum: sh.sum[i],
                });
            }
        }
        out
    }

    /// Append one sparkline point (delta since the previous sample). Called every
    /// `LATENCY_SAMPLE_SECS` by the server, never on the query path.
    pub fn sample_latency(&self, ts: u64) {
        let mut total = RawHist::default();
        for h in self.latency_by_source() {
            total.add(&h);
        }
        let mut l = self.latency_series.lock().unwrap();
        let d = total.delta(&l.0);
        l.0 = total;
        l.1.push_back(LatencyPoint {
            ts,
            latency: d.summary(),
        });
        while l.1.len() > LATENCY_POINTS {
            l.1.pop_front();
        }
    }

    /// Whole-query latency summary for `/api/v1/stats`.
    pub fn query_latency(&self) -> QueryLatency {
        let per = self.latency_by_source();
        let mut total = RawHist::default();
        let mut by_source = BTreeMap::new();
        for (s, h) in Source::ALL.iter().zip(per.iter()) {
            total.add(h);
            by_source.insert(s.as_str().to_string(), h.summary());
        }
        QueryLatency {
            total: total.summary(),
            by_source,
            series: self
                .latency_series
                .lock()
                .unwrap()
                .1
                .iter()
                .cloned()
                .collect(),
        }
    }

    pub fn upstream_ok(&self, upstream: &str, elapsed: Duration) {
        observe_str(&self.upstream_latency, upstream, elapsed.as_secs_f64());
    }

    /// A cache miss or refresh joined an in-flight upstream fetch instead of sending its own.
    pub fn upstream_coalesced(&self) {
        self.upstream_coalesced.fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_coalesced_total(&self) -> u64 {
        self.upstream_coalesced.load(Ordering::Relaxed)
    }

    /// One client request received over `p` (lock-free).
    pub fn transport(&self, p: Transport) {
        self.transports[p as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn transport_total(&self, p: Transport) -> u64 {
        self.transports[p as usize].load(Ordering::Relaxed)
    }

    /// A new TCP/TLS connection to an upstream was established.
    pub fn upstream_conn_opened(&self, upstream: &str) {
        bump_str(&self.upstream_conns_opened, upstream, 1);
    }

    /// A query was sent over a pooled (already open) upstream connection.
    pub fn upstream_conn_reused(&self, upstream: &str) {
        bump_str(&self.upstream_conns_reused, upstream, 1);
    }

    pub fn upstream_err(&self, upstream: &str) {
        bump_str(&self.upstream_errors, upstream, 1);
    }

    pub fn list_updated(&self, list: &str) {
        let mut s = self.state.lock().unwrap();
        let m = match s.lists.get_mut(list) {
            Some(m) => m,
            None => s.lists.entry(list.to_string()).or_default(),
        };
        m.last_success = Some(now());
        m.last_ok = true;
    }

    pub fn list_failed(&self, list: &str) {
        let mut s = self.state.lock().unwrap();
        let m = match s.lists.get_mut(list) {
            Some(m) => m,
            None => s.lists.entry(list.to_string()).or_default(),
        };
        m.failures += 1;
        m.last_ok = false;
    }

    pub fn list_meta(&self, list: &str) -> ListMeta {
        self.state
            .lock()
            .unwrap()
            .lists
            .get(list)
            .cloned()
            .unwrap_or_default()
    }

    pub fn peer_status(&self, peer: &str, reachable: bool, in_sync: bool) {
        let mut s = self.state.lock().unwrap();
        if let Some(entry) = s.peers.get_mut(peer) {
            *entry = (reachable, in_sync);
        } else {
            s.peers.insert(peer.to_string(), (reachable, in_sync));
        }
    }

    /// Last drift-check result per peer: `(reachable, in_sync)`.
    pub fn peer_snapshot(&self) -> BTreeMap<String, (bool, bool)> {
        self.state.lock().unwrap().peers.clone()
    }

    /// Served queries by `(decided_by stage, action)` since start (merges the shards, like a scrape).
    pub fn decision_counts(&self) -> BTreeMap<(String, String), u64> {
        let mut out = BTreeMap::new();
        for ((stage, action, _, _), n) in self.query_snapshot().0 {
            *out.entry((stage, action)).or_default() += n;
        }
        out
    }

    /// Last reported VRRP state (for plugin `node()`).
    pub fn current_vrrp_state(&self) -> Option<String> {
        self.state.lock().unwrap().vrrp_state.clone()
    }

    pub fn vrrp_state(&self, state: &str) {
        self.state.lock().unwrap().vrrp_state = Some(state.to_uppercase());
    }

    /// Record `state` and persist it to `file` (best effort) so a restart keeps the last known role.
    pub fn vrrp_state_persist(&self, state: &str, file: &std::path::Path) {
        self.vrrp_state(state);
        let body = serde_json::json!({"state": state.to_uppercase(), "at_unix": now()}).to_string();
        let tmp = file.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, file)) {
            tracing::warn!("vrrp state not persisted to {}: {e}", file.display());
        }
    }

    /// Restore the last persisted VRRP state (startup). Returns the restored state.
    pub fn vrrp_state_restore(&self, file: &std::path::Path) -> Option<String> {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()?;
        let st = v.get("state")?.as_str()?.to_uppercase();
        if !matches!(st.as_str(), "MASTER" | "BACKUP" | "FAULT" | "STOP") {
            return None;
        }
        self.vrrp_state(&st);
        Some(st)
    }

    /// Per-hook call counters of one plugin (for `GET /plugins`), read at request time.
    pub fn plugin_call_stats(&self, plugin: &str) -> Vec<PluginCallStats> {
        let mut out: BTreeMap<String, PluginCallStats> = BTreeMap::new();
        {
            let calls = self.plugin_calls.read().unwrap();
            for (TripleKey(p, h, r), n) in calls.iter() {
                if p.as_ref() == plugin {
                    let n = n.load(Ordering::Relaxed);
                    let e = out.entry(h.to_string()).or_insert_with(|| PluginCallStats {
                        hook: h.to_string(),
                        ..Default::default()
                    });
                    e.calls += n;
                    if r.as_ref() != "ok" {
                        e.errors += n;
                    }
                }
            }
        }
        {
            let lat = self.plugin_latency.read().unwrap();
            for (PairKey(p, h), hist) in lat.iter() {
                if p.as_ref() == plugin
                    && let Some(e) = out.get_mut(h.as_ref())
                {
                    let hist = hist.lock().unwrap();
                    if hist.count > 0 {
                        e.avg_ms = hist.sum / hist.count as f64 * 1000.0;
                    }
                }
            }
        }
        {
            let skips = self.plugin_skips.read().unwrap();
            for (PairKey(p, h), n) in skips.iter() {
                if p.as_ref() == plugin {
                    let n = n.load(Ordering::Relaxed);
                    out.entry(h.to_string())
                        .or_insert_with(|| PluginCallStats {
                            hook: h.to_string(),
                            ..Default::default()
                        })
                        .filtered += n;
                }
            }
        }
        out.into_values().collect()
    }

    /// One plugin hook call. `result`: ok, error, timeout, fuel.
    pub fn plugin_call(&self, plugin: &str, hook: &str, result: &str, elapsed: Duration) {
        bump_triple(&self.plugin_calls, plugin, hook, result, 1);
        observe_pair(&self.plugin_latency, plugin, hook, elapsed.as_secs_f64());
    }

    fn bump_plugin_dropped(&self, plugin: &str, reason: &'static str, n: u64) {
        let mut s = self.state.lock().unwrap();
        let k: &dyn PairRef = &(plugin, reason);
        if let Some(c) = s.plugin_dropped.get_mut(k) {
            *c += n;
        } else {
            s.plugin_dropped
                .insert(PairKey(plugin.into(), reason.into()), n);
        }
    }

    pub fn plugin_log_dropped(&self, plugin: &str) {
        self.bump_plugin_dropped(plugin, "queue_full", 1);
    }
    pub fn plugin_log_failed(&self, plugin: &str, n: u64) {
        self.bump_plugin_dropped(plugin, "batch_failed", n);
    }
    /// Oldest spooled query-log events dropped because the spool hit its size cap.
    pub fn plugin_log_spool_dropped(&self, plugin: &str, n: u64) {
        self.bump_plugin_dropped(plugin, "spool_full", n);
    }
    pub fn plugin_log_spooled(&self, plugin: &str, n: u64) {
        let mut s = self.state.lock().unwrap();
        if let Some(e) = s.plugin_spool.get_mut(plugin) {
            e.spooled += n;
        } else {
            s.plugin_spool.entry(plugin.into()).or_default().spooled += n;
        }
    }
    pub fn plugin_log_replayed(&self, plugin: &str, n: u64) {
        let mut s = self.state.lock().unwrap();
        if let Some(e) = s.plugin_spool.get_mut(plugin) {
            e.replayed += n;
        } else {
            s.plugin_spool.entry(plugin.into()).or_default().replayed += n;
        }
    }
    /// Current spool depth (events, bytes).
    pub fn plugin_spool(&self, plugin: &str, events: u64, bytes: u64) {
        let mut s = self.state.lock().unwrap();
        let e = match s.plugin_spool.get_mut(plugin) {
            Some(e) => e,
            None => s.plugin_spool.entry(plugin.into()).or_default(),
        };
        e.events = events;
        e.bytes = bytes;
    }
    pub fn plugin_events_dropped(&self, plugin: &str, n: u64) {
        self.bump_plugin_dropped(plugin, "events_lagged", n);
    }

    /// Hot hook call (`result`: ok, error, timeout, fuel, breaker_open).
    pub fn plugin_hot(&self, plugin: &str, hook: &str, result: &str, elapsed: Duration) {
        self.plugin_call(plugin, hook, result, elapsed);
    }

    /// Hot hook not entered because the plugin's filters did not match.
    /// `host.call-plugin` from `from` to `to` (`result`: ok, error, busy, not_running,
    /// denied, hot, nested, too_large).
    pub fn plugin_xcall(&self, from: &str, to: &str, result: &str) {
        bump_triple(&self.plugin_xcalls, from, to, result, 1);
    }

    pub fn plugin_skip(&self, plugin: &str, hook: &str) {
        bump_pair(&self.plugin_skips, plugin, hook, 1);
    }

    /// Record a live shadow / audit-mode blocklist hit (not blocked).
    pub fn blocking_shadow_hit(&self, group: &str, list: &str) {
        bump_pair(&self.blocking_shadow_hits, group, list, 1);
    }

    pub fn plugin_breaker_trip(&self, plugin: &str) {
        let mut s = self.state.lock().unwrap();
        if let Some(c) = s.plugin_breaker_trips.get_mut(plugin) {
            *c += 1;
        } else {
            s.plugin_breaker_trips.insert(plugin.into(), 1);
        }
    }

    pub fn alert(&self, sent: bool) {
        if sent {
            self.alerts_sent.fetch_add(1, Ordering::Relaxed);
        } else {
            self.alerts_suppressed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Remove upstream metric series whose label is no longer in `active` (e.g. after config reload).
    pub fn prune_upstreams<S: AsRef<str>>(&self, active: &[S]) {
        let keep: HashSet<&str> = active.iter().map(AsRef::as_ref).collect();
        self.upstream_errors
            .write()
            .unwrap()
            .retain(|k, _| keep.contains(k.as_ref()));
        self.upstream_latency
            .write()
            .unwrap()
            .retain(|k, _| keep.contains(k.as_ref()));
        self.upstream_conns_opened
            .write()
            .unwrap()
            .retain(|k, _| keep.contains(k.as_ref()));
        self.upstream_conns_reused
            .write()
            .unwrap()
            .retain(|k, _| keep.contains(k.as_ref()));
    }

    /// Remove blocklist metadata series whose name is no longer in `active`.
    pub fn prune_lists<S: AsRef<str>>(&self, active: &[S]) {
        let keep: HashSet<&str> = active.iter().map(AsRef::as_ref).collect();
        self.state
            .lock()
            .unwrap()
            .lists
            .retain(|k, _| keep.contains(k.as_str()));
    }

    /// Remove peer health series whose name is no longer in `active`.
    pub fn prune_peers<S: AsRef<str>>(&self, active: &[S]) {
        let keep: HashSet<&str> = active.iter().map(AsRef::as_ref).collect();
        self.state
            .lock()
            .unwrap()
            .peers
            .retain(|k, _| keep.contains(k.as_str()));
    }

    /// Remove plugin metric series whose plugin name is no longer in `active`.
    pub fn prune_plugins<S: AsRef<str>>(&self, active: &[S]) {
        let keep: HashSet<&str> = active.iter().map(AsRef::as_ref).collect();
        self.plugin_calls
            .write()
            .unwrap()
            .retain(|TripleKey(p, _, _), _| keep.contains(p.as_ref()));
        self.plugin_xcalls
            .write()
            .unwrap()
            .retain(|TripleKey(f, t, _), _| keep.contains(f.as_ref()) && keep.contains(t.as_ref()));
        self.plugin_latency
            .write()
            .unwrap()
            .retain(|PairKey(p, _), _| keep.contains(p.as_ref()));
        self.plugin_skips
            .write()
            .unwrap()
            .retain(|PairKey(p, _), _| keep.contains(p.as_ref()));
        let mut s = self.state.lock().unwrap();
        s.plugin_dropped
            .retain(|PairKey(p, _), _| keep.contains(p.as_ref()));
        s.plugin_spool.retain(|k, _| keep.contains(k.as_str()));
        s.plugin_breaker_trips
            .retain(|k, _| keep.contains(k.as_str()));
    }

    /// Render all metrics. `resolver` supplies live cache/list gauges,
    /// `providers` is one entry per rewrite provider.
    pub fn render(
        &self,
        resolver: Option<&Resolver>,
        providers: &[ProviderMetric],
        config_hash: &str,
        uptime_secs: u64,
    ) -> String {
        // Snapshot every internal lock independently and drop all locks before formatting or
        // acquiring external locks (resolver, upstream scoreboard/dnssec, ratelimit, plugins).
        let (queries, query_latency, latency_by_source) = self.query_snapshot();
        let s = self.state.lock().unwrap().clone();
        let upstream_errors = snapshot_atomic_map(&self.upstream_errors);
        let upstream_conns_opened = snapshot_atomic_map(&self.upstream_conns_opened);
        let upstream_conns_reused = snapshot_atomic_map(&self.upstream_conns_reused);
        let upstream_latency = snapshot_hist_map(&self.upstream_latency);
        let plugin_calls = snapshot_atomic_map(&self.plugin_calls);
        let plugin_xcalls = snapshot_atomic_map(&self.plugin_xcalls);
        let plugin_latency = snapshot_hist_map(&self.plugin_latency);
        let plugin_skips = snapshot_atomic_map(&self.plugin_skips);
        let blocking_shadow_hits = snapshot_atomic_map(&self.blocking_shadow_hits);
        let alerts_sent = self.alerts_sent.load(Ordering::Relaxed);
        let alerts_suppressed = self.alerts_suppressed.load(Ordering::Relaxed);

        let mut o = String::with_capacity(8192);
        let head = |o: &mut String, name: &str, kind: &str, help: &str| {
            let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
        };

        head(
            &mut o,
            "warren_build_info",
            "gauge",
            "Build and config identity.",
        );
        let _ = writeln!(
            o,
            "warren_build_info{{version=\"{}\",commit=\"{}\",config_hash=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            crate::build::COMMIT,
            esc(config_hash)
        );
        head(
            &mut o,
            "warren_uptime_seconds",
            "gauge",
            "Seconds since server start.",
        );
        let _ = writeln!(o, "warren_uptime_seconds {uptime_secs}");

        head(
            &mut o,
            "warren_queries_total",
            "counter",
            "Queries by deciding stage, action, client group and qtype.",
        );
        for ((stage, action, group, qtype), n) in &queries {
            let _ = writeln!(
                o,
                "warren_queries_total{{stage=\"{}\",action=\"{}\",group=\"{}\",qtype=\"{}\"}} {n}",
                esc(stage),
                esc(action),
                esc(group),
                esc(qtype)
            );
        }
        head(
            &mut o,
            "warren_query_duration_seconds",
            "histogram",
            "End-to-end query latency.",
        );
        query_latency.render(&mut o, "warren_query_duration_seconds", "");
        head(
            &mut o,
            "warren_query_source_duration_seconds",
            "histogram",
            "End-to-end query latency by answer source (cache, local, blocked, upstream, other).",
        );
        for (src, raw) in Source::ALL.iter().zip(latency_by_source.iter()) {
            raw_to_histogram(raw).render(
                &mut o,
                "warren_query_source_duration_seconds",
                &format!("source=\"{}\"", src.as_str()),
            );
        }

        if let Some(r) = resolver {
            let c = r.cache().stats();
            head(
                &mut o,
                "warren_cache_entries",
                "gauge",
                "Entries in the answer cache.",
            );
            let _ = writeln!(o, "warren_cache_entries {}", c.entries);
            head(
                &mut o,
                "warren_cache_requests_total",
                "counter",
                "Cache lookups by result.",
            );
            let _ = writeln!(
                o,
                "warren_cache_requests_total{{result=\"hit\"}} {}",
                c.hits
            );
            let _ = writeln!(
                o,
                "warren_cache_requests_total{{result=\"stale\"}} {}",
                c.stale_hits
            );
            let _ = writeln!(
                o,
                "warren_cache_requests_total{{result=\"miss\"}} {}",
                c.misses
            );
            head(&mut o, "warren_rewrites", "gauge", "Active rewrite rules.");
            let _ = writeln!(o, "warren_rewrites {}", r.rewrites().len());
            head(
                &mut o,
                "warren_rewrites_suppressed_redundant",
                "gauge",
                "Exact rewrite rules suppressed as redundant, by provider.",
            );
            for (p, n) in r.rewrites().suppressed_by_provider() {
                let _ = writeln!(
                    o,
                    "warren_rewrites_suppressed_redundant{{provider=\"{}\"}} {n}",
                    esc(&p)
                );
            }
            head(
                &mut o,
                "warren_blocklist_entries",
                "gauge",
                "Domains loaded per blocklist.",
            );
            let bs = r.blocker().stats();
            for l in &bs.lists {
                let _ = writeln!(
                    o,
                    "warren_blocklist_entries{{list=\"{}\"}} {}",
                    esc(&l.name),
                    l.entries
                );
            }
            head(
                &mut o,
                "warren_blocklist_raw_entries",
                "gauge",
                "Entries + regexes parsed per list before dedup.",
            );
            for l in &bs.lists {
                let _ = writeln!(
                    o,
                    "warren_blocklist_raw_entries{{list=\"{}\"}} {}",
                    esc(&l.name),
                    l.raw
                );
            }
            head(
                &mut o,
                "warren_blocklist_unique_entries",
                "gauge",
                "Domains only this list provides.",
            );
            for l in &bs.lists {
                let _ = writeln!(
                    o,
                    "warren_blocklist_unique_entries{{list=\"{}\"}} {}",
                    esc(&l.name),
                    l.unique
                );
            }
            head(
                &mut o,
                "warren_blocklist_skipped_lines",
                "gauge",
                "List lines skipped by the parser, by reason.",
            );
            for l in &bs.lists {
                for (k, n) in &l.skipped {
                    let _ = writeln!(
                        o,
                        "warren_blocklist_skipped_lines{{list=\"{}\",reason=\"{}\"}} {n}",
                        esc(&l.name),
                        esc(k)
                    );
                }
            }
            head(
                &mut o,
                "warren_blocklist_table_domains",
                "gauge",
                "Compiled blocklist table: domains by stage.",
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_domains{{stage=\"raw\"}} {}",
                bs.raw_total
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_domains{{stage=\"unique\"}} {}",
                bs.unique
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_domains{{stage=\"pruned\"}} {}",
                bs.pruned
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_domains{{stage=\"stored\"}} {}",
                bs.stored
            );
            head(
                &mut o,
                "warren_blocklist_table_bytes",
                "gauge",
                "Compiled blocklist table memory by part.",
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_bytes{{part=\"table\"}} {}",
                bs.table_bytes
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_bytes{{part=\"arena\"}} {}",
                bs.arena_bytes
            );
            let _ = writeln!(
                o,
                "warren_blocklist_table_bytes{{part=\"masks\"}} {}",
                bs.mask_bytes
            );
            head(
                &mut o,
                "warren_blocklist_build_seconds",
                "gauge",
                "Duration of the last blocklist table build.",
            );
            let _ = writeln!(o, "warren_blocklist_build_seconds {}", bs.build_ms / 1e3);
        }

        head(
            &mut o,
            "warren_blocklist_last_success_timestamp_seconds",
            "gauge",
            "Unix time of the last successful list download.",
        );
        for (n, m) in &s.lists {
            if let Some(t) = m.last_success {
                let _ = writeln!(
                    o,
                    "warren_blocklist_last_success_timestamp_seconds{{list=\"{}\"}} {t}",
                    esc(n)
                );
            }
        }
        head(
            &mut o,
            "warren_blocklist_update_failures_total",
            "counter",
            "Failed list downloads.",
        );
        for (n, m) in &s.lists {
            let _ = writeln!(
                o,
                "warren_blocklist_update_failures_total{{list=\"{}\"}} {}",
                esc(n),
                m.failures
            );
        }

        crate::upstream::score::board().render(&mut o);
        crate::upstream::dnssec::render(&mut o);
        if let Some(r) = resolver {
            if let Some(rec) = r.recursor() {
                render_recursor_metrics(&mut o, &rec.snapshot());
            }
            r.ratelimit().render(&mut o);
            let a = r.adaptive_ttl();
            head(
                &mut o,
                "warren_blocked_ttl_extended_total",
                "counter",
                "Blocked answers sent with the longer blocking.adaptive_ttl TTL.",
            );
            let _ = writeln!(
                o,
                "warren_blocked_ttl_extended_total {}",
                a.extended_total.load(std::sync::atomic::Ordering::Relaxed)
            );
            if a.enabled() {
                head(
                    &mut o,
                    "warren_blocked_ttl_hot_pairs",
                    "gauge",
                    "Client/name pairs over blocking.adaptive_ttl.threshold_per_hour in the current hour.",
                );
                let _ = writeln!(o, "warren_blocked_ttl_hot_pairs {}", a.hot_pairs());
            }
        }
        head(
            &mut o,
            "warren_cache_predictive_prefetch_total",
            "counter",
            "Upstream refreshes issued by predictive prefetch.",
        );
        let _ = writeln!(
            o,
            "warren_cache_predictive_prefetch_total {}",
            crate::cache::predict::prefetched_total()
        );
        head(
            &mut o,
            "warren_cache_predictive_hits_total",
            "counter",
            "Cache hits served from entries inserted by predictive prefetch.",
        );
        let _ = writeln!(
            o,
            "warren_cache_predictive_hits_total {}",
            crate::cache::predict::hits_total()
        );
        head(
            &mut o,
            "warren_upstream_errors_total",
            "counter",
            "Upstream query failures (error or timeout).",
        );
        for (u, n) in &upstream_errors {
            let _ = writeln!(
                o,
                "warren_upstream_errors_total{{upstream=\"{}\"}} {n}",
                esc(u)
            );
        }
        head(
            &mut o,
            "warren_upstream_connections_opened_total",
            "counter",
            "New TCP/TLS connections opened to upstreams.",
        );
        for (u, n) in &upstream_conns_opened {
            let _ = writeln!(
                o,
                "warren_upstream_connections_opened_total{{upstream=\"{}\"}} {n}",
                esc(u)
            );
        }
        head(
            &mut o,
            "warren_upstream_connections_reused_total",
            "counter",
            "Upstream queries answered over a pooled, already-open TCP/TLS connection.",
        );
        for (u, n) in &upstream_conns_reused {
            let _ = writeln!(
                o,
                "warren_upstream_connections_reused_total{{upstream=\"{}\"}} {n}",
                esc(u)
            );
        }
        head(
            &mut o,
            "warren_client_requests_total",
            "counter",
            "Client DNS requests by transport protocol (udp, tcp, dot, doh, doq).",
        );
        for p in Transport::ALL {
            let _ = writeln!(
                o,
                "warren_client_requests_total{{protocol=\"{}\"}} {}",
                p.as_str(),
                self.transport_total(p)
            );
        }
        head(
            &mut o,
            "warren_upstream_coalesced_total",
            "counter",
            "Cache misses/refreshes that joined an in-flight upstream query instead of sending a new one.",
        );
        let _ = writeln!(
            o,
            "warren_upstream_coalesced_total {}",
            self.upstream_coalesced_total()
        );
        head(
            &mut o,
            "warren_upstream_duration_seconds",
            "histogram",
            "Successful upstream query latency.",
        );
        for (u, h) in &upstream_latency {
            h.render(
                &mut o,
                "warren_upstream_duration_seconds",
                &format!("upstream=\"{}\"", esc(u)),
            );
        }

        head(
            &mut o,
            "warren_provider_up",
            "gauge",
            "Rewrite provider health (1 = last run/publish ok).",
        );
        for p in providers {
            let _ = writeln!(
                o,
                "warren_provider_up{{provider=\"{}\"}} {}",
                esc(&p.name),
                u8::from(p.up)
            );
        }
        head(
            &mut o,
            "warren_provider_last_publish_timestamp_seconds",
            "gauge",
            "Unix time of the provider's last successful publish.",
        );
        for p in providers {
            let Some(t) = p.last_success_unix else {
                continue;
            };
            let _ = writeln!(
                o,
                "warren_provider_last_publish_timestamp_seconds{{provider=\"{}\"}} {t}",
                esc(&p.name)
            );
        }
        head(
            &mut o,
            "warren_provider_cache_loaded",
            "gauge",
            "1 if the provider's on-disk snapshot was loaded at startup.",
        );
        for p in providers {
            let _ = writeln!(
                o,
                "warren_provider_cache_loaded{{provider=\"{}\"}} {}",
                esc(&p.name),
                u8::from(p.cached_at_unix.is_some())
            );
        }
        head(
            &mut o,
            "warren_provider_cache_age_seconds",
            "gauge",
            "Age of the loaded on-disk provider snapshot (fetched_at to now).",
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for p in providers {
            let Some(t) = p.cached_at_unix else { continue };
            let _ = writeln!(
                o,
                "warren_provider_cache_age_seconds{{provider=\"{}\"}} {}",
                esc(&p.name),
                now.saturating_sub(t)
            );
        }

        head(&mut o, "warren_peer_up", "gauge", "Peer /health reachable.");
        for (p, (up, _)) in &s.peers {
            let _ = writeln!(o, "warren_peer_up{{peer=\"{}\"}} {}", esc(p), u8::from(*up));
        }
        head(
            &mut o,
            "warren_peer_config_in_sync",
            "gauge",
            "Peer config hash equals ours.",
        );
        for (p, (_, ok)) in &s.peers {
            let _ = writeln!(
                o,
                "warren_peer_config_in_sync{{peer=\"{}\"}} {}",
                esc(p),
                u8::from(*ok)
            );
        }

        head(
            &mut o,
            "warren_vrrp_state",
            "gauge",
            "Last keepalived state reported via notify-state (1 = current).",
        );
        if let Some(st) = &s.vrrp_state {
            for k in ["MASTER", "BACKUP", "FAULT", "STOP"] {
                let _ = writeln!(
                    o,
                    "warren_vrrp_state{{state=\"{k}\"}} {}",
                    u8::from(st == k)
                );
            }
        }

        head(
            &mut o,
            "warren_alerts_total",
            "counter",
            "ntfy alerts by outcome.",
        );
        let _ = writeln!(o, "warren_alerts_total{{result=\"sent\"}} {alerts_sent}");
        let _ = writeln!(
            o,
            "warren_alerts_total{{result=\"suppressed\"}} {alerts_suppressed}"
        );

        head(
            &mut o,
            "warren_plugin_calls_total",
            "counter",
            "Plugin hook calls by result (ok, error, timeout, fuel).",
        );
        for (TripleKey(p, h, r), n) in &plugin_calls {
            let _ = writeln!(
                o,
                "warren_plugin_calls_total{{plugin=\"{}\",hook=\"{}\",result=\"{}\"}} {n}",
                esc(p),
                esc(h),
                esc(r)
            );
        }
        head(
            &mut o,
            "warren_plugin_xcalls_total",
            "counter",
            "host.call-plugin calls between plugins by result.",
        );
        for (TripleKey(f, t, r), n) in &plugin_xcalls {
            let _ = writeln!(
                o,
                "warren_plugin_xcalls_total{{from=\"{}\",to=\"{}\",result=\"{}\"}} {n}",
                esc(f),
                esc(t),
                esc(r)
            );
        }
        head(
            &mut o,
            "warren_plugin_log_dropped_total",
            "counter",
            "Query-log / event deliveries dropped (queue_full, batch_failed, events_lagged).",
        );
        for (PairKey(p, r), n) in &s.plugin_dropped {
            let _ = writeln!(
                o,
                "warren_plugin_log_dropped_total{{plugin=\"{}\",reason=\"{r}\"}} {n}",
                esc(p)
            );
        }
        head(
            &mut o,
            "warren_plugin_log_spool_events",
            "gauge",
            "Query-log events spooled on disk waiting for replay (hooks.log.spool_max_mb).",
        );
        for (p, m) in &s.plugin_spool {
            let _ = writeln!(
                o,
                "warren_plugin_log_spool_events{{plugin=\"{}\"}} {}",
                esc(p),
                m.events
            );
        }
        head(
            &mut o,
            "warren_plugin_log_spool_bytes",
            "gauge",
            "Size of the on-disk query-log spool.",
        );
        for (p, m) in &s.plugin_spool {
            let _ = writeln!(
                o,
                "warren_plugin_log_spool_bytes{{plugin=\"{}\"}} {}",
                esc(p),
                m.bytes
            );
        }
        head(
            &mut o,
            "warren_plugin_log_spooled_total",
            "counter",
            "Query-log events written to the spool after a failed batch.",
        );
        for (p, m) in &s.plugin_spool {
            let _ = writeln!(
                o,
                "warren_plugin_log_spooled_total{{plugin=\"{}\"}} {}",
                esc(p),
                m.spooled
            );
        }
        head(
            &mut o,
            "warren_plugin_log_replayed_total",
            "counter",
            "Spooled query-log events delivered after the plugin recovered.",
        );
        for (p, m) in &s.plugin_spool {
            let _ = writeln!(
                o,
                "warren_plugin_log_replayed_total{{plugin=\"{}\"}} {}",
                esc(p),
                m.replayed
            );
        }
        head(
            &mut o,
            "warren_plugin_call_duration_seconds",
            "histogram",
            "Plugin hook call latency.",
        );
        for (PairKey(p, h), hist) in &plugin_latency {
            hist.render(
                &mut o,
                "warren_plugin_call_duration_seconds",
                &format!("plugin=\"{}\",hook=\"{}\"", esc(p), esc(h)),
            );
        }
        head(
            &mut o,
            "warren_plugin_filtered_total",
            "counter",
            "Hot hook calls skipped because the plugin's filters did not match.",
        );
        for (PairKey(p, h), n) in &plugin_skips {
            let _ = writeln!(
                o,
                "warren_plugin_filtered_total{{plugin=\"{}\",hook=\"{}\"}} {n}",
                esc(p),
                esc(h)
            );
        }
        head(
            &mut o,
            "warren_plugin_breaker_trips_total",
            "counter",
            "Circuit breaker openings per plugin.",
        );
        for (p, n) in &s.plugin_breaker_trips {
            let _ = writeln!(
                o,
                "warren_plugin_breaker_trips_total{{plugin=\"{}\"}} {n}",
                esc(p)
            );
        }
        if !blocking_shadow_hits.is_empty() {
            head(
                &mut o,
                "warren_blocking_shadow_hits_total",
                "counter",
                "Queries matching an audit-mode blocklist (not blocked).",
            );
            for (PairKey(g, l), n) in &blocking_shadow_hits {
                let _ = writeln!(
                    o,
                    "warren_blocking_shadow_hits_total{{group=\"{}\",list=\"{}\"}} {n}",
                    esc(g),
                    esc(l)
                );
            }
        }
        crate::plugins::runtime::render_metrics(&mut o);
        o
    }
}

/// Render Prometheus metrics for the built-in iterative recursive resolver.
pub fn render_recursor_metrics(
    out: &mut String,
    snap: &crate::upstream::recursor::RecursorSnapshot,
) {
    let head = |o: &mut String, name: &str, kind: &str, help: &str| {
        let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
    };

    head(
        out,
        "warren_recursor_queries_total",
        "counter",
        "Total iterative recursive queries executed by the local recursor.",
    );
    let _ = writeln!(out, "warren_recursor_queries_total {}", snap.queries_total);

    head(
        out,
        "warren_recursor_dnssec_total",
        "counter",
        "Local recursor DNSSEC validation outcomes (secure, insecure, bogus, ds_fallback).",
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"secure\"}} {}",
        snap.dnssec_secure
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"insecure\"}} {}",
        snap.dnssec_insecure
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"bogus\"}} {}",
        snap.dnssec_bogus
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"ds_fallback\"}} {}",
        snap.dnssec_ds_fallback
    );

    head(
        out,
        "warren_recursor_cname_revalidated_total",
        "counter",
        "Cross-zone CNAME negative responses recovered by re-validating the target.",
    );
    let _ = writeln!(
        out,
        "warren_recursor_cname_revalidated_total {}",
        snap.cname_revalidated
    );

    head(
        out,
        "warren_recursor_timeouts_total",
        "counter",
        "Iterative recursive queries that timed out.",
    );
    let _ = writeln!(out, "warren_recursor_timeouts_total {}", snap.timeouts);

    head(
        out,
        "warren_recursor_errors_total",
        "counter",
        "Iterative recursive queries that failed with a resolution error.",
    );
    let _ = writeln!(out, "warren_recursor_errors_total {}", snap.errors);

    head(
        out,
        "warren_recursor_primed",
        "gauge",
        "1 after the recursor root and TLD priming pass has completed.",
    );
    let _ = writeln!(out, "warren_recursor_primed {}", u8::from(snap.primed));

    head(
        out,
        "warren_recursor_ipv4_only",
        "gauge",
        "1 when the local recursor is running in IPv4-only mode.",
    );
    let _ = writeln!(
        out,
        "warren_recursor_ipv4_only {}",
        u8::from(snap.ipv4_only_mode != "off")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_is_cumulative() {
        let mut h = Histogram::default();
        h.observe(0.003);
        h.observe(2.0);
        let mut out = String::new();
        h.render(&mut out, "x", "a=\"b\"");
        assert!(out.contains("x_bucket{a=\"b\",le=\"0.005\"} 1"));
        assert!(out.contains("x_bucket{a=\"b\",le=\"5\"} 2"));
        assert!(out.contains("x_count{a=\"b\"} 2"));
    }

    #[test]
    fn quantiles_interpolate_and_clamp() {
        let mut h = RawHist::default();
        assert_eq!(h.quantile_ms(0.5), None);
        // 100 observations in (1ms, 2.5ms]
        h.buckets[2] = 100;
        assert!((h.quantile_ms(0.5).unwrap() - 1.75).abs() < 1e-9);
        assert!((h.quantile_ms(1.0).unwrap() - 2.5).abs() < 1e-9);
        // one slow outlier above the top bound clamps to 5 s
        h.buckets[BUCKETS.len()] = 1;
        assert_eq!(h.quantile_ms(1.0), Some(5000.0));
        assert!(h.quantile_ms(0.99).unwrap() <= 2.5);
        let d = h.delta(&RawHist {
            buckets: {
                let mut b = [0; BUCKETS.len() + 1];
                b[2] = 40;
                b
            },
            sum: 0.0,
        });
        assert_eq!(d.count(), 61);
    }

    #[test]
    fn latency_split_by_source_and_sampled() {
        use crate::pipeline::Stage;
        let m = Metrics::default();
        m.query(
            &trace(Stage::Cache, "hit", None, "A"),
            Duration::from_micros(200),
        );
        m.query(
            &trace(Stage::Blocking, "block", None, "A"),
            Duration::from_micros(300),
        );
        m.query(
            &trace(Stage::Rewrite, "answer", None, "A"),
            Duration::from_micros(300),
        );
        m.query(
            &trace(Stage::Upstream, "answer", None, "A"),
            Duration::from_millis(20),
        );
        m.sample_latency(100);
        m.query(
            &trace(Stage::Upstream, "answer", None, "A"),
            Duration::from_millis(20),
        );
        m.sample_latency(160);
        let q = m.query_latency();
        assert_eq!(q.total.count, 5);
        for s in ["cache", "local", "blocked"] {
            assert_eq!(q.by_source[s].count, 1, "{s}");
            assert!(q.by_source[s].p99_ms.unwrap() <= 0.5);
        }
        assert_eq!(q.by_source["upstream"].count, 2);
        assert!(q.by_source["upstream"].p50_ms.unwrap() > 10.0);
        assert_eq!(
            q.series
                .iter()
                .map(|p| (p.ts, p.latency.count))
                .collect::<Vec<_>>(),
            vec![(100, 4), (160, 1)]
        );
        let out = m.render(None, &[], "h", 0);
        assert!(
            out.contains("warren_query_source_duration_seconds_count{source=\"upstream\"} 2\n")
        );
        assert!(out.contains(
            "warren_query_source_duration_seconds_bucket{source=\"cache\",le=\"0.0005\"} 1\n"
        ));
        assert!(out.contains("warren_query_duration_seconds_count 5\n"));
    }

    #[test]
    fn series_is_bounded() {
        let m = Metrics::default();
        for t in 0..(LATENCY_POINTS as u64 + 5) {
            m.sample_latency(t);
        }
        let q = m.query_latency();
        assert_eq!(q.series.len(), LATENCY_POINTS);
        assert_eq!(q.series[0].ts, 5);
    }

    #[test]
    fn escapes_labels() {
        assert_eq!(esc("a\"b\\"), "a\\\"b\\\\");
    }

    fn trace(
        stage: crate::pipeline::Stage,
        decision: &str,
        group: Option<&str>,
        qtype: &str,
    ) -> Trace {
        Trace {
            name: "x.test".into(),
            qtype: qtype.into(),
            client: std::net::IpAddr::from([127, 0, 0, 1]),
            group: group.map(String::from),
            steps: vec![crate::pipeline::TraceStep {
                stage,
                decision: decision.into(),
                rule: None,
                detail: None,
            }],
            decided_by: Some(stage),
            tags: 0,
        }
    }

    #[test]
    fn stage_names_match_serde() {
        use crate::pipeline::Stage::*;
        for s in [
            Acl,
            TempRules,
            Authoritative,
            Rewrite,
            Forwarder,
            Blocking,
            Cache,
            Upstream,
            Rebinding,
            Plugin,
        ] {
            assert_eq!(
                serde_json::to_value(s).unwrap().as_str().unwrap(),
                stage_name(s)
            );
        }
    }

    #[test]
    fn sharded_queries_merge_across_threads() {
        let m = Metrics::default();
        std::thread::scope(|sc| {
            for _ in 0..8 {
                sc.spawn(|| {
                    for _ in 0..100 {
                        m.query(
                            &trace(crate::pipeline::Stage::Cache, "hit", Some("lan"), "A"),
                            Duration::from_millis(3),
                        );
                    }
                });
            }
        });
        let out = m.render(None, &[], "h", 0);
        assert!(out.contains(
            "warren_queries_total{stage=\"cache\",action=\"hit\",group=\"lan\",qtype=\"A\"} 800\n"
        ));
        assert!(out.contains("warren_query_duration_seconds_bucket{le=\"0.0025\"} 0\n"));
        assert!(out.contains("warren_query_duration_seconds_bucket{le=\"0.005\"} 800\n"));
        assert!(out.contains("warren_query_duration_seconds_bucket{le=\"+Inf\"} 800\n"));
        assert!(out.contains("warren_query_duration_seconds_count 800\n"));
    }

    /// Snapshot of every metric name, type and label set rendered on `/metrics`
    /// (deploy/grafana/warren.json depends on these).
    #[test]
    fn rendered_metric_names_snapshot() {
        let m = Metrics::default();
        m.query(
            &trace(crate::pipeline::Stage::Blocking, "block", None, ""),
            Duration::from_millis(1),
        );
        m.upstream_ok("u", Duration::from_millis(1));
        m.upstream_err("u");
        m.upstream_conn_opened("u");
        m.upstream_conn_reused("u");
        m.upstream_coalesced();
        m.list_updated("l");
        m.list_failed("l");
        m.peer_status("p", true, true);
        m.vrrp_state("master");
        let vf = std::env::temp_dir().join(format!("warren-vrrp-{}.json", std::process::id()));
        m.vrrp_state_persist("backup", &vf);
        let m2 = Metrics::default();
        assert_eq!(m2.vrrp_state_restore(&vf).as_deref(), Some("BACKUP"));
        assert_eq!(m2.current_vrrp_state().as_deref(), Some("BACKUP"));
        std::fs::write(&vf, r#"{"state":"bogus"}"#).unwrap();
        assert_eq!(Metrics::default().vrrp_state_restore(&vf), None);
        std::fs::remove_file(&vf).ok();
        m.vrrp_state("master");
        m.alert(true);
        m.plugin_call("pl", "h", "ok", Duration::from_millis(1));
        m.plugin_log_dropped("pl");
        m.plugin_spool("pl", 1, 2);
        m.plugin_xcall("pl", "p2", "ok");
        m.plugin_skip("pl", "h");
        m.plugin_breaker_trip("pl");
        crate::upstream::score::board().record_ok("u", Duration::from_millis(1));
        crate::upstream::dnssec::record("u", Some(true), String::new(), &Default::default());
        let prov = [ProviderMetric {
            name: "d".into(),
            up: true,
            last_success_unix: Some(1),
            cached_at_unix: Some(1),
        }];
        let out = m.render(None, &prov, "h", 0);
        let mut lines: Vec<String> = Vec::new();
        for l in out.lines() {
            let line = if let Some(t) = l.strip_prefix("# TYPE ") {
                format!("TYPE {t}")
            } else if l.starts_with('#') {
                continue;
            } else {
                // series name + label keys (values dropped, le kept since buckets are fixed)
                let (series, _) = l.rsplit_once(' ').unwrap();
                let (name, labels) = series.split_once('{').unwrap_or((series, ""));
                if name.starts_with("warren_plugin_")
                    && !name.starts_with("warren_plugin_c")
                    && !name.starts_with("warren_plugin_log")
                    && !name.starts_with("warren_plugin_f")
                    && !name.starts_with("warren_plugin_b")
                {
                    continue;
                }
                let keys: Vec<&str> = labels
                    .trim_end_matches('}')
                    .split(',')
                    .filter(|kv| !kv.is_empty())
                    .map(|kv| {
                        if kv.starts_with("le=") {
                            kv
                        } else {
                            kv.split('=').next().unwrap()
                        }
                    })
                    .collect();
                format!("{name}{{{}}}", keys.join(","))
            };
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        let got = lines.join("\n");
        let expected = include_str!("metrics_snapshot.txt").trim_end();
        assert_eq!(got, expected, "rendered /metrics shape changed:\n{got}");
    }

    #[test]
    fn qtype_cardinality_is_bounded() {
        let m = Metrics::default();
        m.query(
            &trace(crate::pipeline::Stage::Cache, "hit", None, "A"),
            Duration::from_millis(1),
        );
        m.query(
            &trace(crate::pipeline::Stage::Cache, "hit", None, "HTTPS"),
            Duration::from_millis(1),
        );
        m.query(
            &trace(crate::pipeline::Stage::Cache, "hit", None, ""),
            Duration::from_millis(1),
        );
        for code in 65000..65100 {
            m.query(
                &trace(
                    crate::pipeline::Stage::Cache,
                    "hit",
                    None,
                    &format!("Unknown({code})"),
                ),
                Duration::from_millis(1),
            );
        }
        let out = m.render(None, &[], "h", 0);
        assert!(out.contains(
            "warren_queries_total{stage=\"cache\",action=\"hit\",group=\"none\",qtype=\"A\"} 1\n"
        ));
        assert!(out.contains(
            "warren_queries_total{stage=\"cache\",action=\"hit\",group=\"none\",qtype=\"HTTPS\"} 1\n"
        ));
        assert!(out.contains(
            "warren_queries_total{stage=\"cache\",action=\"hit\",group=\"none\",qtype=\"none\"} 1\n"
        ));
        assert!(out.contains(
            "warren_queries_total{stage=\"cache\",action=\"hit\",group=\"none\",qtype=\"OTHER\"} 100\n"
        ));
        assert!(!out.contains("Unknown("));
    }

    #[test]
    fn vrrp_state_renders_stop() {
        let m = Metrics::default();
        let vf = std::env::temp_dir().join(format!("warren-vrrp-stop-{}.json", std::process::id()));
        m.vrrp_state_persist("stop", &vf);
        let restored = Metrics::default();
        assert_eq!(restored.vrrp_state_restore(&vf).as_deref(), Some("STOP"));
        std::fs::remove_file(&vf).ok();

        let out = restored.render(None, &[], "h", 0);
        assert!(out.contains("warren_vrrp_state{state=\"MASTER\"} 0\n"));
        assert!(out.contains("warren_vrrp_state{state=\"BACKUP\"} 0\n"));
        assert!(out.contains("warren_vrrp_state{state=\"FAULT\"} 0\n"));
        assert!(out.contains("warren_vrrp_state{state=\"STOP\"} 1\n"));
    }

    #[test]
    fn hot_path_counters_and_plugin_call_stats() {
        let m = Metrics::default();
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| {
                    for _ in 0..50 {
                        m.upstream_ok("udp://1.1.1.1:53", Duration::from_millis(2));
                        m.upstream_err("udp://1.1.1.1:53");
                        m.upstream_conn_opened("tls://1.1.1.1:853");
                        m.upstream_conn_reused("tls://1.1.1.1:853");
                        m.plugin_call("p1", "filter", "ok", Duration::from_millis(4));
                        m.plugin_call("p1", "filter", "error", Duration::from_millis(6));
                        m.plugin_skip("p1", "filter");
                    }
                });
            }
        });
        let stats = m.plugin_call_stats("p1");
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].hook, "filter");
        assert_eq!(stats[0].calls, 400);
        assert_eq!(stats[0].errors, 200);
        assert_eq!(stats[0].filtered, 200);
        assert!((stats[0].avg_ms - 5.0).abs() < 1e-6);

        let out = m.render(None, &[], "h", 0);
        assert!(out.contains("warren_upstream_errors_total{upstream=\"udp://1.1.1.1:53\"} 200\n"));
        assert!(out.contains(
            "warren_upstream_connections_opened_total{upstream=\"tls://1.1.1.1:853\"} 200\n"
        ));
        assert!(out.contains(
            "warren_upstream_connections_reused_total{upstream=\"tls://1.1.1.1:853\"} 200\n"
        ));
        assert!(out.contains(
            "warren_upstream_duration_seconds_count{upstream=\"udp://1.1.1.1:53\"} 200\n"
        ));
        assert!(out.contains("warren_plugin_filtered_total{plugin=\"p1\",hook=\"filter\"} 200\n"));
    }

    #[test]
    fn prune_stale_reloaded_keys() {
        let m = Metrics::default();
        m.upstream_ok("old-up", Duration::from_millis(1));
        m.upstream_err("old-up");
        m.upstream_conn_opened("old-up");
        m.upstream_conn_reused("old-up");
        m.upstream_ok("keep-up", Duration::from_millis(1));

        m.list_updated("old-list");
        m.list_updated("keep-list");

        m.peer_status("old-peer", true, true);
        m.peer_status("keep-peer", true, true);

        m.plugin_call("old-plug", "filter", "ok", Duration::from_millis(1));
        m.plugin_skip("old-plug", "filter");
        m.plugin_xcall("old-plug", "keep-plug", "ok");
        m.plugin_log_dropped("old-plug");
        m.plugin_spool("old-plug", 5, 10);
        m.plugin_breaker_trip("old-plug");
        m.plugin_call("keep-plug", "filter", "ok", Duration::from_millis(1));
        m.plugin_xcall("keep-plug", "keep-plug", "ok");

        m.prune_upstreams(&["keep-up"]);
        m.prune_lists(&["keep-list"]);
        m.prune_peers(&["keep-peer"]);
        m.prune_plugins(&["keep-plug"]);

        let out = m.render(None, &[], "h", 0);
        for gone in ["old-up", "old-list", "old-peer", "old-plug"] {
            assert!(!out.contains(gone), "stale key {gone} still rendered");
        }
        for kept in ["keep-up", "keep-list", "keep-peer", "keep-plug"] {
            assert!(out.contains(kept), "active key {kept} missing");
        }
    }

    #[test]
    fn blocking_shadow_hits_renders_when_recorded() {
        let m = Metrics::default();
        assert!(
            !m.render(None, &[], "h", 0)
                .contains("warren_blocking_shadow_hits_total")
        );
        m.blocking_shadow_hit("lan", "trial-list");
        m.blocking_shadow_hit("lan", "trial-list");
        let out = m.render(None, &[], "h", 0);
        assert!(
            out.contains(
                "warren_blocking_shadow_hits_total{group=\"lan\",list=\"trial-list\"} 2\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn render_recursor_metrics_emits_all_series_and_gauges() {
        use crate::upstream::recursor::RecursorSnapshot;

        let snap = RecursorSnapshot {
            dnssec: true,
            ipv4_only_mode: "auto-detected".into(),
            roots: 13,
            ns_cache_size: 4096,
            record_cache_size: 65536,
            validation_cache_size: 8192,
            queries_total: 42,
            dnssec_secure: 30,
            dnssec_insecure: 8,
            dnssec_bogus: 1,
            dnssec_ds_fallback: 2,
            cname_revalidated: 3,
            timeouts: 1,
            errors: 4,
            primed: true,
            primed_at_unix: Some(1_700_000_000),
            prime_ok: 12,
            prime_failed: 0,
            prime_elapsed_ms: 150,
        };
        let mut out = String::new();
        render_recursor_metrics(&mut out, &snap);
        for expected in [
            "# TYPE warren_recursor_queries_total counter\nwarren_recursor_queries_total 42\n",
            "# TYPE warren_recursor_dnssec_total counter\n",
            "warren_recursor_dnssec_total{outcome=\"secure\"} 30\n",
            "warren_recursor_dnssec_total{outcome=\"insecure\"} 8\n",
            "warren_recursor_dnssec_total{outcome=\"bogus\"} 1\n",
            "warren_recursor_dnssec_total{outcome=\"ds_fallback\"} 2\n",
            "# TYPE warren_recursor_cname_revalidated_total counter\nwarren_recursor_cname_revalidated_total 3\n",
            "# TYPE warren_recursor_timeouts_total counter\nwarren_recursor_timeouts_total 1\n",
            "# TYPE warren_recursor_errors_total counter\nwarren_recursor_errors_total 4\n",
            "# TYPE warren_recursor_primed gauge\nwarren_recursor_primed 1\n",
            "# TYPE warren_recursor_ipv4_only gauge\nwarren_recursor_ipv4_only 1\n",
        ] {
            assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
        }

        let off_snap = RecursorSnapshot {
            ipv4_only_mode: "off".into(),
            primed: false,
            primed_at_unix: None,
            ..snap
        };
        let mut off_out = String::new();
        render_recursor_metrics(&mut off_out, &off_snap);
        assert!(off_out.contains("warren_recursor_primed 0\n"));
        assert!(off_out.contains("warren_recursor_ipv4_only 0\n"));
    }

    #[test]
    fn render_includes_recursor_metrics_only_in_recursive_mode() {
        let m = Metrics::default();

        let fwd_cfg = crate::config::Config::from_jsonc(
            r#"{"upstream": {"servers": ["udp://127.0.0.1:5353"]}}"#,
            "fwd.jsonc",
        )
        .unwrap();
        let fwd_resolver = Resolver::new(&fwd_cfg).unwrap();
        let fwd_out = m.render(Some(&fwd_resolver), &[], "h", 0);
        assert!(!fwd_out.contains("warren_recursor_queries_total"));

        let rec_cfg = crate::config::Config::from_jsonc(
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"ipv4_only": true}}}"#,
            "rec.jsonc",
        )
        .unwrap();
        let rec_resolver = Resolver::new(&rec_cfg).unwrap();
        let rec_out = m.render(Some(&rec_resolver), &[], "h", 0);
        assert!(rec_out.contains("warren_recursor_queries_total 0\n"));
        assert!(rec_out.contains("warren_recursor_ipv4_only 1\n"));
    }
}
