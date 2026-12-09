//! Built-in zero-dependency local query-log backend and privacy filter.
//!
//! Stores recent DNS queries in a bounded in-memory ring buffer (`VecDeque`) with
//! optional atomic JSONL persistence (`<state_dir>/querylog.jsonl`). Exposes read/analytics
//! methods matching `pg-querylog`'s control API shapes (`search`, `stats`, `trends`,
//! `pairs`, `search_leaks`, `client_summary`, `upstreams`, `new_domains`) so `/api/v1/querylog/*`,
//! the web UI, impact preview, and CLI triage work out of the box without PostgreSQL.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{BufRead, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use warren_config::LocalQueryLogConfig;
use warren_observability::events::{LogRecord, TAG_SEARCH_LEAK, TAG_SYSTEM};

/// Default JSONL persistence filename inside `server.state_dir`.
pub const QUERYLOG_FILENAME: &str = "querylog.jsonl";

static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Privacy filter applied before recording queries (locally or before dispatching
/// to background query-log plugins).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivacyFilter {
    exclude_clients: Vec<IpNet>,
    /// Pre-normalized (lowercase, no trailing dot) domains for suffix matching.
    exclude_domains: Vec<String>,
    anonymize_client_ip: bool,
}

impl PrivacyFilter {
    /// Build a filter from explicit rules.
    pub fn new(
        exclude_clients: Vec<IpNet>,
        exclude_domains: Vec<String>,
        anonymize_client_ip: bool,
    ) -> Self {
        let exclude_domains = exclude_domains
            .into_iter()
            .map(|d| crate::rewrite::normalize(&d))
            .filter(|d| !d.is_empty())
            .collect();
        Self {
            exclude_clients,
            exclude_domains,
            anonymize_client_ip,
        }
    }

    /// Compile a filter from [`LocalQueryLogConfig`].
    pub fn from_config(cfg: &LocalQueryLogConfig) -> Self {
        Self::new(
            cfg.exclude_clients.clone(),
            cfg.exclude_domains.clone(),
            cfg.anonymize_client_ip,
        )
    }

    /// True when no exclusion or anonymization rule is active.
    pub fn is_noop(&self) -> bool {
        self.exclude_clients.is_empty()
            && self.exclude_domains.is_empty()
            && !self.anonymize_client_ip
    }

    /// True when `domain` matches an entry in `exclude_domains`.
    pub fn should_skip_domain(&self, domain: &str) -> bool {
        if self.exclude_domains.is_empty() {
            return false;
        }
        let norm = crate::rewrite::normalize(domain);
        self.exclude_domains
            .iter()
            .any(|d| crate::rewrite::in_zone(&norm, d))
    }

    /// True when a query from `client` for `domain` should be excluded from logging.
    pub fn should_skip(&self, client: IpAddr, domain: &str) -> bool {
        self.exclude_clients.iter().any(|net| net.contains(&client))
            || self.should_skip_domain(domain)
    }

    /// Anonymize `client` when enabled: IPv4 `/24` (zero last octet), IPv6 `/48` (keep first 3 segments).
    /// Idempotent.
    pub fn anonymize(&self, client: IpAddr) -> IpAddr {
        if !self.anonymize_client_ip {
            return client;
        }
        anonymize_ip(client)
    }
}

/// Apply `privacy` to a query-log entry in place.
///
/// Returns `false` if the entry should be dropped (excluded by client CIDR or domain
/// suffix), or `true` after normalizing `qname` and anonymizing `client` if enabled.
pub fn apply_privacy_entry(privacy: &PrivacyFilter, entry: &mut LocalQueryEvent) -> bool {
    entry.qname = crate::rewrite::normalize(&entry.qname);
    if privacy.is_noop() {
        return true;
    }
    if privacy.should_skip_domain(&entry.qname) {
        return false;
    }
    if let Ok(ip) = entry.client.parse::<IpAddr>() {
        if privacy.exclude_clients.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        let anon = privacy.anonymize(ip);
        if anon != ip {
            entry.client = anon.to_string();
        }
    }
    true
}

/// Zero host bits: IPv4 `/24`, IPv6 `/48`.
pub fn anonymize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::V4(Ipv4Addr::new(a, b, c, 0))
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0))
        }
    }
}

/// One logged DNS query record stored in [`LocalQueryLog`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalQueryEvent {
    /// Monotonic sequence identifier (assigned by [`LocalQueryLog::record`] if 0).
    #[serde(default)]
    pub id: u64,
    /// Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Client IP string.
    pub client: String,
    /// Query name (normalized lowercase, no trailing dot).
    pub qname: String,
    /// DNS record type code (e.g. `1` = A, `28` = AAAA).
    pub qtype: u16,
    /// Response code (`0` = NOERROR, `2` = SERVFAIL, `3` = NXDOMAIN), `None` if dropped.
    #[serde(default)]
    pub rcode: Option<u16>,
    /// Answer IP / target strings.
    #[serde(default)]
    pub answers: Vec<String>,
    /// Full `stage:action` decision string (e.g. `blocking:nxdomain`, `cache:hit`).
    pub decision: String,
    /// Matched rule or upstream endpoint.
    #[serde(default)]
    pub rule: Option<String>,
    /// Matched blocking group name.
    #[serde(default)]
    pub group: Option<String>,
    /// Query latency in microseconds.
    #[serde(default)]
    pub latency_us: u32,
    /// Tag bitmask (`TAG_SYSTEM = 1`, `TAG_SEARCH_LEAK = 2`).
    #[serde(default)]
    pub tags: u32,
}

impl LocalQueryEvent {
    /// Convert a drain-thread [`LogRecord`] and computed tag bitmask into a [`LocalQueryEvent`].
    pub fn from_log_record(r: &LogRecord, tags: u32) -> Self {
        let stage = r
            .stage
            .map(warren_observability::events::Stage::as_str)
            .unwrap_or("none");
        Self {
            id: 0,
            timestamp_ms: r.timestamp_ms,
            client: r.client.to_string(),
            qname: crate::rewrite::normalize(r.name.as_str()),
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
            tags,
        }
    }
}

/// Split `stage:action` (decision) and classify into the UI result buckets:
/// `cached`, `blocked`, `rewrite`, `error`, `allowed`.
/// Matches `plugins/pg-querylog/src/query.rs::classify`.
pub fn classify(decision: &str, rcode: Option<u16>) -> (&str, &str, &'static str) {
    let (stage, action) = decision.split_once(':').unwrap_or((decision, ""));
    let result = match (stage, action) {
        ("cache", _) => "cached",
        ("blocking" | "temp_rules" | "acl", _) => "blocked",
        ("plugin", "nxdomain" | "refused" | "drop") => "blocked",
        ("rewrite", _) | ("plugin", "answer") => "rewrite",
        (_, "servfail") => "error",
        _ if rcode.is_none() || rcode == Some(2) => "error",
        _ => "allowed",
    };
    (stage, action, result)
}

/// Bounded in-memory query log with optional JSONL persistence and privacy filtering.
pub struct LocalQueryLog {
    enabled: AtomicBool,
    max_entries: AtomicUsize,
    persist: AtomicBool,
    path: Option<PathBuf>,
    privacy: ArcSwap<PrivacyFilter>,
    next_id: AtomicU64,
    ring: RwLock<VecDeque<LocalQueryEvent>>,
}

impl LocalQueryLog {
    /// Create a local query log configured from `cfg`, persisting to `<state_dir>/querylog.jsonl`
    /// when `cfg.persist` is true.
    pub fn new(cfg: &LocalQueryLogConfig, state_dir: &Path) -> Self {
        let cap = cfg.max_entries.min(1_000_000);
        Self {
            enabled: AtomicBool::new(cfg.enabled),
            max_entries: AtomicUsize::new(cfg.max_entries),
            persist: AtomicBool::new(cfg.persist),
            path: Some(state_dir.join(QUERYLOG_FILENAME)),
            privacy: ArcSwap::from_pointee(PrivacyFilter::from_config(cfg)),
            next_id: AtomicU64::new(1),
            ring: RwLock::new(VecDeque::with_capacity(cap.min(4096))),
        }
    }

    /// Create an in-memory-only query log (no persistence path).
    pub fn in_memory(cfg: &LocalQueryLogConfig) -> Self {
        let cap = cfg.max_entries.min(1_000_000);
        Self {
            enabled: AtomicBool::new(cfg.enabled),
            max_entries: AtomicUsize::new(cfg.max_entries),
            persist: AtomicBool::new(false),
            path: None,
            privacy: ArcSwap::from_pointee(PrivacyFilter::from_config(cfg)),
            next_id: AtomicU64::new(1),
            ring: RwLock::new(VecDeque::with_capacity(cap.min(4096))),
        }
    }

    /// True if local query logging is currently enabled.
    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// True if persistence is enabled and a file path is set.
    pub fn persist_enabled(&self) -> bool {
        self.persist.load(Ordering::Relaxed) && self.path.is_some()
    }

    /// Persistence file path, if configured.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Current privacy filter snapshot.
    pub fn privacy(&self) -> std::sync::Arc<PrivacyFilter> {
        self.privacy.load_full()
    }

    /// Hot-reload configuration, re-applying the new [`PrivacyFilter`] to all retained
    /// entries and truncating if `max_entries` shrank.
    pub fn reconfigure(&self, cfg: &LocalQueryLogConfig) {
        self.enabled.store(cfg.enabled, Ordering::Relaxed);
        self.max_entries.store(cfg.max_entries, Ordering::Relaxed);
        self.persist.store(cfg.persist, Ordering::Relaxed);
        let filter = std::sync::Arc::new(PrivacyFilter::from_config(cfg));
        self.privacy.store(std::sync::Arc::clone(&filter));
        let mut ring = self.ring.write().unwrap();
        if !filter.is_noop() {
            ring.retain_mut(|ev| apply_privacy_entry(&filter, ev));
        }
        while ring.len() > cfg.max_entries {
            ring.pop_front();
        }
    }

    /// Number of currently retained events.
    pub fn len(&self) -> usize {
        self.ring.read().unwrap().len()
    }

    /// True when no events are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove all stored events.
    pub fn clear(&self) {
        self.ring.write().unwrap().clear();
    }

    /// Append one query event to the ring buffer, applying the configured [`PrivacyFilter`].
    pub fn record(&self, mut ev: LocalQueryEvent) {
        if !self.enabled() {
            return;
        }
        let max = self.max_entries.load(Ordering::Relaxed);
        if max == 0 {
            return;
        }
        let filter = self.privacy.load();
        if !apply_privacy_entry(&filter, &mut ev) {
            return;
        }
        if ev.id == 0 {
            ev.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        } else {
            self.next_id.fetch_max(ev.id + 1, Ordering::Relaxed);
        }
        let mut ring = self.ring.write().unwrap();
        while ring.len() >= max {
            ring.pop_front();
        }
        ring.push_back(ev);
    }

    /// Atomically persist the current ring buffer to `<state_dir>/querylog.jsonl` (when `persist` is enabled).
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if !self.persist.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.save_to(path)
    }

    /// Atomically persist the current ring buffer to an explicit path.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_dir_private(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let snapshot: Vec<LocalQueryEvent> = self.ring.read().unwrap().iter().cloned().collect();
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("jsonl.{}.{seq}.tmp", std::process::id()));
        let write_result = (|| -> Result<()> {
            let file =
                create_private_file(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            let mut w = BufWriter::new(file);
            for ev in &snapshot {
                serde_json::to_writer(&mut w, ev)?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
            let file = w.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)
                .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_result
    }

    /// Load persisted JSONL records from `<state_dir>/querylog.jsonl` on startup.
    /// Returns the number of records loaded. Missing file is not an error.
    pub fn load(&self) -> Result<usize> {
        let Some(path) = &self.path else {
            return Ok(0);
        };
        if !self.persist.load(Ordering::Relaxed) {
            return Ok(0);
        }
        self.load_from(path)
    }

    /// Load persisted JSONL records from an explicit path.
    pub fn load_from(&self, path: &Path) -> Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let reader = std::io::BufReader::new(file);
        let max = self.max_entries.load(Ordering::Relaxed);
        if max == 0 {
            return Ok(0);
        }
        let filter = self.privacy.load();
        let mut loaded = VecDeque::new();
        let mut max_id = 0u64;
        let mut bad_lines = 0usize;
        for line in reader.lines() {
            let line = line.with_context(|| format!("reading {}", path.display()))?;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            match serde_json::from_str::<LocalQueryEvent>(t) {
                Ok(mut ev) => {
                    if ev.id > max_id {
                        max_id = ev.id;
                    }
                    if !apply_privacy_entry(&filter, &mut ev) {
                        continue;
                    }
                    if ev.id == 0 {
                        max_id += 1;
                        ev.id = max_id;
                    }
                    while loaded.len() >= max {
                        loaded.pop_front();
                    }
                    loaded.push_back(ev);
                }
                Err(_) => {
                    bad_lines += 1;
                }
            }
        }
        if bad_lines > 0 {
            tracing::warn!(
                path = %path.display(),
                bad_lines,
                "skipped malformed lines while loading local query log"
            );
        }
        let count = loaded.len();
        self.next_id.fetch_max(max_id + 1, Ordering::Relaxed);
        let mut ring = self.ring.write().unwrap();
        *ring = loaded;
        Ok(count)
    }

    /// Dispatch a `pg-querylog`-compatible control method by name.
    pub fn dispatch(&self, method: &str, params: &Value) -> Option<Value> {
        match method {
            "search" => Some(self.search(params)),
            "stats" => Some(self.stats(params)),
            "trends" => Some(self.trends(params)),
            "pairs" => Some(self.pairs(params)),
            "search_leaks" => Some(self.search_leaks(params)),
            "client_summary" => Some(self.client_summary(params)),
            "upstreams" => Some(self.upstreams(params)),
            "new_domains" => Some(self.new_domains(params)),
            _ => None,
        }
    }

    /// Search logged queries (newest first), matching `pg-querylog`'s `search` contract.
    ///
    /// Supported params: `client`, `qname` / `domain`, `domain_match` (`substring` | `suffix`),
    /// `qtype`, `result`, `decision`, `action`, `rule`, `group`, `since`, `until`,
    /// `system` (`include` | `exclude` | `only`), `exclude_system` (bool), `limit`, `cursor`, `offset`.
    pub fn search(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let since = params.get("since").and_then(|v| parse_time_ms(v, now_ms));
        let until = params.get("until").and_then(|v| parse_time_ms(v, now_ms));
        let client_filter = params
            .get("client")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_ip_str);
        let domain_raw = params
            .get("domain")
            .or_else(|| params.get("qname"))
            .and_then(Value::as_str)
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let domain_match = params.get("domain_match").and_then(Value::as_str);
        let domain_filter = domain_raw.map(|d| {
            if let Some(rest) = d.strip_prefix("*.").or_else(|| d.strip_prefix('.')) {
                (true, rest.to_string())
            } else if domain_match == Some("suffix") {
                (true, d)
            } else {
                (false, d)
            }
        });
        let qtype_filter = params.get("qtype").and_then(parse_u16_param);
        let result_filter = params
            .get("result")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let decision_filter = params
            .get("decision")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let action_filter = params
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let rule_filter = params
            .get("rule")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let group_filter = params
            .get("group")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let system_mode = if params
            .get("exclude_system")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "exclude"
        } else {
            params
                .get("system")
                .and_then(Value::as_str)
                .unwrap_or("include")
        };

        let limit = params
            .get("limit")
            .and_then(parse_usize_param)
            .unwrap_or(100)
            .clamp(1, 1000);
        let cursor = params
            .get("cursor")
            .and_then(Value::as_str)
            .and_then(parse_search_cursor);
        let offset = if cursor.is_some() {
            0
        } else {
            params
                .get("offset")
                .and_then(parse_usize_param)
                .unwrap_or(0)
        };

        let ring = self.ring.read().unwrap();
        let mut matched: Vec<&LocalQueryEvent> = ring
            .iter()
            .filter(|ev| {
                if let Some(s) = since
                    && (ev.timestamp_ms as i64) < s
                {
                    return false;
                }
                if let Some(u) = until
                    && (ev.timestamp_ms as i64) >= u
                {
                    return false;
                }
                if let Some(ref c) = client_filter
                    && normalize_ip_str(&ev.client) != *c
                {
                    return false;
                }
                if let Some((is_suffix, ref needle)) = domain_filter
                    && !needle.is_empty()
                {
                    let matches_dom = if is_suffix {
                        crate::rewrite::in_zone(&ev.qname, needle)
                    } else {
                        ev.qname.contains(needle.as_str())
                    };
                    if !matches_dom {
                        return false;
                    }
                }
                if let Some(qt) = qtype_filter
                    && ev.qtype != qt
                {
                    return false;
                }
                let (stage, action, result) = classify(&ev.decision, ev.rcode);
                if let Some(res) = result_filter
                    && result != res
                {
                    return false;
                }
                if let Some(dec) = decision_filter
                    && ev.decision != dec
                    && result != dec
                    && stage != dec
                {
                    return false;
                }
                if let Some(act) = action_filter
                    && action != act
                    && result != act
                {
                    return false;
                }
                if let Some(ref rf) = rule_filter {
                    let Some(ref ev_rule) = ev.rule else {
                        return false;
                    };
                    if !ev_rule.to_ascii_lowercase().contains(rf.as_str()) {
                        return false;
                    }
                }
                if let Some(g) = group_filter
                    && ev.group.as_deref() != Some(g)
                {
                    return false;
                }
                let is_sys = (ev.tags & TAG_SYSTEM) != 0;
                match system_mode {
                    "exclude" if is_sys => return false,
                    "only" if !is_sys => return false,
                    _ => {}
                }
                if let Some((cur_ts_us, cur_id)) = cursor {
                    let ev_key = (ev.timestamp_ms.saturating_mul(1000) as i64, ev.id as i64);
                    if ev_key >= (cur_ts_us, cur_id) {
                        return false;
                    }
                }
                true
            })
            .collect();

        // Sort newest first: (timestamp_ms DESC, id DESC).
        matched.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms).then(b.id.cmp(&a.id)));

        let slice: Vec<&LocalQueryEvent> =
            matched.into_iter().skip(offset).take(limit + 1).collect();
        let more = slice.len() > limit;
        let page = &slice[..slice.len().min(limit)];
        let next_cursor = if more {
            page.last()
                .map(|ev| format!("{}_{}", ev.timestamp_ms.saturating_mul(1000), ev.id))
        } else {
            None
        };

        let rows: Vec<Value> = page.iter().map(|ev| event_to_search_row(ev)).collect();
        json!({ "rows": rows, "next_cursor": next_cursor })
    }

    /// Aggregate query stats + time series + top lists, matching `pg-querylog`'s `stats` contract
    /// plus `block_rate`, `unique_clients`, `by_decision`, and `by_qtype`.
    pub fn stats(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let bucket = params.get("bucket").and_then(Value::as_str).unwrap_or("5m");
        let bucket_secs: i64 = match bucket {
            "1m" => 60,
            "5m" => 300,
            "1h" => 3600,
            _ => 300,
        };
        let since = params
            .get("since")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms - 24 * 3_600_000);
        let until = params.get("until").and_then(|v| parse_time_ms(v, now_ms));
        let client_filter = params
            .get("client")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_ip_str);
        let group_filter = params
            .get("group")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let include_system = params
            .get("include_system")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let top_n = params
            .get("top")
            .and_then(parse_usize_param)
            .unwrap_or(10)
            .clamp(1, 100);

        let mut system_hidden = 0u64;
        let mut total = 0u64;
        let mut blocked = 0u64;
        let mut cached = 0u64;
        let mut error = 0u64;
        let mut rewrite = 0u64;
        let mut unique_clients: BTreeSet<String> = BTreeSet::new();
        let mut domains: HashMap<String, u64> = HashMap::new();
        let mut blocked_domains: HashMap<String, u64> = HashMap::new();
        let mut clients: HashMap<String, u64> = HashMap::new();
        let mut by_decision: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_qtype: BTreeMap<String, u64> = BTreeMap::new();
        let mut buckets: BTreeMap<i64, [u64; 5]> = BTreeMap::new();

        let bucket_ms = bucket_secs * 1000;
        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            let ts = ev.timestamp_ms as i64;
            if ts < since {
                continue;
            }
            if let Some(u) = until
                && ts >= u
            {
                continue;
            }
            if let Some(ref c) = client_filter
                && normalize_ip_str(&ev.client) != *c
            {
                continue;
            }
            if let Some(g) = group_filter
                && ev.group.as_deref() != Some(g)
            {
                continue;
            }
            let is_sys = (ev.tags & TAG_SYSTEM) != 0;
            if !include_system && is_sys {
                system_hidden += 1;
                continue;
            }

            let (_, _, result) = classify(&ev.decision, ev.rcode);
            total += 1;
            let b_ts = ts.div_euclid(bucket_ms) * bucket_ms;
            let entry = buckets.entry(b_ts).or_default();
            entry[0] += 1;
            match result {
                "blocked" => {
                    blocked += 1;
                    entry[1] += 1;
                    *blocked_domains.entry(ev.qname.clone()).or_default() += 1;
                }
                "cached" => {
                    cached += 1;
                    entry[2] += 1;
                }
                "error" => {
                    error += 1;
                    entry[3] += 1;
                }
                "rewrite" => {
                    rewrite += 1;
                    entry[4] += 1;
                }
                _ => {}
            }
            unique_clients.insert(ev.client.clone());
            *domains.entry(ev.qname.clone()).or_default() += 1;
            *clients.entry(ev.client.clone()).or_default() += 1;
            *by_decision.entry(result.to_string()).or_default() += 1;
            *by_qtype.entry(qtype_label(ev.qtype)).or_default() += 1;
        }

        let block_rate = if total > 0 {
            ((blocked as f64 / total as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
        let series: Vec<Value> = buckets
            .into_iter()
            .map(|(t, c)| {
                json!({
                    "t": t,
                    "total": c[0],
                    "blocked": c[1],
                    "cached": c[2],
                    "error": c[3],
                    "rewrite": c[4],
                })
            })
            .collect();

        json!({
            "bucket": bucket,
            "bucket_secs": bucket_secs,
            "totals": {
                "total": total,
                "blocked": blocked,
                "cached": cached,
                "error": error,
                "rewrite": rewrite,
                "system_hidden": system_hidden,
            },
            "block_rate": block_rate,
            "unique_clients": unique_clients.len(),
            "include_system": include_system,
            "series": series,
            "top_domains": top_k_json(domains, top_n),
            "top_clients": top_k_json(clients, top_n),
            "top_blocked": top_k_json(blocked_domains, top_n),
            "by_decision": by_decision,
            "by_qtype": by_qtype,
        })
    }

    /// Time-bucketed trend analytics, matching `pg-querylog`'s `trends` contract.
    pub fn trends(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let range_str = params.get("range").and_then(Value::as_str).unwrap_or("7d");
        let range_ms = parse_range_ms(range_str).unwrap_or(7 * 86_400_000);
        let until = params
            .get("until")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms);
        let since = until - range_ms;
        let prev_since = since - range_ms;

        let bucket = params
            .get("bucket")
            .and_then(Value::as_str)
            .unwrap_or("day");
        let bucket_ms: i64 = match bucket {
            "1m" => 60_000,
            "5m" => 300_000,
            "hour" | "1h" => 3_600_000,
            "week" => 7 * 86_400_000,
            _ => 86_400_000,
        };
        let top_n = params
            .get("top")
            .and_then(parse_usize_param)
            .unwrap_or(10)
            .clamp(1, 50);

        let requested_clients = parse_clients_param(params.get("clients"));

        #[derive(Default)]
        struct BucketAcc {
            counts: [u64; 5],
            clients: BTreeSet<String>,
            domains: BTreeSet<String>,
        }

        let mut buckets: BTreeMap<i64, BucketAcc> = BTreeMap::new();
        let mut total_clients: BTreeSet<String> = BTreeSet::new();
        let mut total_domains: BTreeSet<String> = BTreeSet::new();
        let mut client_totals: HashMap<String, (u64, u64)> = HashMap::new();
        let mut domain_totals: HashMap<String, (u64, u64)> = HashMap::new();
        let mut prev_domains: HashMap<String, u64> = HashMap::new();
        let mut per_client_buckets: HashMap<String, BTreeMap<i64, [u64; 3]>> = HashMap::new();

        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            let ts = ev.timestamp_ms as i64;
            if ts >= prev_since && ts < since {
                *prev_domains.entry(ev.qname.clone()).or_default() += 1;
                continue;
            }
            if ts < since || ts >= until {
                continue;
            }
            let (_, _, result) = classify(&ev.decision, ev.rcode);
            let b_ts = align_bucket(ts, bucket, bucket_ms);
            let b = buckets.entry(b_ts).or_default();
            b.counts[0] += 1;
            let mut is_blocked = false;
            let mut is_cached = false;
            match result {
                "blocked" => {
                    b.counts[1] += 1;
                    is_blocked = true;
                }
                "cached" => {
                    b.counts[2] += 1;
                    is_cached = true;
                }
                "error" => b.counts[3] += 1,
                "rewrite" => b.counts[4] += 1,
                _ => {}
            }
            b.clients.insert(ev.client.clone());
            b.domains.insert(ev.qname.clone());
            total_clients.insert(ev.client.clone());
            total_domains.insert(ev.qname.clone());

            let ct = client_totals.entry(ev.client.clone()).or_default();
            ct.0 += 1;
            if is_blocked {
                ct.1 += 1;
            }
            let dt = domain_totals.entry(ev.qname.clone()).or_default();
            dt.0 += 1;
            if is_blocked {
                dt.1 += 1;
            }
            let cb = per_client_buckets
                .entry(ev.client.clone())
                .or_default()
                .entry(b_ts)
                .or_default();
            cb[0] += 1;
            if is_blocked {
                cb[1] += 1;
            }
            if is_cached {
                cb[2] += 1;
            }
        }

        let pct = |n: u64, d: u64| {
            if d > 0 {
                ((n as f64 * 10000.0) / d as f64).round() / 100.0
            } else {
                0.0
            }
        };

        let mut tot = [0u64; 5];
        let series: Vec<Value> = buckets
            .into_iter()
            .map(|(t, b)| {
                for (dst, src) in tot.iter_mut().zip(b.counts) {
                    *dst += src;
                }
                json!({
                    "t": t,
                    "total": b.counts[0],
                    "blocked": b.counts[1],
                    "cached": b.counts[2],
                    "error": b.counts[3],
                    "rewrite": b.counts[4],
                    "blocked_pct": pct(b.counts[1], b.counts[0]),
                    "cache_pct": pct(b.counts[2], b.counts[0]),
                    "clients": b.clients.len(),
                    "domains": b.domains.len(),
                })
            })
            .collect();

        let mut top_clients_vec: Vec<(String, u64, u64)> = client_totals
            .into_iter()
            .map(|(k, (c, b))| (k, c, b))
            .collect();
        top_clients_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        top_clients_vec.truncate(top_n);
        let top_clients: Vec<Value> = top_clients_vec
            .iter()
            .map(|(k, c, b)| json!({ "key": k, "count": c, "blocked": b }))
            .collect();

        let picked: Vec<String> = if requested_clients.is_empty() {
            top_clients_vec
                .iter()
                .take(5)
                .map(|(k, _, _)| k.clone())
                .collect()
        } else {
            requested_clients
        };
        let clients: Vec<Value> = picked
            .iter()
            .map(|ip| {
                let s: Vec<Value> = per_client_buckets
                    .get(ip)
                    .map(|m| {
                        m.iter()
                            .map(|(t, c)| {
                                json!({ "t": t, "total": c[0], "blocked": c[1], "cached": c[2] })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                json!({ "client": ip, "series": s })
            })
            .collect();

        let mut top_domains_vec: Vec<(String, u64, u64)> = domain_totals
            .iter()
            .map(|(k, (c, b))| (k.clone(), *c, *b))
            .collect();
        top_domains_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        top_domains_vec.truncate(top_n);
        let top_domains: Vec<Value> = top_domains_vec
            .into_iter()
            .map(|(k, c, b)| json!({ "key": k, "count": c, "blocked": b }))
            .collect();

        let mut all_names: BTreeSet<&str> = BTreeSet::new();
        for k in domain_totals.keys() {
            all_names.insert(k.as_str());
        }
        for k in prev_domains.keys() {
            all_names.insert(k.as_str());
        }
        let mut rising_vec: Vec<(&str, i64, i64, i64)> = Vec::new();
        let mut falling_vec: Vec<(&str, i64, i64, i64)> = Vec::new();
        for name in all_names {
            let cur = domain_totals.get(name).map_or(0, |v| v.0) as i64;
            let prev = prev_domains.get(name).copied().unwrap_or(0) as i64;
            let delta = cur - prev;
            if delta > 0 {
                rising_vec.push((name, cur, prev, delta));
            } else if delta < 0 {
                falling_vec.push((name, cur, prev, delta));
            }
        }
        rising_vec.sort_by(|a, b| b.3.cmp(&a.3).then(a.0.cmp(b.0)));
        rising_vec.truncate(top_n);
        falling_vec.sort_by(|a, b| a.3.cmp(&b.3).then(a.0.cmp(b.0)));
        falling_vec.truncate(top_n);

        let mover_json = |(name, cur, prev, delta): (&str, i64, i64, i64)| {
            let change_pct = if prev > 0 {
                Value::from(((delta as f64 * 10000.0) / prev as f64).round() / 100.0)
            } else {
                Value::Null
            };
            json!({
                "name": name,
                "count": cur,
                "prev": prev,
                "delta": delta,
                "change_pct": change_pct,
            })
        };
        let rising: Vec<Value> = rising_vec.into_iter().map(mover_json).collect();
        let falling: Vec<Value> = falling_vec.into_iter().map(mover_json).collect();

        json!({
            "range": range_str,
            "bucket": bucket,
            "since": since,
            "until": until,
            "totals": {
                "total": tot[0],
                "blocked": tot[1],
                "cached": tot[2],
                "error": tot[3],
                "rewrite": tot[4],
                "blocked_pct": pct(tot[1], tot[0]),
                "cache_pct": pct(tot[2], tot[0]),
                "clients": total_clients.len(),
                "domains": total_domains.len(),
            },
            "series": series,
            "clients": clients,
            "top_clients": top_clients,
            "top_domains": top_domains,
            "rising": rising,
            "falling": falling,
        })
    }

    /// Distinct `(client, qname)` pairs with counts `[client, qname, total, blocked, rewrite]`,
    /// keyset-paginated by `(client, qname)` for blocklist impact preview (`src/api/impact.rs`).
    pub fn pairs(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let since = params
            .get("since")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms - 7 * 86_400_000);
        let until = params.get("until").and_then(|v| parse_time_ms(v, now_ms));
        let limit = params
            .get("limit")
            .and_then(parse_usize_param)
            .unwrap_or(5000)
            .clamp(1, 20_000);
        let cursor = params.get("cursor").and_then(Value::as_str).and_then(|c| {
            c.split_once('|')
                .map(|(a, b)| (a.to_string(), b.to_string()))
        });

        let mut agg: BTreeMap<(String, String), [u64; 3]> = BTreeMap::new();
        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            let ts = ev.timestamp_ms as i64;
            if ts < since {
                continue;
            }
            if let Some(u) = until
                && ts >= u
            {
                continue;
            }
            let (_, _, result) = classify(&ev.decision, ev.rcode);
            let counts = agg
                .entry((ev.client.clone(), ev.qname.clone()))
                .or_default();
            counts[0] += 1;
            if result == "blocked" {
                counts[1] += 1;
            } else if result == "rewrite" {
                counts[2] += 1;
            }
        }

        let total = if cursor.is_none() {
            Value::from(agg.len() as u64)
        } else {
            Value::Null
        };

        let mut page: Vec<((String, String), [u64; 3])> = agg
            .into_iter()
            .filter(|(k, _)| cursor.as_ref().is_none_or(|cur| k > cur))
            .take(limit + 1)
            .collect();
        let more = page.len() > limit;
        page.truncate(limit);
        let next_cursor = if more {
            page.last().map(|((ip, name), _)| format!("{ip}|{name}"))
        } else {
            None
        };
        let rows: Vec<Value> = page
            .into_iter()
            .map(|((ip, name), c)| json!([ip, name, c[0], c[1], c[2]]))
            .collect();

        json!({ "rows": rows, "next_cursor": next_cursor, "total": total })
    }

    /// Search-domain leak summary (`tags & TAG_SEARCH_LEAK != 0`), matching `pg-querylog`.
    pub fn search_leaks(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let since = params
            .get("since")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms - 24 * 3_600_000);
        let until = params.get("until").and_then(|v| parse_time_ms(v, now_ms));
        let client_filter = params
            .get("client")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_ip_str);
        let limit = params
            .get("limit")
            .and_then(parse_usize_param)
            .unwrap_or(50)
            .clamp(1, 500);

        #[derive(Default)]
        struct NameAcc {
            count: u64,
            clients: BTreeSet<String>,
            max_rcode: Option<u16>,
        }
        #[derive(Default)]
        struct ClientAcc {
            count: u64,
            names: BTreeSet<String>,
            latest_ts: u64,
            example: String,
        }

        let mut total = 0u64;
        let mut by_name: HashMap<String, NameAcc> = HashMap::new();
        let mut by_client: HashMap<String, ClientAcc> = HashMap::new();

        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            if (ev.tags & TAG_SEARCH_LEAK) == 0 {
                continue;
            }
            let ts = ev.timestamp_ms as i64;
            if ts < since {
                continue;
            }
            if let Some(u) = until
                && ts >= u
            {
                continue;
            }
            if let Some(ref c) = client_filter
                && normalize_ip_str(&ev.client) != *c
            {
                continue;
            }
            total += 1;
            let n = by_name.entry(ev.qname.clone()).or_default();
            n.count += 1;
            n.clients.insert(ev.client.clone());
            if let Some(rc) = ev.rcode {
                n.max_rcode = Some(n.max_rcode.map_or(rc, |old| old.max(rc)));
            }

            let c = by_client.entry(ev.client.clone()).or_default();
            c.count += 1;
            c.names.insert(ev.qname.clone());
            if ev.timestamp_ms >= c.latest_ts {
                c.latest_ts = ev.timestamp_ms;
                c.example = ev.qname.clone();
            }
        }

        let mut names_vec: Vec<(String, NameAcc)> = by_name.into_iter().collect();
        names_vec.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(&b.0)));
        names_vec.truncate(limit);

        let mut clients_vec: Vec<(String, ClientAcc)> = by_client.into_iter().collect();
        clients_vec.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(&b.0)));
        clients_vec.truncate(limit);

        let names: Vec<Value> = names_vec
            .into_iter()
            .map(|(name, acc)| {
                let ips: Vec<String> = acc.clients.iter().take(10).cloned().collect();
                json!({
                    "name": name,
                    "count": acc.count,
                    "clients": acc.clients.len(),
                    "client_ips": ips,
                    "rcode": acc.max_rcode,
                })
            })
            .collect();
        let clients: Vec<Value> = clients_vec
            .into_iter()
            .map(|(client, acc)| {
                json!({
                    "client": client,
                    "count": acc.count,
                    "names": acc.names.len(),
                    "example": acc.example,
                })
            })
            .collect();

        json!({ "total": total, "names": names, "clients": clients })
    }

    /// Per-client summary matching `pg-querylog`'s `client_summary`.
    pub fn client_summary(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let client_raw = params
            .get("client")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let client_norm = normalize_ip_str(client_raw);
        let since = params
            .get("since")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms - 24 * 3_600_000);
        let top_n = params
            .get("top")
            .and_then(parse_usize_param)
            .unwrap_or(10)
            .clamp(1, 100);

        let mut total = 0u64;
        let mut blocked = 0u64;
        let mut cached = 0u64;
        let mut error = 0u64;
        let mut rewrite = 0u64;
        let mut distinct: BTreeSet<String> = BTreeSet::new();
        let mut first_ms: Option<u64> = None;
        let mut last_ms: Option<u64> = None;
        let mut lat_sum = 0u128;
        let mut groups: HashMap<String, u64> = HashMap::new();
        let mut qtypes: HashMap<String, u64> = HashMap::new();
        let mut domains: HashMap<String, u64> = HashMap::new();
        let mut blocked_domains: HashMap<String, u64> = HashMap::new();

        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            if (ev.timestamp_ms as i64) < since {
                continue;
            }
            if normalize_ip_str(&ev.client) != client_norm {
                continue;
            }
            total += 1;
            lat_sum += ev.latency_us as u128;
            first_ms = Some(first_ms.map_or(ev.timestamp_ms, |m| m.min(ev.timestamp_ms)));
            last_ms = Some(last_ms.map_or(ev.timestamp_ms, |m| m.max(ev.timestamp_ms)));
            distinct.insert(ev.qname.clone());
            let (_, _, result) = classify(&ev.decision, ev.rcode);
            match result {
                "blocked" => {
                    blocked += 1;
                    *blocked_domains.entry(ev.qname.clone()).or_default() += 1;
                }
                "cached" => cached += 1,
                "error" => error += 1,
                "rewrite" => rewrite += 1,
                _ => {}
            }
            if let Some(ref g) = ev.group {
                *groups.entry(g.clone()).or_default() += 1;
            }
            *qtypes.entry(ev.qtype.to_string()).or_default() += 1;
            *domains.entry(ev.qname.clone()).or_default() += 1;
        }

        let avg_us = if total > 0 {
            Value::from((lat_sum / total as u128) as u64)
        } else {
            Value::Null
        };

        json!({
            "client": client_raw,
            "total": total,
            "blocked": blocked,
            "cached": cached,
            "error": error,
            "rewrite": rewrite,
            "distinct_domains": distinct.len(),
            "first_seen": first_ms.map(format_ts_rfc3339),
            "last_seen": last_ms.map(format_ts_rfc3339),
            "avg_duration_us": avg_us,
            "groups": top_k_json(groups, top_n),
            "qtypes": top_k_json(qtypes, top_n),
            "top_domains": top_k_json(domains, top_n),
            "top_blocked": top_k_json(blocked_domains, top_n),
        })
    }

    /// Upstream latency & win-share breakdown, matching `pg-querylog`'s `upstreams`.
    pub fn upstreams(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let range_str = params.get("range").and_then(Value::as_str).unwrap_or("24h");
        let range_ms = parse_range_ms(range_str).unwrap_or(86_400_000);
        let until = params
            .get("until")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms);
        let since = until - range_ms;
        let bucket =
            params
                .get("bucket")
                .and_then(Value::as_str)
                .unwrap_or(if range_ms > 7 * 86_400_000 {
                    "day"
                } else {
                    "hour"
                });
        let bucket_ms = if bucket == "day" {
            86_400_000
        } else {
            3_600_000
        };

        #[derive(Default)]
        struct UpBucket {
            wins: u64,
            errors: u64,
            latencies: Vec<u32>,
        }

        let mut by_up: BTreeMap<String, BTreeMap<i64, UpBucket>> = BTreeMap::new();
        let mut total_wins = 0u64;
        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            let ts = ev.timestamp_ms as i64;
            if ts < since || ts >= until {
                continue;
            }
            let (stage, _, result) = classify(&ev.decision, ev.rcode);
            if stage != "upstream" {
                continue;
            }
            let Some(ref up) = ev.rule else {
                continue;
            };
            total_wins += 1;
            let b_ts = align_bucket(ts, bucket, bucket_ms);
            let b = by_up
                .entry(up.clone())
                .or_default()
                .entry(b_ts)
                .or_default();
            b.wins += 1;
            if result == "error" {
                b.errors += 1;
            }
            b.latencies.push(ev.latency_us);
        }

        let upstreams: Vec<Value> = by_up
            .into_iter()
            .map(|(u, map)| {
                let mut all_lat: Vec<u32> = Vec::new();
                let mut wins = 0u64;
                let mut lat_sum = 0u128;
                let series: Vec<Value> = map
                    .into_iter()
                    .map(|(t, mut b)| {
                        wins += b.wins;
                        let b_sum: u128 = b.latencies.iter().map(|&x| x as u128).sum();
                        lat_sum += b_sum;
                        all_lat.extend_from_slice(&b.latencies);
                        b.latencies.sort_unstable();
                        json!({
                            "t": t,
                            "wins": b.wins,
                            "errors": b.errors,
                            "failures": 0,
                            "timeouts": 0,
                            "avg_ms": if b.wins > 0 { Value::from(((b_sum as f64 / b.wins as f64) / 10.0).round() / 100.0) } else { Value::Null },
                            "p50_ms": pct_us_to_ms(&b.latencies, 0.50),
                            "p95_ms": pct_us_to_ms(&b.latencies, 0.95),
                            "p99_ms": pct_us_to_ms(&b.latencies, 0.99),
                        })
                    })
                    .collect();
                all_lat.sort_unstable();
                json!({
                    "upstream": u,
                    "wins": wins,
                    "win_share": if total_wins > 0 { (wins as f64 * 10000.0 / total_wins as f64).round() / 10000.0 } else { 0.0 },
                    "failures": 0,
                    "timeouts": 0,
                    "avg_ms": if wins > 0 { Value::from(((lat_sum as f64 / wins as f64) / 10.0).round() / 100.0) } else { Value::Null },
                    "p50_ms": pct_us_to_ms(&all_lat, 0.50),
                    "p95_ms": pct_us_to_ms(&all_lat, 0.95),
                    "p99_ms": pct_us_to_ms(&all_lat, 0.99),
                    "series": series,
                })
            })
            .collect();

        json!({
            "range": range_str,
            "bucket": bucket,
            "since": since,
            "until": until,
            "total_wins": total_wins,
            "upstreams": upstreams,
        })
    }

    /// First-seen `(client, qname)` feed, matching `pg-querylog`'s `new_domains`.
    pub fn new_domains(&self, params: &Value) -> Value {
        let now_ms = current_time_ms();
        let since = params
            .get("since")
            .and_then(|v| parse_time_ms(v, now_ms))
            .unwrap_or(now_ms - 86_400_000);
        let until = params.get("until").and_then(|v| parse_time_ms(v, now_ms));
        let client_filter = params
            .get("client")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_ip_str);
        let result_filter = params
            .get("result")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let domain_filter = params
            .get("domain")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let limit = params
            .get("limit")
            .and_then(parse_usize_param)
            .unwrap_or(100)
            .clamp(1, 1000);
        let burst = params
            .get("burst")
            .and_then(parse_usize_param)
            .unwrap_or(50)
            .max(1);

        let mut seen: HashMap<(String, String), (u64, &'static str)> = HashMap::new();
        let mut oldest_ms: Option<u64> = None;

        let ring = self.ring.read().unwrap();
        for ev in ring.iter() {
            oldest_ms = Some(oldest_ms.map_or(ev.timestamp_ms, |m| m.min(ev.timestamp_ms)));
            if ev.rcode.is_none() || ev.qname.is_empty() {
                continue;
            }
            let (_, _, result) = classify(&ev.decision, ev.rcode);
            let key = (ev.client.clone(), ev.qname.clone());
            seen.entry(key)
                .and_modify(|(ts, res)| {
                    if ev.timestamp_ms < *ts {
                        *ts = ev.timestamp_ms;
                        *res = result;
                    }
                })
                .or_insert((ev.timestamp_ms, result));
        }

        // Count per (client, minute) among first-seen entries in the requested window.
        let mut filtered: Vec<(u64, String, String, &'static str)> = seen
            .into_iter()
            .filter_map(|((client, name), (ts, result))| {
                let ts_i = ts as i64;
                if ts_i < since {
                    return None;
                }
                if let Some(u) = until
                    && ts_i >= u
                {
                    return None;
                }
                if let Some(ref c) = client_filter
                    && normalize_ip_str(&client) != *c
                {
                    return None;
                }
                if let Some(r) = result_filter
                    && result != r
                {
                    return None;
                }
                if let Some(ref d) = domain_filter
                    && !name.contains(d.as_str())
                {
                    return None;
                }
                Some((ts, client, name, result))
            })
            .collect();

        let mut per_min: HashMap<(String, u64), usize> = HashMap::new();
        for (ts, client, _, _) in &filtered {
            *per_min.entry((client.clone(), ts / 60_000)).or_default() += 1;
        }

        filtered.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
        let total = filtered.len();
        filtered.truncate(limit);

        let rows: Vec<Value> = filtered
            .into_iter()
            .map(|(ts, client, name, result)| {
                let mc = per_min
                    .get(&(client.clone(), ts / 60_000))
                    .copied()
                    .unwrap_or(1);
                json!({
                    "first_seen": format_ts_rfc3339(ts),
                    "first_seen_ms": ts,
                    "client": client,
                    "name": name,
                    "result": result,
                    "minute_count": mc,
                    "burst": mc >= burst,
                })
            })
            .collect();

        json!({
            "rows": rows,
            "total": total,
            "burst_threshold": burst,
            "history_start": oldest_ms.map(format_ts_rfc3339),
        })
    }

    /// Return recent blocked events for `client` since `since_unix` (Unix epoch seconds),
    /// newest first, up to `limit`. Used by `warren triage`.
    pub fn recent_blocked_for_client(
        &self,
        client: &str,
        since_unix: u64,
        limit: usize,
    ) -> Vec<LocalQueryEvent> {
        if limit == 0 {
            return Vec::new();
        }
        let since_ms = since_unix.saturating_mul(1000);
        let target = normalize_ip_str(client.trim());
        let ring = self.ring.read().unwrap();
        let mut out: Vec<LocalQueryEvent> = ring
            .iter()
            .filter(|ev| {
                ev.timestamp_ms >= since_ms
                    && normalize_ip_str(&ev.client) == target
                    && classify(&ev.decision, ev.rcode).2 == "blocked"
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms).then(b.id.cmp(&a.id)));
        out.truncate(limit);
        out
    }
}

fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn event_to_search_row(ev: &LocalQueryEvent) -> Value {
    let (stage, action, result) = classify(&ev.decision, ev.rcode);
    let upstream = if stage == "upstream" {
        ev.rule.as_deref()
    } else {
        None
    };
    json!({
        "ts": format_ts_rfc3339(ev.timestamp_ms),
        "client": ev.client,
        "name": ev.qname,
        "qtype": ev.qtype,
        "rcode": ev.rcode,
        "stage": stage,
        "action": action,
        "group": ev.group,
        "upstream": upstream,
        "duration_us": ev.latency_us,
        "answer": ev.answers,
        "result": result,
        "rule": ev.rule,
        "system": (ev.tags & TAG_SYSTEM) != 0,
    })
}

fn current_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn format_ts_rfc3339(ms: u64) -> String {
    jiff::Timestamp::from_millisecond(ms as i64)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn parse_time_ms(v: &Value, now_ms: i64) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return Some(n);
    }
    if let Some(n) = v.as_u64() {
        return Some(n as i64);
    }
    if let Some(s) = v.as_str() {
        let s = s.trim();
        if let Ok(n) = s.parse::<i64>() {
            return Some(n);
        }
        if let Ok(ts) = s.parse::<jiff::Timestamp>() {
            return Some(ts.as_millisecond());
        }
        if let Some(rel) = parse_range_ms(s) {
            return Some(now_ms - rel);
        }
    }
    None
}

fn parse_range_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    let (num, unit_ms) = if let Some(n) = s.strip_suffix('m') {
        (n, 60_000i64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000i64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000i64)
    } else {
        let n = s.strip_suffix('w')?;
        (n, 7 * 86_400_000i64)
    };
    let n: i64 = num.parse().ok()?;
    (1..=3650).contains(&n).then_some(n * unit_ms)
}

fn parse_search_cursor(c: &str) -> Option<(i64, i64)> {
    let (ts, id) = c.split_once('_')?;
    Some((ts.parse().ok()?, id.parse().ok()?))
}

fn parse_u16_param(v: &Value) -> Option<u16> {
    if let Some(n) = v.as_u64() {
        return u16::try_from(n).ok();
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<u16>().ok();
    }
    None
}

fn parse_usize_param(v: &Value) -> Option<usize> {
    if let Some(n) = v.as_u64() {
        return usize::try_from(n).ok();
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<usize>().ok();
    }
    None
}

fn parse_clients_param(v: Option<&Value>) -> Vec<String> {
    let Some(v) = v else { return Vec::new() };
    let raw: Vec<String> = match v {
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    raw.into_iter()
        .take(5)
        .map(|c| normalize_ip_str(&c))
        .collect()
}

fn normalize_ip_str(s: &str) -> String {
    s.parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| s.to_string())
}

fn align_bucket(ts_ms: i64, bucket: &str, bucket_ms: i64) -> i64 {
    if bucket == "week" {
        // Align to Monday 00:00 UTC (1970-01-01 was Thursday = offset 3 days).
        const THREE_DAYS: i64 = 3 * 86_400_000;
        ((ts_ms + THREE_DAYS).div_euclid(bucket_ms) * bucket_ms) - THREE_DAYS
    } else {
        ts_ms.div_euclid(bucket_ms) * bucket_ms
    }
}

fn top_k_json(counts: HashMap<String, u64>, k: usize) -> Vec<Value> {
    let mut pairs: Vec<(String, u64)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    pairs.truncate(k);
    pairs
        .into_iter()
        .map(|(key, count)| json!({ "key": key, "count": count }))
        .collect()
}

fn pct_us_to_ms(sorted_us: &[u32], q: f64) -> Value {
    if sorted_us.is_empty() {
        return Value::Null;
    }
    let idx = ((sorted_us.len() - 1) as f64 * q).round() as usize;
    let us = sorted_us[idx.min(sorted_us.len() - 1)] as f64;
    Value::from((us / 10.0).round() / 100.0)
}

fn qtype_label(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(max_entries: usize) -> LocalQueryLogConfig {
        LocalQueryLogConfig {
            enabled: true,
            max_entries,
            persist: false,
            exclude_clients: vec![],
            exclude_domains: vec![],
            anonymize_client_ip: false,
        }
    }

    fn make_ev(
        ts_ms: u64,
        client: &str,
        qname: &str,
        decision: &str,
        rcode: Option<u16>,
    ) -> LocalQueryEvent {
        LocalQueryEvent {
            id: 0,
            timestamp_ms: ts_ms,
            client: client.into(),
            qname: qname.into(),
            qtype: 1,
            rcode,
            answers: vec!["93.184.216.34".into()],
            decision: decision.into(),
            rule: Some("rule1".into()),
            group: Some("lan".into()),
            latency_us: 1500,
            tags: 0,
        }
    }

    #[test]
    fn privacy_filter_skips_clients_and_suffix_domains_and_anonymizes() {
        let cfg = LocalQueryLogConfig {
            enabled: true,
            max_entries: 100,
            persist: false,
            exclude_clients: vec![
                "10.0.0.0/24".parse().unwrap(),
                "fd00::1/128".parse().unwrap(),
            ],
            exclude_domains: vec!["Local.Internal.".into()],
            anonymize_client_ip: true,
        };
        let f = PrivacyFilter::from_config(&cfg);
        assert!(!f.is_noop());

        assert!(f.should_skip("10.0.0.42".parse().unwrap(), "example.com"));
        assert!(!f.should_skip("10.0.1.42".parse().unwrap(), "example.com"));
        assert!(f.should_skip("fd00::1".parse().unwrap(), "example.com"));
        assert!(f.should_skip("192.168.1.5".parse().unwrap(), "app.local.internal."));
        assert!(f.should_skip("192.168.1.5".parse().unwrap(), "local.internal"));
        assert!(!f.should_skip("192.168.1.5".parse().unwrap(), "notlocal.internal"));

        assert_eq!(
            f.anonymize("192.168.5.42".parse().unwrap()),
            "192.168.5.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            f.anonymize("2001:db8:abcd:1234:5678::9".parse().unwrap()),
            "2001:db8:abcd::".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn ring_buffer_bounds_and_privacy_on_record() {
        let mut cfg = test_cfg(3);
        cfg.exclude_domains = vec!["secret.lan".into()];
        cfg.anonymize_client_ip = true;
        let log = LocalQueryLog::in_memory(&cfg);

        log.record(make_ev(
            1000,
            "192.168.1.55",
            "secret.lan",
            "upstream:no error",
            Some(0),
        ));
        assert_eq!(log.len(), 0);

        for i in 1..=5u64 {
            log.record(make_ev(
                i * 1000,
                "192.168.1.55",
                &format!("h{i}.example.com"),
                "cache:hit",
                Some(0),
            ));
        }
        assert_eq!(log.len(), 3);
        let res = log.search(&json!({ "limit": 10 }));
        let rows = res["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["name"], "h5.example.com");
        assert_eq!(rows[0]["client"], "192.168.1.0");
        assert_eq!(rows[2]["name"], "h3.example.com");
    }

    #[test]
    fn search_filters_and_cursor_pagination() {
        let log = LocalQueryLog::in_memory(&test_cfg(100));
        let mut e1 = make_ev(
            1_700_000_001_000,
            "10.0.0.1",
            "ads.tracker.test",
            "blocking:nxdomain",
            Some(3),
        );
        e1.rule = Some("hagezi".into());
        e1.qtype = 28;
        let mut e2 = make_ev(
            1_700_000_002_000,
            "10.0.0.2",
            "ok.example.com",
            "cache:hit",
            Some(0),
        );
        e2.tags = TAG_SYSTEM;
        let e3 = make_ev(
            1_700_000_003_000,
            "10.0.0.1",
            "sub.ads.tracker.test",
            "blocking:nxdomain",
            Some(3),
        );
        log.record(e1);
        log.record(e2);
        log.record(e3);

        // Exclude system traffic.
        let r = log.search(&json!({ "exclude_system": true }));
        assert_eq!(r["rows"].as_array().unwrap().len(), 2);

        // Suffix match & qtype filter.
        let r = log.search(&json!({ "domain": "*.tracker.test", "qtype": 28 }));
        assert_eq!(r["rows"].as_array().unwrap().len(), 1);
        assert_eq!(r["rows"][0]["name"], "ads.tracker.test");
        assert_eq!(r["rows"][0]["result"], "blocked");

        // Cursor pagination (page size 1 over 3 rows).
        let p1 = log.search(&json!({ "limit": 1 }));
        assert_eq!(p1["rows"][0]["name"], "sub.ads.tracker.test");
        let cur1 = p1["next_cursor"].as_str().unwrap();
        let p2 = log.search(&json!({ "limit": 1, "cursor": cur1 }));
        assert_eq!(p2["rows"][0]["name"], "ok.example.com");
        let cur2 = p2["next_cursor"].as_str().unwrap();
        let p3 = log.search(&json!({ "limit": 1, "cursor": cur2 }));
        assert_eq!(p3["rows"][0]["name"], "ads.tracker.test");
        assert!(p3["next_cursor"].is_null());
    }

    #[test]
    fn stats_trends_pairs_leaks_and_triage_helper() {
        let now = current_time_ms() as u64;
        let log = LocalQueryLog::in_memory(&test_cfg(100));
        log.record(make_ev(
            now - 20_000,
            "10.0.0.1",
            "ads.test",
            "blocking:nxdomain",
            Some(3),
        ));
        log.record(make_ev(
            now - 10_000,
            "10.0.0.1",
            "ads.test",
            "blocking:nxdomain",
            Some(3),
        ));
        log.record(make_ev(
            now - 5_000,
            "10.0.0.2",
            "ok.test",
            "cache:hit",
            Some(0),
        ));
        let mut leak = make_ev(
            now - 2_000,
            "10.0.0.2",
            "google.com.lan",
            "upstream:nxdomain",
            Some(3),
        );
        leak.tags = TAG_SEARCH_LEAK;
        log.record(leak);

        let st = log.stats(&json!({ "since": now - 60_000, "bucket": "1m" }));
        assert_eq!(st["totals"]["total"], 4);
        assert_eq!(st["totals"]["blocked"], 2);
        assert_eq!(st["totals"]["cached"], 1);
        assert_eq!(st["block_rate"], 50.0);
        assert_eq!(st["unique_clients"], 2);
        assert_eq!(st["top_blocked"][0]["key"], "ads.test");
        assert_eq!(st["top_blocked"][0]["count"], 2);
        assert_eq!(st["by_qtype"]["A"], 4);

        let tr = log.trends(&json!({ "range": "24h", "bucket": "hour" }));
        assert_eq!(tr["totals"]["total"], 4);
        assert_eq!(tr["totals"]["blocked"], 2);
        assert!(!tr["series"].as_array().unwrap().is_empty());

        let pr = log.pairs(&json!({ "since": now - 60_000, "limit": 2 }));
        assert_eq!(pr["total"], 3);
        assert_eq!(pr["rows"].as_array().unwrap().len(), 2);
        let cur = pr["next_cursor"].as_str().unwrap();
        let pr2 = log.pairs(&json!({ "since": now - 60_000, "limit": 2, "cursor": cur }));
        assert_eq!(pr2["rows"].as_array().unwrap().len(), 1);
        assert!(pr2["next_cursor"].is_null());

        let lk = log.search_leaks(&json!({ "since": now - 60_000 }));
        assert_eq!(lk["total"], 1);
        assert_eq!(lk["names"][0]["name"], "google.com.lan");
        assert_eq!(lk["clients"][0]["client"], "10.0.0.2");

        let blocked_recent = log.recent_blocked_for_client("10.0.0.1", (now - 60_000) / 1000, 10);
        assert_eq!(blocked_recent.len(), 2);
        assert_eq!(blocked_recent[0].qname, "ads.test");
    }

    #[test]
    fn jsonl_persistence_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "warren-qlog-{}-{}",
            std::process::id(),
            current_time_ms()
        ));
        let mut cfg = test_cfg(10);
        cfg.persist = true;
        let log = LocalQueryLog::new(&cfg, &dir);
        log.record(make_ev(
            1_700_000_000_000,
            "10.0.0.9",
            "persisted.example",
            "rewrite:answer",
            Some(0),
        ));
        log.save().unwrap();

        let log2 = LocalQueryLog::new(&cfg, &dir);
        assert_eq!(log2.load().unwrap(), 1);
        let r = log2.search(&json!({}));
        assert_eq!(r["rows"][0]["name"], "persisted.example");
        assert_eq!(r["rows"][0]["result"], "rewrite");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reconfigure_and_load_from_scrub_and_mask_retained_entries() {
        let dir = std::env::temp_dir().join(format!(
            "warren-qlog-privacy-{}-{}",
            std::process::id(),
            current_time_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut open_cfg = test_cfg(10);
        open_cfg.persist = true;
        let log = LocalQueryLog::new(&open_cfg, &dir);
        log.record(make_ev(
            1_700_000_001_000,
            "10.0.0.42",
            "public.example.com",
            "cache:hit",
            Some(0),
        ));
        log.record(make_ev(
            1_700_000_002_000,
            "192.168.1.55",
            "app.secret.lan",
            "upstream:noerror",
            Some(0),
        ));
        log.record(make_ev(
            1_700_000_003_000,
            "192.168.1.99",
            "keep.example.com",
            "cache:hit",
            Some(0),
        ));
        log.save().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(dir.join(QUERYLOG_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                dir_mode, 0o700,
                "newly created querylog dir should be 0o700"
            );
            assert_eq!(file_mode, 0o600, "persisted querylog file should be 0o600");
        }

        // Tighten privacy via reconfigure(): excluded client & domain entries are dropped
        // immediately, and remaining client IPs are anonymized in place.
        let mut strict_cfg = test_cfg(10);
        strict_cfg.persist = true;
        strict_cfg.exclude_clients = vec!["10.0.0.0/24".parse().unwrap()];
        strict_cfg.exclude_domains = vec!["secret.lan".into()];
        strict_cfg.anonymize_client_ip = true;

        log.reconfigure(&strict_cfg);
        assert_eq!(log.len(), 1);
        let r = log.search(&json!({ "limit": 10 }));
        let rows = r["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], "keep.example.com");
        assert_eq!(rows[0]["client"], "192.168.1.0");

        // Restoring the unredacted JSONL file under strict_cfg via load_from() must also
        // drop excluded entries and mask client IPs.
        let restored = LocalQueryLog::new(&strict_cfg, &dir);
        assert_eq!(restored.load_from(&dir.join(QUERYLOG_FILENAME)).unwrap(), 1);
        let r2 = restored.search(&json!({ "limit": 10 }));
        let rows2 = r2["rows"].as_array().unwrap();
        assert_eq!(rows2.len(), 1);
        assert_eq!(rows2[0]["name"], "keep.example.com");
        assert_eq!(rows2[0]["client"], "192.168.1.0");

        std::fs::remove_dir_all(&dir).ok();
    }
}
