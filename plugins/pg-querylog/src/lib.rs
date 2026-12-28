//! Query log to PostgreSQL. Receives `query-log.batch` events from warren and inserts them
//! with one multi-row INSERT per batch over plain TCP (`wasi:sockets` via `capabilities.allow_net`)
//! or PostgreSQL TLS (`SSLRequest` via `warren:plugin/tls`, configured with `sslmode`).
//!
//! Retention: `rules.refresh` (hooks.rules.interval_secs, e.g. 3600) deletes rows older than
//! `retention_days`. The table is created on first use when `create_table` is true.
//!
//! Control methods (`warren plugin call pg-querylog <method>`):
//! - `search`, `stats`, `client_summary`: query-history read API for the web UI (see
//!   PLUGINS.md; params/results are a stable JSON contract). `stats` also carries the
//!   plugin counters below.
//! - `search_leaks`: leaked `<fqdn>.<search suffix>` names and the clients sending them (tag bit 2).
//! - `system_minutes`: per-minute counts and latency for aggregated system traffic.
//! - `pairs`: distinct (client, qname) with counts over a window, for the impact simulator.
//! - `status`: delivery counters and the last error (no database access). `write_attempts`
//!   includes reconnects; `failed_batches` counts only final failures. `inserted` and
//!   `retry_committed_rows` count acknowledged raw rows, not unique rows. Host replay
//!   is a new batch, not a reconnect. `replay_risk_events` is exposure, not duplicates.
//! - `prune`: run retention now.
//! - `count`: rows in the table.
//! - `rule_hits`: hit count + last hit per rule spec since a time (stale-rule cleanup;
//!   `{since, rules: [{id, stage?, rule?, group?, domain?, matching?, exclude_stages?}]}` ->
//!   `{hits: [{id, hits, hits_since, last_hit_ms}], oldest_ms, retention_days}`).
//! - `trends`, `upstreams`, `new_domains`: analytics over the schema v3 rollup tables
//!   (see `rollup.rs`); `rollup`: run the incremental rollup now.
//!
//! Rollups are maintained by the `rules.refresh` tick (and before an analytics read when the
//! last run is older than a minute), never per query. `events.on` stores `upstream-failed`
//! events (already rate limited by the host) for error/timeout history.

mod pg;
mod query;
mod rollup;
mod system;

use std::cell::RefCell;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;
use warren_plugin_sdk::log;
use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["host", "db", "user"],
  "properties": {
    "host": { "type": "string", "minLength": 1, "description": "PostgreSQL host: IP literal or name (e.g. a docker container name). host:port must be listed in capabilities.allow_net; names are resolved by warren via net.resolve on every (re)connect." },
    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 5432 },
    "db": { "type": "string" },
    "user": { "type": "string" },
    "table": { "type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?$", "default": "warren_querylog" },
    "retention_days": { "type": "integer", "minimum": 0, "default": 30, "description": "Rows older than this are deleted on each rules.refresh tick. 0 = keep forever." },
    "rollup_retention_days": { "type": "integer", "minimum": 0, "default": 400, "description": "Hourly/daily rollups, first-seen pairs and upstream events older than this are deleted. Keep it longer than retention_days. 0 = keep forever." },
    "system_logging": {
      "type": "object", "additionalProperties": false,
      "description": "Only applies to events tagged by stats.system. Sample and aggregate always retain errors and slow queries as raw rows.",
      "properties": {
        "mode": { "type": "string", "enum": ["all", "sample", "errors", "aggregate", "off"], "default": "all" },
        "sample_percent": { "type": "integer", "minimum": 0, "maximum": 100, "default": 10 },
        "slow_ms": { "type": "integer", "minimum": 0, "maximum": 4294967295, "default": 1000, "description": "Slow threshold (inclusive); 0 disables." }
      }
    },
    "create_table": { "type": "boolean", "default": true },
    "connect_timeout_ms": { "type": "integer", "minimum": 100, "default": 3000 },
    "sslmode": {
      "type": "string",
      "enum": ["disable", "prefer", "require", "verify-ca", "verify-full"],
      "default": "disable",
      "description": "PostgreSQL TLS mode (SSLRequest). disable = plain TCP; prefer = try TLS then fall back to plain TCP if the server rejects SSL; require = TLS without certificate verification (or pinned via capabilities.tls_pins); verify-ca = verify WebPKI CA chain (or tls_pins); verify-full = verify WebPKI CA chain and hostname (or tls_pins)."
    },
    "ssl_sni": {
      "type": "string",
      "minLength": 1,
      "description": "Optional TLS SNI / hostname override (useful with sslmode=verify-full when connecting by IP or internal service name)."
    }
  }
}"#;

fn d_port() -> u16 {
    5432
}
fn d_table() -> String {
    "warren_querylog".into()
}
fn d_ret() -> u32 {
    30
}
fn d_rret() -> u32 {
    400
}
fn yes() -> bool {
    true
}
fn d_to() -> u64 {
    3000
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    host: String,
    #[serde(default = "d_port")]
    port: u16,
    db: String,
    user: String,
    #[serde(default = "d_table")]
    table: String,
    #[serde(default)]
    system_logging: system::Policy,
    #[serde(default = "d_ret")]
    retention_days: u32,
    #[serde(default = "d_rret")]
    rollup_retention_days: u32,
    #[serde(default = "yes")]
    create_table: bool,
    #[serde(default = "d_to")]
    connect_timeout_ms: u64,
    #[serde(default)]
    sslmode: pg::SslMode,
    #[serde(default)]
    ssl_sni: Option<String>,
}

#[derive(Default)]
struct St {
    cfg: Option<Cfg>,
    conn: Option<pg::Conn>,
    table_ready: bool,
    delivery: Delivery,
    inserted: u64,
    system_raw: u64,
    system_skipped: u64,
    system_aggregated: u64,
    failed: u64,
    pruned: u64,
    rollup_at_ms: i64,
    last_error: Option<String>,
}

#[derive(Default)]
struct Delivery {
    write_attempts: u64,
    failed_attempts: u64,
    failed_batches: u64,
    committed_batches: u64,
    retry_attempts: u64,
    retry_committed_batches: u64,
    retry_committed_rows: u64,
    replay_risk_batches: u64,
    replay_risk_events: u64,
    last_success_ms: Option<i64>,
}

fn count(total: &mut u64, name: &str, n: u64) {
    *total += n;
    host::counter(name, &[], n);
}

impl St {
    fn write_batch(&mut self, batch: &system::Batch) -> Result<(), String> {
        let raw = batch.raw_count();
        let events = raw + batch.aggregated;
        if events == 0 {
            return Ok(());
        }
        let mut attempts = Attempts::default();
        let result = run_with_conn(self, &mut attempts, |c, cfg| batch.write(c, &cfg.table));
        let d = &mut self.delivery;
        count(&mut d.write_attempts, "write_attempts", attempts.total);
        if attempts.total > 1 {
            count(&mut d.retry_attempts, "retry_attempts", 1);
        }
        if attempts.replay_risk {
            count(&mut d.replay_risk_batches, "replay_risk_batches", 1);
            count(&mut d.replay_risk_events, "replay_risk_events", events);
        }
        let failures = attempts.total - u64::from(result.is_ok());
        if failures > 0 {
            count(&mut d.failed_attempts, "failed_attempts", failures);
        }
        if let Err(e) = result {
            count(&mut d.failed_batches, "failed_batches", 1);
            count(&mut self.failed, "rows_failed", events);
            self.last_error = Some(e.clone());
            self.conn = None;
            return Err(e);
        }
        count(&mut d.committed_batches, "committed_batches", 1);
        if attempts.total > 1 {
            count(&mut d.retry_committed_batches, "retry_committed_batches", 1);
            count(&mut d.retry_committed_rows, "retry_committed_rows", raw);
        }
        let now = host_now_ms();
        d.last_success_ms = Some(now);
        host::gauge("last_success_ms", &[], now as f64);
        if raw > 0 {
            count(&mut self.inserted, "rows_inserted", raw);
        }
        Ok(())
    }
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::default());
}

fn valid_ident(t: &str) -> bool {
    !t.is_empty()
        && t.split('.').count() <= 2
        && t.split('.').all(|p| p.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

fn table_exists(c: &mut pg::Conn, table: String) -> Result<bool, String> {
    let r = c.query_params("SELECT to_regclass($1)::text", &[Some(table)])?;
    Ok(r.rows.first().and_then(|r| r.first()).and_then(|v| v.as_deref()).is_some())
}

/// Avoid taking the DDL lock or running the v2 backfill on every fresh `rules.refresh` instance.
fn schema_current(c: &mut pg::Conn, table: &str) -> Result<bool, String> {
    if !table_exists(c, format!("{table}_meta"))? {
        return Ok(false);
    }
    Ok(rollup::schema_version(c, table)?.is_some_and(|v| v >= rollup::SCHEMA_VERSION))
}

fn ensure_table(c: &mut pg::Conn, cfg: &Cfg) -> Result<(), String> {
    let table = &cfg.table;
    let aggregate = cfg.system_logging.mode == system::Mode::Aggregate;
    if schema_current(c, table)? && (!aggregate || table_exists(c, format!("{table}_system_minutes"))?) {
        return Ok(());
    }
    // Several instances (log, events, control) may connect at once: serialize the
    // idempotent migration, since concurrent CREATE ... IF NOT EXISTS can still collide.
    c.query("SELECT pg_advisory_lock(7346217801)")?;
    let r = (|| -> Result<(), String> {
        // Optional, independent of schema v3: existing installations can opt in later.
        if aggregate {
            c.query(&format!(
                "CREATE TABLE IF NOT EXISTS {table}_system_minutes (
                    ts timestamptz PRIMARY KEY, total bigint NOT NULL CHECK (total > 0),
                    latency_sum_us bigint NOT NULL, latency_max_us bigint NOT NULL)"
            ))?;
        }
        if schema_current(c, table)? {
            return Ok(());
        }
        for stmt in query::ddl(table).iter().chain(rollup::ddl(table).iter()) {
            c.query(stmt)?;
        }
        // Trigram index speeds up substring search; optional (needs pg_trgm + privileges).
        for stmt in query::trigram_ddl(table) {
            if let Err(e) = c.query(&stmt) {
                log::info(format!("pg_trgm index skipped: {e}"));
                break;
            }
        }
        Ok(())
    })();
    let unlock = c.query("SELECT pg_advisory_unlock(7346217801)");
    r?;
    unlock?;
    Ok(())
}

/// Run `f` with a live connection (connect lazily, reconnect once on failure).
fn with_conn<T>(st: &mut St, f: impl Fn(&mut pg::Conn, &Cfg) -> Result<T, String>) -> Result<T, String> {
    run_with_conn(st, &mut Attempts::default(), f)
}

#[derive(Default)]
struct Attempts {
    total: u64,
    replay_risk: bool,
}

fn run_with_conn<T>(st: &mut St, attempts: &mut Attempts, f: impl Fn(&mut pg::Conn, &Cfg) -> Result<T, String>) -> Result<T, String> {
    let cfg = st.cfg.clone().ok_or("not initialized")?;
    for attempt in 0..2 {
        attempts.total += 1;
        if st.conn.is_none() {
            let pw = host::secret("password").unwrap_or_default();
            let pw = pw.trim_end_matches(['\n', '\r']);
            let timeout = Duration::from_millis(cfg.connect_timeout_ms);
            let mut c = pg::Conn::connect(
                &cfg.host,
                cfg.port,
                &cfg.user,
                pw,
                &cfg.db,
                timeout,
                cfg.sslmode,
                cfg.ssl_sni.as_deref(),
            )?;
            if cfg.create_table && !st.table_ready {
                ensure_table(&mut c, &cfg)?;
            }
            st.table_ready = true;
            st.conn = Some(c);
        }
        let c = st.conn.as_mut().expect("connected");
        let before = c.idle_completions();
        match f(c, &cfg) {
            Ok(v) => return Ok(v),
            Err(e) => {
                // Drop `st.conn` on ANY Postgres protocol/connection error so framing or
                // stream desyncs never poison subsequent calls; keep it on pure input
                // validation errors where `Conn` was never broken.
                let retryable = c.is_retryable();
                // Lost replies are uncertain. A multi-chunk raw batch can also
                // have an acknowledged autocommit prefix before a SQL rejection.
                // Neither connect failures nor rolled-back statements count.
                attempts.replay_risk |= c.reply_uncertain() || c.idle_completions() != before;
                if c.is_broken() {
                    st.conn = None;
                }
                if attempt == 0 && retryable {
                    continue;
                }
                return Err(e);
            }
        }
    }
    unreachable!()
}

fn prune(st: &mut St) -> Result<u64, String> {
    let days = st.cfg.as_ref().map(|c| c.retention_days).unwrap_or(0);
    if days == 0 {
        return Ok(0);
    }
    let r = with_conn(st, |c, cfg| {
        let table = &cfg.table;
        let cutoff = format!("ts < now() - interval '{days} days'");
        let mut sql = format!("DELETE FROM {table} WHERE {cutoff}");
        if cfg.system_logging.mode == system::Mode::Aggregate {
            sql.push_str(&format!("; DELETE FROM {table}_system_minutes WHERE {cutoff}"));
        }
        c.query(&sql)
    })?;
    let n: u64 = r.tags.iter().filter_map(|t| t.strip_prefix("DELETE ")?.parse::<u64>().ok()).sum();
    st.pruned += n;
    Ok(n)
}

/// Incremental rollup, then rollup retention (refresh tick and `rollup`).
fn do_rollup(st: &mut St) -> Result<serde_json::Value, String> {
    let days = st.cfg.as_ref().map(|c| c.rollup_retention_days).unwrap_or(0);
    let mut v = with_conn(st, |c, cfg| rollup::run(c, &cfg.table))?;
    if v.get("skipped").and_then(|x| x.as_bool()) == Some(true) {
        v["pruned"] = 0u64.into();
    } else {
        v["pruned"] = with_conn(st, |c, cfg| rollup::prune(c, &cfg.table, days))?.into();
    }
    st.rollup_at_ms = host_now_ms();
    Ok(v)
}

/// Before an analytics read: refresh rollups when older than a minute (cheap: only the
/// current hour and rows since the last first-seen watermark are scanned).
fn fresh(st: &mut St) -> Result<(), String> {
    if host_now_ms() - st.rollup_at_ms > 60_000 {
        do_rollup(st)?;
    }
    Ok(())
}

struct P;

impl Plugin for P {
    // `QueryLogExt` (tags) on current hosts; older hosts fall back to `QueryLog` (tags = 0).
    const HOOKS: &'static [Hook] = &[Hook::QueryLog, Hook::QueryLogExt, Hook::Rules, Hook::Events, Hook::Control];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let cfg: Cfg = parse_config(&config)?;
        if !valid_ident(&cfg.table) {
            return Err(format!("invalid table name {:?}", cfg.table));
        }
        if cfg.system_logging.sample_percent > 100 {
            return Err("system_logging.sample_percent must be 0..100".into());
        }
        // PostgreSQL silently truncates each identifier at 63 bytes, risking collisions.
        if cfg.system_logging.mode == system::Mode::Aggregate {
            let derived = format!("{}_system_minutes", cfg.table);
            if derived.split('.').any(|part| part.len() > 63) {
                return Err(format!("schema or table name too long for {derived}"));
            }
        }
        // IP literal or host name; names resolve at connect time (net.resolve is not
        // available in init).
        let h = cfg.host.trim_start_matches('[').trim_end_matches(']');
        if h.parse::<IpAddr>().is_err() && !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
            return Err(format!("host must be an IP literal or a host name, got {:?}", cfg.host));
        }
        if cfg.ssl_sni.as_deref().is_some_and(|s| s.trim().is_empty()) {
            return Err("ssl_sni must not be empty".into());
        }
        ST.with(|s| {
            let mut s = s.borrow_mut();
            s.conn = None;
            s.table_ready = false;
            s.cfg = Some(cfg);
        });
        Ok(Filters::default())
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        Self::log_batch_tagged(events.into_iter().map(|event| TaggedEvent { event, tags: 0 }).collect())
    }

    fn log_batch_tagged(events: Vec<TaggedEvent>) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        ST.with(|s| {
            let mut s = s.borrow_mut();
            let policy = s.cfg.as_ref().ok_or("not initialized")?.system_logging;
            let batch = system::Batch::new(events, policy);
            s.write_batch(&batch)?;
            s.system_raw += batch.system_raw;
            s.system_skipped += batch.skipped;
            s.system_aggregated += batch.aggregated;
            Ok(())
        })
    }

    /// Retention + rollup tick. Publishes no rules.
    fn refresh() -> Result<Vec<Rule>, String> {
        ST.with(|s| {
            let mut s = s.borrow_mut();
            match prune(&mut s).and_then(|n| do_rollup(&mut s).map(|_| n)) {
                Ok(n) => {
                    if n > 0 {
                        log::info(format!("retention: deleted {n} rows"));
                    }
                    Ok(vec![])
                }
                Err(e) => {
                    s.last_error = Some(e.clone());
                    s.conn = None;
                    Err(e)
                }
            }
        })
    }

    fn on_event(e: Event) {
        if e.kind != EventKind::UpstreamFailed {
            return;
        }
        ST.with(|s| {
            let mut s = s.borrow_mut();
            if let Err(err) = with_conn(&mut s, |c, cfg| rollup::insert_event(c, &cfg.table, e.timestamp_ms, "upstream-failed", &e.subject, &e.detail)) {
                s.last_error = Some(err);
                s.conn = None;
            }
        });
    }

    fn control(method: String, params: String) -> Result<String, String> {
        ST.with(|s| {
            let mut s = s.borrow_mut();
            let status = |s: &St| {
                let d = &s.delivery;
                serde_json::json!({
                    "write_attempts": d.write_attempts, "failed_attempts": d.failed_attempts,
                    "failed_batches": d.failed_batches, "committed_batches": d.committed_batches,
                    "retry_attempts": d.retry_attempts, "retry_committed_batches": d.retry_committed_batches,
                    "retry_committed_rows": d.retry_committed_rows, "last_success_ms": d.last_success_ms,
                    "replay_risk_batches": d.replay_risk_batches, "replay_risk_events": d.replay_risk_events,
                    "inserted": s.inserted, "failed": s.failed, "pruned": s.pruned,
                    "system_raw": s.system_raw, "system_skipped": s.system_skipped, "system_aggregated": s.system_aggregated,
                    "connected": s.conn.is_some(), "last_error": s.last_error,
                })
            };
            let now = host_now_ms();
            let v = match method.as_str() {
                "status" => status(&s),
                "system_minutes" => {
                    if !s.cfg.as_ref().is_some_and(|cfg| cfg.system_logging.mode == system::Mode::Aggregate) {
                        return Err("system_minutes requires system_logging.mode = aggregate".into());
                    }
                    with_conn(&mut s, |c, cfg| query::system_minutes(c, &cfg.table, &params, now))?
                }
                "stats" => {
                    let r = with_conn(&mut s, |c, cfg| query::stats(c, &cfg.table, &params, now));
                    let mut v = match r {
                        Ok(v) => v,
                        // Without params this used to be the counters call: keep it working offline.
                        Err(e) if params.trim().is_empty() || params.trim() == "null" => serde_json::json!({ "error": e }),
                        Err(e) => return Err(e),
                    };
                    if let (Some(o), serde_json::Value::Object(st)) = (v.as_object_mut(), status(&s)) {
                        o.extend(st);
                    }
                    v
                }
                "rule_hits" => {
                    let mut v = with_conn(&mut s, |c, cfg| query::rule_hits(c, &cfg.table, &params))?;
                    v["retention_days"] = s.cfg.as_ref().map(|c| c.retention_days).unwrap_or(0).into();
                    v
                }
                "search" => with_conn(&mut s, |c, cfg| query::search(c, &cfg.table, &params))?,
                "client_summary" => with_conn(&mut s, |c, cfg| query::client_summary(c, &cfg.table, &params, now))?,
                "pairs" => with_conn(&mut s, |c, cfg| query::pairs(c, &cfg.table, &params, now))?,
                "search_leaks" => with_conn(&mut s, |c, cfg| query::search_leaks(c, &cfg.table, &params, now))?,
                "answer_ips" => with_conn(&mut s, |c, cfg| query::answer_ips(c, &cfg.table, &params, now))?,
                "prune" => serde_json::json!({ "deleted": prune(&mut s)? }),
                "rollup" => do_rollup(&mut s)?,
                "trends" => {
                    fresh(&mut s)?;
                    with_conn(&mut s, |c, cfg| rollup::trends(c, &cfg.table, &params, now))?
                }
                "upstreams" => {
                    fresh(&mut s)?;
                    with_conn(&mut s, |c, cfg| rollup::upstreams(c, &cfg.table, &params, now))?
                }
                "new_domains" => {
                    fresh(&mut s)?;
                    with_conn(&mut s, |c, cfg| rollup::new_domains(c, &cfg.table, &params, now))?
                }
                "count" => {
                    let r = with_conn(&mut s, |c, cfg| c.query(&format!("SELECT count(*) FROM {}", cfg.table)))?;
                    let n: u64 = r.rows.first().and_then(|r| r.first()).cloned().flatten().and_then(|n| n.parse().ok()).unwrap_or(0);
                    serde_json::json!({ "rows": n })
                }
                m => return Err(format!("unknown method {m} (search, stats, system_minutes, client_summary, pairs, answer_ips, search_leaks, rule_hits, trends, upstreams, new_domains, status, prune, rollup, count)")),
            };
            Ok(v.to_string())
        })
    }
}

warren_plugin_sdk::export!(P);

fn host_now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_config_validation() {
        use serde_json::json;
        let init = |table: &str, policy| {
            let cfg = json!({"host":"127.0.0.1", "db":"dns", "user":"warren", "table":table, "system_logging":policy});
            P::init(cfg.to_string())
        };
        for policy in [
            json!({"mode":"unknown"}),
            json!({"sample_percent":101}),
            json!({"sample_percent":-1}),
            json!({"slow_ms":-1}),
            json!({"slow_ms":1.5}),
            json!({"slow_us":1}),
        ] {
            assert!(init("audit.qlog", policy.clone()).is_err(), "{policy}");
        }
        let aggregate = json!({"mode":"aggregate"});
        for table in ["bad.name.table", "audit.q;drop", "audit.", &format!("{}.qlog", "s".repeat(64)), &"q".repeat(49)] {
            assert!(init(table, aggregate.clone()).is_err(), "{table}");
        }
        // The opt-in suffix must not restrict old configurations.
        assert!(init(&"q".repeat(49), json!({})).is_ok());
        assert!(init(&format!("audit.{}", "q".repeat(48)), aggregate).is_ok());
    }

    #[test]
    fn schema_declares_sslmode_and_ssl_sni() {
        let schema: serde_json::Value = serde_json::from_str(SCHEMA).expect("valid JSON schema");
        let props = schema["properties"].as_object().expect("properties object");
        let sslmode = &props["sslmode"];
        assert_eq!(sslmode["type"], "string");
        assert_eq!(sslmode["default"], "disable");
        assert_eq!(
            sslmode["enum"],
            serde_json::json!(["disable", "prefer", "require", "verify-ca", "verify-full"])
        );
        let ssl_sni = &props["ssl_sni"];
        assert_eq!(ssl_sni["type"], "string");
        assert_eq!(ssl_sni["minLength"], 1);
    }

    #[test]
    fn cfg_parses_sslmode_and_validates_init() {
        // Default sslmode is disable and ssl_sni is None.
        let base = r#"{"host":"127.0.0.1","db":"warren","user":"warren"}"#;
        let cfg: Cfg = parse_config(base).unwrap();
        assert_eq!(cfg.sslmode, pg::SslMode::Disable);
        assert_eq!(cfg.ssl_sni, None);
        assert!(P::init(base.into()).is_ok());

        for (mode, expected) in [
            ("disable", pg::SslMode::Disable),
            ("prefer", pg::SslMode::Prefer),
            ("require", pg::SslMode::Require),
            ("verify-ca", pg::SslMode::VerifyCa),
            ("verify-full", pg::SslMode::VerifyFull),
        ] {
            let j = serde_json::json!({
                "host": "db.internal",
                "port": 5432,
                "db": "warren",
                "user": "warren",
                "sslmode": mode,
                "ssl_sni": "pg.example.com"
            })
            .to_string();
            let cfg: Cfg = parse_config(&j).unwrap();
            assert_eq!(cfg.sslmode, expected);
            assert_eq!(cfg.ssl_sni.as_deref(), Some("pg.example.com"));
            assert!(P::init(j).is_ok());
        }

        // Invalid sslmode rejected.
        let bad_mode = r#"{"host":"127.0.0.1","db":"warren","user":"warren","sslmode":"bogus"}"#;
        assert!(P::init(bad_mode.into()).is_err());

        // Blank ssl_sni rejected.
        let bad_sni = r#"{"host":"127.0.0.1","db":"warren","user":"warren","ssl_sni":"   "}"#;
        assert!(P::init(bad_sni.into()).is_err());
    }
}
