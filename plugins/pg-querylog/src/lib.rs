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
//! - `pairs`: distinct (client, qname) with counts over a window, for the impact simulator.
//! - `status`: inserted / failed / pruned counters and the last error (no database access).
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
    inserted: u64,
    failed: u64,
    pruned: u64,
    rollup_at_ms: i64,
    last_error: Option<String>,
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::default());
}

fn valid_ident(t: &str) -> bool {
    !t.is_empty()
        && t.split('.').count() <= 2
        && t.split('.').all(|p| p.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// Fast check: has the schema already been migrated to the current version?
/// Avoids taking the DDL lock or running the v2 backfill `UPDATE ... WHERE result IS NULL`
/// on every fresh `rules.refresh` WASM instance.
fn schema_current(c: &mut pg::Conn, table: &str) -> Result<bool, String> {
    let r = c.query_params("SELECT to_regclass($1)::text", &[Some(format!("{table}_meta"))])?;
    let exists = r.rows.first().and_then(|r| r.first()).and_then(|v| v.as_deref()).is_some();
    if !exists {
        return Ok(false);
    }
    Ok(rollup::schema_version(c, table)?.is_some_and(|v| v >= rollup::SCHEMA_VERSION))
}

fn ensure_table(c: &mut pg::Conn, table: &str) -> Result<(), String> {
    if schema_current(c, table)? {
        return Ok(());
    }
    // Several instances (log, events, control) may connect at once: serialize the
    // idempotent migration, since concurrent CREATE ... IF NOT EXISTS can still collide.
    c.query("SELECT pg_advisory_lock(7346217801)")?;
    let r = (|| -> Result<(), String> {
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
    let cfg = st.cfg.clone().ok_or("not initialized")?;
    for attempt in 0..2 {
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
                ensure_table(&mut c, &cfg.table)?;
            }
            st.table_ready = true;
            st.conn = Some(c);
        }
        match f(st.conn.as_mut().expect("connected"), &cfg) {
            Ok(v) => return Ok(v),
            Err(e) => {
                // Drop `st.conn` on ANY Postgres protocol/connection error so framing or
                // stream desyncs never poison subsequent calls; keep it on pure input
                // validation errors where `Conn` was never broken.
                let (broken, retryable) = st.conn.as_ref().map_or((false, false), |c| (c.is_broken(), c.is_retryable()));
                if broken {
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
    let r = with_conn(st, |c, cfg| c.query(&format!("DELETE FROM {} WHERE ts < now() - interval '{days} days'", cfg.table)))?;
    let n = r.tags.first().and_then(|t| t.strip_prefix("DELETE ")).and_then(|n| n.parse().ok()).unwrap_or(0);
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
            s.cfg = Some(cfg);
        });
        Ok(Filters::default())
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        Self::log_batch_tagged(events.into_iter().map(|event| TaggedEvent { event, tags: 0 }).collect())
    }

    fn log_batch_tagged(events: Vec<TaggedEvent>) -> Result<(), String> {
        let events: Vec<(QueryEvent, u32)> = events.into_iter().map(|e| (e.event, e.tags)).collect();
        if events.is_empty() {
            return Ok(());
        }
        ST.with(|s| {
            let mut s = s.borrow_mut();
            let n = events.len() as u64;
            match with_conn(&mut s, |c, cfg| query::insert(c, &cfg.table, &events)) {
                Ok(_) => {
                    s.inserted += n;
                    host::counter("rows_inserted", &[], n);
                    Ok(())
                }
                Err(e) => {
                    s.failed += n;
                    s.last_error = Some(e.clone());
                    s.conn = None;
                    host::counter("rows_failed", &[], n);
                    Err(e)
                }
            }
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
                serde_json::json!({
                    "inserted": s.inserted, "failed": s.failed, "pruned": s.pruned,
                    "connected": s.conn.is_some(), "last_error": s.last_error,
                })
            };
            let now = host_now_ms();
            let v = match method.as_str() {
                "status" => status(&s),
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
                m => return Err(format!("unknown method {m} (search, stats, client_summary, pairs, answer_ips, search_leaks, rule_hits, trends, upstreams, new_domains, status, prune, rollup, count)")),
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
