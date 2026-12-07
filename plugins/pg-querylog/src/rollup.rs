//! Schema v3: rollup tables for long-term analytics, maintained off the DNS path by the
//! `rules.refresh` tick (and lazily before an analytics read, at most once a minute).
//!
//! - `<t>_hourly (hour, client)`: per-client hourly counts by result + distinct names.
//! - `<t>_domains_daily (day, qname)`: per-name daily counts (unique domains, rising/falling).
//! - `<t>_upstream_hourly (hour, upstream)` + `<t>_upstream_hist (hour, upstream, bucket)`:
//!   race winners (the `upstream` column) with a fixed log-scale latency histogram, so
//!   percentiles over any bucket are computed from summed histograms.
//! - `<t>_seen (client, qname)`: exact first-seen per client/name (new-domain feed),
//!   incremental by row `id`.
//! - `<t>_events`: `upstream-failed` events (errors / timeouts per upstream over time).
//! - `<t>_meta`: `schema_version` and watermarks.
//!
//! Every rollup step recomputes from a watermark with `ON CONFLICT DO UPDATE`, so a rerun or a
//! crash mid-way is harmless. Rollups are pruned at `rollup_retention_days` (longer than raw rows).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::pg::Conn;
use crate::query::{Time, parse_params};

pub const SCHEMA_VERSION: i64 = 3;

/// Session advisory lock ID serializing incremental rollups across instances and HA nodes
/// (distinct from the DDL migration lock ID `7346217801`).
const ROLLUP_LOCK_ID: i64 = 7346217802;

/// Latency histogram upper bounds in microseconds (`width_bucket` index 0..=len).
pub const HIST_US: [i64; 21] = [
    250, 500, 1_000, 2_000, 3_000, 5_000, 7_500, 10_000, 15_000, 20_000, 30_000, 40_000, 50_000, 75_000, 100_000, 150_000, 200_000, 300_000, 500_000,
    1_000_000, 2_000_000,
];

fn hist_array() -> String {
    format!("ARRAY[{}]::integer[]", HIST_US.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(","))
}

pub fn ddl(t: &str) -> Vec<String> {
    vec![
        format!("CREATE TABLE IF NOT EXISTS {t}_meta (key text PRIMARY KEY, value text NOT NULL)"),
        format!(
            "CREATE TABLE IF NOT EXISTS {t}_hourly (hour timestamptz NOT NULL, client inet NOT NULL,
                total bigint NOT NULL, blocked bigint NOT NULL, cached bigint NOT NULL, error bigint NOT NULL,
                rewrite bigint NOT NULL, domains bigint NOT NULL, PRIMARY KEY (hour, client))"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {t}_domains_daily (day timestamptz NOT NULL, qname text NOT NULL,
                total bigint NOT NULL, blocked bigint NOT NULL, PRIMARY KEY (day, qname))"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {t}_upstream_hourly (hour timestamptz NOT NULL, upstream text NOT NULL,
                wins bigint NOT NULL, latency_sum bigint NOT NULL, errors bigint NOT NULL, PRIMARY KEY (hour, upstream))"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {t}_upstream_hist (hour timestamptz NOT NULL, upstream text NOT NULL,
                bucket smallint NOT NULL, n bigint NOT NULL, PRIMARY KEY (hour, upstream, bucket))"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS {t}_seen (client inet NOT NULL, qname text NOT NULL, first_seen timestamptz NOT NULL,
                last_seen timestamptz NOT NULL, result text, PRIMARY KEY (client, qname))"
        ),
        format!("CREATE INDEX IF NOT EXISTS {i}_seen_first ON {t}_seen (first_seen DESC)", i = t.replace('.', "_")),
        format!("CREATE TABLE IF NOT EXISTS {t}_events (ts timestamptz NOT NULL, kind text NOT NULL, subject text NOT NULL, detail text NOT NULL)"),
        format!("CREATE INDEX IF NOT EXISTS {i}_events_ts ON {t}_events (kind, ts)", i = t.replace('.', "_")),
        format!(
            "INSERT INTO {t}_meta VALUES ('schema_version', '{SCHEMA_VERSION}')
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value WHERE {t}_meta.value::bigint < {SCHEMA_VERSION}"
        ),
    ]
}

pub fn schema_version(c: &mut Conn, t: &str) -> Result<Option<i64>, String> {
    Ok(meta(c, t, "schema_version")?.and_then(|v| v.parse().ok()))
}

fn meta(c: &mut Conn, t: &str, key: &str) -> Result<Option<String>, String> {
    let r = c.query_params(&format!("SELECT value FROM {t}_meta WHERE key = $1"), &[Some(key.into())])?;
    Ok(r.rows.into_iter().next().and_then(|r| r.into_iter().next().flatten()))
}

fn set_meta(c: &mut Conn, t: &str, key: &str, v: &str) -> Result<(), String> {
    c.query_params(
        &format!("INSERT INTO {t}_meta VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"),
        &[Some(key.into()), Some(v.into())],
    )?;
    Ok(())
}

fn affected(tags: &[String]) -> u64 {
    tags.iter().filter_map(|t| t.rsplit(' ').next()?.parse::<u64>().ok()).sum()
}

/// Incremental rollup. Returns rows written per table (or `skipped: true` when another
/// instance / HA node already holds the rollup advisory lock).
pub fn run(c: &mut Conn, t: &str) -> Result<Value, String> {
    let locked = c
        .query(&format!("SELECT pg_try_advisory_lock({ROLLUP_LOCK_ID})"))?
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_deref())
        == Some("t");
    if !locked {
        return Ok(json!({
            "skipped": true, "hourly": 0, "domains_daily": 0,
            "upstream_hourly": 0, "upstream_hist": 0, "seen": 0,
        }));
    }
    let res = run_locked(c, t);
    let unlock = c.query(&format!("SELECT pg_advisory_unlock({ROLLUP_LOCK_ID})"));
    let v = res?;
    unlock?;
    Ok(v)
}

fn run_locked(c: &mut Conn, t: &str) -> Result<Value, String> {
    // Hours >= the watermark are recomputed (the watermark trails "now" by 5 minutes so
    // late-flushed batches land in a recomputed hour). First run backfills from the oldest row.
    let from = match meta(c, t, "rollup_from")? {
        Some(v) => v,
        None => {
            let r = c.query(&format!("SELECT coalesce(min(ts), now())::text FROM {t}"))?;
            r.rows.first().and_then(|r| r.first().cloned().flatten()).unwrap_or_else(|| "now".into())
        }
    };
    let f = || vec![Some(from.clone())];
    let hourly = c.query_params(
        &format!(
            "INSERT INTO {t}_hourly
             SELECT date_trunc('hour', ts, 'UTC'), client, count(*), count(*) FILTER (WHERE result = 'blocked'),
                    count(*) FILTER (WHERE result = 'cached'), count(*) FILTER (WHERE result = 'error'),
                    count(*) FILTER (WHERE result = 'rewrite'), count(DISTINCT qname)
             FROM {t} WHERE ts >= date_trunc('hour', $1::timestamptz, 'UTC') GROUP BY 1, 2
             ON CONFLICT (hour, client) DO UPDATE SET total = EXCLUDED.total, blocked = EXCLUDED.blocked, cached = EXCLUDED.cached,
                error = EXCLUDED.error, rewrite = EXCLUDED.rewrite, domains = EXCLUDED.domains"
        ),
        &f(),
    )?;
    let daily = c.query_params(
        &format!(
            "INSERT INTO {t}_domains_daily
             SELECT date_trunc('day', ts, 'UTC'), qname, count(*), count(*) FILTER (WHERE result = 'blocked')
             FROM {t} WHERE ts >= date_trunc('day', $1::timestamptz, 'UTC') GROUP BY 1, 2
             ON CONFLICT (day, qname) DO UPDATE SET total = EXCLUDED.total, blocked = EXCLUDED.blocked"
        ),
        &f(),
    )?;
    let up = c.query_params(
        &format!(
            "INSERT INTO {t}_upstream_hourly
             SELECT date_trunc('hour', ts, 'UTC'), upstream, count(*), coalesce(sum(latency_us), 0)::bigint,
                    count(*) FILTER (WHERE result = 'error')
             FROM {t} WHERE ts >= date_trunc('hour', $1::timestamptz, 'UTC') AND upstream IS NOT NULL GROUP BY 1, 2
             ON CONFLICT (hour, upstream) DO UPDATE SET wins = EXCLUDED.wins, latency_sum = EXCLUDED.latency_sum, errors = EXCLUDED.errors"
        ),
        &f(),
    )?;
    let hist = c.query_params(
        &format!(
            "INSERT INTO {t}_upstream_hist
             SELECT date_trunc('hour', ts, 'UTC'), upstream, width_bucket(latency_us, {h}), count(*)
             FROM {t} WHERE ts >= date_trunc('hour', $1::timestamptz, 'UTC') AND upstream IS NOT NULL GROUP BY 1, 2, 3
             ON CONFLICT (hour, upstream, bucket) DO UPDATE SET n = EXCLUDED.n",
            h = hist_array()
        ),
        &f(),
    )?;
    // First-seen per (client, name), incremental by id. ACL drops are not client activity.
    let seen_from: i64 = meta(c, t, "seen_id")?.and_then(|v| v.parse().ok()).unwrap_or(0);
    let max_id: i64 = c
        .query(&format!("SELECT coalesce(max(id), 0) FROM {t}"))?
        .rows
        .first()
        .and_then(|r| r.first().cloned().flatten())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut seen = 0;
    if max_id > seen_from {
        let r = c.query_params(
            &format!(
                "INSERT INTO {t}_seen
                 SELECT client, qname, min(ts), max(ts), (array_agg(result ORDER BY ts))[1]
                 FROM {t} WHERE id > $1::bigint AND id <= $2::bigint AND rcode IS NOT NULL AND qname <> '' GROUP BY 1, 2
                 ON CONFLICT (client, qname) DO UPDATE SET last_seen = greatest({t}_seen.last_seen, EXCLUDED.last_seen),
                    first_seen = least({t}_seen.first_seen, EXCLUDED.first_seen)"
            ),
            &[Some(seen_from.to_string()), Some(max_id.to_string())],
        )?;
        seen = affected(&r.tags);
        set_meta(c, t, "seen_id", &max_id.to_string())?;
    }
    if meta(c, t, "seen_start")?.is_none() {
        set_meta(c, t, "seen_start", &from)?;
    }
    let next = c.query("SELECT (date_trunc('hour', now() - interval '5 minutes', 'UTC'))::text")?;
    if let Some(v) = next.rows.first().and_then(|r| r.first().cloned().flatten()) {
        set_meta(c, t, "rollup_from", &v)?;
    }
    set_meta(c, t, "rollup_at", &crate::host_now_ms().to_string())?;
    Ok(json!({
        "hourly": affected(&hourly.tags), "domains_daily": affected(&daily.tags),
        "upstream_hourly": affected(&up.tags), "upstream_hist": affected(&hist.tags), "seen": seen,
    }))
}

/// Delete rollups (and seen pairs not queried) older than `days`.
pub fn prune(c: &mut Conn, t: &str, days: u32) -> Result<u64, String> {
    if days == 0 {
        return Ok(0);
    }
    let mut n = 0;
    for (tbl, col) in [("hourly", "hour"), ("domains_daily", "day"), ("upstream_hourly", "hour"), ("upstream_hist", "hour"), ("seen", "last_seen"), ("events", "ts")] {
        n += affected(&c.query(&format!("DELETE FROM {t}_{tbl} WHERE {col} < now() - interval '{days} days'"))?.tags);
    }
    Ok(n)
}

pub fn insert_event(c: &mut Conn, t: &str, ts_ms: u64, kind: &str, subject: &str, detail: &str) -> Result<(), String> {
    c.query_params(
        &format!("INSERT INTO {t}_events VALUES (to_timestamp($1::bigint / 1000.0), $2, $3, $4)"),
        &[Some(ts_ms.to_string()), Some(kind.into()), Some(subject.into()), Some(detail.into())],
    )?;
    Ok(())
}

// ------------------------------------------------------------------------------ read API

fn col(row: &[Option<String>], i: usize) -> Option<&str> {
    row.get(i).and_then(|v| v.as_deref())
}
fn int(row: &[Option<String>], i: usize) -> i64 {
    col(row, i).and_then(|v| v.parse::<f64>().ok()).map(|v| v as i64).unwrap_or(0)
}
fn text(row: &[Option<String>], i: usize) -> Value {
    col(row, i).map_or(Value::Null, Value::from)
}

/// `24h`, `7d`, `30d`, `90d`, ... -> milliseconds.
pub fn parse_range(s: &str) -> Result<i64, String> {
    let bad = || format!("range must look like 24h, 7d, 30d or 90d, got {s:?}");
    let (n, ms) = if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000)
    } else if let Some(n) = s.strip_suffix('w') {
        (n, 7 * 86_400_000)
    } else {
        return Err(bad());
    };
    let n: i64 = n.parse().map_err(|_| bad())?;
    if !(1..=3650).contains(&n) {
        return Err(bad());
    }
    Ok(n * ms)
}

fn time_ms(t: &Time) -> Result<String, String> {
    Ok(match t {
        Time::Ms(ms) => ms.to_string(),
        Time::Text(s) => return Err(format!("time must be epoch milliseconds here, got {s:?}")),
    })
}

/// Bucket name -> `date_trunc` field.
fn trunc(bucket: &str, allowed: &[&str]) -> Result<&'static str, String> {
    let f = match bucket {
        "hour" => "hour",
        "day" => "day",
        "week" => "week",
        b => return Err(format!("bucket must be one of {allowed:?}, got {b:?}")),
    };
    if !allowed.contains(&f) {
        return Err(format!("bucket must be one of {allowed:?}, got {bucket:?}"));
    }
    Ok(f)
}

/// `clients` as a JSON array or a comma-separated string (HTTP query).
#[derive(Deserialize)]
#[serde(untagged)]
enum Clients {
    List(Vec<String>),
    Csv(String),
}

impl Clients {
    fn ips(&self) -> Result<Vec<String>, String> {
        let v: Vec<&str> = match self {
            Clients::List(l) => l.iter().map(String::as_str).collect(),
            Clients::Csv(s) => s.split(',').map(str::trim).filter(|s| !s.is_empty()).collect(),
        };
        if v.len() > 5 {
            return Err("at most 5 clients".into());
        }
        v.iter().map(|c| c.parse::<std::net::IpAddr>().map(|ip| ip.to_string()).map_err(|_| format!("bad client ip {c:?}"))).collect()
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrendsReq {
    /// `7d` (default), `30d`, `90d`, ...: window ending now (or at `until`).
    range: Option<String>,
    until: Option<Time>,
    /// `day` (default) or `week`.
    bucket: Option<String>,
    clients: Option<Clients>,
    /// Rising / falling / top list length (default 10, max 50).
    top: Option<u32>,
}

/// Window `[since, until)` in ms and the bind params `$1`, `$2` as epoch ms.
fn window(range: Option<&str>, default: &str, until: Option<&Time>, now_ms: i64) -> Result<(i64, i64), String> {
    let len = parse_range(range.unwrap_or(default))?;
    let until: i64 = until.map(time_ms).transpose()?.map_or(Ok(now_ms), |v| v.parse().map_err(|_| "bad until".to_string()))?;
    Ok((until - len, until))
}

const TS: &str = "to_timestamp($1::bigint / 1000.0)";
const TU: &str = "to_timestamp($2::bigint / 1000.0)";

pub fn trends(c: &mut Conn, t: &str, params: &str, now_ms: i64) -> Result<Value, String> {
    let r: TrendsReq = parse_params(params)?;
    let bucket = r.bucket.clone().unwrap_or_else(|| "day".into());
    let f = trunc(&bucket, &["day", "week"])?;
    let (since, until) = window(r.range.as_deref(), "7d", r.until.as_ref(), now_ms)?;
    let top = r.top.unwrap_or(10).clamp(1, 50);
    let p = |extra: &[String]| {
        let mut v = vec![Some(since.to_string()), Some(until.to_string())];
        v.extend(extra.iter().cloned().map(Some));
        v
    };
    let b = |c: &str| format!("(extract(epoch FROM date_trunc('{f}', {c}, 'UTC')) * 1000)::bigint");
    // Totals + unique clients per bucket from the hourly rollup, unique names from the daily one.
    let rows = c
        .query_params(
            &format!(
                "SELECT {bh}, sum(total), sum(blocked), sum(cached), sum(error), sum(rewrite), count(DISTINCT client)
                 FROM {t}_hourly WHERE hour >= {TS} AND hour < {TU} GROUP BY 1 ORDER BY 1",
                bh = b("hour")
            ),
            &p(&[]),
        )?
        .rows;
    let doms = c
        .query_params(
            &format!("SELECT {bd}, count(DISTINCT qname) FROM {t}_domains_daily WHERE day >= date_trunc('day', {TS}, 'UTC') AND day < {TU} GROUP BY 1", bd = b("day")),
            &p(&[]),
        )?
        .rows;
    let doms: std::collections::HashMap<i64, i64> = doms.iter().map(|r| (int(r, 0), int(r, 1))).collect();
    let pct = |n: i64, d: i64| if d > 0 { (n as f64 * 10000.0 / d as f64).round() / 100.0 } else { 0.0 };
    let mut tot = [0i64; 5];
    let series: Vec<Value> = rows
        .iter()
        .map(|r| {
            let v: Vec<i64> = (0..7).map(|i| int(r, i)).collect();
            for k in 0..5 {
                tot[k] += v[k + 1];
            }
            json!({
                "t": v[0], "total": v[1], "blocked": v[2], "cached": v[3], "error": v[4], "rewrite": v[5],
                "blocked_pct": pct(v[2], v[1]), "cache_pct": pct(v[3], v[1]),
                "clients": v[6], "domains": doms.get(&v[0]).copied().unwrap_or(0),
            })
        })
        .collect();
    let uniq = c
        .query_params(&format!("SELECT count(DISTINCT client) FROM {t}_hourly WHERE hour >= {TS} AND hour < {TU}"), &p(&[]))?
        .rows;
    let uniq_d = c
        .query_params(&format!("SELECT count(DISTINCT qname) FROM {t}_domains_daily WHERE day >= {TS} AND day < {TU}"), &p(&[]))?
        .rows;
    // Per-client lines (requested clients, else the 5 busiest).
    let ips = match &r.clients {
        Some(cl) => cl.ips()?,
        None => vec![],
    };
    let top_clients: Vec<Value> = c
        .query_params(
            &format!(
                "SELECT host(client), sum(total), sum(blocked) FROM {t}_hourly WHERE hour >= {TS} AND hour < {TU}
                 GROUP BY client ORDER BY 2 DESC, 1 LIMIT $3::bigint"
            ),
            &p(&[top.to_string()]),
        )?
        .rows
        .iter()
        .map(|r| json!({ "key": text(r, 0), "count": int(r, 1), "blocked": int(r, 2) }))
        .collect();
    let picked: Vec<String> = if ips.is_empty() { top_clients.iter().take(5).filter_map(|v| v["key"].as_str().map(String::from)).collect() } else { ips };
    let mut clients = vec![];
    if !picked.is_empty() {
        let rows = c
            .query_params(
                &format!(
                    "SELECT host(client), {bh}, sum(total), sum(blocked), sum(cached) FROM {t}_hourly
                     WHERE hour >= {TS} AND hour < {TU} AND client = ANY($3::inet[]) GROUP BY 1, 2 ORDER BY 1, 2",
                    bh = b("hour")
                ),
                &p(&[format!("{{{}}}", picked.join(","))]),
            )?
            .rows;
        for ip in &picked {
            let s: Vec<Value> = rows
                .iter()
                .filter(|r| col(r, 0) == Some(ip.as_str()))
                .map(|r| json!({ "t": int(r, 1), "total": int(r, 2), "blocked": int(r, 3), "cached": int(r, 4) }))
                .collect();
            clients.push(json!({ "client": ip, "series": s }));
        }
    }
    // Names rising / falling vs the previous window of the same length.
    let len = until - since;
    let movers = |dir: &str, c: &mut Conn| -> Result<Vec<Value>, String> {
        let sql = format!(
            "WITH cur AS (SELECT qname, sum(total) n FROM {t}_domains_daily WHERE day >= {TS} AND day < {TU} GROUP BY 1),
                  prev AS (SELECT qname, sum(total) n FROM {t}_domains_daily
                           WHERE day >= to_timestamp(($1::bigint - $4::bigint) / 1000.0) AND day < {TS} GROUP BY 1)
             SELECT coalesce(cur.qname, prev.qname), coalesce(cur.n, 0), coalesce(prev.n, 0), coalesce(cur.n, 0) - coalesce(prev.n, 0) AS d
             FROM cur FULL JOIN prev ON cur.qname = prev.qname
             WHERE coalesce(cur.n, 0) - coalesce(prev.n, 0) {cmp} 0 ORDER BY d {dir}, 1 LIMIT $3::bigint",
            cmp = if dir == "DESC" { ">" } else { "<" }
        );
        Ok(c.query_params(&sql, &p(&[top.to_string(), len.to_string()]))?
            .rows
            .iter()
            .map(|r| {
                let (n, prev) = (int(r, 1), int(r, 2));
                json!({ "name": text(r, 0), "count": n, "prev": prev, "delta": n - prev, "change_pct": if prev > 0 { Value::from(pct(n - prev, prev)) } else { Value::Null } })
            })
            .collect())
    };
    let rising = movers("DESC", c)?;
    let falling = movers("ASC", c)?;
    let top_domains: Vec<Value> = c
        .query_params(
            &format!("SELECT qname, sum(total), sum(blocked) FROM {t}_domains_daily WHERE day >= {TS} AND day < {TU} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT $3::bigint"),
            &p(&[top.to_string()]),
        )?
        .rows
        .iter()
        .map(|r| json!({ "key": text(r, 0), "count": int(r, 1), "blocked": int(r, 2) }))
        .collect();
    Ok(json!({
        "range": r.range.unwrap_or_else(|| "7d".into()), "bucket": bucket, "since": since, "until": until,
        "totals": {
            "total": tot[0], "blocked": tot[1], "cached": tot[2], "error": tot[3], "rewrite": tot[4],
            "blocked_pct": pct(tot[1], tot[0]), "cache_pct": pct(tot[2], tot[0]),
            "clients": uniq.first().map_or(0, |r| int(r, 0)), "domains": uniq_d.first().map_or(0, |r| int(r, 0)),
        },
        "series": series, "clients": clients, "top_clients": top_clients, "top_domains": top_domains,
        "rising": rising, "falling": falling,
    }))
}

/// Percentile (0..1) in ms from histogram counts (index = `width_bucket`), linear within a bucket.
pub fn percentile(hist: &[i64], q: f64) -> Option<f64> {
    let n: i64 = hist.iter().sum();
    if n == 0 {
        return None;
    }
    let target = q * n as f64;
    let mut acc = 0f64;
    for (i, &c) in hist.iter().enumerate() {
        if c == 0 {
            continue;
        }
        if acc + c as f64 >= target {
            let lo = if i == 0 { 0 } else { HIST_US[i - 1] } as f64;
            let hi = HIST_US.get(i).copied().unwrap_or(HIST_US[HIST_US.len() - 1] * 2) as f64;
            let frac = ((target - acc) / c as f64).clamp(0.0, 1.0);
            return Some(((lo + (hi - lo) * frac) / 10.0).round() / 100.0);
        }
        acc += c as f64;
    }
    None
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct UpstreamsReq {
    /// `24h` (default), `7d`, `30d`, `90d`.
    range: Option<String>,
    until: Option<Time>,
    /// `hour` (default for <= 7d) or `day`.
    bucket: Option<String>,
}

pub fn upstreams(c: &mut Conn, t: &str, params: &str, now_ms: i64) -> Result<Value, String> {
    let r: UpstreamsReq = parse_params(params)?;
    let (since, until) = window(r.range.as_deref(), "24h", r.until.as_ref(), now_ms)?;
    let bucket = r.bucket.clone().unwrap_or_else(|| if until - since > 7 * 86_400_000 { "day" } else { "hour" }.into());
    let f = trunc(&bucket, &["hour", "day"])?;
    let p = vec![Some(since.to_string()), Some(until.to_string())];
    let bh = format!("(extract(epoch FROM date_trunc('{f}', hour, 'UTC')) * 1000)::bigint");
    let wins = c
        .query_params(
            &format!("SELECT upstream, {bh}, sum(wins), sum(latency_sum), sum(errors) FROM {t}_upstream_hourly WHERE hour >= {TS} AND hour < {TU} GROUP BY 1, 2 ORDER BY 1, 2"),
            &p,
        )?
        .rows;
    let hist = c
        .query_params(
            &format!("SELECT upstream, {bh}, bucket, sum(n) FROM {t}_upstream_hist WHERE hour >= {TS} AND hour < {TU} GROUP BY 1, 2, 3"),
            &p,
        )?
        .rows;
    let be = format!("(extract(epoch FROM date_trunc('{f}', ts, 'UTC')) * 1000)::bigint");
    let fails = c
        .query_params(
            &format!(
                "SELECT subject, {be}, count(*), count(*) FILTER (WHERE detail = 'timeout') FROM {t}_events
                 WHERE kind = 'upstream-failed' AND ts >= {TS} AND ts < {TU} GROUP BY 1, 2"
            ),
            &p,
        )?
        .rows;
    use std::collections::BTreeMap;
    #[derive(Default)]
    struct B {
        wins: i64,
        lat: i64,
        errors: i64,
        failures: i64,
        timeouts: i64,
        hist: Vec<i64>,
    }
    let mut m: BTreeMap<String, BTreeMap<i64, B>> = BTreeMap::new();
    let nb = HIST_US.len() + 1;
    fn slot<'a>(m: &'a mut BTreeMap<String, BTreeMap<i64, B>>, u: Option<&str>, ts: i64, nb: usize) -> &'a mut B {
        let b = m.entry(u.unwrap_or("").to_string()).or_default().entry(ts).or_default();
        if b.hist.is_empty() {
            b.hist = vec![0; nb];
        }
        b
    }
    for r in &wins {
        let b = slot(&mut m, col(r, 0), int(r, 1), nb);
        (b.wins, b.lat, b.errors) = (int(r, 2), int(r, 3), int(r, 4));
    }
    for r in &hist {
        let b = slot(&mut m, col(r, 0), int(r, 1), nb);
        let i = (int(r, 2).max(0) as usize).min(nb - 1);
        b.hist[i] += int(r, 3);
    }
    for r in &fails {
        let b = slot(&mut m, col(r, 0), int(r, 1), nb);
        (b.failures, b.timeouts) = (int(r, 2), int(r, 3));
    }
    let total_wins: i64 = m.values().flat_map(|s| s.values()).map(|b| b.wins).sum();
    let ms = |v: Option<f64>| v.map_or(Value::Null, Value::from);
    let ups: Vec<Value> = m
        .iter()
        .map(|(u, s)| {
            let mut all = vec![0i64; nb];
            let (mut w, mut lat, mut fl, mut to) = (0, 0, 0, 0);
            let series: Vec<Value> = s
                .iter()
                .map(|(ts, b)| {
                    for (a, h) in all.iter_mut().zip(&b.hist) {
                        *a += h;
                    }
                    (w, lat, fl, to) = (w + b.wins, lat + b.lat, fl + b.failures, to + b.timeouts);
                    json!({
                        "t": ts, "wins": b.wins, "errors": b.errors, "failures": b.failures, "timeouts": b.timeouts,
                        "avg_ms": if b.wins > 0 { Value::from((b.lat as f64 / b.wins as f64 / 10.0).round() / 100.0) } else { Value::Null },
                        "p50_ms": ms(percentile(&b.hist, 0.5)), "p95_ms": ms(percentile(&b.hist, 0.95)), "p99_ms": ms(percentile(&b.hist, 0.99)),
                    })
                })
                .collect();
            json!({
                "upstream": u, "wins": w,
                "win_share": if total_wins > 0 { (w as f64 * 10000.0 / total_wins as f64).round() / 10000.0 } else { 0.0 },
                "failures": fl, "timeouts": to,
                "avg_ms": if w > 0 { Value::from((lat as f64 / w as f64 / 10.0).round() / 100.0) } else { Value::Null },
                "p50_ms": ms(percentile(&all, 0.5)), "p95_ms": ms(percentile(&all, 0.95)), "p99_ms": ms(percentile(&all, 0.99)),
                "series": series,
            })
        })
        .collect();
    Ok(json!({ "range": r.range.unwrap_or_else(|| "24h".into()), "bucket": bucket, "since": since, "until": until, "total_wins": total_wins, "upstreams": ups }))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NewDomainsReq {
    client: Option<String>,
    /// Epoch ms or RFC 3339 (default now - 24h).
    since: Option<Time>,
    until: Option<Time>,
    /// `allowed`, `blocked`, ... (the first query's result).
    result: Option<String>,
    /// Substring of the name.
    domain: Option<String>,
    /// Default 100, max 1000.
    limit: Option<u32>,
    /// New names from one client within one minute that mark a burst (default 50, like insights).
    burst: Option<u32>,
}

pub fn new_domains(c: &mut Conn, t: &str, params: &str, now_ms: i64) -> Result<Value, String> {
    let r: NewDomainsReq = parse_params(params)?;
    let mut p: Vec<Option<String>> = vec![];
    let mut push = |v: String| {
        p.push(Some(v));
        format!("${}", p.len())
    };
    let tm = |t: &Time, push: &mut dyn FnMut(String) -> String| match t {
        Time::Ms(ms) => format!("to_timestamp({}::bigint / 1000.0)", push(ms.to_string())),
        Time::Text(s) => format!("{}::timestamptz", push(s.clone())),
    };
    let since = r.since.clone().unwrap_or(Time::Ms(now_ms - 86_400_000));
    let mut w = vec![format!("first_seen >= {}", tm(&since, &mut push))];
    if let Some(u) = &r.until {
        w.push(format!("first_seen < {}", tm(u, &mut push)));
    }
    if let Some(cl) = &r.client {
        let ip: std::net::IpAddr = cl.parse().map_err(|_| format!("client must be an IP address, got {cl:?}"))?;
        w.push(format!("client = {}::inet", push(ip.to_string())));
    }
    if let Some(res) = &r.result {
        if !["allowed", "blocked", "cached", "rewrite", "error"].contains(&res.as_str()) {
            return Err(format!("bad result {res:?}"));
        }
        w.push(format!("result = {}", push(res.clone())));
    }
    if let Some(d) = r.domain.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        let esc: String = d.to_ascii_lowercase().chars().flat_map(|ch| if matches!(ch, '%' | '_' | '\\') { vec!['\\', ch] } else { vec![ch] }).collect();
        w.push(format!("qname LIKE {}", push(format!("%{esc}%"))));
    }
    let burst = r.burst.unwrap_or(50).max(1);
    let lim = push(r.limit.unwrap_or(100).clamp(1, 1000).to_string());
    let w = w.join(" AND ");
    let sql = format!(
        "SELECT to_char(first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), host(client), qname, result,
                (extract(epoch FROM first_seen) * 1000)::bigint, per_min, count(*) OVER ()
         FROM (SELECT *, count(*) OVER (PARTITION BY client, date_trunc('minute', first_seen)) AS per_min FROM {t}_seen WHERE {w}) s
         ORDER BY first_seen DESC, qname LIMIT {lim}::bigint"
    );
    let rows = c.query_params(&sql, &p)?.rows;
    let total = rows.first().map_or(0, |r| int(r, 6));
    let out: Vec<Value> = rows
        .iter()
        .map(|r| {
            let per = int(r, 5);
            json!({ "first_seen": text(r, 0), "first_seen_ms": int(r, 4), "client": text(r, 1), "name": text(r, 2), "result": text(r, 3), "minute_count": per, "burst": per >= burst as i64 })
        })
        .collect();
    let start = meta(c, t, "seen_start")?;
    Ok(json!({ "rows": out, "total": total, "burst_threshold": burst, "history_start": start }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("7d").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_range("24h").unwrap(), 86_400_000);
        assert_eq!(parse_range("2w").unwrap(), 14 * 86_400_000);
        for bad in ["", "d", "7x", "0d", "-1d", "99999d", "7 d", "7é", "🔥", "é"] {
            assert!(parse_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn buckets() {
        assert_eq!(trunc("day", &["day", "week"]).unwrap(), "day");
        assert!(trunc("hour", &["day", "week"]).is_err());
        assert!(trunc("'; drop", &["day"]).is_err());
    }

    #[test]
    fn percentiles_from_histogram() {
        let mut h = vec![0i64; HIST_US.len() + 1];
        assert_eq!(percentile(&h, 0.5), None);
        // 100 samples in (10ms, 15ms].
        h[8] = 100;
        let p50 = percentile(&h, 0.5).unwrap();
        assert!((12.0..=13.0).contains(&p50), "{p50}");
        assert_eq!(percentile(&h, 1.0).unwrap(), 15.0);
        // A slow tail moves p99 but not p50.
        h[19] = 2;
        assert!(percentile(&h, 0.99).unwrap() > 500.0);
        assert!(percentile(&h, 0.5).unwrap() < 15.0);
        // Overflow bucket (> 2 s) stays finite.
        let mut o = vec![0i64; HIST_US.len() + 1];
        o[HIST_US.len()] = 1;
        assert_eq!(percentile(&o, 1.0).unwrap(), 4000.0);
    }

    #[test]
    fn clients_param() {
        let c: Clients = serde_json::from_str(r#""10.0.0.1, 10.0.0.2""#).unwrap();
        assert_eq!(c.ips().unwrap(), ["10.0.0.1", "10.0.0.2"]);
        let c: Clients = serde_json::from_str(r#"["::1"]"#).unwrap();
        assert_eq!(c.ips().unwrap(), ["::1"]);
        assert!(serde_json::from_str::<Clients>(r#""1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,6.6.6.6""#).unwrap().ips().is_err());
        assert!(serde_json::from_str::<Clients>(r#""1.1.1.1}'""#).unwrap().ips().is_err());
    }

    #[test]
    fn ddl_is_idempotent_text() {
        for s in ddl("q") {
            assert!(s.contains("IF NOT EXISTS") || s.contains("ON CONFLICT"), "{s}");
        }
    }
}
