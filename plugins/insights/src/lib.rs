//! Query insights plugin: per-client rolling stats (top domains, top blocked, query rate,
//! new-domain rate) in bounded memory from `query-log.batch`, ntfy anomaly alerts via
//! `host::alert`, and queries over `control.call`.
//!
//! Control methods (`warren plugin call insights <method> [json]`, `warren top`, and
//! `GET /plugins/insights/<method>?k=v` on the HTTP listener):
//! - `top {client?, blocked?, since?: "1h", limit?: 10}`: busiest clients (or one) with top lists.
//! - `summary {since?, limit?}`: network totals + merged top lists + per-client rows (Grafana).
//! - `client {client, since?}`: one client's report.
//! - `anomalies {client?, since_ms?, limit?: 50}`: recent alerts (rate spikes, new-domain bursts), newest
//!   first, from a 200-entry ring kept in kv `anomalies`.
//! - `stats`: plugin counters.
//!
//! Client names come from the `devices` plugin: each `rules.refresh` calls `devices.list` once via
//! `host.call-plugin` (needs `capabilities.call_plugins: {"devices": ["list"]}`) and stores
//! `ip -> name` in kv `names`. `refresh` runs in a fresh instance, so kv is the hand-off: the
//! long-lived instance reads `names` only when it needs them (control calls, alerts), never per
//! event. This plugin does no name resolution of its own.

// Host-target builds only unit-test `stats`; the plugin glue is wasm-only.
#![cfg_attr(not(target_family = "wasm"), allow(dead_code, unused_imports))]

mod stats;
pub use stats::*;

use std::cell::RefCell;
use std::net::IpAddr;

use serde::Deserialize;
use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "max_clients": { "type": "integer", "minimum": 1, "default": 1024, "description": "Clients tracked at once (least recently seen evicted). ~5 KiB each." },
    "include_system": { "type": "boolean", "default": false, "description": "Count queries the server tags as system traffic (stats.system: health checks, the server itself). Default: skipped." },
    "alerts": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": { "type": "boolean", "default": true },
        "rate_factor": { "type": "number", "minimum": 1, "default": 10, "description": "Alert when last-minute queries exceed this multiple of the previous hour's per-minute mean." },
        "rate_min_queries": { "type": "integer", "minimum": 1, "default": 300, "description": "...and at least this many queries in that minute." },
        "new_domains_per_minute": { "type": "integer", "minimum": 0, "default": 50, "description": "Never-seen names in one minute that alert (IoT phoning home). 0 disables." },
        "warmup_secs": { "type": "integer", "minimum": 0, "default": 3600, "description": "No alerts until a client has been seen this long." },
        "cooldown_secs": { "type": "integer", "minimum": 0, "default": 3600, "description": "Per client and kind." },
        "allow_clients": { "type": "array", "items": { "type": "string" }, "description": "IPs / CIDRs never alerted on." }
      }
    }
  }
}"#;

fn d_max() -> usize {
    1024
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default = "d_max")]
    max_clients: usize,
    #[serde(default)]
    alerts: AlertCfg,
    #[serde(default)]
    include_system: bool,
}

#[derive(Deserialize)]
struct Device {
    ip: String,
    #[serde(default)]
    name: Option<String>,
}

struct St {
    stats: Stats,
    include_system: bool,
    system_skipped: u64,
    alerts_sent: u64,
    /// Last `ANOMALY_RING` anomalies (newest last), mirrored to kv `anomalies` so they survive restarts.
    recent: Vec<Recorded>,
}

const ANOMALY_RING: usize = 200;

/// An anomaly with the minute it was detected (`anomalies` control method).
#[derive(serde::Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Recorded {
    pub ts_ms: u64,
    #[serde(flatten)]
    pub anomaly: serde_json::Value,
}

/// Push into the bounded ring (oldest dropped).
pub fn ring_push(ring: &mut Vec<Recorded>, r: Recorded) {
    ring.push(r);
    if ring.len() > ANOMALY_RING {
        let n = ring.len() - ANOMALY_RING;
        ring.drain(..n);
    }
}

/// Newest first, optionally one client and only at/after `since_ms`.
pub fn ring_query(ring: &[Recorded], client: Option<&str>, since_ms: u64, limit: usize) -> Vec<Recorded> {
    ring.iter()
        .rev()
        .filter(|r| r.ts_ms >= since_ms && client.is_none_or(|c| r.anomaly.get("client").and_then(|v| v.as_str()) == Some(c)))
        .take(limit)
        .cloned()
        .collect()
}

thread_local! {
    static ST: RefCell<Option<St>> = const { RefCell::new(None) };
}

fn with<T>(f: impl FnOnce(&mut St) -> T) -> Result<T, String> {
    ST.with(|s| s.borrow_mut().as_mut().map(f).ok_or_else(|| "not initialized".to_string()))
}

/// `blocking:*` and temp-rule blocks count as blocked.
pub fn is_blocked(decision: &str) -> bool {
    decision.starts_with("blocking:") || decision == "temp_rules:nxdomain"
}

fn param<'a>(p: &'a serde_json::Value, k: &str) -> Option<&'a serde_json::Value> {
    p.get(k).filter(|v| !v.is_null())
}

/// Accept numbers or strings (HTTP query parameters arrive as strings).
fn num(p: &serde_json::Value, k: &str) -> Option<u64> {
    param(p, k).and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

fn since(p: &serde_json::Value) -> Result<u64, String> {
    match param(p, "since") {
        None => Ok(60),
        Some(v) => v.as_u64().or_else(|| v.as_str().and_then(parse_since)).ok_or_else(|| format!("bad since {v} (e.g. 30m, 1h, 24h)")),
    }
}

fn client(p: &serde_json::Value) -> Result<Option<IpAddr>, String> {
    param(p, "client").and_then(|v| v.as_str()).map(|s| s.parse().map_err(|_| format!("bad client ip {s}"))).transpose()
}

/// Client names last stored by `refresh` (kv `names`).
fn load_names() -> std::collections::HashMap<IpAddr, String> {
    let m: std::collections::BTreeMap<String, String> = kv::get("names").and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    m.into_iter().filter_map(|(k, v)| Some((k.parse().ok()?, v))).collect()
}

fn alert(a: &Anomaly, names: &std::collections::HashMap<IpAddr, String>) {
    let who = |c: &str| match c.parse().ok().and_then(|ip: IpAddr| names.get(&ip)) {
        Some(n) => format!("{n} ({c})"),
        None => c.to_string(),
    };
    let (title, body) = match a {
        Anomaly::RateSpike { client, last_minute, baseline_per_min } => (
            format!("Query spike from {}", who(client)),
            format!("{last_minute} queries in the last minute vs {baseline_per_min}/min over the previous hour.\nwarren top --client {client}"),
        ),
        Anomaly::NewDomains { client, count, examples } => (
            format!("New domains from {}", who(client)),
            format!("{count} never-seen names in one minute, e.g. {}.\nwarren top --client {client}", examples.join(", ")),
        ),
    };
    warren_plugin_sdk::log::warn(format!("{title}: {body}"));
    host::alert(&title, &body, host::Priority::Default);
}

#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[Hook::QueryLog, Hook::QueryLogExt, Hook::Rules, Hook::Control];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let cfg: Cfg = parse_config(&config)?;
        let stats = Stats::try_new(cfg.max_clients, cfg.alerts)?;
        let recent = kv::get("anomalies").and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        ST.with(|s| *s.borrow_mut() = Some(St { stats, include_system: cfg.include_system, system_skipped: 0, alerts_sent: 0, recent }));
        Ok(Filters::default())
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        Self::log_batch_tagged(events.into_iter().map(|event| TaggedEvent { event, tags: 0 }).collect())
    }

    fn log_batch_tagged(events: Vec<TaggedEvent>) -> Result<(), String> {
        let (found, clients) = with(|st| {
            let mut found = vec![];
            let mut ts = 0;
            for TaggedEvent { event: e, tags } in &events {
                ts = ts.max(e.timestamp_ms);
                if tags & TAG_SYSTEM != 0 && !st.include_system {
                    st.system_skipped += 1;
                    continue;
                }
                // Dropped queries (ACL, malformed) have no rcode: not client activity.
                if e.rcode.is_none() || e.name.is_empty() {
                    continue;
                }
                let Ok(ip) = e.client.parse::<IpAddr>() else { continue };
                found.extend(st.stats.record(ip, &e.name, is_blocked(&e.decision), e.timestamp_ms));
            }
            if ts > 0 {
                found.extend(st.stats.sweep(ts));
            }
            st.alerts_sent += found.len() as u64;
            for a in &found {
                ring_push(&mut st.recent, Recorded { ts_ms: ts, anomaly: serde_json::to_value(a).unwrap_or_default() });
            }
            if !found.is_empty() {
                let _ = kv::set("anomalies", &serde_json::to_string(&st.recent).unwrap_or_default());
            }
            (found, st.stats.len())
        })?;
        host::gauge("clients", &[], clients as f64);
        let names = if found.is_empty() { Default::default() } else { load_names() };
        for a in &found {
            alert(a, &names);
        }
        Ok(())
    }

    /// Timer (fresh instance): store client names from one `devices.list` call in kv.
    fn refresh() -> Result<Vec<Rule>, String> {
        match warren_plugin_sdk::call_json::<Vec<Device>>("devices", "list", &serde_json::Value::Null) {
            Ok(list) => {
                let names: std::collections::BTreeMap<String, String> =
                    list.into_iter().filter_map(|d| Some((d.ip.parse::<IpAddr>().ok()?.to_string(), d.name?))).collect();
                kv::set("names", &serde_json::to_string(&names).unwrap_or_default())?;
                kv::delete("names_error")?;
            }
            // No devices plugin / not allowed: keep the last names.
            Err(e) => kv::set("names_error", &e)?,
        }
        Ok(vec![])
    }

    fn control(method: String, params: String) -> Result<String, String> {
        let p: serde_json::Value = serde_json::from_str(&params).unwrap_or(serde_json::Value::Null);
        let limit = num(&p, "limit").unwrap_or(10) as usize;
        let names = load_names();
        let v = match method.as_str() {
            "top" => {
                let (since, client) = (since(&p)?, client(&p)?);
                let blocked = param(&p, "blocked").is_some_and(|v| v.as_bool().unwrap_or(v.as_str() == Some("true")));
                with(|st| {
                    st.stats.names = names;
                    let mut rows = st.stats.report(client, since, limit);
                    if blocked {
                        rows.retain(|r| r.blocked > 0);
                        rows.sort_by_key(|r| std::cmp::Reverse(r.blocked));
                    }
                    rows.truncate(if client.is_some() { 1 } else { limit.max(1) });
                    serde_json::json!({ "since_minutes": since, "blocked_only": blocked, "clients": rows })
                })?
            }
            "summary" => {
                let since = since(&p)?;
                with(|st| {
                    st.stats.names = names;
                    st.stats.summary(since, limit)
                })?
            }
            "client" => {
                let c = client(&p)?.ok_or("missing client")?;
                let since = since(&p)?;
                with(|st| {
                    st.stats.names = names;
                    serde_json::to_value(st.stats.report(Some(c), since, limit.max(20)).first()).unwrap_or_default()
                })?
            }
            "anomalies" => {
                let c = client(&p)?.map(|c| c.to_string());
                let since_ms = num(&p, "since_ms").unwrap_or(0);
                with(|st| {
                    let rows = ring_query(&st.recent, c.as_deref(), since_ms, if limit == 10 && param(&p, "limit").is_none() { 50 } else { limit });
                    let rows: Vec<serde_json::Value> = rows
                        .into_iter()
                        .map(|r| {
                            let mut v = serde_json::to_value(&r).unwrap_or_default();
                            if let Some(n) = r.anomaly.get("client").and_then(|c| c.as_str()).and_then(|c| c.parse::<IpAddr>().ok()).and_then(|ip| names.get(&ip)) {
                                v["name"] = n.clone().into();
                            }
                            v
                        })
                        .collect();
                    serde_json::json!({ "anomalies": rows, "new_domains_per_minute": st.stats.alerts.new_domains_per_minute })
                })?
            }
            "stats" => with(|st| serde_json::json!({ "clients": st.stats.len(), "events": st.stats.events, "alerts": st.alerts_sent, "system_skipped": st.system_skipped, "names": names.len(), "names_error": kv::get("names_error") }))?,
            m => return Err(format!("unknown method {m} (top, summary, client, anomalies, stats)")),
        };
        Ok(v.to_string())
    }
}

// Host-target builds (`cargo test` of the pure stats module) skip the component exports.
#[cfg(target_family = "wasm")]
warren_plugin_sdk::export!(P);

#[cfg(test)]
mod ring_tests {
    use super::*;

    fn rec(ts: u64, c: &str) -> Recorded {
        Recorded { ts_ms: ts, anomaly: serde_json::json!({ "kind": "new_domains", "client": c, "count": 60, "examples": [] }) }
    }

    #[test]
    fn ring_is_bounded_and_filters() {
        let mut r = vec![];
        for i in 0..(ANOMALY_RING as u64 + 50) {
            ring_push(&mut r, rec(i, if i % 2 == 0 { "10.0.0.1" } else { "10.0.0.2" }));
        }
        assert_eq!(r.len(), ANOMALY_RING);
        assert_eq!(r[0].ts_ms, 50);
        let q = ring_query(&r, Some("10.0.0.2"), 240, 100);
        assert_eq!(q.iter().map(|x| x.ts_ms).collect::<Vec<_>>(), [249, 247, 245, 243, 241]);
        assert_eq!(ring_query(&r, None, 0, 3).len(), 3);
        let v = serde_json::to_value(&r[0]).unwrap();
        assert_eq!((v["kind"].as_str(), v["ts_ms"].as_u64()), (Some("new_domains"), Some(50)));
        let back: Recorded = serde_json::from_value(v).unwrap();
        assert_eq!(back, r[0]);
    }
}
