//! Example router/controller integration (PLUGINS.md "Integrating your router/controller").
//!
//! Reads a Kea/dnsmasq-style leases JSON document over HTTP and feeds warren's vendor-neutral
//! contracts. Copy it as a starting point for OPNsense, pfSense, MikroTik, OpenWrt, Omada...
//!
//! - names: `rules.refresh` returns `<hostname>.<suffix>` A/AAAA rules (host
//!   `hooks.rules.provider` labels them, `hooks.rules.ptr` derives PTR records).
//! - groups: `control("groups")` maps each lease's `network` to a blocking group
//!   (`networks` config; host `hooks.rules.groups: true`).
//! - flows: `control("flows")` returns the generic flow rows of `flows_url` filtered to the
//!   requested window (host `hooks.flows: true`).
//! - inventory: `control("list")` returns the leases as device rows.
//!
//! Leases document (`leases_url`), either a bare array or `{"leases": [...]}`:
//! `[{"ip": "10.0.0.5", "mac": "aa:bb:..", "hostname": "tv", "network": "iot"}]`.
//! Flows document (`flows_url`): `{"flows": [{client, dst_ip, dst_port, proto, bytes, ts, sni?}],
//! "exclude": [{addr, reason}]}`, the exact shape the host expects.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["leases_url", "suffix"],
  "properties": {
    "leases_url": { "type": "string", "pattern": "^https?://", "description": "Leases JSON (array or {\"leases\": [...]})." },
    "flows_url": { "type": "string", "pattern": "^https?://", "description": "Optional generic flows JSON for the bypass cross-check." },
    "suffix": { "type": "string", "minLength": 1, "description": "Names are <hostname>.<suffix>." },
    "ttl": { "type": "integer", "minimum": 0, "default": 300 },
    "networks": { "type": "object", "additionalProperties": { "type": "string" }, "default": {}, "description": "Lease `network` -> blocking group." },
    "timeout_ms": { "type": "integer", "minimum": 500, "default": 5000 }
  }
}"#;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    leases_url: String,
    #[serde(default)]
    flows_url: Option<String>,
    suffix: String,
    #[serde(default = "d_ttl")]
    ttl: u32,
    #[serde(default)]
    networks: BTreeMap<String, String>,
    #[serde(default = "d_timeout")]
    timeout_ms: u64,
}
fn d_ttl() -> u32 {
    300
}
fn d_timeout() -> u64 {
    5000
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
struct Lease {
    ip: String,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    network: Option<String>,
}

thread_local! {
    static CFG: RefCell<Option<Cfg>> = const { RefCell::new(None) };
}

fn cfg() -> Result<Cfg, String> {
    CFG.with(|c| c.borrow().clone()).ok_or_else(|| "not initialized".into())
}

async fn get(cfg: &Cfg, url: &str) -> Result<String, String> {
    use wstd::http::{Body, Client, Request};
    let mut client = Client::new();
    let t = Duration::from_millis(cfg.timeout_ms.max(500));
    client.set_connect_timeout(t);
    client.set_first_byte_timeout(t);
    client.set_between_bytes_timeout(t);
    let req = Request::get(url).header("user-agent", "warren-plugin-example-leases/0.1").body(Body::empty()).map_err(|e| format!("building request: {e}"))?;
    let resp = client.send(req).await.map_err(|e| format!("GET {url}: {e:?}"))?;
    let status = resp.status();
    let text = resp.into_body().str_contents().await.map_err(|e| format!("reading body: {e:?}"))?.to_string();
    if !status.is_success() {
        return Err(format!("GET {url}: HTTP {status}"));
    }
    Ok(text)
}

fn parse_leases(text: &str) -> Result<Vec<Lease>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("leases: {e}"))?;
    let arr = v.get("leases").cloned().unwrap_or(v);
    let ls: Vec<Lease> = serde_json::from_value(arr).map_err(|e| format!("leases: {e}"))?;
    Ok(ls.into_iter().filter(|l| l.ip.parse::<IpAddr>().is_ok()).collect())
}

fn leases(cfg: &Cfg) -> Result<Vec<Lease>, String> {
    wstd::runtime::block_on(get(cfg, &cfg.leases_url)).and_then(|t| parse_leases(&t))
}

/// DNS label from a hostname (`Living Room TV` -> `living-room-tv`).
fn label(name: &str) -> Option<String> {
    let mut o = String::new();
    for c in name.split('.').next().unwrap_or("").chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            o.push(c);
        } else if !o.is_empty() && !o.ends_with('-') {
            o.push('-');
        }
    }
    let o = o.trim_end_matches('-').to_string();
    (!o.is_empty() && o.len() <= 63).then_some(o)
}

fn rules(cfg: &Cfg, ls: &[Lease]) -> Vec<Rule> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in ls {
        if let Some(h) = l.hostname.as_deref().and_then(label) {
            by.entry(format!("{h}.{}", cfg.suffix.trim_matches('.'))).or_default().insert(l.ip.clone());
        }
    }
    by.into_iter().map(|(pattern, ips)| Rule { pattern, target: Target::Answer(Answer { ips: ips.into_iter().collect(), ttl: cfg.ttl }) }).collect()
}

fn param(params: &str) -> Result<Value, String> {
    serde_json::from_str(if params.trim().is_empty() { "{}" } else { params }).map_err(|e| format!("params: {e}"))
}

struct ExampleLeases;

impl Plugin for ExampleLeases {
    const HOOKS: &'static [Hook] = &[Hook::Rules, Hook::Control];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let c: Cfg = serde_json::from_str(&config).map_err(|e| format!("config: {e}"))?;
        CFG.with(|s| *s.borrow_mut() = Some(c));
        Ok(Filters::default())
    }

    /// Contract 1 (names): A/AAAA rules; the host adds PTR with `hooks.rules.ptr`.
    fn refresh() -> Result<Vec<Rule>, String> {
        let c = cfg()?;
        Ok(rules(&c, &leases(&c)?))
    }

    fn control(method: String, params: String) -> Result<String, String> {
        let c = cfg()?;
        let v = match method.as_str() {
            // Contract 2 (groups): {"members": [{ip, group, source?}]}.
            "groups" => {
                let members: Vec<Value> = leases(&c)?
                    .into_iter()
                    .filter_map(|l| {
                        let net = l.network?;
                        let group = c.networks.get(&net)?;
                        Some(json!({ "ip": l.ip, "group": group, "source": format!("leases:{net}") }))
                    })
                    .collect();
                json!({ "members": members })
            }
            // Contract 3 (flows): {since, until, limit, clients?} -> {flows, exclude}.
            "flows" => {
                let p = param(&params)?;
                let url = c.flows_url.clone().ok_or("flows: flows_url is not configured")?;
                let doc: Value = serde_json::from_str(&wstd::runtime::block_on(get(&c, &url))?).map_err(|e| format!("flows: {e}"))?;
                let since = p.get("since").and_then(Value::as_u64).unwrap_or(0);
                let until = p.get("until").and_then(Value::as_u64).unwrap_or(u64::MAX);
                let limit = p.get("limit").and_then(Value::as_u64).unwrap_or(10_000) as usize;
                let clients: Option<BTreeSet<String>> = p.get("clients").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect());
                let flows: Vec<Value> = doc
                    .get("flows")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|f| f.get("ts").and_then(Value::as_u64).is_some_and(|t| t >= since && t <= until))
                    .filter(|f| clients.as_ref().is_none_or(|cs| f.get("client").and_then(Value::as_str).is_some_and(|x| cs.contains(x))))
                    .take(limit)
                    .cloned()
                    .collect();
                json!({ "flows": flows, "exclude": doc.get("exclude").cloned().unwrap_or(json!([])) })
            }
            // Contract 4 (inventory): device rows like the devices plugin's `list`.
            "list" => Value::Array(
                leases(&c)?
                    .into_iter()
                    .map(|l| json!({ "ip": l.ip, "mac": l.mac, "name": l.hostname, "network": l.network, "source": "leases" }))
                    .collect(),
            ),
            m => return Err(format!("unknown method {m} (groups, flows, list)")),
        };
        Ok(v.to_string())
    }
}

warren_plugin_sdk::export!(ExampleLeases);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_names() {
        let ls = parse_leases(r#"{"leases": [{"ip": "10.0.0.5", "hostname": "Living Room TV.lan", "network": "iot"}, {"ip": "bad"}]}"#).unwrap();
        assert_eq!(ls.len(), 1);
        assert_eq!(label("Living Room TV.lan").as_deref(), Some("living-room-tv"));
        let c = Cfg { leases_url: String::new(), flows_url: None, suffix: "home".into(), ttl: 60, networks: BTreeMap::new(), timeout_ms: 500 };
        let r = rules(&c, &ls);
        assert_eq!(r[0].pattern, "living-room-tv.home");
    }
}
