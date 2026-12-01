//! Health-checked failover answers (`request.resolve`).
//!
//! Config maps names to candidate IPs. The background `rules` hook (every
//! `hooks.rules.interval_secs`) TCP-connects to each `ip:check_port` (must be in
//! `capabilities.allow_net`) and stores the healthy set in kv (`capabilities.kv: true`),
//! which hot instances read. Queries for configured names get the healthy IPs (all of
//! them, or only the first with `mode: "first"`); if none are healthy, `on_all_down`
//! decides: `all` (answer every IP), `servfail`, or `pass` (fall through to upstream).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::Deserialize;

wit_bindgen::generate!({ world: "resolver", path: "../../wit/v0.2" });

use exports::warren::plugin::{lifecycle, request_resolve, rules};
use warren::plugin::types::{DnsRecord, Filters, Query, Response, Rule};
use warren::plugin::{host, kv};

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["names", "check_port"],
  "properties": {
    "names": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
               "description": "name -> candidate IPs (in preference order)." },
    "check_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "TCP port probed on every IP." },
    "check_timeout_ms": { "type": "integer", "minimum": 50, "default": 1000 },
    "ttl": { "type": "integer", "minimum": 0, "default": 30 },
    "mode": { "enum": ["all", "first"], "default": "all" },
    "on_all_down": { "enum": ["all", "servfail", "pass"], "default": "all" },
    "alert": { "type": "boolean", "default": true, "description": "ntfy alert when an IP changes health." }
  }
}"#;

#[derive(Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
struct Cfg {
    names: BTreeMap<String, Vec<String>>,
    check_port: u16,
    #[serde(default = "d_timeout")]
    check_timeout_ms: u64,
    #[serde(default = "d_ttl")]
    ttl: u32,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    on_all_down: AllDown,
    #[serde(default = "yes")]
    alert: bool,
}
fn d_timeout() -> u64 {
    1000
}
fn d_ttl() -> u32 {
    30
}
fn yes() -> bool {
    true
}

#[derive(Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    All,
    First,
}

#[derive(Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum AllDown {
    #[default]
    All,
    Servfail,
    Pass,
}

thread_local! {
    static CFG: RefCell<Cfg> = RefCell::new(Cfg::default());
}

fn norm(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

fn health_key(ip: &str) -> String {
    format!("health/{ip}")
}

struct P;

impl lifecycle::Guest for P {
    fn config_schema() -> String {
        SCHEMA.into()
    }
    fn init(config: String) -> Result<Filters, String> {
        let mut c: Cfg = serde_json::from_str(&config).map_err(|e| format!("config: {e}"))?;
        c.names = c.names.into_iter().map(|(k, v)| (norm(&k), v)).collect();
        for ips in c.names.values() {
            for ip in ips {
                ip.parse::<IpAddr>().map_err(|e| format!("bad ip {ip}: {e}"))?;
            }
        }
        // Only configured names, A/AAAA: the host skips WASM for everything else.
        let zones = c.names.keys().cloned().collect();
        CFG.with(|x| *x.borrow_mut() = c);
        Ok(Filters { zones, qtypes: vec![1, 28], clients: vec![], groups: vec![] })
    }
}

/// Exact-name match (filters use zones, which also match subdomains).
fn candidates(c: &Cfg, name: &str) -> Option<Vec<String>> {
    c.names.get(name).cloned()
}

impl request_resolve::Guest for P {
    fn resolve(q: Query) -> request_resolve::ResolveAction {
        use request_resolve::ResolveAction as R;
        CFG.with(|c| {
            let c = c.borrow();
            let Some(ips) = candidates(&c, &q.name) else { return R::Pass };
            let want_v6 = q.qtype == 28;
            let fam: Vec<&String> = ips.iter().filter(|ip| ip.parse::<IpAddr>().is_ok_and(|a| a.is_ipv6() == want_v6)).collect();
            if fam.is_empty() {
                // NODATA for the other family.
                return R::Answer(Response { rcode: 0, answers: vec![] });
            }
            // Unknown health (no check yet) counts as healthy.
            let mut healthy: Vec<&String> = fam.iter().copied().filter(|ip| kv::get(&health_key(ip)).as_deref() != Some("down")).collect();
            if healthy.is_empty() {
                match c.on_all_down {
                    AllDown::All => healthy = fam.clone(),
                    AllDown::Servfail => return R::Answer(Response { rcode: 2, answers: vec![] }),
                    AllDown::Pass => return R::Pass,
                }
            }
            if c.mode == Mode::First {
                healthy.truncate(1);
            }
            let rtype = if want_v6 { 28 } else { 1 };
            R::Answer(Response {
                rcode: 0,
                answers: healthy.into_iter().map(|ip| DnsRecord { name: String::new(), rtype, ttl: c.ttl, data: ip.clone() }).collect(),
            })
        })
    }
}

impl rules::Guest for P {
    /// Health checks. Publishes no rewrite rules (answers come from `resolve`).
    fn refresh() -> Result<Vec<Rule>, String> {
        let c = CFG.with(|c| c.borrow().clone());
        let mut ips: Vec<String> = c.names.values().flatten().cloned().collect();
        ips.sort();
        ips.dedup();
        let timeout = Duration::from_millis(c.check_timeout_ms);
        let results: Vec<(String, bool)> = wstd::runtime::block_on(async {
            let mut out = vec![];
            for ip in &ips {
                let addr = SocketAddr::new(ip.parse().unwrap(), c.check_port);
                let ok = matches!(
                    wstd::future::FutureExt::timeout(wstd::net::TcpStream::connect_addr(addr), wstd::time::Duration::from(timeout)).await,
                    Ok(Ok(_))
                );
                out.push((ip.clone(), ok));
            }
            out
        });
        let mut down = 0;
        for (ip, ok) in &results {
            let state = if *ok { "up" } else { "down" };
            let prev = kv::get(&health_key(ip));
            if prev.as_deref() != Some(state) {
                kv::set(&health_key(ip), state).map_err(|e| format!("kv: {e} (enable capabilities.kv)"))?;
                host::log(host::Level::Info, &format!("{ip}:{} is {state}", c.check_port));
                if c.alert && prev.is_some() {
                    let prio = if *ok { host::Priority::Default } else { host::Priority::High };
                    host::alert(&format!("{ip} {state}"), &format!("failover-a: {ip}:{} is now {state}", c.check_port), prio);
                }
            }
            host::gauge("target_up", &[("ip".into(), ip.clone())], if *ok { 1.0 } else { 0.0 });
            down += usize::from(!ok);
        }
        if down == results.len() && !results.is_empty() {
            return Err(format!("all {} targets down", results.len()));
        }
        Ok(vec![])
    }
}

export!(P);
