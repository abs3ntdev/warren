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
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use serde::Deserialize;

use warren_plugin_sdk::prelude::*;

const MAX_CONCURRENT_PROBES: usize = 16;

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
    "refresh_budget_ms": { "type": "integer", "minimum": 100, "default": 8000, "description": "Total time budget for all health probes in one refresh tick (kept below bg_timeout_ms so partial progress persists to kv)." },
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
    #[serde(default = "d_budget")]
    refresh_budget_ms: u64,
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
fn d_budget() -> u64 {
    8000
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

fn health_key(ip: &str) -> String {
    format!("health/{ip}")
}

/// Exact-name match (filters use zones, which also match subdomains).
fn candidates(c: &Cfg, name: &str) -> Option<Vec<String>> {
    c.names.get(name).cloned()
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// Poll a set of concurrent futures until the next one finishes, removing and returning it.
async fn next_ready<T>(futs: &mut Vec<BoxFuture<T>>) -> Option<T> {
    if futs.is_empty() {
        return None;
    }
    std::future::poll_fn(|cx| {
        for i in 0..futs.len() {
            if let Poll::Ready(v) = futs[i].as_mut().poll(cx) {
                drop(futs.swap_remove(i));
                return Poll::Ready(Some(v));
            }
        }
        Poll::Pending
    })
    .await
}

fn record_health(c: &Cfg, ip: &str, ok: bool) -> Result<(), String> {
    let state = if ok { "up" } else { "down" };
    let prev = kv::get(&health_key(ip));
    if prev.as_deref() != Some(state) {
        kv::set(&health_key(ip), state).map_err(|e| format!("kv: {e} (enable capabilities.kv)"))?;
        host::log(host::Level::Info, &format!("{ip}:{} is {state}", c.check_port));
        if c.alert && prev.is_some() {
            let prio = if ok { host::Priority::Default } else { host::Priority::High };
            host::alert(&format!("{ip} {state}"), &format!("failover-a: {ip}:{} is now {state}", c.check_port), prio);
        }
    }
    host::gauge("target_up", &[("ip".into(), ip.to_string())], if ok { 1.0 } else { 0.0 });
    Ok(())
}

struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[Hook::RequestResolve, Hook::Rules];

    fn config_schema() -> String {
        SCHEMA.into()
    }
    fn init(config: String) -> Result<Filters, String> {
        let mut c: Cfg = parse_config(&config)?;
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

    fn resolve(q: Query) -> ResolveAction {
        use ResolveAction as R;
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

    /// Health checks. Publishes no rewrite rules (answers come from `resolve`).
    /// Probes run concurrently in bounded chunks under `refresh_budget_ms`, persisting each
    /// result to kv as soon as it finishes so partial progress / down states survive even when
    /// many targets time out.
    fn refresh() -> Result<Vec<Rule>, String> {
        let c = CFG.with(|c| c.borrow().clone());
        let mut ips: Vec<String> = c.names.values().flatten().cloned().collect();
        ips.sort();
        ips.dedup();
        let timeout = Duration::from_millis(c.check_timeout_ms.max(50));
        let budget = Duration::from_millis(c.refresh_budget_ms.max(100));
        let deadline = Instant::now() + budget;
        let (checked, down) = wstd::runtime::block_on(async {
            let mut checked = 0usize;
            let mut down = 0usize;
            for chunk in ips.chunks(MAX_CONCURRENT_PROBES) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let skipped = ips.len().saturating_sub(checked);
                    host::log(host::Level::Warn, &format!("failover-a: refresh budget ({}ms) exhausted with {skipped} target(s) remaining", budget.as_millis()));
                    break;
                }
                let per_target = timeout.min(remaining);
                let mut futs: Vec<BoxFuture<(String, bool)>> = chunk
                    .iter()
                    .map(|ip| {
                        let ip = ip.clone();
                        let port = c.check_port;
                        Box::pin(async move {
                            let addr = SocketAddr::new(ip.parse().unwrap(), port);
                            let ok = matches!(
                                wstd::future::FutureExt::timeout(wstd::net::TcpStream::connect_addr(addr), wstd::time::Duration::from(per_target)).await,
                                Ok(Ok(_))
                            );
                            (ip, ok)
                        }) as BoxFuture<(String, bool)>
                    })
                    .collect();
                while let Some((ip, ok)) = next_ready(&mut futs).await {
                    record_health(&c, &ip, ok)?;
                    checked += 1;
                    down += usize::from(!ok);
                }
            }
            Ok::<_, String>((checked, down))
        })?;
        if down == checked && checked > 0 {
            return Err(format!("all {checked} targets down"));
        }
        Ok(vec![])
    }
}

warren_plugin_sdk::export!(P);
