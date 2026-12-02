//! Test plugin for every v0.2 hook. Config:
//! ```json
//! { "filters": { "zones": [], "qtypes": [], "clients": [], "groups": [] },
//!   "filter": { "<name>": "drop|refuse|allow|rcode:N" },
//!   "resolve": { "<name>": "1.2.3.4" },             // A answer
//!   "resolve_via_dns": { "<name>": "<other name>" }, // dns.resolve(other) -> answer
//!   "block": { "<name>": "block|allow" },
//!   "post_ttl": 7,                                   // set every answer ttl
//!   "post_drop_ip": "203.0.113.7",                   // drop answers with this IP
//!   "spin": ["<name>"],                              // infinite loop in resolve
//!   "connect": "127.0.0.1:9",                       // TCP connect in rules.refresh
//!   "log_fail": true,                               // query-log.batch returns an error
//!   "log_sleep_ms": 50,                             // query-log.batch sleeps (backpressure)
//!   "xcall_resolve": { "<name>": ["target", "method"] }, // host.call-plugin from a hot hook
//!   "xcall_refresh": ["target", "method", "params"] }    // host.call-plugin in rules.refresh
//! ```
//! query-log / events are recorded in memory of the bg instance; `control.call` methods:
//! `log` (names seen + batch sizes), `events` (kind:subject list), `echo` (returns params),
//! `fail` (returns an error), `call` (`{target, method, params}` -> host.call-plugin result
//! as `{ok}` / `{err}`), `refresh_xcall` (last `xcall_refresh` outcome), `big` (`{bytes}` ->
//! a string that long), `spin_ms` (`{ms}` busy loop, then "done").
use std::cell::RefCell;

wit_bindgen::generate!({ world: "full", path: "../../../wit/v0.2", generate_all });

use exports::warren::plugin::{blocklist_source, control, events, lifecycle, manifest, query_log, request_block, request_filter, request_resolve, response_post, rules};
use warren::plugin::types::{DnsRecord, Filters, Query, Response, Rule};
use warren::plugin::{dns, host};

thread_local! {
    static LOG: RefCell<(Vec<String>, Vec<usize>)> = const { RefCell::new((vec![], vec![])) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
    static CFG: RefCell<serde_json::Value> = const { RefCell::new(serde_json::Value::Null) };
    static XREFRESH: RefCell<serde_json::Value> = const { RefCell::new(serde_json::Value::Null) };
}

fn cfg() -> serde_json::Value {
    CFG.with(|c| c.borrow().clone())
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

struct P;

impl lifecycle::Guest for P {
    fn config_schema() -> String {
        r#"{"type":"object"}"#.into()
    }
    fn init(config: String) -> Result<Filters, String> {
        let v: serde_json::Value = serde_json::from_str(&config).map_err(|e| e.to_string())?;
        let f = v["filters"].clone();
        CFG.with(|c| *c.borrow_mut() = v);
        Ok(Filters {
            zones: strs(&f["zones"]),
            qtypes: f["qtypes"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u16)).collect()).unwrap_or_default(),
            clients: strs(&f["clients"]),
            groups: strs(&f["groups"]),
        })
    }
}

impl rules::Guest for P {
    fn refresh() -> Result<Vec<Rule>, String> {
        let c = cfg();
        if let Some(a) = c["xcall_refresh"].as_array() {
            let s = |i: usize| a.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let out = xcall(&s(0), &s(1), &s(2));
            // Rules run in a fresh instance: persist through kv when available, else log.
            host::log(host::Level::Info, &format!("xcall_refresh {out}"));
            let _ = warren::plugin::kv::set("xcall_refresh", &out.to_string());
            XREFRESH.with(|x| *x.borrow_mut() = out);
        }
        if let Some(addr) = c["connect"].as_str() {
            let node = host::node();
            host::log(host::Level::Info, &format!("node {} vrrp {:?}", node.name, node.vrrp_state));
            return connect(addr).map(|_| vec![]);
        }
        Ok(vec![])
    }
}

fn xcall(target: &str, method: &str, params: &str) -> serde_json::Value {
    match host::call_plugin(target, method, params) {
        Ok(v) => serde_json::json!({ "ok": v }),
        Err(e) => serde_json::json!({ "err": e }),
    }
}

fn connect(addr: &str) -> Result<(), String> {
    let sa: std::net::SocketAddr = addr.parse().map_err(|e| format!("{e}"))?;
    wstd::runtime::block_on(async move { wstd::net::TcpStream::connect_addr(sa).await.map(|_| ()).map_err(|e| format!("connect {sa}: {e}")) })
}

impl request_filter::Guest for P {
    fn filter(q: Query) -> request_filter::FilterAction {
        use request_filter::FilterAction as F;
        match cfg()["filter"][&q.name].as_str() {
            Some("drop") => F::Drop,
            Some("refuse") => F::Refuse,
            Some(s) if s.starts_with("rcode:") => F::Rcode(s[6..].parse().unwrap_or(2)),
            _ => F::Allow,
        }
    }
}

fn a(name: &str, ip: &str) -> DnsRecord {
    DnsRecord { name: name.into(), rtype: 1, ttl: 42, data: ip.into() }
}

impl request_resolve::Guest for P {
    fn resolve(q: Query) -> request_resolve::ResolveAction {
        use request_resolve::ResolveAction as R;
        let c = cfg();
        if strs(&c["spin"]).contains(&q.name) {
            let mut x = 0u64;
            loop {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        }
        if let Some(a) = c["xcall_resolve"][&q.name].as_array() {
            let s = |i: usize| a.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let out = xcall(&s(0), &s(1), "{}");
            let txt = out["err"].as_str().map(|e| format!("err:{e}")).unwrap_or_else(|| format!("ok:{}", out["ok"].as_str().unwrap_or("")));
            return R::Answer(Response { rcode: 0, answers: vec![DnsRecord { name: String::new(), rtype: 16, ttl: 1, data: txt }] });
        }
        if let Some(ip) = c["resolve"][&q.name].as_str() {
            return R::Answer(Response { rcode: 0, answers: vec![a("", ip)] });
        }
        if let Some(other) = c["resolve_via_dns"][&q.name].as_str() {
            return match dns::resolve(other, q.qtype) {
                Ok(rs) => R::Answer(Response { rcode: 0, answers: rs.into_iter().map(|mut r| { r.name = String::new(); r }).collect() }),
                Err(e) => R::Answer(Response { rcode: 0, answers: vec![DnsRecord { name: String::new(), rtype: 16, ttl: 1, data: format!("dns-error:{e}") }] }),
            };
        }
        R::Pass
    }
}

impl request_block::Guest for P {
    fn block(q: Query) -> request_block::BlockAction {
        match cfg()["block"][&q.name].as_str() {
            Some("block") => request_block::BlockAction::Block,
            Some("allow") => request_block::BlockAction::Allow,
            _ => request_block::BlockAction::Pass,
        }
    }
}

impl response_post::Guest for P {
    fn post(_q: Query, r: Response) -> Option<Response> {
        let c = cfg();
        let ttl = c["post_ttl"].as_u64();
        let drop_ip = c["post_drop_ip"].as_str();
        if ttl.is_none() && drop_ip.is_none() {
            return None;
        }
        let answers = r
            .answers
            .into_iter()
            .filter(|x| Some(x.data.as_str()) != drop_ip)
            .map(|mut x| {
                if let Some(t) = ttl {
                    x.ttl = t as u32;
                }
                x
            })
            .collect();
        Some(Response { rcode: r.rcode, answers })
    }
}

// Exported because the `full` world requires it; not in the manifest, so never called.
impl blocklist_source::Guest for P {
    fn fetch() -> Result<blocklist_source::ListData, String> {
        Err("not a blocklist source".into())
    }
}

impl manifest::Guest for P {
    fn hooks() -> Vec<String> {
        ["rules", "request-filter", "request-resolve", "request-block", "response-post", "query-log", "events", "control"].map(String::from).to_vec()
    }
}

impl query_log::Guest for P {
    fn batch(events: Vec<query_log::QueryEvent>) -> Result<(), String> {
        let c = cfg();
        if let Some(ms) = c["log_sleep_ms"].as_u64() {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        if c["log_fail"] == true {
            return Err("log_fail set".into());
        }
        LOG.with(|l| {
            let mut l = l.borrow_mut();
            l.1.push(events.len());
            for e in events {
                l.0.push(format!("{} {} {} {} {}", e.name, e.qtype, e.rcode.map(|r| r.to_string()).unwrap_or("-".into()), e.decision, e.answers.join(",")));
            }
        });
        Ok(())
    }
}

impl events::Guest for P {
    fn on(e: events::Event) {
        let k = match e.kind {
            events::EventKind::VrrpState => "vrrp-state",
            events::EventKind::ListUpdateFailed => "list-update-failed",
            events::EventKind::UpstreamFailed => "upstream-failed",
            events::EventKind::ConfigReloaded => "config-reloaded",
            events::EventKind::PluginBreakerOpen => "plugin-breaker-open",
            events::EventKind::ProviderFailed => "provider-failed",
        };
        EVENTS.with(|v| v.borrow_mut().push(format!("{k}:{}", e.subject)));
    }
}

impl control::Guest for P {
    fn call(method: String, params: String) -> Result<String, String> {
        match method.as_str() {
            "echo" => Ok(params),
            "fail" => Err("asked to fail".into()),
            "call" => {
                let p: serde_json::Value = serde_json::from_str(&params).map_err(|e| e.to_string())?;
                let inner = match &p["params"] {
                    serde_json::Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                Ok(xcall(p["target"].as_str().unwrap_or(""), p["method"].as_str().unwrap_or(""), &inner).to_string())
            }
            "refresh_xcall" => Ok(warren::plugin::kv::get("xcall_refresh").unwrap_or_else(|| XREFRESH.with(|x| x.borrow().to_string()))),
            "big" => {
                let p: serde_json::Value = serde_json::from_str(&params).map_err(|e| e.to_string())?;
                Ok(serde_json::Value::String("x".repeat(p["bytes"].as_u64().unwrap_or(0) as usize)).to_string())
            }
            "spin_ms" => {
                let p: serde_json::Value = serde_json::from_str(&params).map_err(|e| e.to_string())?;
                let until = std::time::Instant::now() + std::time::Duration::from_millis(p["ms"].as_u64().unwrap_or(0));
                while std::time::Instant::now() < until {
                    std::hint::black_box(0u64);
                }
                Ok("\"done\"".into())
            }
            "log" => Ok(LOG.with(|l| serde_json::json!({ "lines": l.borrow().0, "batches": l.borrow().1 })).to_string()),
            "events" => Ok(EVENTS.with(|v| serde_json::json!(*v.borrow())).to_string()),
            m => Err(format!("unknown method {m}")),
        }
    }
}

export!(P);
