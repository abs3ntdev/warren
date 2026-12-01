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
//!   "connect": "127.0.0.1:9" }                       // TCP connect in rules.refresh
//! ```
use std::cell::RefCell;

wit_bindgen::generate!({ world: "full", path: "../../../wit/v0.2", generate_all });

use exports::warren::plugin::{lifecycle, request_block, request_filter, request_resolve, response_post, rules};
use warren::plugin::types::{DnsRecord, Filters, Query, Response, Rule};
use warren::plugin::{dns, host};

thread_local! {
    static CFG: RefCell<serde_json::Value> = const { RefCell::new(serde_json::Value::Null) };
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
        if let Some(addr) = c["connect"].as_str() {
            let node = host::node();
            host::log(host::Level::Info, &format!("node {} vrrp {:?}", node.name, node.vrrp_state));
            return connect(addr).map(|_| vec![]);
        }
        Ok(vec![])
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

export!(P);
