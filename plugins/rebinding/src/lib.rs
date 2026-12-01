//! DNS rebinding protection as a `response.post` plugin: removes A/AAAA answers that point
//! at private / loopback / link-local / CGNAT / ULA addresses, unless the query name is
//! under one of `allowed_domains` (your own split-horizon zones). If every answer was
//! stripped the response becomes NOERROR with no answers (`rcode` configurable).

use std::cell::RefCell;
use std::net::IpAddr;

use serde::Deserialize;

use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "allowed_domains": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Names under these zones may resolve to private IPs." },
    "empty_rcode": { "type": "integer", "minimum": 0, "maximum": 23, "default": 0, "description": "RCODE when every answer was stripped (0 NOERROR, 3 NXDOMAIN)." }
  }
}"#;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default)]
    empty_rcode: u16,
}

thread_local! {
    static CFG: RefCell<Cfg> = RefCell::new(Cfg::default());
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback() || v6.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || v6.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[Hook::ResponsePost];

    fn config_schema() -> String {
        SCHEMA.into()
    }
    fn init(config: String) -> Result<Filters, String> {
        let mut c: Cfg = parse_config(&config)?;
        c.allowed_domains = c.allowed_domains.iter().map(|d| norm(d)).collect();
        CFG.with(|x| *x.borrow_mut() = c);
        // A and AAAA only: the host never calls us for other query types.
        Ok(Filters { zones: vec![], qtypes: vec![1, 28], clients: vec![], groups: vec![] })
    }

    fn post(q: Query, r: Response) -> Option<Response> {
        CFG.with(|c| {
            let c = c.borrow();
            if c.allowed_domains.iter().any(|d| in_zone(&q.name, d)) {
                return None;
            }
            let before = r.answers.len();
            let answers: Vec<_> = r
                .answers
                .into_iter()
                .filter(|a| !(matches!(a.rtype, 1 | 28) && a.data.parse::<IpAddr>().is_ok_and(is_private)))
                .collect();
            let stripped = before - answers.len();
            if stripped == 0 {
                return None;
            }
            host::counter("stripped", &[], stripped as u64);
            let rcode = if answers.is_empty() { c.empty_rcode } else { r.rcode };
            Some(Response { rcode, answers })
        })
    }
}

warren_plugin_sdk::export!(P);
