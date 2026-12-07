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
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0 // 0.0.0.0/8 ("this" network)
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol assignments)
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 (benchmarking)
                || o[0] >= 240 // 240.0.0.0/4 (reserved)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 (deprecated site-local)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // 64:ff9b::/96 (NAT64 well-known)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // 64:ff9b:1::/48 (NAT64 local-use)
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // ::/96 (IPv4-compatible)
                || s[0] == 0x2002 // 2002::/16 (6to4)
                || (s[0] == 0x2001 && s[1] == 0x0000) // 2001::/32 (Teredo)
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4)))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> bool {
        is_private(s.parse().unwrap())
    }

    #[test]
    fn private_and_special_ranges_covered() {
        for addr in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::10.0.0.1",
            "::1.1.1.1",
            "::ffff:192.168.1.1",
            "::ffff:198.18.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2001::1",
            "2002:c0a8:0101::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "feff::1",
        ] {
            assert!(p(addr), "expected {addr} to be treated as private");
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "239.255.255.255",
            "::ffff:1.1.1.1",
            "64:ff9b:2::1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(!p(public), "expected {public} to be treated as public");
        }
    }
}
