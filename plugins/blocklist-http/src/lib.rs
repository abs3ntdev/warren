//! Blocklist source plugin: fetches `urls` (any format the host parser understands) and hands
//! the text to warren unparsed, plus static `block` / `allow` entries. The result is the named
//! blocklist `hooks.blocklist.list_name` that groups reference in `blocking.groups[].lists`.
//!
//! A URL that fails makes the whole fetch fail (warren keeps the previous list) unless
//! `skip_failed_urls` is set, in which case the remaining URLs are still published.

use std::cell::RefCell;
use std::time::Duration;

use serde::Deserialize;
use warren_plugin_sdk::log;
use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "urls": { "type": "array", "items": { "type": "string" }, "default": [], "description": "List URLs (hosts, adblock or plain domains). Hosts must be in capabilities.allow_http." },
    "format": { "type": "string", "enum": ["hosts", "adblock", "domains"], "description": "Format hint for every URL (default: auto-detect)." },
    "block": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Extra domains to block (and their subdomains)." },
    "allow": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Domains to allow (and their subdomains)." },
    "skip_failed_urls": { "type": "boolean", "default": false },
    "timeout_ms": { "type": "integer", "minimum": 500, "default": 15000 }
  }
}"#;

fn d_timeout() -> u64 {
    15000
}

#[derive(Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default)]
    urls: Vec<String>,
    format: Option<String>,
    #[serde(default)]
    block: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    skip_failed_urls: bool,
    #[serde(default = "d_timeout")]
    timeout_ms: u64,
}

thread_local! {
    static CFG: RefCell<Cfg> = RefCell::new(Cfg::default());
}

async fn get(url: &str, timeout: Duration) -> Result<String, String> {
    use wstd::http::{Body, Client, Request};
    let mut client = Client::new();
    client.set_connect_timeout(timeout);
    client.set_first_byte_timeout(timeout);
    client.set_between_bytes_timeout(timeout);
    let req = Request::get(url).header("user-agent", "warren-plugin-blocklist-http/0.2").body(Body::empty()).map_err(|e| format!("{url}: {e}"))?;
    let resp = client.send(req).await.map_err(|e| format!("{url}: {e:?}"))?;
    let status = resp.status();
    let text = resp.into_body().str_contents().await.map_err(|e| format!("{url}: reading body: {e:?}"))?.to_string();
    if !status.is_success() {
        return Err(format!("{url}: HTTP {status}"));
    }
    Ok(text)
}

struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[Hook::BlocklistSource];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let c: Cfg = parse_config(&config)?;
        CFG.with(|x| *x.borrow_mut() = c);
        Ok(Filters::default())
    }

    fn fetch_blocklist() -> Result<ListData, String> {
        let c = CFG.with(|x| x.borrow().clone());
        let timeout = Duration::from_millis(c.timeout_ms);
        let mut raw = vec![];
        for url in &c.urls {
            match wstd::runtime::block_on(get(url, timeout)) {
                Ok(text) => {
                    host::counter("bytes_fetched", &[("url".into(), url.clone())], text.len() as u64);
                    raw.push(RawList::new(text, c.format.as_deref()));
                }
                Err(e) if c.skip_failed_urls => log::warn(format!("skipping {e}")),
                Err(e) => return Err(e),
            }
        }
        let mut entries: Vec<ListEntry> = c.block.iter().map(|d| ListEntry::block(norm(d))).collect();
        entries.extend(c.allow.iter().map(|d| ListEntry::allow(norm(d))));
        Ok(ListData { entries, raw })
    }
}

warren_plugin_sdk::export!(P);
