//! Reference warren plugin: publishes a rewrite for every Pangolin resource with a
//! `fullDomain`. Same behavior as the built-in `src/providers/pangolin.rs`:
//! resources with a target on a local site (`sites`) answer `local_answer`, everything
//! else resolves upstream. API key comes from the host secret `api_key`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;

wit_bindgen::generate!({ world: "rule-provider", path: "../../wit" });

use warren::plugin::host::{self, Level};
use warren::plugin::types::{Answer, Target};

const PAGE_SIZE: usize = 100;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["endpoint", "local_answer"],
  "properties": {
    "endpoint": { "type": "string", "pattern": "^https?://", "description": "Integration API base URL (`/v1` is appended)." },
    "org_id": { "type": "string", "default": "default" },
    "sites": { "type": "array", "items": { "type": "string" }, "default": ["Home", "Home Host"], "description": "Site names considered local." },
    "local_answer": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "IPs answered for resources on local sites." },
    "ttl": { "type": "integer", "minimum": 0, "default": 60 },
    "timeout_ms": { "type": "integer", "minimum": 500, "default": 10000 }
  }
}"#;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    endpoint: String,
    #[serde(default = "default_org")]
    org_id: String,
    #[serde(default = "default_sites")]
    sites: Vec<String>,
    local_answer: Vec<String>,
    #[serde(default = "default_ttl")]
    ttl: u32,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}
fn default_org() -> String {
    "default".into()
}
fn default_sites() -> Vec<String> {
    vec!["Home".into(), "Home Host".into()]
}
fn default_ttl() -> u32 {
    60
}
fn default_timeout() -> u64 {
    10_000
}

#[derive(Deserialize)]
struct Envelope {
    data: Option<Data>,
    #[serde(default)]
    message: String,
}
#[derive(Deserialize)]
struct Data {
    #[serde(default)]
    resources: Vec<Resource>,
    pagination: Option<Pagination>,
}
#[derive(Deserialize)]
struct Pagination {
    total: usize,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Resource {
    #[serde(default)]
    full_domain: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    sites: Vec<Site>,
    #[serde(default)]
    targets: Vec<SiteRef>,
}
fn yes() -> bool {
    true
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Site {
    #[serde(default)]
    site_name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SiteRef {
    #[serde(default)]
    site_name: Option<String>,
}

thread_local! {
    static CFG: RefCell<Option<Cfg>> = const { RefCell::new(None) };
}

fn normalize(n: &str) -> String {
    n.trim_end_matches('.').to_ascii_lowercase()
}

async fn fetch(cfg: &Cfg, key: &str) -> Result<Vec<Resource>, String> {
    use wstd::http::{Body, Client, Request};
    let mut client = Client::new();
    let t = Duration::from_millis(cfg.timeout_ms.max(500));
    client.set_connect_timeout(t);
    client.set_first_byte_timeout(t);
    client.set_between_bytes_timeout(t);
    let base = cfg.endpoint.trim_end_matches('/');
    let mut out = vec![];
    for page in 1.. {
        let url = format!("{base}/v1/org/{}/resources?pageSize={PAGE_SIZE}&page={page}", cfg.org_id);
        let req = Request::get(&url)
            .header("authorization", format!("Bearer {key}"))
            .header("user-agent", "warren-plugin-pangolin/0.1")
            .body(Body::empty())
            .map_err(|e| format!("building request: {e}"))?;
        let resp = client.send(req).await.map_err(|e| format!("pangolin request: {e:?}"))?;
        let status = resp.status();
        let mut body = resp.into_body();
        let text = body.str_contents().await.map_err(|e| format!("reading body: {e:?}"))?.to_string();
        if !status.is_success() {
            return Err(format!("pangolin HTTP {status}: {}", text.chars().take(200).collect::<String>()));
        }
        let env: Envelope = serde_json::from_str(&text).map_err(|e| format!("decoding pangolin response: {e}"))?;
        let data = env.data.ok_or_else(|| format!("pangolin: no data ({})", env.message))?;
        let n = data.resources.len();
        out.extend(data.resources);
        let total = data.pagination.map(|p| p.total).unwrap_or(0);
        if n < PAGE_SIZE || out.len() >= total || page > 1000 {
            break;
        }
    }
    Ok(out)
}

fn rules(cfg: &Cfg, resources: &[Resource]) -> Vec<Rule> {
    let local: Vec<String> = cfg.sites.iter().map(|s| s.to_lowercase()).collect();
    let mut map: BTreeMap<String, bool> = BTreeMap::new();
    for r in resources.iter().filter(|r| r.enabled) {
        let Some(d) = r.full_domain.as_deref().map(normalize).filter(|d| !d.is_empty()) else { continue };
        let is_local = r
            .sites
            .iter()
            .map(|s| s.site_name.as_str())
            .chain(r.targets.iter().filter_map(|t| t.site_name.as_deref()))
            .any(|n| local.contains(&n.to_lowercase()));
        *map.entry(d).or_default() |= is_local;
    }
    map.into_iter()
        .map(|(pattern, is_local)| Rule {
            pattern,
            target: if is_local { Target::Answer(Answer { ips: cfg.local_answer.clone(), ttl: cfg.ttl }) } else { Target::Upstream },
        })
        .collect()
}

struct Pangolin;

impl Guest for Pangolin {
    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<(), String> {
        let cfg: Cfg = serde_json::from_str(&config).map_err(|e| format!("config: {e}"))?;
        host::log(Level::Info, &format!("pangolin plugin: endpoint {} org {}", cfg.endpoint, cfg.org_id));
        CFG.with(|c| *c.borrow_mut() = Some(cfg));
        Ok(())
    }

    fn refresh() -> Result<Vec<Rule>, String> {
        let cfg = CFG.with(|c| c.borrow().clone()).ok_or("not initialized")?;
        let key = host::secret("api_key").map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).ok_or("secret api_key is missing or empty")?;
        let res = wstd::runtime::block_on(fetch(&cfg, &key))?;
        let out = rules(&cfg, &res);
        host::gauge("resources", &[], res.len() as f64);
        Ok(out)
    }
}

export!(Pangolin);
