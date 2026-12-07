//! Tailscale warren plugin: tailnet devices -> `<host>.<suffix>` A/AAAA rewrites.
//!
//! Devices come from `GET {api_base}/api/v2/tailnet/{tailnet}/devices`. Credentials are host
//! secrets (map them to env vars or files in the plugin's `secrets` block): `api_key`, or
//! OAuth client credentials `oauth_client_id` + `oauth_client_secret` (exchanged at
//! `/api/v2/oauth/token`). Secrets are never logged or included in errors.
//!
//! The host label is the first label of the MagicDNS name, otherwise the sanitized hostname.
//! `include_tags` (any match) and `exclude_tags` filter devices. Duplicate names merge addresses.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use warren_plugin_sdk::host::{self, Level};
use warren_plugin_sdk::prelude::*;

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["suffix"],
  "properties": {
    "api_base": { "type": "string", "pattern": "^https?://", "default": "https://api.tailscale.com" },
    "tailnet": { "type": "string", "default": "-", "description": "Tailnet name; `-` is the key's default tailnet." },
    "suffix": { "type": "string", "minLength": 1, "description": "Published names are `<host>.<suffix>`." },
    "include_tags": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Only devices with any of these tags (empty = all)." },
    "exclude_tags": { "type": "array", "items": { "type": "string" }, "default": [] },
    "aaaa": { "type": "boolean", "default": true, "description": "Also publish IPv6 tailnet addresses." },
    "ttl": { "type": "integer", "minimum": 0, "default": 60 },
    "timeout_ms": { "type": "integer", "minimum": 500, "default": 10000 }
  }
}"#;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default = "default_base")]
    api_base: String,
    #[serde(default = "default_tailnet")]
    tailnet: String,
    suffix: String,
    #[serde(default)]
    include_tags: Vec<String>,
    #[serde(default)]
    exclude_tags: Vec<String>,
    #[serde(default = "yes")]
    aaaa: bool,
    #[serde(default = "default_ttl")]
    ttl: u32,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}
fn default_base() -> String {
    "https://api.tailscale.com".into()
}
fn default_tailnet() -> String {
    "-".into()
}
fn yes() -> bool {
    true
}
fn default_ttl() -> u32 {
    60
}
fn default_timeout() -> u64 {
    10_000
}

#[derive(Deserialize)]
struct Devices {
    #[serde(default)]
    devices: Vec<Device>,
}
#[derive(Deserialize)]
struct Device {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
}

impl Device {
    fn host(&self) -> Option<String> {
        let first = self.name.split('.').next().unwrap_or("");
        let raw = if first.is_empty() { self.hostname.as_str() } else { first };
        let h: String = normalize(raw)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect();
        let h = h.trim_matches('-').to_string();
        (!h.is_empty() && h.len() <= 63).then_some(h)
    }
}

const OAUTH_KV_KEY: &str = "oauth_token";
const DEFAULT_OAUTH_TTL_SECS: u64 = 3600;

#[derive(Serialize, Deserialize, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: u64,
    key_hash: u64,
}

thread_local! {
    static CFG: RefCell<Option<Cfg>> = const { RefCell::new(None) };
    static OAUTH_TOK: RefCell<Option<CachedToken>> = const { RefCell::new(None) };
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn fnv64(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for s in parts {
        for b in s.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn load_cached_token(key_hash: u64, now: u64) -> Option<String> {
    if let Some(t) = OAUTH_TOK.with(|c| c.borrow().clone())
        && t.key_hash == key_hash
        && t.expires_at > now
    {
        return Some(t.access_token);
    }
    let raw = kv::get(OAUTH_KV_KEY)?;
    let t: CachedToken = serde_json::from_str(&raw).ok()?;
    if t.key_hash == key_hash && t.expires_at > now {
        OAUTH_TOK.with(|c| *c.borrow_mut() = Some(t.clone()));
        return Some(t.access_token);
    }
    None
}

fn save_cached_token(tok: CachedToken) {
    if let Ok(encoded) = serde_json::to_string(&tok) {
        // Best-effort KV persistence across fresh `rules.refresh` instances when capabilities.kv is enabled.
        let _ = kv::set(OAUTH_KV_KEY, &encoded);
    }
    OAUTH_TOK.with(|c| *c.borrow_mut() = Some(tok));
}

fn clear_cached_token() {
    OAUTH_TOK.with(|c| *c.borrow_mut() = None);
    let _ = kv::delete(OAUTH_KV_KEY);
}

fn token_expires_at(now: u64, expires_in: Option<u64>) -> u64 {
    let ttl = expires_in.unwrap_or(DEFAULT_OAUTH_TTL_SECS);
    let margin = (ttl / 10).clamp(30, 300).min(ttl);
    now.saturating_add(ttl.saturating_sub(margin))
}

fn normalize(n: &str) -> String {
    n.trim_end_matches('.').to_ascii_lowercase()
}

fn escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn secret(name: &str) -> Option<String> {
    host::secret(name).map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

fn client(cfg: &Cfg) -> wstd::http::Client {
    let mut client = wstd::http::Client::new();
    let t = Duration::from_millis(cfg.timeout_ms.max(500));
    client.set_connect_timeout(t);
    client.set_first_byte_timeout(t);
    client.set_between_bytes_timeout(t);
    client
}

async fn send(client: &wstd::http::Client, req: wstd::http::Request<wstd::http::Body>, what: &str) -> Result<(u16, String), String> {
    let resp = client.send(req).await.map_err(|e| format!("{what} request: {e:?}"))?;
    let status = resp.status();
    let code = status.as_u16();
    let mut body = resp.into_body();
    let text = body.str_contents().await.map_err(|e| format!("reading body: {e:?}"))?.to_string();
    if !status.is_success() {
        return Err(format!("{what} HTTP {status}: {}", text.chars().take(200).collect::<String>()));
    }
    Ok((code, text))
}

/// Bearer token: `api_key`, else cached/exchanged OAuth client-credentials token.
/// Returns `(token, from_oauth_cache)`.
async fn token(cfg: &Cfg, client: &wstd::http::Client, force_refresh: bool) -> Result<(String, bool), String> {
    use wstd::http::{Body, Request};
    if let Some(k) = secret("api_key") {
        return Ok((k, false));
    }
    let (Some(id), Some(sec)) = (secret("oauth_client_id"), secret("oauth_client_secret")) else {
        return Err("no credentials: set secret api_key or oauth_client_id + oauth_client_secret".into());
    };
    let key_hash = fnv64(&[cfg.api_base.trim_end_matches('/'), &id]);
    let now = now_secs();
    if !force_refresh && let Some(cached) = load_cached_token(key_hash, now) {
        return Ok((cached, true));
    }
    let url = format!("{}/api/v2/oauth/token", cfg.api_base.trim_end_matches('/'));
    let body = format!("grant_type=client_credentials&client_id={}&client_secret={}", escape(&id), escape(&sec));
    let req = Request::post(&url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("user-agent", "warren-plugin-tailscale/0.1")
        .body(Body::from(body))
        .map_err(|e| format!("building request: {e}"))?;
    let (_, text) = send(client, req, "tailscale oauth").await?;
    #[derive(Deserialize)]
    struct Tok {
        access_token: String,
        #[serde(default)]
        expires_in: Option<u64>,
    }
    let tok: Tok = serde_json::from_str(&text).map_err(|e| format!("decoding oauth token: {e}"))?;
    let expires_at = token_expires_at(now, tok.expires_in);
    if expires_at > now {
        save_cached_token(CachedToken { access_token: tok.access_token.clone(), expires_at, key_hash });
    }
    Ok((tok.access_token, false))
}

async fn fetch(cfg: &Cfg) -> Result<Vec<Device>, String> {
    use wstd::http::{Body, Request};
    let client = client(cfg);
    let url = format!("{}/api/v2/tailnet/{}/devices", cfg.api_base.trim_end_matches('/'), escape(&cfg.tailnet));
    let (mut tok, mut from_cache) = token(cfg, &client, false).await?;
    let text = loop {
        let req = Request::get(&url)
            .header("authorization", format!("Bearer {tok}"))
            .header("user-agent", "warren-plugin-tailscale/0.1")
            .body(Body::empty())
            .map_err(|e| format!("building request: {e}"))?;
        match send(&client, req, "tailscale").await {
            Ok((_, text)) => break text,
            Err(e) if from_cache && e.contains("HTTP 401") => {
                clear_cached_token();
                (tok, from_cache) = token(cfg, &client, true).await?;
            }
            Err(e) => return Err(e),
        }
    };
    let d: Devices = serde_json::from_str(&text).map_err(|e| format!("decoding tailscale devices: {e}"))?;
    Ok(d.devices)
}

fn rules(cfg: &Cfg, devices: &[Device]) -> Vec<Rule> {
    let suffix = normalize(&cfg.suffix);
    let lower = |v: &[String]| v.iter().map(|t| t.to_lowercase()).collect::<Vec<_>>();
    let (inc, exc) = (lower(&cfg.include_tags), lower(&cfg.exclude_tags));
    let mut map: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for d in devices {
        let tags = lower(&d.tags);
        if !(inc.is_empty() || inc.iter().any(|t| tags.contains(t))) || exc.iter().any(|t| tags.contains(t)) {
            continue;
        }
        let Some(h) = d.host() else { continue };
        let e = map.entry(format!("{h}.{suffix}")).or_default();
        for ip in d.addresses.iter().filter_map(|s| s.split('/').next()?.parse::<IpAddr>().ok()) {
            if (ip.is_ipv4() || cfg.aaaa) && !e.contains(&ip) {
                e.push(ip);
            }
        }
    }
    map.into_iter()
        .filter(|(_, ips)| !ips.is_empty())
        .map(|(pattern, mut ips)| {
            ips.sort();
            Rule { pattern, target: Target::Answer(Answer { ips: ips.iter().map(|i| i.to_string()).collect(), ttl: cfg.ttl }) }
        })
        .collect()
}

struct Tailscale;

impl Plugin for Tailscale {
    const HOOKS: &'static [Hook] = &[Hook::Rules];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let cfg: Cfg = parse_config(&config)?;
        if normalize(&cfg.suffix).is_empty() {
            return Err("config: suffix must not be empty".into());
        }
        if !cfg.api_base.starts_with("http://") && !cfg.api_base.starts_with("https://") {
            return Err("config: api_base must be an http(s) URL".into());
        }
        host::log(Level::Info, &format!("tailscale plugin: {} tailnet {} suffix {}", cfg.api_base, cfg.tailnet, cfg.suffix));
        CFG.with(|c| *c.borrow_mut() = Some(cfg));
        Ok(Filters::default())
    }

    fn refresh() -> Result<Vec<Rule>, String> {
        let cfg = CFG.with(|c| c.borrow().clone()).ok_or("not initialized")?;
        let devs = wstd::runtime::block_on(fetch(&cfg))?;
        let out = rules(&cfg, &devs);
        host::gauge("devices", &[], devs.len() as f64);
        Ok(out)
    }
}

warren_plugin_sdk::export!(Tailscale);
