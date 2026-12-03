//! Bypass detector API (`/bypass`): suspects from the devices plugin plus the
//! `blocking.firefox_canary` and per-group `block_encrypted_dns` toggles.
//!
//! The analysis runs in the devices plugin's background instance on request (never per
//! query). Without the plugin, `GET /bypass` still returns the toggles with `suspects: []`
//! and `detector: null`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResponse, ApiResult, AppState, edit, has_plugin, modify, ok, query_map, set_groups};
use crate::blocking::{ENCRYPTED_DNS_LIST, FIREFOX_CANARY, encrypted_dns_domains};
use crate::config::Config;

/// One suspect device (devices plugin `bypass`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Suspect {
    /// Primary IP (first UniFi address, or the querying client).
    pub ip: String,
    #[serde(default)]
    pub ips: Vec<String>,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub network: Option<String>,
    pub vlan: Option<u32>,
    /// UniFi `stat/sta` presence; null when UniFi does not know the device.
    pub online: Option<bool>,
    /// Queries counted here for any of `ips`.
    pub queries: u64,
    pub last_query: Option<u64>,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Reason {
    /// `no_queries` (UniFi-active with traffic, no queries here), `encrypted_dns` (looked up a
    /// DoH/DoT provider) or `firefox_canary` (Firefox probed `use-application-dns.net`).
    pub kind: String,
    pub detail: String,
    #[serde(default)]
    pub count: Option<u64>,
    pub last_seen: Option<u64>,
}

/// `GET /bypass`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct BypassResp {
    /// Devices plugin answering the analysis, null when not configured.
    pub detector: Option<String>,
    pub window_hours: Option<u64>,
    pub generated_at: Option<u64>,
    /// UniFi poll state `{polled_at, clients, error}`, null when the plugin has no `unifi`.
    #[schemars(with = "Option<Value>")]
    pub unifi: Option<Value>,
    pub suspects: Vec<Suspect>,
    pub toggles: Toggles,
}

/// Current toggles (also the response of `PUT /bypass/settings`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Toggles {
    pub firefox_canary: bool,
    pub groups: Vec<GroupToggle>,
    /// Hostnames in `builtin:encrypted-dns`.
    pub encrypted_dns_domains: usize,
    pub list: String,
    pub canary: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GroupToggle {
    pub name: String,
    pub block_encrypted_dns: bool,
}

/// `PUT /bypass/settings` (admin). Omitted fields are unchanged.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BypassSettings {
    #[serde(default)]
    pub firefox_canary: Option<bool>,
    /// Group name -> `block_encrypted_dns`.
    #[serde(default)]
    pub groups: std::collections::BTreeMap<String, bool>,
}

pub fn toggles(cfg: &Config) -> Toggles {
    Toggles {
        firefox_canary: cfg.blocking.firefox_canary,
        groups: cfg.blocking.groups.iter().map(|g| GroupToggle { name: g.name.clone(), block_encrypted_dns: g.block_encrypted_dns }).collect(),
        encrypted_dns_domains: encrypted_dns_domains().count(),
        list: ENCRYPTED_DNS_LIST.into(),
        canary: FIREFOX_CANARY.into(),
    }
}

pub async fn get(state: &AppState, q: &str) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let toggles = toggles(&cfg);
    let name = cfg.api.devices_plugin.clone();
    if !has_plugin(&cfg, &name) {
        return ok(BypassResp { detector: None, window_hours: None, generated_at: None, unifi: None, suspects: vec![], toggles });
    }
    let mut params = json!({});
    if let Some(w) = query_map(q).get("window_hours") {
        let w: u64 = w.parse().map_err(|_| ApiError::bad_request("window_hours: expected a positive integer"))?;
        params["window_hours"] = json!(w);
    }
    let out = state.server.plugins.call(&name, "bypass", &params.to_string()).await.map_err(|e| ApiError::new(502, "plugin_error", format!("{e:#}")))?;
    let v: Value = serde_json::from_str(&out).map_err(|_| ApiError::new(502, "plugin_error", format!("plugin {name} returned invalid JSON")))?;
    let suspects: Vec<Suspect> =
        serde_json::from_value(v.get("suspects").cloned().unwrap_or(json!([]))).map_err(|e| ApiError::new(502, "plugin_error", format!("plugin {name} bypass: {e}")))?;
    ok(BypassResp {
        detector: Some(name),
        window_hours: v.get("window_hours").and_then(|w| w.as_u64()),
        generated_at: v.get("generated_at").and_then(|w| w.as_u64()),
        unifi: v.get("unifi").cloned().filter(|u| !u.is_null()),
        suspects,
        toggles,
    })
}

pub async fn put_settings(state: &AppState, s: BypassSettings) -> ApiResult<ApiResponse> {
    let cfg = modify(state, None, "api: bypass settings", |cur, files, _| {
        let mut files = files.clone();
        if !s.groups.is_empty() {
            let mut gs = cur.blocking.groups.clone();
            for (name, on) in &s.groups {
                let g = gs.iter_mut().find(|g| &g.name == name).ok_or_else(|| ApiError::not_found(format!("no group {name}")))?;
                g.block_encrypted_dns = *on;
            }
            files = set_groups(&files, &gs)?;
        }
        if let Some(on) = s.firefox_canary {
            files = edit::set_section(&files, &["blocking"], "firefox_canary", &json!(on)).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        }
        Ok(files)
    })
    .await?;
    ok(toggles(&cfg))
}
