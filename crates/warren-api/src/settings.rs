//! Structured DNS settings, with optimistic concurrency and comment-preserving leaf edits.
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiError, ApiResponse, ApiResult, AppState, edit, files_hash, modify, ok};
use warren_config::Config;

const FIELDS: &[&str] = &[
    "blocking.response_mode",
    "blocking.response_ip",
    "blocking.ede",
    "blocking.icloud_private_relay",
    "upstream.mode",
    "upstream.recursor",
    "upstream.dnscrypt",
    "upstream.servers",
    "upstream.bootstrap_servers",
    "upstream.fallback_servers",
    "upstream.timeout_ms",
    "upstream.strategy",
    "upstream.fastest_n",
    "upstream.pools",
    "upstream.ecs",
    "forwarders",
    "server.listen",
    "server.http_listen",
    "server.nsid",
    "server.dns_cookies",
    "server.tls",
    "server.tls.dot_listen",
    "server.tls.doh_listen",
    "server.tls.doh3_listen",
    "server.tls.doq_listen",
    "server.tls.doh_path",
    "server.tls.pad_responses",
    "server.tls.cert_file",
    "server.tls.key_file",
    "server.tls.acl",
    "server.tls.trusted_proxies",
    "server.tls.client_id",
    "server.tls.ddr",
    "server.tls.acme",
    "server.tls.acme.domains",
    "server.tls.acme.cloudflare.api_token_env",
    "querylog.enabled",
    "querylog.max_entries",
    "querylog.persist",
    "querylog.exclude_clients",
    "querylog.exclude_domains",
    "querylog.anonymize_client_ip",
    "alerts.webhooks",
    "cluster.sync.sync_temp_rules",
];

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsSettingsChange {
    pub hash: String,
    /// Selected dotted fields only. Unselected settings are never rewritten.
    pub changes: BTreeMap<String, Value>,
    /// Candidate file hash returned by preview, required for PUT.
    #[serde(default)]
    pub preview_hash: Option<String>,
}

fn is_restart_field(field: &str) -> bool {
    !matches!(field, "server.nsid" | "server.dns_cookies") && field.starts_with("server.")
}

fn value_at(config: &Value, field: &str) -> Value {
    field
        .split('.')
        .try_fold(config, |v, key| v.get(key))
        .cloned()
        .unwrap_or(Value::Null)
}

fn field_value(cfg: &Config, root: &Value, field: &str) -> ApiResult<Value> {
    let ser = |v: Result<Value, serde_json::Error>| v.map_err(|e| ApiError::internal(e.into()));
    match field {
        "blocking.response_mode" => ser(serde_json::to_value(cfg.blocking.response_mode)),
        "blocking.response_ip" => ser(serde_json::to_value(&cfg.blocking.response_ip)),
        "blocking.ede" => Ok(Value::Bool(cfg.blocking.ede)),
        "blocking.icloud_private_relay" => Ok(Value::Bool(cfg.blocking.icloud_private_relay)),
        "upstream.mode" => ser(serde_json::to_value(cfg.upstream.mode)),
        "upstream.recursor" => {
            let mut v = ser(serde_json::to_value(&cfg.upstream.recursor))?;
            if let Some(o) = v.as_object_mut() {
                o.entry("root_hints_file").or_insert(Value::Null);
            }
            Ok(v)
        }
        "upstream.dnscrypt" => {
            let mut v = ser(serde_json::to_value(&cfg.upstream.dnscrypt))?;
            if let Some(o) = v.as_object_mut() {
                o.entry("relays").or_insert_with(|| json!([]));
                o.entry("routes").or_insert_with(|| json!({}));
                o.entry("require_anonymized")
                    .or_insert(Value::Bool(cfg.upstream.dnscrypt.require_anonymized));
                o.entry("resolvers_url").or_insert(Value::Null);
                o.entry("relays_url").or_insert(Value::Null);
            }
            Ok(v)
        }
        "upstream.pools" => ser(serde_json::to_value(&cfg.upstream.pools)),
        "upstream.ecs" => ser(serde_json::to_value(&cfg.upstream.ecs)),
        "server.nsid" => ser(serde_json::to_value(&cfg.server.nsid)),
        "server.dns_cookies" => Ok(Value::Bool(cfg.server.dns_cookies)),
        "server.tls.doh3_listen" => match &cfg.server.tls {
            Some(t) => ser(serde_json::to_value(&t.doh3_listen)),
            None => Ok(Value::Null),
        },
        "server.tls.pad_responses" => Ok(cfg
            .server
            .tls
            .as_ref()
            .map_or(Value::Null, |t| Value::Bool(t.pad_responses))),
        "server.tls.trusted_proxies" => match &cfg.server.tls {
            Some(t) => ser(serde_json::to_value(&t.trusted_proxies)),
            None => Ok(Value::Null),
        },
        "server.tls.client_id" => Ok(cfg
            .server
            .tls
            .as_ref()
            .map_or(Value::Null, |t| Value::Bool(t.client_id))),
        "server.tls.ddr" => match &cfg.server.tls {
            Some(t) => {
                let mut v = ser(serde_json::to_value(&t.ddr))?;
                if let Some(o) = v.as_object_mut() {
                    o.entry("ipv4").or_insert_with(|| json!([]));
                    o.entry("ipv6").or_insert_with(|| json!([]));
                }
                Ok(v)
            }
            None => Ok(Value::Null),
        },
        "querylog.enabled" => Ok(Value::Bool(cfg.querylog.enabled)),
        "querylog.max_entries" => Ok(json!(cfg.querylog.max_entries)),
        "querylog.persist" => Ok(Value::Bool(cfg.querylog.persist)),
        "querylog.exclude_clients" => ser(serde_json::to_value(&cfg.querylog.exclude_clients)),
        "querylog.exclude_domains" => ser(serde_json::to_value(&cfg.querylog.exclude_domains)),
        "querylog.anonymize_client_ip" => Ok(Value::Bool(cfg.querylog.anonymize_client_ip)),
        "alerts.webhooks" => ser(serde_json::to_value(&cfg.alerts.webhooks)),
        "cluster.sync.sync_temp_rules" => Ok(Value::Bool(cfg.cluster.sync.sync_temp_rules)),
        _ => Ok(value_at(root, field)),
    }
}

fn sources(state: &AppState) -> ApiResult<BTreeMap<String, String>> {
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| ApiError::conflict("server has no config path"))?;
    // modify's single-file source set does not include its sibling overlay. Do not pretend
    // edits to a shadowed value can take effect, or replace an overlay implicitly.
    if path.is_file()
        && path
            .file_name()
            .is_some_and(|n| n != warren_config::LOCAL_FILE)
        && path
            .parent()
            .is_some_and(|p| p.join(warren_config::LOCAL_FILE).exists())
    {
        return Err(ApiError::conflict(
            "single-file config has a local.jsonc overlay; use the JSONC editor or directory config for DNS settings",
        ));
    }
    Ok(edit::read_sources(path)?.1)
}

pub fn get(state: &AppState) -> ApiResult<ApiResponse> {
    let files = sources(state)?;
    let cfg = edit::validate(&files)
        .map_err(|e| ApiError::conflict(format!("config on disk is invalid: {e:#}")))?;
    let sync_mode = cfg.cluster.sync.mode;
    let config = serde_json::to_value(&cfg).map_err(|e| ApiError::internal(e.into()))?;
    let mut values = BTreeMap::new();
    for &f in FIELDS.iter().filter(|f| **f != "server.tls") {
        values.insert(f, field_value(&cfg, &config, f)?);
    }
    ok(json!({
        "hash": files_hash(&files),
        "values": values,
        "sync_mode": sync_mode,
        "tls_enabled": cfg.server.tls.is_some(),
        "restart_fields": FIELDS
            .iter()
            .copied()
            .filter(|f| is_restart_field(f))
            .collect::<Vec<_>>(),
    }))
}

fn candidate(
    files: &BTreeMap<String, String>,
    r: &DnsSettingsChange,
) -> ApiResult<BTreeMap<String, String>> {
    if r.hash != files_hash(files) {
        return Err(ApiError::conflict(
            "config changed since it was read (stale hash)",
        ));
    }
    if r.changes.is_empty() {
        return Err(ApiError::bad_request("select at least one changed setting"));
    }
    let mut out = files.clone();
    for (field, value) in &r.changes {
        if !FIELDS.contains(&field.as_str()) {
            return Err(ApiError::bad_request(format!(
                "unsupported DNS setting: {field}"
            )));
        }
        if matches!(field.as_str(), "server.tls" | "server.tls.acme") && !value.is_null() {
            return Err(ApiError::bad_request(format!(
                "{field} accepts null to disable; edit selected child fields to enable it"
            )));
        }
        if r.changes
            .keys()
            .any(|other| other != field && field.starts_with(&format!("{other}.")))
        {
            return Err(ApiError::bad_request(
                "cannot edit a parent and its child fields together",
            ));
        }
        let mut keys: Vec<_> = field.split('.').collect();
        let key = keys.pop().expect("nonempty field");
        out = edit::set_section(&out, &keys, key, value)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    }
    edit::validate(&out).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    Ok(out)
}

pub async fn preview(state: &AppState, r: DnsSettingsChange) -> ApiResult<ApiResponse> {
    let files = sources(state)?;
    let new = candidate(&files, &r)?;
    let old_cfg = edit::validate(&files)?;
    let old_config = serde_json::to_value(&old_cfg).map_err(|e| ApiError::internal(e.into()))?;
    let new_cfg = edit::validate(&new)?;
    let new_config = serde_json::to_value(&new_cfg).map_err(|e| ApiError::internal(e.into()))?;
    let mut changes = Vec::new();
    for field in r.changes.keys() {
        let before = field_value(&old_cfg, &old_config, field)?;
        let after = field_value(&new_cfg, &new_config, field)?;
        if before != after {
            changes.push(json!({
                "field": field,
                "before": before,
                "after": after,
                "restart_required": is_restart_field(field),
            }));
        }
    }
    // A settings review must never resolve historical names against newly entered servers.
    // This is deliberately structural validation only, with no upstream/certificate I/O.
    ok(json!({"hash": r.hash, "preview_hash": files_hash(&new), "changes": changes}))
}

pub async fn put(state: &AppState, r: DnsSettingsChange) -> ApiResult<ApiResponse> {
    sources(state)?;
    let expected = r
        .preview_hash
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("preview and confirm this candidate before saving"))?;
    modify(
        state,
        Some(&r.hash),
        "api: DNS settings updated",
        |_, files, _| {
            let new = candidate(files, &r)?;
            if expected != files_hash(&new) {
                return Err(ApiError::conflict(
                    "candidate differs from the preview; preview again",
                ));
            }
            Ok(new)
        },
    )
    .await?;
    get(state)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
