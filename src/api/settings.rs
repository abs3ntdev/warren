//! Structured DNS settings, with optimistic concurrency and comment-preserving leaf edits.
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiError, ApiResponse, ApiResult, AppState, edit, files_hash, modify, ok};

const FIELDS: &[&str] = &[
    "upstream.servers",
    "upstream.bootstrap_servers",
    "upstream.fallback_servers",
    "upstream.timeout_ms",
    "upstream.strategy",
    "upstream.fastest_n",
    "forwarders",
    "server.listen",
    "server.http_listen",
    "server.tls",
    "server.tls.dot_listen",
    "server.tls.doh_listen",
    "server.tls.doq_listen",
    "server.tls.doh_path",
    "server.tls.cert_file",
    "server.tls.key_file",
    "server.tls.acl",
    "server.tls.acme",
    "server.tls.acme.domains",
    "server.tls.acme.cloudflare.api_token_env",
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

fn value_at(config: &Value, field: &str) -> Value {
    field
        .split('.')
        .try_fold(config, |v, key| v.get(key))
        .cloned()
        .unwrap_or(Value::Null)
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
            .is_some_and(|n| n != crate::config::LOCAL_FILE)
        && path
            .parent()
            .is_some_and(|p| p.join(crate::config::LOCAL_FILE).exists())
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
    let config = serde_json::to_value(cfg).map_err(|e| ApiError::internal(e.into()))?;
    let values: BTreeMap<_, _> = FIELDS
        .iter()
        .filter(|f| **f != "server.tls")
        .map(|f| (*f, value_at(&config, f)))
        .collect();
    ok(
        json!({"hash": files_hash(&files), "values": values, "sync_mode": sync_mode,
        "tls_enabled": !value_at(&config, "server.tls").is_null(),
        "restart_fields": FIELDS.iter().filter(|f| f.starts_with("server.")).collect::<Vec<_>>() }),
    )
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
    let old_config =
        serde_json::to_value(edit::validate(&files)?).map_err(|e| ApiError::internal(e.into()))?;
    let cfg = edit::validate(&new)?;
    let new_config = serde_json::to_value(&cfg).map_err(|e| ApiError::internal(e.into()))?;
    let changes: Vec<_> = r.changes.keys().filter_map(|field| {
        let before = value_at(&old_config, field);
        let after = value_at(&new_config, field);
        (before != after).then(|| json!({"field": field, "before": before, "after": after, "restart_required": field.starts_with("server.")}))
    }).collect();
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
