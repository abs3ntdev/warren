//! Node-local DNS cache management. No DNS requests are made by these handlers.
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use super::{ApiError, ApiResponse, ApiResult, AppState, ok};

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CacheQuery {
    /// Case-insensitive domain substring, not a regular expression (max 253 bytes).
    pub search: Option<String>,
    /// DNS record type, e.g. A, AAAA, HTTPS.
    pub record_type: Option<String>,
    /// Keyset cursor returned by the previous page. Live cache pages are not snapshots.
    pub after: Option<String>,
    /// Default 50, maximum 200.
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CachePurge {
    /// Exact DNS name, case-insensitive, optional trailing dot. All types/variants are removed.
    pub domain: String,
}

/// Accept DNS owner names (including underscore service labels), not URLs, patterns or escapes.
fn domain(input: &str) -> ApiResult<String> {
    let name = input.trim_end_matches('.');
    if input.ends_with("..")
        || name.is_empty()
        || name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                || label.starts_with('-')
                || label.ends_with('-')
        })
    {
        return Err(ApiError::bad_request(
            "domain must be a DNS name, not a URL or wildcard",
        ));
    }
    Ok(name.to_ascii_lowercase())
}

pub async fn list(state: &AppState, q: CacheQuery) -> ApiResult<ApiResponse> {
    let search = q.search.unwrap_or_default().to_ascii_lowercase();
    if search.len() > 253
        || !search
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
    {
        return Err(ApiError::bad_request(
            "search must be a DNS name fragment (max 253 bytes)",
        ));
    }
    let search = search.trim_end_matches('.').to_owned();
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::bad_request("limit must be between 1 and 200"));
    }
    let record_type = q.record_type.map(|s| s.to_ascii_uppercase());
    if let Some(t) = &record_type {
        t.parse::<hickory_proto::rr::RecordType>()
            .map_err(|_| ApiError::bad_request("invalid record_type"))?;
    }
    if q.after
        .as_ref()
        .is_some_and(|s| s.len() > 512 || !s.is_ascii() || s.bytes().any(|c| c.is_ascii_control()))
    {
        return Err(ApiError::bad_request("invalid cache cursor"));
    }
    let server = state.server.clone();
    let page = tokio::task::spawn_blocking(move || {
        server
            .resolver
            .cache()
            .inspect(&search, record_type.as_deref(), q.after.as_deref(), limit)
    })
    .await
    .map_err(|e| ApiError::internal(e.into()))?;
    ok(page)
}

pub async fn purge(state: &AppState, req: CachePurge) -> ApiResult<ApiResponse> {
    let domain = domain(&req.domain)?;
    let server = state.server.clone();
    let name = domain.clone();
    let removed = tokio::task::spawn_blocking(move || server.resolver.cache().purge_domain(&name))
        .await
        .map_err(|e| ApiError::internal(e.into()))?;
    ok(json!({"domain": domain, "removed": removed, "scope": "node"}))
}
