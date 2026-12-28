//! Management REST API (`/api/v1`), transport-agnostic.
//!
//! [`handle`] maps an [`ApiRequest`] (method, path, query, body, `Authorization` header) to an
//! [`ApiResponse`] (status + JSON). Every route is a plain async fn over [`AppState`] and a
//! typed request, returning typed JSON, so handlers are unit-testable without HTTP. The hyper
//! glue (in `server.rs`) only converts to and from these types and adds CORS headers from
//! [`cors_headers`].
//!
//! Contract: `docs/API.md`; machine-readable shapes: [`schema_json`] (`docs/api.schema.json`).

pub use warren_auth::{auth, oidc};
pub mod backups;
pub mod bypass;
pub mod cache;
pub mod catalog;
pub mod clients;
pub mod control;
pub mod diagnostics;
pub use warren_config::edit;
pub mod http;
pub mod http_server;
pub mod impact;
pub mod onboarding;
pub mod plugins;
mod readiness;
pub mod rewrites;
pub mod settings;
pub mod stale;
pub mod topology;
pub mod zones;

pub use rewrites::Rewrite;

/// Build [`warren_server::ServerHooks`] wired with the management HTTP server (plus optional
/// embedded UI) and the Unix control socket server.
pub fn server_hooks(ui: Option<http_server::UiHandler>) -> warren_server::ServerHooks {
    warren_server::ServerHooks {
        http_server: Some(Arc::new(move |l, server, stop| {
            Box::pin(http_server::serve_http(l, server, ui, stop))
        })),
        control_server: Some(Arc::new(move |path, server, stop| {
            let ctl = control::bind(path)?;
            Ok(Box::pin(control::serve(ctl, server, stop)))
        })),
    }
}

/// Start a [`warren_server::Server`] wired with the management API, control socket, and optional UI.
pub async fn start_server(
    cfg: Config,
    config_path: Option<std::path::PathBuf>,
    ui: Option<http_server::UiHandler>,
) -> anyhow::Result<Arc<Server>> {
    Auth::with_state_dir(
        &cfg.api,
        &warren_plugins::base_dir(config_path.as_deref()),
        Some(&cfg.server.state_dir),
    )?;
    Server::start_with(cfg, config_path, server_hooks(ui)).await
}

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::rr::RecordType;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use auth::{Auth, Principal};
use warren_config::{ApiConfig, ApiRole, Config, GroupConfig, ListConfig};
use warren_dns_data::temp_rules::TempAction;
use warren_server::server::Server;

pub const PREFIX: &str = "/api/v1";

// ---------------------------------------------------------------------------
// Transport types

#[derive(Debug, Clone, Default)]
pub struct ApiRequest {
    pub method: String,
    /// Path including [`PREFIX`].
    pub path: String,
    /// Raw query string (without `?`).
    pub query: String,
    pub body: Vec<u8>,
    pub authorization: Option<String>,
    /// Client address (the TCP peer, or the `X-Forwarded-For` entry added by a trusted proxy).
    pub client_ip: Option<IpAddr>,
    /// Raw `Cookie` header (only the OIDC endpoints read it).
    pub cookie: Option<String>,
    /// `Origin` header.
    pub origin: Option<String>,
}

impl ApiRequest {
    pub fn new(method: &str, path_and_query: &str) -> Self {
        let (path, query) = path_and_query
            .split_once('?')
            .unwrap_or((path_and_query, ""));
        Self {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            ..Default::default()
        }
    }
    pub fn json(mut self, v: Value) -> Self {
        self.body = v.to_string().into_bytes();
        self
    }
    pub fn bearer(mut self, t: &str) -> Self {
        self.authorization = Some(format!("Bearer {t}"));
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiResponse {
    pub status: u16,
    /// `None` = no body (204).
    pub body: Option<Value>,
    /// Non-JSON body (e.g. `.mobileconfig`); takes precedence over `body`.
    pub raw: Option<RawBody>,
    /// Extra headers (`Location`, `Set-Cookie`, `Retry-After`).
    pub headers: Vec<(&'static str, String)>,
}

/// Binary/non-JSON response body with its own content type.
#[derive(Debug, Clone, PartialEq)]
pub struct RawBody {
    pub content_type: &'static str,
    /// Sent as `Content-Disposition: attachment; filename=...`.
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
}

impl ApiResponse {
    pub fn raw(r: RawBody) -> Self {
        Self {
            status: 200,
            body: None,
            raw: Some(r),
            headers: vec![],
        }
    }
}

/// Error body: `{"error": {"code", "message"}}`.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// `Retry-After` seconds (429).
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(400, "bad_request", m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(404, "not_found", m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(409, "conflict", m)
    }
    pub fn internal(e: anyhow::Error) -> Self {
        Self::new(500, "internal", format!("{e:#}"))
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::internal(e)
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// `200` with a typed body.
fn ok<T: Serialize>(v: T) -> ApiResult<ApiResponse> {
    Ok(ApiResponse {
        status: 200,
        body: Some(serde_json::to_value(v).map_err(|e| ApiError::internal(e.into()))?),
        raw: None,
        headers: vec![],
    })
}
fn created<T: Serialize>(v: T) -> ApiResult<ApiResponse> {
    ok(v).map(|r| ApiResponse { status: 201, ..r })
}
fn no_content() -> ApiResult<ApiResponse> {
    Ok(ApiResponse {
        status: 204,
        body: None,
        raw: None,
        headers: vec![],
    })
}

// ---------------------------------------------------------------------------
// State

pub struct AppState {
    pub server: Arc<Server>,
    /// Rebuilt when `api` config changes or the server reloads (re-reading secret files).
    auth: Mutex<(ApiConfig, u64, Arc<Auth>)>,
}

fn build_auth(cfg: &Config, config_path: Option<&std::path::Path>) -> Arc<Auth> {
    match Auth::with_state_dir(
        &cfg.api,
        &warren_plugins::base_dir(config_path),
        Some(&cfg.server.state_dir),
    ) {
        Ok(auth) => Arc::new(auth),
        Err(e) => {
            tracing::error!("refusing to initialize management API auth: {e:#}");
            Arc::new(Auth::disabled())
        }
    }
}

impl AppState {
    pub fn new(server: Arc<Server>) -> Arc<Self> {
        let cfg = server.resolver.config();
        let rev = server.reload_generation();
        let auth = build_auth(&cfg, server.config_path.as_deref());
        Arc::new(Self {
            server,
            auth: Mutex::new((cfg.api, rev, auth)),
        })
    }

    fn cfg(&self) -> Config {
        self.server.resolver.config()
    }

    pub fn auth(&self) -> Arc<Auth> {
        let cfg = self.cfg();
        let rev = self.server.reload_generation();
        let mut g = self.auth.lock().unwrap();
        if g.0 != cfg.api || g.1 != rev {
            let auth = build_auth(&cfg, self.server.config_path.as_deref());
            *g = (cfg.api, rev, auth);
        }
        g.2.clone()
    }

    /// `api.trusted_proxies` of the current config.
    pub fn plugin_max_mb(&self) -> u64 {
        self.cfg().api.plugin_max_mb
    }

    /// `api.ui`: serve the embedded web UI on non-API paths.
    pub fn ui_enabled(&self) -> bool {
        self.server.resolver.config().api.ui
    }

    pub fn trusted_proxies(&self) -> Vec<ipnet::IpNet> {
        self.cfg().api.trusted_proxies
    }

    /// API enabled = at least one usable token.
    pub fn enabled(&self) -> bool {
        !self.auth().is_empty()
    }
}

/// Headers every API response carries (transport adds them).
pub const RESPONSE_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("content-type", "application/json"),
    ("x-content-type-options", "nosniff"),
];

/// `OPTIONS` preflight: `204` with CORS headers (if the origin is allowed), no auth.
pub fn is_preflight(method: &str) -> bool {
    method.eq_ignore_ascii_case("OPTIONS")
}

/// CORS response headers for `origin`, if it is listed in `api.cors_origins` (off by default).
pub fn cors_headers(state: &AppState, origin: Option<&str>) -> Vec<(&'static str, String)> {
    let Some(o) = origin.filter(|o| *o != "*") else {
        return vec![];
    };
    if !state
        .cfg()
        .api
        .cors_origins
        .iter()
        .any(|a| a != "*" && a == o)
    {
        return vec![];
    }
    vec![
        ("access-control-allow-origin", o.to_string()),
        (
            "access-control-allow-methods",
            "GET, POST, PUT, DELETE, OPTIONS".into(),
        ),
        (
            "access-control-allow-headers",
            "authorization, content-type".into(),
        ),
        ("access-control-max-age", "600".into()),
        ("vary", "Origin".into()),
    ]
}

// ---------------------------------------------------------------------------
// Request / response types

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginReq {
    /// `api.users[].name` (or, for compatibility, a token name `api.tokens[].name`).
    pub username: String,
    /// The user's password (or the token value).
    pub password: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct LoginResp {
    /// Session bearer token (`ws1.` prefix, signed, stateless).
    pub token: String,
    pub user: String,
    pub role: ApiRole,
    /// Unix seconds.
    pub expires_at: u64,
    pub method: auth::AuthMethod,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Status {
    pub version: String,
    pub node: String,
    pub uptime_secs: u64,
    pub vrrp_state: Option<String>,
    pub dns_listen: Vec<String>,
    pub http_listen: Option<String>,
    /// Cluster-comparable hash of the running config.
    pub config_hash: String,
    #[schemars(with = "Value")]
    pub cache: warren_dns_data::cache::CacheStats,
    pub rewrites: usize,
    /// Exact rewrite rules suppressed as redundant (covered by a less specific rule).
    pub rewrites_suppressed_redundant: usize,
    /// Suppressed rule counts per provider.
    pub rewrites_suppressed_by_provider: std::collections::BTreeMap<String, usize>,
    #[schemars(with = "Vec<Value>")]
    pub lists: Vec<warren_blocking::ListStatus>,
    pub temp_rules: usize,
    #[schemars(with = "BTreeMap<String, Value>")]
    pub providers: BTreeMap<String, warren_server::providers::ProviderStatus>,
    pub plugins: usize,
    /// A query-log plugin is configured (`/querylog/*` available).
    pub querylog: bool,
    pub devices: bool,
    pub history: bool,
    /// `cluster.peers` with the last drift-check result per peer.
    pub cluster: topology::ClusterInfo,
    /// Global blocking pause (`null` = blocking active).
    pub pause: Option<clients::Pause>,
    /// Query-log spools (`hooks.log.spool_max_mb`) per plugin: pending events, totals, last error.
    pub log_spool: BTreeMap<String, warren_plugins::spool::SpoolStatus>,
    /// Git commit of the running binary (`unknown` when built without git).
    pub commit: String,
    /// Running plugin name -> module sha256.
    pub plugin_hashes: BTreeMap<String, String>,
    /// Differences against `cluster.peers` (binary version, commit, plugin module hashes) from
    /// the last drift check. Empty = in step (or no peers / peers too old to report).
    pub build_drift: Vec<warren_observability::build::Drift>,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct StatsQuery {
    /// Number of top queried names (default 20, max 1000).
    pub top: Option<usize>,
    /// Include `stats.system` traffic in `top_names` (default false: hidden).
    pub include_system: Option<bool>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Stats {
    #[schemars(with = "Value")]
    pub cache: warren_dns_data::cache::CacheStats,
    /// Compiled blocklist table.
    #[schemars(with = "Value")]
    pub blocklist: warren_blocking::BuildStats,
    pub upstream_coalesced: u64,
    /// End-to-end latency of every answered query (cache hits, local rewrites, blocked, upstream).
    pub query_latency: warren_observability::metrics::QueryLatency,
    #[schemars(with = "Vec<Value>")]
    pub top_names: Vec<warren_server::snapshot::TopEntry>,
}

/// `GET /upstreams/{label}/failures`.
#[derive(Debug, Serialize, JsonSchema)]
pub struct UpstreamFailures {
    pub upstream: String,
    /// Newest first, at most 50 (transport errors, timeouts, SERVFAIL / REFUSED answers).
    pub failures: Vec<warren_upstream::failures::Failure>,
}

/// `GET /recursor`: native iterative recursive resolver status and counters.
#[derive(Debug, Serialize, JsonSchema)]
pub struct RecursorApiResp {
    pub enabled: bool,
    pub mode: warren_config::UpstreamMode,
    pub snapshot: Option<warren_upstream::recursor::RecursorSnapshot>,
    pub cache_hit_ratio: Option<f64>,
}

/// `POST /dnscrypt/decode`: decode a `sdns://` DNS stamp.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnscryptDecodeReq {
    pub stamp: String,
}

/// `POST /dnscrypt/probe`: run an on-demand DNSCrypt certificate handshake probe.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnscryptProbeReq {
    pub stamp: String,
    #[serde(default)]
    pub relays: Option<Vec<String>>,
    #[serde(default)]
    pub require_anonymized: Option<bool>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExplainQuery {
    pub name: String,
    /// Default `A`.
    pub qtype: Option<String>,
    /// Default `127.0.0.1`.
    pub client: Option<String>,
}

/// `blocking.groups[]` plus read-only `active_schedules` (ignored on write).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Group {
    #[serde(flatten)]
    pub config: GroupConfig,
    #[serde(default, skip_deserializing)]
    pub active_schedules: Vec<String>,
    /// Read-only: clients placed in this group by a plugin (`hooks.rules.groups`, e.g. from a
    /// router's network/VLAN membership), not by `clients`. Never written to config.
    #[serde(default, skip_deserializing)]
    pub dynamic_clients: Vec<DynamicClient>,
}

/// A dynamic group member (see [`Group::dynamic_clients`]).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DynamicClient {
    pub ip: String,
    /// Opaque, plugin-defined label from the plugin's `groups` reply (default `plugin:<name>`),
    /// e.g. `dhcp:iot` or `unifi:vlan:40`. warren never parses it.
    pub source: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowReq {
    pub domain: String,
    /// `null` = every group.
    #[serde(default)]
    pub group: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TempRuleReq {
    pub domain: String,
    #[schemars(with = "String")]
    pub action: TempAction,
    pub ttl_secs: u64,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Removed {
    pub removed: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct BlockList {
    pub name: String,
    /// `config` (editable) or `plugin` (from a blocklist-source plugin, read-only).
    pub source: String,
    pub url: Option<String>,
    pub path: Option<String>,
    pub format: Option<String>,
    pub entries: usize,
    /// Unix seconds of the last successful fetch.
    pub updated_at: Option<u64>,
    /// Set when the last fetch failed (the previous copy stays in use).
    pub error: Option<String>,
    pub used_by: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListReq {
    pub name: String,
    #[serde(flatten)]
    pub list: ListConfig,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RefreshResult {
    pub name: String,
    pub entries: Option<usize>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ConfigDoc {
    /// Content hash of the raw config files; pass back as `hash` on writes (409 if stale).
    pub hash: String,
    /// Cluster-comparable hash of the parsed config.
    pub config_hash: String,
    /// The config path is a directory of fragments.
    pub dir: bool,
    /// Single-file config text (`null` for directories; see `files`).
    pub text: Option<String>,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigPut {
    pub text: String,
    /// `hash` from `GET /config`.
    pub hash: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigApply {
    /// File name -> text. For a single-file config, one entry (name ignored). Or use `text`.
    #[serde(default)]
    pub files: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub text: Option<String>,
    /// Optimistic concurrency: refuse (409) unless the current `hash` matches.
    #[serde(default)]
    pub hash: Option<String>,
    /// Recorded change source (default `api`).
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigDiffReq {
    pub text: String,
    /// Top queried names to compare (default 200).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Rollback {
    pub rolled_back_to: String,
    pub config_hash: String,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct HistoryQuery {
    pub n: Option<u64>,
}

// ---------------------------------------------------------------------------
// Routing

#[derive(Debug, Clone, Copy, PartialEq)]
enum Access {
    Public,
    Read,
    Admin,
    /// Read if the plugin method is allowlisted, else admin.
    PluginCall,
}

fn query_map(q: &str) -> BTreeMap<String, String> {
    form_urlencoded::parse(q.as_bytes()).into_owned().collect()
}

fn from_query<T: DeserializeOwned>(q: &str) -> ApiResult<T> {
    let m: serde_json::Map<String, Value> = query_map(q)
        .into_iter()
        .map(|(k, v)| {
            let v = match v.as_str() {
                "true" if BOOLEAN.contains(&k.as_str()) => Value::Bool(true),
                "false" if BOOLEAN.contains(&k.as_str()) => Value::Bool(false),
                _ => v
                    .parse::<u64>()
                    .map(Value::from)
                    .unwrap_or(Value::String(v)),
            };
            (k, v)
        })
        .collect();
    serde_json::from_value(Value::Object(m))
        .map_err(|e| ApiError::bad_request(format!("query: {e}")))
}

fn from_body<T: DeserializeOwned>(b: &[u8]) -> ApiResult<T> {
    let b = if b.is_empty() { b"null".as_slice() } else { b };
    serde_json::from_slice(b).map_err(|e| ApiError::bad_request(format!("body: {e}")))
}

fn seg(s: &str) -> String {
    percent_decode(s)
}

fn percent_decode(s: &str) -> String {
    form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn err_response(e: ApiError) -> ApiResponse {
    let headers = match e.retry_after {
        Some(s) => vec![("retry-after", s.to_string())],
        None => vec![],
    };
    ApiResponse {
        status: e.status,
        body: Some(json!({"error": {"code": e.code, "message": e.message}})),
        raw: None,
        headers,
    }
}

/// Dispatch one request. Never panics on bad input; errors become JSON error bodies.
pub async fn handle(state: &AppState, req: ApiRequest) -> ApiResponse {
    // Keep the management dispatch future out of every caller's async state. Its
    // mutation branches include config validation and reload, which otherwise
    // multiply debug stack usage through nested handler futures.
    match Box::pin(route(state, &req)).await {
        Ok(r) => r,
        Err(e) => err_response(e),
    }
}

fn parse_path(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix(PREFIX)?;
    Some(
        rest.trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(seg)
            .collect(),
    )
}

fn route_access(method: &str, p: &[&str]) -> Access {
    match (method, p) {
        ("POST", ["auth", "login"])
        | ("GET", ["auth", "config"])
        | ("GET", ["auth", "oidc", "start" | "callback"])
        | ("POST", ["auth", "oidc", "session"]) => Access::Public,
        // The random, short-lived token is the credential (a phone scanning a QR code has no bearer token).
        ("GET", ["onboarding", "apple", "download", _]) => Access::Public,
        ("GET", ["onboarding", "apple", "profile"])
        | ("GET", ["history", "diff"])
        | ("GET", ["history", _])
        | ("GET", ["cluster", "sync", "export"])
        | ("GET", ["cluster", "parity"])
        | ("POST", ["config", "diff"]) => Access::Admin,
        ("POST", ["settings", "dns", "preview"]) | ("POST", ["dnscrypt", "decode"]) => Access::Read,
        ("POST", ["plugins", _, "call", _]) => Access::PluginCall,
        ("GET", _) | ("POST", ["auth", "logout"]) => Access::Read,
        _ => Access::Admin,
    }
}

/// Pre-body authentication and authorization check for the HTTP transport layer so
/// unauthenticated or forbidden requests are rejected before buffering any request body.
pub(crate) fn pre_auth(
    state: &AppState,
    method: &str,
    path: &str,
    authorization: Option<&str>,
) -> Option<ApiResponse> {
    let Some(parts) = parse_path(path) else {
        return Some(err_response(ApiError::not_found("not an API path")));
    };
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let m = method.to_ascii_uppercase();
    let auth = state.auth();
    if auth.is_empty() {
        return Some(err_response(ApiError::new(
            404,
            "not_found",
            "management API disabled (no api.tokens, api.users or api.oidc configured)",
        )));
    }
    let access = route_access(&m, &p);
    if access == Access::Public {
        return None;
    }
    let Some(who) = auth.check(authorization) else {
        return Some(err_response(ApiError::new(
            401,
            "unauthorized",
            "missing or invalid bearer token",
        )));
    };
    let need_admin = match access {
        Access::Admin => true,
        Access::PluginCall => !read_allowed(&state.cfg().api, p[1], p[3]),
        _ => false,
    };
    if need_admin && who.role != ApiRole::Admin {
        return Some(err_response(ApiError::new(
            403,
            "forbidden",
            "admin token required",
        )));
    }
    None
}

async fn route(state: &AppState, req: &ApiRequest) -> ApiResult<ApiResponse> {
    let Some(parts) = parse_path(&req.path) else {
        return Err(ApiError::not_found("not an API path"));
    };
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let m = req.method.to_ascii_uppercase();
    let access = route_access(&m, &p);
    let auth = state.auth();
    if auth.is_empty() {
        return Err(ApiError::new(
            404,
            "not_found",
            "management API disabled (no api.tokens, api.users or api.oidc configured)",
        ));
    }
    let who = match access {
        Access::Public => None,
        _ => Some(auth.check(req.authorization.as_deref()).ok_or_else(|| {
            ApiError::new(401, "unauthorized", "missing or invalid bearer token")
        })?),
    };
    let need_admin = match access {
        Access::Admin => true,
        Access::PluginCall => !read_allowed(&state.cfg().api, p[1], p[3]),
        _ => false,
    };
    if need_admin && who.as_ref().is_some_and(|w| w.role != ApiRole::Admin) {
        return Err(ApiError::new(403, "forbidden", "admin token required"));
    }
    let is_admin = who.as_ref().is_some_and(|w| w.role == ApiRole::Admin);
    let b = &req.body;
    let q = &req.query;
    match (m.as_str(), p.as_slice()) {
        ("GET", ["settings", "dns"]) => settings::get(state),
        ("POST", ["settings", "dns", "preview"]) => settings::preview(state, from_body(b)?).await,
        ("PUT", ["settings", "dns"]) => settings::put(state, from_body(b)?).await,
        ("GET", ["diagnostics", "dns"]) => diagnostics::metadata(state),
        ("POST", ["diagnostics", "dns"]) => diagnostics::query(state, b).await,
        ("POST", ["backups", "export"]) => backups::export(state).await,
        ("POST", ["backups", "preview"]) => backups::preview(state, from_body(b)?).await,
        ("POST", ["backups", "restore"]) => backups::restore(state, from_body(b)?).await,
        ("POST", ["auth", "login"]) => login(state, req.client_ip, from_body(b)?).await,
        ("GET", ["auth", "config"]) => ok(auth_config(&auth)),
        ("GET", ["auth", "oidc", "start"]) => Ok(oidc_start(&auth).await),
        ("GET", ["auth", "oidc", "callback"]) => Ok(oidc_callback(&auth, req).await),
        ("POST", ["auth", "oidc", "session"]) => oidc_session(&auth, req),
        ("POST", ["auth", "logout"]) => {
            if auth.logout(req.authorization.as_deref()) && !q.contains("from_peer=1") {
                logout_peers(state, req.authorization.clone());
            }
            no_content()
        }
        ("GET", ["auth", "me"]) => ok(who),
        ("GET", ["status"]) | ("GET", ["overview"]) => ok(status(state).await),
        ("GET", ["readiness"]) => ok(&*state.server.readiness.snapshot()),
        ("GET", ["resolution-diagnostics"]) => ok(json!({
            "upstream": warren_upstream::diagnostics(),
            "cache": state.server.resolver.cache_diagnostics(),
            "retry": state.server.resolver.retry_diagnostics(),
        })),
        ("GET", ["cluster", "parity"]) => readiness::peer_snapshot(state, req).await,
        ("GET", ["stats"]) => ok(stats(state, from_query(q)?)),
        ("GET", ["clients", "attribution"]) => ok(warren_server::providers::docker::attributions()
            .iter()
            .map(|(ip, a)| (ip.to_string(), a.clone()))
            .collect::<BTreeMap<_, _>>()),
        ("GET", ["explain"]) => explain(state, from_query(q)?).await,
        ("GET", ["triage"]) => triage(state, q).await,
        ("GET", ["upstreams"]) => ok(upstreams(state)),
        ("GET", ["dnscrypt", "catalog"]) => dnscrypt_catalog(state),
        ("POST", ["dnscrypt", "catalog", "sync"]) => dnscrypt_catalog_sync(state).await,
        ("POST", ["dnscrypt", "decode"]) => dnscrypt_decode(from_body(b)?),
        ("POST", ["dnscrypt", "probe"]) => dnscrypt_probe(state, from_body(b)?).await,
        ("GET", ["recursor"]) => ok(recursor_status(state)),
        ("GET", ["topology"]) => ok(topology::topology(state).await),
        ("GET", ["upstreams", label, "failures"]) => upstream_failures(state, label),
        ("GET", ["onboarding"]) => ok(onboarding::endpoints(state).await?),
        ("GET", ["onboarding", "apple", "profile"]) => {
            onboarding::profile_response(state, &from_query(q)?).await
        }
        ("POST", ["onboarding", "apple", "token"]) => {
            onboarding::issue_token(state, from_body_or_default(b)?).await
        }
        ("GET", ["onboarding", "apple", "download", t]) => onboarding::download(state, t).await,
        ("GET", ["onboarding", "check"]) => onboarding::check(state, from_query(q)?).await,
        ("GET", ["ratelimit"]) => ok(state
            .server
            .resolver
            .ratelimit()
            .status(&state.cfg().ratelimit, 50)),
        ("GET", ["cache"]) => cache::list(state, from_query(q)?).await,
        ("POST", ["cache", "purge"]) => cache::purge(state, from_body(b)?).await,
        ("POST", ["cache", "flush"]) => {
            state.server.resolver.cache().clear();
            ok(json!({"flushed": true}))
        }
        ("GET", ["groups"]) => ok(groups(state)),
        ("POST", ["groups"]) => group_create(state, from_body(b)?).await,
        ("PUT", ["groups", name]) => group_put(state, name, from_body(b)?).await,
        ("DELETE", ["groups", name]) => group_delete(state, name).await,
        ("GET", ["services"]) => ok(warren_blocking::services::names()),
        ("POST", ["allow"]) => allow(state, from_body(b)?).await,
        ("GET", ["temp-rules"]) => ok(state.server.resolver.temp_rules().list()),
        ("POST", ["temp-rules"]) => temp_add(state, from_body(b)?),
        ("DELETE", ["temp-rules", id]) => temp_remove(state, id),
        ("GET", ["blocklists", "catalog"]) => ok(catalog::get(state)),
        ("POST", ["blocklists", "catalog", "apply"]) => catalog::apply(state, from_body(b)?).await,
        ("GET", ["blocklists", "overlap"]) => catalog::overlap(state).await,
        ("GET", ["blocklists", "test"]) => catalog::test(state, from_query(q)?).await,
        ("POST", ["blocklists", "impact"]) => impact::start(state, from_body(b)?).await,
        ("GET", ["blocklists", "impact"]) => impact::list(),
        ("GET", ["blocklists", "impact", id]) => impact::get(id),
        ("DELETE", ["blocklists", "impact", id]) => impact::cancel(id),
        ("GET", ["blocklists"]) | ("GET", ["lists"]) => ok(blocklists(state)),
        ("POST", ["blocklists"]) | ("POST", ["lists"]) => {
            list_upsert(state, None, from_body(b)?).await
        }
        ("POST", ["blocklists", "refresh"]) | ("POST", ["lists", "refresh"]) => {
            ok(refresh(state).await)
        }
        ("PUT", ["blocklists", name]) | ("PUT", ["lists", name]) => {
            list_upsert(state, Some(name), from_body(b)?).await
        }
        ("DELETE", ["blocklists", name]) | ("DELETE", ["lists", name]) => {
            list_delete(state, name).await
        }
        ("GET", ["rewrites"]) => ok(rewrites::list(state)),
        ("GET", ["rewrites", "config"]) => rewrites::get(state),
        ("PUT", ["rewrites"]) => {
            let document = from_body(b).map_err(|e| {
                ApiError::bad_request(format!(
                    "expected {{hash, rewrites}} from GET /rewrites/config: {}",
                    e.message
                ))
            })?;
            rewrites::put(state, document).await
        }
        ("GET", ["views"]) => ok(rewrites::views(state)),
        ("GET", ["zones"]) => ok(zones::list(state)),
        ("POST", ["zones"]) => zones::create(state, from_body(b)?).await,
        ("GET", ["zones", name]) => zones::get(state, name, &query_map(q)),
        ("PUT", ["zones", name]) => zones::update(state, name, &query_map(q), from_body(b)?).await,
        ("DELETE", ["zones", name]) => zones::delete(state, name, &query_map(q)).await,
        ("POST", ["zones", name, "records"]) => {
            zones::add_record(state, name, &query_map(q), from_body(b)?).await
        }
        ("DELETE", ["zones", name, "records"]) => {
            zones::delete_record(state, name, &query_map(q), from_body(b)?).await
        }
        ("GET", ["zones", name, "export"]) => zones::export(state, name, &query_map(q)),
        ("POST", ["zones", name, "import"]) => {
            zones::import(state, name, &query_map(q), from_body(b)?).await
        }
        ("POST", ["zones", name, "transfer"]) => zones::transfer(state, name, &query_map(q)).await,
        ("POST", ["zones", name, "notify"]) => zones::notify(state, name, &query_map(q)).await,
        ("POST", ["zones", name, "replicate-peer"]) => {
            zones::replicate_peer(state, name, &query_map(q), from_body_or_default(b)?).await
        }
        ("GET", ["zones", name, "dnssec"]) => zones::dnssec_status(state, name, &query_map(q)),
        ("POST", ["zones", name, "dnssec", "sign"]) => {
            zones::dnssec_sign(state, name, &query_map(q))
        }
        ("POST", ["zones", name, "dnssec", "rollover"]) => {
            zones::dnssec_rollover(state, name, &query_map(q), from_body(b)?)
        }
        ("GET", ["tsig"]) => ok(zones::tsig_list(state)),
        ("POST", ["tsig"]) => zones::tsig_create(state, from_body(b)?).await,
        ("DELETE", ["tsig", name]) => zones::tsig_delete(state, name, &query_map(q)).await,
        ("GET", ["config"]) => ok(config_doc_for(state, is_admin)?),
        ("PUT", ["config"]) => config_put(state, from_body(b)?).await,
        ("POST", ["config", "apply"]) => config_apply(state, from_body(b)?).await,
        ("POST", ["config", "diff"]) => config_diff(state, from_body(b)?).await,
        ("GET", ["snapshots"]) => ok(state.server.snapshots().list()?),
        ("GET", ["snapshots", id]) => snapshot_get_for(state, id, is_admin),
        ("POST", ["snapshots", id, "rollback"]) => snapshot_rollback(state, id).await,
        ("GET", ["history"]) => {
            let h: HistoryQuery = from_query(q)?;
            plugin_proxy(
                state,
                &state.cfg().api.history_plugin,
                "history",
                json!({"n": h.n.unwrap_or(20)}),
            )
            .await
        }
        ("GET", ["history", "diff"]) => {
            let m = query_map(q);
            plugin_proxy(state, &state.cfg().api.history_plugin, "diff", json!({"from": m.get("from"), "to": m.get("to").map(String::as_str).unwrap_or("HEAD")})).await
        }
        ("GET", ["history", rev]) => {
            plugin_proxy(
                state,
                &state.cfg().api.history_plugin,
                "show",
                json!({"rev": rev}),
            )
            .await
        }
        ("GET", ["cluster", "sync"]) | ("GET", ["sync", "status"]) => {
            ok(state.server.sync.status(&state.cfg()))
        }
        ("GET", ["cluster", "sync", "export"]) => sync_export(state, who.as_ref()),
        ("POST", ["cluster", "sync"]) => sync_push(state, from_body_or_default(b)?).await,
        ("POST", ["cluster", "sync", "pull"]) => sync_pull(state, from_body_or_default(b)?).await,
        ("POST", ["cluster", "sync", "receive"]) => sync_receive(state, from_body(b)?).await,
        ("POST", ["cluster", "sync", "temp-rules"]) => sync_temp_rules(state, from_body(b)?),
        ("PUT", ["cluster", "sync", "mode"]) | ("PUT", ["sync", "mode"]) => {
            sync_mode(state, from_body(b)?).await
        }
        ("GET", ["plugins"]) => ok(plugins::views(state, &state.cfg(), is_admin).await),
        ("GET", ["plugins", "store"]) => plugins::store(state),
        ("GET", ["plugins", name]) => {
            let v = plugins::view_for(state, &state.cfg(), name, is_admin).await;
            if v.is_null() {
                Err(ApiError::not_found(format!("no plugin named {name}")))
            } else {
                ok(v)
            }
        }
        ("POST", ["plugins", "inspect"]) => plugins::inspect(state, from_body(b)?).await,
        ("POST", ["plugins", "upload"]) => plugins::upload(state, b).await,
        ("POST", ["plugins"]) => plugins::install(state, from_body(b)?).await,
        ("PUT", ["plugins", name]) => plugins::update(state, name, from_body(b)?).await,
        ("POST", ["plugins", name, "diff"]) => plugins::diff(state, name, from_body(b)?).await,
        ("POST", ["plugins", name, "enabled"]) => {
            plugins::set_enabled(state, name, from_body(b)?).await
        }
        ("DELETE", ["plugins", name, "data"]) => plugins::delete_data(state, name).await,
        ("DELETE", ["plugins", name]) => plugins::remove(state, name, &query_map(q)).await,
        ("POST", ["plugins", name, "call", method]) => {
            let params: Value = from_body(b)?;
            plugin_proxy(state, name, method, params).await
        }
        ("GET", ["querylog", "search"]) => querylog(state, "search", q, None).await,
        ("GET", ["querylog", "stats"]) => querylog(state, "stats", q, None).await,
        ("GET", ["querylog", "clients", ip]) => {
            querylog(state, "client_summary", q, Some(ip)).await
        }
        ("GET", ["querylog", "client"]) => querylog(state, "client_summary", q, None).await,
        ("GET", ["querylog", "trends"]) => querylog(state, "trends", q, None).await,
        ("GET", ["querylog", "upstreams"]) => querylog(state, "upstreams", q, None).await,
        ("GET", ["querylog", "new-domains"]) => querylog(state, "new_domains", q, None).await,
        ("GET", ["querylog", "search-leaks"]) => querylog(state, "search_leaks", q, None).await,
        ("GET", ["insights", "anomalies"]) => {
            plugin_proxy(
                state,
                "insights",
                "anomalies",
                Value::Object(
                    query_map(q)
                        .into_iter()
                        .map(|(k, v)| (k, Value::String(v)))
                        .collect(),
                ),
            )
            .await
        }
        ("GET", ["devices"]) => {
            plugin_proxy(state, &state.cfg().api.devices_plugin, "list", Value::Null).await
        }
        ("PUT", ["devices", ip, "label"]) => {
            let v: Value = from_body(b)?;
            plugin_proxy(
                state,
                &state.cfg().api.devices_plugin,
                "label",
                json!({"ip": ip, "name": v.get("name")}),
            )
            .await
        }
        ("GET", ["bypass"]) => bypass::get(state, q).await,
        ("PUT", ["bypass", "settings"]) => bypass::put_settings(state, from_body(b)?).await,
        ("DELETE", ["devices", ip]) => {
            plugin_proxy(
                state,
                &state.cfg().api.devices_plugin,
                "forget",
                json!({"ip": ip}),
            )
            .await
        }
        ("GET", ["rules", "stale"]) => stale::list(state, from_query(q)?).await,
        ("POST", ["rules", "stale", "remove"]) => stale::remove(state, from_body(b)?).await,
        (_, ["clients", ..] | ["pause"] | ["rules", ..]) => clients_route(state, req, &m, &p).await,
        _ => Err(ApiError::new(
            if known_path(&p) { 405 } else { 404 },
            if known_path(&p) {
                "method_not_allowed"
            } else {
                "not_found"
            },
            format!("{m} {}", req.path),
        )),
    }
}

fn known_path(p: &[&str]) -> bool {
    matches!(
        p.first().copied(),
        Some(
            "clients"
                | "pause"
                | "rules"
                | "auth"
                | "status"
                | "readiness"
                | "resolution-diagnostics"
                | "overview"
                | "stats"
                | "explain"
                | "triage"
                | "upstreams"
                | "dnscrypt"
                | "recursor"
                | "cache"
                | "groups"
                | "services"
                | "allow"
                | "temp-rules"
                | "blocklists"
                | "lists"
                | "rewrites"
                | "views"
                | "zones"
                | "tsig"
                | "config"
                | "snapshots"
                | "history"
                | "plugins"
                | "querylog"
                | "devices"
                | "ratelimit"
                | "topology"
                | "cluster"
                | "sync"
                | "insights"
                | "onboarding"
                | "bypass"
                | "settings"
                | "diagnostics"
                | "backups"
                | "events"
        )
    )
}

/// Plugin methods a `read` token (and HTTP `/plugins/<name>/<method>`) may call
/// (besides `api.read_methods`).
pub(crate) const READ_METHODS: &[(&str, &str)] = &[
    ("*", "list"),
    ("*", "stats"),
    ("*", "status"),
    ("*", "search"),
    ("*", "count"),
    ("*", "client_summary"),
    ("*", "history"),
    ("*", "name"),
    ("*", "events"),
    ("*", "trends"),
    ("*", "upstreams"),
    ("*", "new_domains"),
    ("*", "search_leaks"),
    ("*", "system_minutes"),
    ("*", "anomalies"),
    ("*", "top"),
    ("insights", "summary"),
    ("insights", "client"),
];

pub fn read_allowed(api: &ApiConfig, plugin: &str, method: &str) -> bool {
    READ_METHODS
        .iter()
        .any(|(p, m)| (*p == "*" || *p == plugin) && *m == method)
        || api.read_methods.iter().any(|e| {
            e.split_once(':')
                .is_some_and(|(p, m)| p == plugin && (m == "*" || m == method))
        })
}

// ---------------------------------------------------------------------------
// Handlers

/// `POST /auth/login`: local user (argon2id) or legacy token exchange, rate limited per
/// (client IP, username).
pub async fn login(state: &AppState, ip: Option<IpAddr>, r: LoginReq) -> ApiResult<ApiResponse> {
    use auth::LoginLimiter;
    let auth = state.auth();
    let lim = LoginLimiter::global();
    let locked = |d: Duration| {
        let s = d.as_secs().max(1);
        ApiError {
            retry_after: Some(s),
            ..ApiError::new(
                429,
                "too_many_attempts",
                format!("too many failed logins, try again in {s} s"),
            )
        }
    };
    if r.username.len() > 256 || r.password.len() > 1024 {
        return Err(ApiError::bad_request("username or password too long"));
    }
    let now = std::time::Instant::now();
    lim.check(ip, &r.username, now).map_err(locked)?;
    lim.check_ip(ip, now).map_err(locked)?;
    // At most 4 argon2 verifications (19 MiB each) at a time, whatever the user names.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _slot = SLOTS
        .acquire()
        .await
        .map_err(|e| ApiError::internal(e.into()))?;
    let a = auth.clone();
    let (u, pw) = (r.username.clone(), r.password);
    let res = tokio::task::spawn_blocking(move || a.verify_login(&u, &pw))
        .await
        .map_err(|e| ApiError::internal(e.into()))?;
    let Some((role, method)) = res else {
        if let Some(d) = lim.fail(
            ip,
            &r.username,
            auth.max_failures,
            auth.lockout,
            std::time::Instant::now(),
        ) {
            tracing::warn!(
                "api login: {:?} locked out for {} s from {ip:?}",
                r.username,
                d.as_secs()
            );
        }
        return Err(ApiError::new(
            401,
            "invalid_credentials",
            "invalid username or password",
        ));
    };
    lim.success(ip, &r.username);
    let (token, p) = auth.issue(&r.username, role, method);
    ok(LoginResp {
        token,
        user: p.user,
        role: p.role,
        expires_at: p.expires_at.unwrap_or(0),
        method,
    })
}

/// Login options for the UI (public).
#[derive(Debug, Serialize, JsonSchema)]
pub struct AuthConfig {
    /// Username + password login is available (`api.users` or `api.tokens`).
    pub password: bool,
    /// OIDC is configured: show the button (`GET /auth/oidc/start`).
    pub oidc: Option<OidcInfo>,
    /// Sessions are signed with `api.session_secret` (valid on every node sharing it).
    pub shared_sessions: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OidcInfo {
    /// Button label, e.g. `Pocket ID`.
    pub name: String,
    /// Path to navigate to (relative to the site root).
    pub start: String,
}

fn auth_config(auth: &Auth) -> AuthConfig {
    AuthConfig {
        password: auth.has_users(),
        oidc: auth.oidc.as_ref().map(|o| OidcInfo {
            name: o.display_name(),
            start: format!("{PREFIX}/auth/oidc/start"),
        }),
        shared_sessions: auth.keys().shared,
    }
}

fn redirect(to: &str, cookies: Vec<String>) -> ApiResponse {
    let mut headers = vec![("location", to.to_string())];
    headers.extend(cookies.into_iter().map(|c| ("set-cookie", c)));
    ApiResponse {
        status: 302,
        body: None,
        raw: None,
        headers,
    }
}

fn ui_error(code: &str) -> String {
    format!(
        "/?oidc_error={}",
        form_urlencoded::byte_serialize(code.as_bytes()).collect::<String>()
    )
}

/// `GET /auth/oidc/start`: 302 to the provider with state/nonce/PKCE in a signed cookie.
async fn oidc_start(auth: &Auth) -> ApiResponse {
    let Some(o) = auth.oidc.clone() else {
        return redirect(&ui_error("not_configured"), vec![]);
    };
    match o.start().await {
        Ok((url, flow)) => {
            let c = auth
                .keys()
                .seal(true, &serde_json::to_vec(&flow).expect("flow serializes"));
            redirect(
                &url,
                vec![oidc::set_cookie(
                    oidc::FLOW_COOKIE,
                    &c,
                    600,
                    o.secure_cookies(),
                )],
            )
        }
        Err(e) => {
            tracing::warn!("oidc start: {}: {}", e.code, e.detail);
            redirect(&ui_error(e.code), vec![])
        }
    }
}

/// `GET /auth/oidc/callback`: validate, mint a session, hand it to the SPA via a short-lived
/// HttpOnly cookie, 302 to `/`.
async fn oidc_callback(auth: &Auth, req: &ApiRequest) -> ApiResponse {
    let Some(o) = auth.oidc.clone() else {
        return redirect(&ui_error("not_configured"), vec![]);
    };
    let secure = o.secure_cookies();
    let clear = oidc::set_cookie(oidc::FLOW_COOKIE, "", 0, secure);
    let q = query_map(&req.query);
    if let Some(e) = q.get("error") {
        tracing::warn!(
            "oidc callback: provider error {e}: {}",
            q.get("error_description").map(String::as_str).unwrap_or("")
        );
        return redirect(
            &ui_error(if e == "access_denied" {
                "access_denied"
            } else {
                "provider_error"
            }),
            vec![clear],
        );
    }
    let flow = oidc::cookie(req.cookie.as_deref(), oidc::FLOW_COOKIE)
        .and_then(|c| auth.keys().open(true, c))
        .and_then(|b| serde_json::from_slice::<oidc::Flow>(&b).ok());
    let (Some(flow), Some(code), Some(st)) = (flow, q.get("code"), q.get("state")) else {
        return redirect(&ui_error("state_mismatch"), vec![clear]);
    };
    match o.finish(flow, code, st).await {
        Ok(login) => {
            let (token, _) = auth.issue_oidc_login(&login);
            let hand = auth.keys().seal(
                true,
                &serde_json::to_vec(
                    &json!({"t": token, "exp": auth::now_unix() + oidc::HANDOFF_TTL}),
                )
                .expect("json"),
            );
            redirect(
                "/?oidc=ok",
                vec![
                    clear,
                    oidc::set_cookie(oidc::HANDOFF_COOKIE, &hand, oidc::HANDOFF_TTL, secure),
                ],
            )
        }
        Err(e) => {
            tracing::warn!("oidc callback: {}: {}", e.code, e.detail);
            redirect(&ui_error(e.code), vec![clear])
        }
    }
}

/// `POST /auth/oidc/session`: return (once) the session minted by the callback.
fn oidc_session(auth: &Auth, req: &ApiRequest) -> ApiResult<ApiResponse> {
    let o = auth
        .oidc
        .clone()
        .ok_or_else(|| ApiError::not_found("oidc not configured"))?;
    let ui = o.ui_origin();
    // CSRF: reject cross-origin requests immediately.
    if let (Some(origin), Some(ui)) = (req.origin.as_deref(), ui.as_deref())
        && origin != ui
    {
        return Err(ApiError::new(403, "forbidden", "cross-origin request"));
    }
    let clear = oidc::set_cookie(oidc::HANDOFF_COOKIE, "", 0, o.secure_cookies());
    let v: Option<Value> = oidc::cookie(req.cookie.as_deref(), oidc::HANDOFF_COOKIE)
        .and_then(|c| auth.keys().open(true, c))
        .and_then(|b| serde_json::from_slice(&b).ok());
    let tok = v
        .filter(|v| v["exp"].as_u64().is_some_and(|e| e > auth::now_unix()))
        .and_then(|v| v["t"].as_str().map(String::from));
    let p = tok
        .as_deref()
        .and_then(|t| auth.check(Some(&format!("Bearer {t}"))));
    let (Some(token), Some(p)) = (tok, p) else {
        return Err(ApiError::new(401, "unauthorized", "no pending OIDC login"));
    };
    // Require Origin to be present and equal to the UI origin before returning the session token.
    if let Some(ui) = ui.as_deref()
        && req.origin.as_deref() != Some(ui)
    {
        return Err(ApiError::new(403, "forbidden", "missing Origin header"));
    }
    let mut r = ok(LoginResp {
        token,
        user: p.user,
        role: p.role,
        expires_at: p.expires_at.unwrap_or(0),
        method: p.method,
    })?;
    r.headers.push(("set-cookie", clear));
    Ok(r)
}

/// Revoke a session on the peers too (best effort, background), so logout through the VIP
/// holds on either node.
fn logout_peers(state: &AppState, authz: Option<String>) {
    let peers = state.cfg().cluster.peers;
    let Some(a) = authz.filter(|_| !peers.is_empty()) else {
        return;
    };
    tokio::spawn(async move {
        let c = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_default();
        for p in peers {
            let url = format!(
                "{}{PREFIX}/auth/logout?from_peer=1",
                p.trim_end_matches('/')
            );
            if let Err(e) = c.post(&url).header("authorization", &a).send().await {
                tracing::debug!("logout on peer {p}: {e}");
            }
        }
    });
}

pub(crate) fn querylog_plugin(cfg: &Config) -> Option<String> {
    if let Some(n) = &cfg.api.querylog_plugin {
        return Some(n.clone());
    }
    cfg.plugins
        .iter()
        .filter(|p| p.enabled)
        .find(|p| {
            p.name == "querylog"
                || p.path.as_ref().is_some_and(|x| {
                    x.to_string_lossy().contains("pg-querylog")
                        || x.to_string_lossy().contains("pg_querylog")
                })
                || p.source.as_ref().is_some_and(|s| s.contains("pg-querylog"))
        })
        .map(|p| p.name.clone())
}

fn has_plugin(cfg: &Config, name: &str) -> bool {
    cfg.plugins.iter().any(|p| p.enabled && p.name == name)
}

pub async fn status(state: &AppState) -> Status {
    let s = &state.server;
    let r = &s.resolver;
    let cfg = r.config();
    Status {
        version: env!("CARGO_PKG_VERSION").into(),
        node: warren_observability::alerts::hostname(),
        uptime_secs: s.started.elapsed().as_secs(),
        vrrp_state: warren_observability::metrics::global().current_vrrp_state(),
        dns_listen: s.dns_addrs.iter().map(|a| a.to_string()).collect(),
        http_listen: s.http_addr.map(|a| a.to_string()),
        config_hash: warren_server::cluster::config_hash(&cfg),
        cache: r.cache().stats(),
        rewrites: r.rewrites().len(),
        rewrites_suppressed_redundant: r.rewrites().suppressed_count(),
        rewrites_suppressed_by_provider: r.rewrites().suppressed_by_provider(),
        lists: r.blocker().list_status(),
        temp_rules: r.temp_rules().list().len(),
        providers: s.providers.snapshot(),
        plugins: cfg.plugins.len(),
        querylog: querylog_plugin(&cfg).is_some() || s.querylog.enabled(),
        devices: has_plugin(&cfg, &cfg.api.devices_plugin),
        history: has_plugin(&cfg, &cfg.api.history_plugin),
        cluster: topology::cluster_info(&cfg),
        pause: clients::global_pause(state),
        log_spool: warren_plugins::spool::statuses(),
        commit: warren_observability::build::commit().into(),
        plugin_hashes: warren_observability::build::local().plugins,
        build_drift: warren_observability::build::drift(&cfg.cluster.peers),
    }
}

pub fn stats(state: &AppState, q: StatsQuery) -> Stats {
    let r = &state.server.resolver;
    Stats {
        cache: r.cache().stats(),
        blocklist: (*r.blocker().stats()).clone(),
        upstream_coalesced: warren_observability::metrics::global().upstream_coalesced_total(),
        query_latency: warren_observability::metrics::global().query_latency(),
        top_names: {
            let n = q.top.unwrap_or(20).min(1000);
            let cfg = r.config();
            if q.include_system.unwrap_or(false) || cfg.stats.system.is_empty() {
                r.top_names().top(n)
            } else {
                // Read-time filter (the counter itself is shared with `diff` / cache warming).
                let t = warren_plugins::bg::Tagger::new(&cfg);
                let mut v = r.top_names().top(1000);
                v.retain(|e| !t.is_system(e.client, &e.name));
                v.truncate(n);
                v
            }
        },
    }
}

pub async fn explain(state: &AppState, q: ExplainQuery) -> ApiResult<ApiResponse> {
    let qtype: RecordType = q
        .qtype
        .as_deref()
        .unwrap_or("A")
        .to_uppercase()
        .parse()
        .map_err(|e| ApiError::bad_request(format!("bad qtype: {e}")))?;
    let client: IpAddr = q
        .client
        .as_deref()
        .unwrap_or("127.0.0.1")
        .parse()
        .map_err(|_| ApiError::bad_request("bad client ip"))?;
    ok(state
        .server
        .resolver
        .explain(&q.name, qtype, client)
        .await
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?)
}

pub fn upstreams(state: &AppState) -> Value {
    let cfg = state.cfg();
    let mut entries: Vec<(String, &'static str)> = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |servers: &[String], role: &'static str| {
        for s in servers {
            if let Ok(u) = warren_upstream::Upstream::parse_with_dnscrypt(
                s,
                &cfg.upstream.bootstrap_servers,
                &cfg.upstream.dnscrypt,
                cfg.upstream.timeout_ms,
            ) {
                let label = u.label();
                if seen.insert(label.clone()) {
                    entries.push((label, role));
                }
            }
        }
    };
    match cfg.upstream.mode {
        warren_config::UpstreamMode::Forward => {
            push(&cfg.upstream.servers, "primary");
            push(&cfg.upstream.fallback_servers, "fallback");
        }
        warren_config::UpstreamMode::Recursive => {
            push(&cfg.upstream.fallback_servers, "fallback");
            push(&cfg.upstream.servers, "inactive");
        }
    }
    let labels: Vec<String> = entries.iter().map(|(l, _)| l.clone()).collect();
    let b = warren_upstream::score::board();
    let mut rows = serde_json::to_value(b.rows(&labels)).unwrap_or_default();
    for (r, (label, role)) in rows
        .as_array_mut()
        .into_iter()
        .flatten()
        .zip(entries.iter())
    {
        let upstream_label = r["upstream"].as_str().unwrap_or(label.as_str());
        let dnssec = warren_upstream::dnssec::status(upstream_label);
        let desc = warren_upstream::describe_upstream(
            upstream_label,
            &cfg.upstream.bootstrap_servers,
            &cfg.upstream.dnscrypt,
            cfg.upstream.timeout_ms,
        );
        r["dnssec"] = serde_json::to_value(dnssec).unwrap_or_default();
        r["role"] = json!(role);
        r["display_name"] = json!(desc.display_name);
        r["protocol"] = json!(desc.protocol);
        r["stamp_info"] = serde_json::to_value(desc.stamp_info).unwrap_or(Value::Null);
        r["dnscrypt"] = serde_json::to_value(desc.dnscrypt).unwrap_or(Value::Null);
    }
    let pools: Vec<String> = cfg.upstream.pools.keys().cloned().collect();
    let mut forwarder_seen = HashSet::new();
    let mut forwarder_servers = Vec::new();
    for f in &cfg.forwarders {
        for s in &f.servers {
            if let Ok(u) = warren_upstream::Upstream::parse_with_dnscrypt(
                s,
                &cfg.upstream.bootstrap_servers,
                &cfg.upstream.dnscrypt,
                cfg.upstream.timeout_ms,
            ) {
                let label = u.label();
                if forwarder_seen.insert(label.clone()) {
                    forwarder_servers.push(label);
                }
            }
        }
    }
    let mut pool_seen = HashSet::new();
    let mut pool_servers = Vec::new();
    for pool in cfg.upstream.pools.values() {
        for s in pool.servers.iter().chain(&pool.fallback_servers) {
            if let Ok(u) = warren_upstream::Upstream::parse_with_dnscrypt(
                s,
                &cfg.upstream.bootstrap_servers,
                &cfg.upstream.dnscrypt,
                cfg.upstream.timeout_ms,
            ) {
                let label = u.label();
                if pool_seen.insert(label.clone()) {
                    pool_servers.push(label);
                }
            }
        }
    }
    json!({
        "mode": cfg.upstream.mode,
        "strategy": cfg.upstream.strategy,
        "divergence_total": b.divergence_total(),
        "dnssec_check": cfg.upstream.dnssec_check.enabled,
        "upstreams": rows,
        "pools": pools,
        "forwarder_servers": forwarder_servers,
        "pool_servers": pool_servers,
        "dnscrypt": {
            "relays": cfg.upstream.dnscrypt.relays,
            "require_anonymized": cfg.upstream.dnscrypt.require_anonymized,
            "cert_refresh_secs": cfg.upstream.dnscrypt.cert_refresh_secs,
        },
    })
}

fn dnscrypt_catalog(state: &AppState) -> ApiResult<ApiResponse> {
    let state_dir = state.cfg().server.state_dir;
    ok(warren_upstream::dnscrypt_catalog::load_catalog(&state_dir))
}

async fn dnscrypt_catalog_sync(state: &AppState) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let catalog = warren_upstream::dnscrypt_catalog::sync_catalog(
        &cfg.server.state_dir,
        cfg.upstream.dnscrypt.resolvers_url.as_deref(),
        cfg.upstream.dnscrypt.relays_url.as_deref(),
    )
    .await
    .map_err(|e| ApiError::new(502, "dnscrypt_sync_failed", format!("{e:#}")))?;
    ok(catalog)
}

fn dnscrypt_decode(req: DnscryptDecodeReq) -> ApiResult<ApiResponse> {
    let info = warren_upstream::stamp::decode_stamp(req.stamp.trim())
        .map_err(|e| ApiError::bad_request(format!("invalid DNS stamp: {e:#}")))?;
    ok(info)
}

async fn dnscrypt_probe(state: &AppState, req: DnscryptProbeReq) -> ApiResult<ApiResponse> {
    let stamp = req.stamp.trim();
    let info = warren_upstream::stamp::decode_stamp(stamp)
        .map_err(|e| ApiError::bad_request(format!("invalid DNS stamp: {e:#}")))?;
    if info.protocol != "dnscrypt" {
        return Err(ApiError::bad_request(format!(
            "expected a DNSCrypt (0x01) stamp, got {}",
            info.protocol
        )));
    }
    let cfg = state.cfg();
    let relays = match req.relays {
        Some(list) => {
            for relay in &list {
                warren_config::upstream_spec::validate_dnscrypt_relay_stamp(relay)
                    .map_err(|e| ApiError::bad_request(format!("invalid relay stamp: {e:#}")))?;
            }
            list
        }
        None => {
            let provider = info.provider_name.as_deref().unwrap_or("");
            if let Some(route) = cfg
                .upstream
                .dnscrypt
                .routes
                .get(stamp)
                .or_else(|| cfg.upstream.dnscrypt.routes.get(provider))
            {
                if route.is_empty() || route.iter().any(|s| s.eq_ignore_ascii_case("direct")) {
                    Vec::new()
                } else {
                    route.clone()
                }
            } else {
                cfg.upstream.dnscrypt.relays.clone()
            }
        }
    };
    let require_anonymized = req
        .require_anonymized
        .unwrap_or(cfg.upstream.dnscrypt.require_anonymized);
    let timeout_ms = req
        .timeout_ms
        .unwrap_or_else(|| cfg.upstream.timeout_ms.clamp(1_000, 10_000));
    let res =
        warren_upstream::stamp::probe_dnscrypt(stamp, &relays, require_anonymized, timeout_ms)
            .await
            .map_err(|e| ApiError::new(502, "dnscrypt_probe_failed", format!("{e:#}")))?;
    ok(res)
}

pub fn recursor_status(state: &AppState) -> RecursorApiResp {
    let cfg = state.cfg();
    let snapshot = state.server.resolver.recursor().map(|r| r.snapshot());
    let cache = state.server.resolver.cache().stats();
    let hits = cache.hits.saturating_add(cache.stale_hits);
    let total = hits.saturating_add(cache.misses);
    let cache_hit_ratio = (total > 0).then_some(hits as f64 / total as f64);
    RecursorApiResp {
        enabled: snapshot.is_some(),
        mode: cfg.upstream.mode,
        snapshot,
        cache_hit_ratio,
    }
}

/// Most recent failures (newest first, at most 50) of a configured upstream, by its label.
pub fn upstream_failures(state: &AppState, label: &str) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    if !cfg
        .upstream
        .servers
        .iter()
        .chain(&cfg.upstream.fallback_servers)
        .filter_map(|s| warren_upstream::Upstream::parse(s).ok())
        .any(|u| u.label() == label)
    {
        return Err(ApiError::not_found(format!("no upstream {label}")));
    }
    ok(UpstreamFailures {
        upstream: label.to_string(),
        failures: warren_upstream::failures::log().recent(label),
    })
}

fn active_schedules(g: &GroupConfig) -> Vec<String> {
    let now = jiff::Timestamp::now();
    g.schedules
        .iter()
        .filter(|s| warren_blocking::schedule::Window::new(s).is_ok_and(|w| w.active_at(now)))
        .map(|s| s.name.clone())
        .collect()
}

pub fn groups(state: &AppState) -> Vec<Group> {
    let dynamic = state.server.resolver.blocker().dynamic_members();
    state
        .cfg()
        .blocking
        .groups
        .into_iter()
        .map(|g| Group {
            active_schedules: active_schedules(&g),
            dynamic_clients: dynamic
                .iter()
                .filter(|(_, d)| d.group == g.name)
                .map(|(ip, d)| DynamicClient {
                    ip: ip.to_string(),
                    source: d.source.clone(),
                })
                .collect(),
            config: g,
        })
        .collect()
}

/// Read config files, apply `f` to produce new files, validate, write, reload with `source`.
/// If the reload fails, the previous files are restored.
async fn modify(
    state: &AppState,
    expect_hash: Option<&str>,
    source: &str,
    f: impl FnOnce(&Config, &BTreeMap<String, String>, bool) -> ApiResult<BTreeMap<String, String>>,
) -> ApiResult<Config> {
    let _g = state.server.sync.write_lock.lock().await;
    let path =
        state.server.config_path.clone().ok_or_else(|| {
            ApiError::new(409, "conflict", "server started without a config path")
        })?;
    let writer = edit::WriteLock::acquire(&path)?;
    let (dir, old) = edit::read_sources(&path)?;
    if let Some(h) = expect_hash
        && h != files_hash(&old)
    {
        return Err(ApiError::conflict(
            "config changed since it was read (stale hash)",
        ));
    }
    let cur = edit::validate(&old).map_err(|e| {
        ApiError::new(
            409,
            "conflict",
            format!("config on disk is invalid, fix it first: {e:#}"),
        )
    })?;
    let mut new = f(&cur, &old, dir)?;
    if dir {
        warren_server::snapshot::preserve_local(&mut new, &old);
    }
    {
        let validated =
            edit::validate(&new).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        Auth::with_state_dir(
            &validated.api,
            &warren_plugins::base_dir(Some(path.as_path())),
            Some(&validated.server.state_dir),
        )
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    }
    if new == old {
        return Ok(state.cfg());
    }
    let backup = writer
        .replace(dir, &new, &edit::Sibling::Untracked, Some(&old))
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    if let Err(e) = state.server.reload_with_reason(source).await {
        let err = backup.revert(e.context("reload failed"));
        let _ = state
            .server
            .reload_with_reason("api: revert failed change")
            .await;
        return Err(ApiError::bad_request(format!("{err:#}")));
    }
    Ok(state.cfg())
}

/// Content hash of raw config files (16 hex chars of SHA-256).
pub fn files_hash(files: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (n, t) in files {
        h.update(n.as_bytes());
        h.update([0]);
        h.update(t.as_bytes());
        h.update([0]);
    }
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn clients_route(
    state: &AppState,
    req: &ApiRequest,
    m: &str,
    p: &[&str],
) -> ApiResult<ApiResponse> {
    use clients as c;
    let b = &req.body;
    match (m, p) {
        ("GET", ["clients", ip]) => ok(c::client_info(state, ip)?),
        ("PUT", ["clients", ip, "group"]) => c::client_group(state, ip, from_body(b)?).await,
        ("PUT", ["clients", ip, "blocked"]) => c::client_block(state, ip, from_body(b)?).await,
        ("POST", ["clients", ip, "pause"]) => {
            let res = c::client_pause(
                state,
                ip,
                from_body::<Option<c::PauseReq>>(b)?.unwrap_or_default(),
            )?;
            state
                .server
                .emit_sse("status", || r#"{"kind":"pause"}"#.into());
            Ok(res)
        }
        ("DELETE", ["clients", ip, "pause"]) => {
            let res = c::client_resume(state, ip)?;
            state
                .server
                .emit_sse("status", || r#"{"kind":"pause"}"#.into());
            Ok(res)
        }
        ("GET", ["pause"]) => ok(c::PauseState {
            pause: c::global_pause(state),
            peers: vec![],
        }),
        ("POST" | "DELETE", ["pause"]) => {
            let from_peer = query_map(&req.query).contains_key("from_peer");
            let body = if m == "POST" {
                Some(from_body::<Option<c::PauseReq>>(b)?.unwrap_or_default())
            } else {
                None
            };
            let res = c::pause_set(state, body, req.authorization.as_deref(), from_peer).await?;
            state
                .server
                .emit_sse("status", || r#"{"kind":"pause"}"#.into());
            Ok(res)
        }
        ("POST", ["rules"]) => c::rule_add(state, from_body(b)?).await,
        ("POST", ["rules", "remove"]) => c::rule_remove(state, from_body(b)?).await,
        _ => Err(ApiError::new(
            405,
            "method_not_allowed",
            format!("{m} {}", req.path),
        )),
    }
}

fn set_groups(
    files: &BTreeMap<String, String>,
    groups: &[GroupConfig],
) -> ApiResult<BTreeMap<String, String>> {
    edit::set_section(
        files,
        &["blocking"],
        "groups",
        &serde_json::to_value(groups).unwrap(),
    )
    .map_err(|e| ApiError::bad_request(format!("{e:#}")))
}

fn group_out(state: &AppState, cfg: &Config, name: &str) -> ApiResult<Group> {
    let g = cfg
        .blocking
        .groups
        .iter()
        .find(|g| g.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no group {name}")))?;
    let dynamic_clients = state
        .server
        .resolver
        .blocker()
        .dynamic_members()
        .into_iter()
        .filter(|(_, d)| d.group == g.name)
        .map(|(ip, d)| DynamicClient {
            ip: ip.to_string(),
            source: d.source,
        })
        .collect();
    Ok(Group {
        active_schedules: active_schedules(&g),
        dynamic_clients,
        config: g,
    })
}

pub async fn group_create(state: &AppState, g: Group) -> ApiResult<ApiResponse> {
    let name = g.config.name.clone();
    let cfg = modify(
        state,
        None,
        &format!("api: group {name} created"),
        |cur, files, _| {
            if cur.blocking.groups.iter().any(|x| x.name == name) {
                return Err(ApiError::conflict(format!("group {name} exists")));
            }
            let mut gs = cur.blocking.groups.clone();
            gs.push(g.config);
            set_groups(files, &gs)
        },
    )
    .await?;
    created(group_out(state, &cfg, &name)?)
}

pub async fn group_put(state: &AppState, name: &str, g: Group) -> ApiResult<ApiResponse> {
    let new_name = g.config.name.clone();
    let cfg = modify(
        state,
        None,
        &format!("api: group {name} updated"),
        |cur, files, _| {
            let mut gs = cur.blocking.groups.clone();
            let i = gs
                .iter()
                .position(|x| x.name == name)
                .ok_or_else(|| ApiError::not_found(format!("no group {name}")))?;
            if new_name != name && gs.iter().any(|x| x.name == new_name) {
                return Err(ApiError::conflict(format!("group {new_name} exists")));
            }
            gs[i] = g.config;
            set_groups(files, &gs)
        },
    )
    .await?;
    ok(group_out(state, &cfg, &new_name)?)
}

pub async fn group_delete(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    modify(
        state,
        None,
        &format!("api: group {name} deleted"),
        |cur, files, _| {
            let mut gs = cur.blocking.groups.clone();
            let n = gs.len();
            gs.retain(|x| x.name != name);
            if gs.len() == n {
                return Err(ApiError::not_found(format!("no group {name}")));
            }
            set_groups(files, &gs)
        },
    )
    .await?;
    no_content()
}

pub async fn allow(state: &AppState, r: AllowReq) -> ApiResult<ApiResponse> {
    let d = warren_dns_data::rewrite::normalize(r.domain.trim());
    if d.is_empty() || d.contains(['/', ' ']) {
        return Err(ApiError::bad_request("bad domain"));
    }
    let label = r.group.clone().unwrap_or_else(|| "all groups".into());
    modify(
        state,
        None,
        &format!("api: allow {d} ({label})"),
        |cur, files, _| {
            let mut gs = cur.blocking.groups.clone();
            let mut hit = false;
            for g in gs
                .iter_mut()
                .filter(|g| r.group.as_ref().is_none_or(|n| &g.name == n))
            {
                hit = true;
                if !g.allow.contains(&d) {
                    g.allow.push(d.clone());
                }
            }
            if !hit {
                return Err(ApiError::not_found(format!(
                    "no group {}",
                    r.group.as_deref().unwrap_or("(none configured)")
                )));
            }
            set_groups(files, &gs)
        },
    )
    .await?;
    ok(groups(state))
}

pub fn temp_add(state: &AppState, r: TempRuleReq) -> ApiResult<ApiResponse> {
    if let Some(g) = &r.group
        && !state.cfg().blocking.groups.iter().any(|x| &x.name == g)
    {
        return Err(ApiError::bad_request(format!("unknown group {g}")));
    }
    if r.ttl_secs == 0 || r.domain.trim().is_empty() {
        return Err(ApiError::bad_request(
            "domain and ttl_secs > 0 are required",
        ));
    }
    let temps = state.server.resolver.temp_rules();
    let rule = temps.add_with_reason(
        &r.domain,
        r.action,
        r.group,
        Duration::from_secs(r.ttl_secs),
        r.reason,
    );
    state.server.sync.push_temp_rules(temps);
    state
        .server
        .emit_sse("status", || r#"{"kind":"pause"}"#.into());
    created(rule)
}

pub fn temp_remove(state: &AppState, id: &str) -> ApiResult<ApiResponse> {
    let id: u64 = id.parse().map_err(|_| ApiError::bad_request("bad id"))?;
    let temps = state.server.resolver.temp_rules();
    if !temps.remove(id) {
        return Err(ApiError::not_found(format!("no temporary rule {id}")));
    }
    state.server.sync.push_temp_rules(temps);
    state
        .server
        .emit_sse("status", || r#"{"kind":"pause"}"#.into());
    ok(Removed { removed: true })
}

pub fn blocklists(state: &AppState) -> Vec<BlockList> {
    let cfg = state.cfg();
    let status: BTreeMap<String, usize> = state
        .server
        .resolver
        .blocker()
        .list_status()
        .into_iter()
        .map(|l| (l.name, l.entries))
        .collect();
    let used_by = |n: &str| -> Vec<String> {
        cfg.blocking
            .groups
            .iter()
            .filter(|g| {
                g.lists
                    .iter()
                    .chain(g.schedules.iter().flat_map(|s| s.lists.iter()))
                    .any(|l| l == n)
            })
            .map(|g| g.name.clone())
            .collect()
    };
    let meta = |n: &str| {
        let m = warren_observability::metrics::global().list_meta(n);
        let err = (!m.last_ok && m.failures > 0).then(|| {
            format!(
                "last fetch failed ({} failure(s)); previous copy in use",
                m.failures
            )
        });
        (m.last_success, err)
    };
    let mut out: Vec<BlockList> = cfg
        .blocking
        .lists
        .iter()
        .map(|(n, l)| {
            let (updated_at, error) = meta(n);
            BlockList {
                name: n.clone(),
                source: "config".into(),
                url: l.url.clone(),
                path: l.path.as_ref().map(|p| p.display().to_string()),
                format: serde_json::to_value(l.format)
                    .ok()
                    .and_then(|v| v.as_str().map(String::from)),
                entries: status.get(n).copied().unwrap_or(0),
                updated_at,
                error,
                used_by: used_by(n),
            }
        })
        .collect();
    for (n, e) in &status {
        if !cfg.blocking.lists.contains_key(n) {
            let (updated_at, error) = meta(n);
            out.push(BlockList {
                name: n.clone(),
                source: "plugin".into(),
                url: None,
                path: None,
                format: None,
                entries: *e,
                updated_at,
                error,
                used_by: used_by(n),
            });
        }
    }
    out
}

fn set_lists(
    files: &BTreeMap<String, String>,
    lists: &BTreeMap<String, ListConfig>,
) -> ApiResult<BTreeMap<String, String>> {
    edit::set_section(
        files,
        &["blocking"],
        "lists",
        &serde_json::to_value(lists).unwrap(),
    )
    .map_err(|e| ApiError::bad_request(format!("{e:#}")))
}

pub async fn list_upsert(
    state: &AppState,
    name: Option<&str>,
    r: ListReq,
) -> ApiResult<ApiResponse> {
    let create = name.is_none();
    let old_name = name.unwrap_or(&r.name).to_string();
    let new_name = r.name.clone();
    if new_name.is_empty() || (r.list.url.is_none() == r.list.path.is_none()) {
        return Err(ApiError::bad_request(
            "name and exactly one of url / path are required",
        ));
    }
    modify(
        state,
        None,
        &format!(
            "api: list {new_name} {}",
            if create { "created" } else { "updated" }
        ),
        |cur, files, _| {
            let mut ls = cur.blocking.lists.clone();
            if create && ls.contains_key(&new_name) {
                return Err(ApiError::conflict(format!("list {new_name} exists")));
            }
            if !create && ls.remove(&old_name).is_none() {
                return Err(ApiError::not_found(format!("no list {old_name}")));
            }
            if !create
                && new_name != old_name
                && (ls.contains_key(&new_name) || used(cur, &old_name))
            {
                return Err(ApiError::conflict(format!(
                    "cannot rename {old_name}: target exists or groups reference it"
                )));
            }
            ls.insert(new_name.clone(), r.list);
            set_lists(files, &ls)
        },
    )
    .await?;
    let l = blocklists(state)
        .into_iter()
        .find(|l| l.name == new_name)
        .ok_or_else(|| ApiError::internal(anyhow::anyhow!("list vanished")))?;
    if create { created(l) } else { ok(l) }
}

fn used(cfg: &Config, list: &str) -> bool {
    cfg.blocking.groups.iter().any(|g| {
        g.lists
            .iter()
            .chain(g.schedules.iter().flat_map(|s| s.lists.iter()))
            .any(|l| l == list)
    })
}

pub async fn list_delete(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    modify(
        state,
        None,
        &format!("api: list {name} deleted"),
        |cur, files, _| {
            if used(cur, name) {
                return Err(ApiError::conflict(format!(
                    "list {name} is used by a group"
                )));
            }
            let mut ls = cur.blocking.lists.clone();
            ls.remove(name)
                .ok_or_else(|| ApiError::not_found(format!("no list {name}")))?;
            set_lists(files, &ls)
        },
    )
    .await?;
    no_content()
}

pub async fn refresh(state: &AppState) -> Vec<RefreshResult> {
    let cfg = state.cfg();
    warren_blocking::refresh_all(
        state.server.resolver.blocker(),
        &cfg.blocking,
        &cfg.server.state_dir,
    )
    .await
    .into_iter()
    .map(|(name, r)| match r {
        Ok(n) => RefreshResult {
            name,
            entries: Some(n),
            error: None,
        },
        Err(e) => RefreshResult {
            name,
            entries: None,
            error: Some(format!("{e:#}")),
        },
    })
    .collect()
}

fn is_sensitive_key(key: &str) -> bool {
    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "secret",
        "password",
        "token",
        "api_key",
        "private_key",
        "hmac",
        "authorization",
        "dsn",
        "credential",
    ];
    let lower = key.to_ascii_lowercase();
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn redact_url_credentials(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut changed = false;
    let mut cursor = 0usize;
    while let Some(rel) = s[cursor..].find("://") {
        let sep = cursor + rel;
        let scheme_start = s[..sep]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |i| i + 1);
        let scheme = &s[scheme_start..sep];
        let valid_scheme = scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic);
        let auth_start = sep + 3;
        let auth_end = s[auth_start..]
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .map_or(s.len(), |i| auth_start + i);
        let authority = &s[auth_start..auth_end];
        if valid_scheme && let Some(at_rel) = authority.rfind('@') {
            let userinfo = &authority[..at_rel];
            if userinfo.contains(':') {
                out.push_str(&s[cursor..auth_start]);
                out.push_str("REDACTED@");
                out.push_str(&authority[at_rel + 1..]);
                cursor = auth_end;
                changed = true;
                continue;
            }
        }
        out.push_str(&s[cursor..auth_end]);
        cursor = auth_end;
    }
    if !changed {
        return None;
    }
    out.push_str(&s[cursor..]);
    Some(out)
}

/// Redact inline password hashes, secret/credential string literals (including array elements
/// under sensitive keys), and embedded URL credentials (`scheme://user:pass@host`) in raw JSONC
/// config files for non-admin (`read`) callers while keeping comments, structure, and
/// `{file/env}` pointers intact.
fn redact_sensitive_node(node: &jsonc_parser::cst::CstNode, under_sensitive_key: bool) {
    if let Some(s) = node.as_string_lit() {
        if under_sensitive_key {
            s.replace_with(jsonc_parser::cst::CstInputValue::String(
                "<redacted>".into(),
            ));
        } else if let Ok(decoded) = s.decoded_value()
            && let Some(redacted) = redact_url_credentials(&decoded)
        {
            s.replace_with(jsonc_parser::cst::CstInputValue::String(redacted));
        }
    } else if let Some(obj) = node.as_object() {
        for prop in obj.properties() {
            let key = prop
                .name()
                .and_then(|n| n.decoded_value().ok())
                .unwrap_or_default();
            let sensitive = is_sensitive_key(&key);
            if let Some(val) = prop.value() {
                if sensitive && val.as_string_lit().is_some() {
                    prop.set_value(jsonc_parser::cst::CstInputValue::String(
                        "<redacted>".into(),
                    ));
                } else {
                    redact_sensitive_node(&val, sensitive);
                }
            }
        }
    } else if let Some(arr) = node.as_array() {
        for el in arr.elements() {
            redact_sensitive_node(&el, under_sensitive_key);
        }
    }
}

fn redact_config_files(files: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(name, text)| {
            let redacted = match jsonc_parser::cst::CstRootNode::parse(text, &edit::parse_options())
            {
                Ok(root) => {
                    if let Some(v) = root.value() {
                        redact_sensitive_node(&v, false);
                    }
                    root.to_string()
                }
                Err(_) => "// redacted\n{}\n".to_string(),
            };
            (name.clone(), redacted)
        })
        .collect()
}

pub fn config_doc(state: &AppState) -> ApiResult<ConfigDoc> {
    config_doc_for(state, true)
}

fn config_doc_for(state: &AppState, admin: bool) -> ApiResult<ConfigDoc> {
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| ApiError::not_found("server started without a config path"))?;
    let (dir, raw_files) = edit::read_sources(path)?;
    let hash = files_hash(&raw_files);
    let files = if admin {
        raw_files
    } else {
        redact_config_files(&raw_files)
    };
    Ok(ConfigDoc {
        hash,
        config_hash: warren_server::cluster::config_hash(&state.cfg()),
        dir,
        text: (!dir).then(|| files.values().next().cloned()).flatten(),
        files,
    })
}

pub async fn config_put(state: &AppState, r: ConfigPut) -> ApiResult<ApiResponse> {
    modify(
        state,
        Some(&r.hash),
        "api: config edited",
        |_, files, dir| {
            if dir {
                return Err(ApiError::bad_request(
                    "directory config: use POST /config/apply with `files`",
                ));
            }
            Ok(files.keys().map(|n| (n.clone(), r.text.clone())).collect())
        },
    )
    .await?;
    ok(config_doc(state)?)
}

pub async fn config_apply(state: &AppState, r: ConfigApply) -> ApiResult<ApiResponse> {
    let source = r.source.clone().unwrap_or_else(|| "api".into());
    modify(state, r.hash.as_deref(), &source, |_, files, dir| {
        match (r.files, r.text) {
            (Some(f), None) if dir => {
                for n in f.keys() {
                    edit::check_name(n).map_err(|e| ApiError::bad_request(e.to_string()))?;
                }
                if f.is_empty() {
                    return Err(ApiError::bad_request("files is empty"));
                }
                Ok(f)
            }
            (Some(f), None) if f.len() == 1 => Ok(files
                .keys()
                .map(|n| (n.clone(), f.values().next().unwrap().clone()))
                .collect()),
            (None, Some(t)) if !dir => Ok(files.keys().map(|n| (n.clone(), t.clone())).collect()),
            _ => Err(ApiError::bad_request(if dir {
                "directory config: pass `files`"
            } else {
                "single-file config: pass `text` (or one entry in `files`)"
            })),
        }
    })
    .await?;
    ok(config_doc(state)?)
}

pub async fn config_diff(state: &AppState, r: ConfigDiffReq) -> ApiResult<ApiResponse> {
    let cand = Config::from_jsonc(&r.text, "candidate")
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let cur = serde_json::to_value(state.cfg()).unwrap_or_default();
    let new = serde_json::to_value(&cand).unwrap_or_default();
    let sections: Vec<String> = cur
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys())
        .chain(new.as_object().into_iter().flat_map(|o| o.keys()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|k| cur.get(k.as_str()) != new.get(k.as_str()))
        .cloned()
        .collect();
    let answers = warren_server::snapshot::diff(
        &state.server.resolver,
        &cand,
        r.limit.unwrap_or(200).clamp(1, 1000),
    )
    .await?;
    ok(json!({"changed": !sections.is_empty(), "sections": sections, "answers": answers}))
}

pub fn snapshot_get(state: &AppState, id: &str) -> ApiResult<ApiResponse> {
    snapshot_get_for(state, id, true)
}

fn snapshot_get_for(state: &AppState, id: &str, admin: bool) -> ApiResult<ApiResponse> {
    let s = state
        .server
        .snapshots()
        .get(id)
        .map_err(|e| ApiError::not_found(format!("{e:#}")))?;
    let files = if admin {
        s.files
    } else {
        redact_config_files(&s.files)
    };
    ok(
        json!({"id": s.meta.id, "created_at": s.meta.created_at, "hash": s.meta.hash, "reason": s.meta.reason, "dir": s.dir,
              "text": (!s.dir).then(|| files.values().next().cloned()).flatten(), "files": files}),
    )
}

pub async fn snapshot_rollback(state: &AppState, id: &str) -> ApiResult<ApiResponse> {
    let _guard = state.server.sync.write_lock.lock().await;
    let snap = state
        .server
        .snapshots()
        .get(id)
        .map_err(|e| ApiError::not_found(format!("{e:#}")))?;
    let path = state
        .server
        .config_path
        .as_deref()
        .ok_or_else(|| ApiError::conflict("server started without a config path"))?;
    if snap.dir != path.is_dir() {
        return Err(ApiError::conflict(
            "snapshot layout (file vs directory) differs from the current config path",
        ));
    }
    let cfg = snap
        .config()
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    Auth::with_state_dir(
        &cfg.api,
        &warren_plugins::base_dir(Some(path)),
        Some(&cfg.server.state_dir),
    )
    .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let config_hash = state
        .server
        .apply_snapshot_locked(&snap, &format!("rollback to {id}"))
        .await
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    ok(Rollback {
        rolled_back_to: id.into(),
        config_hash,
    })
}

pub async fn plugins(state: &AppState) -> Vec<Value> {
    state
        .server
        .plugins
        .info()
        .await
        .into_iter()
        .filter_map(|i| serde_json::to_value(i).ok())
        .collect()
}

/// `control.call` on a plugin; result passed through verbatim.
pub async fn plugin_proxy(
    state: &AppState,
    name: &str,
    method: &str,
    params: Value,
) -> ApiResult<ApiResponse> {
    if !state.cfg().plugins.iter().any(|p| p.name == name) {
        return Err(ApiError::not_found(format!(
            "plugin {name} is not configured"
        )));
    }
    let out = state
        .server
        .plugins
        .call(name, method, &params.to_string())
        .await
        .map_err(|e| ApiError::new(502, "plugin_error", format!("{e:#}")))?;
    let v: Value = serde_json::from_str(&out).map_err(|_| {
        ApiError::new(
            502,
            "plugin_error",
            format!("plugin {name} returned invalid JSON"),
        )
    })?;
    ok(v)
}

const NUMERIC: &[&str] = &["limit", "qtype", "top", "since", "until", "burst", "offset"];
/// Boolean query parameters (`true` / `false` / `1` / `0`) forwarded as JSON booleans.
const BOOLEAN: &[&str] = &["include_system", "exclude_system"];

/// Dispatch a query-log method to `pg-querylog` when running, else fall back transparently
/// to the built-in [`LocalQueryLog`](warren_dns_data::querylog::LocalQueryLog) when enabled.
pub(crate) async fn querylog_call(
    server: &Server,
    method: &str,
    params: &Value,
) -> ApiResult<Value> {
    let cfg = server.resolver.config();
    if let Some(name) = querylog_plugin(&cfg) {
        match server
            .plugins
            .call(&name, method, &params.to_string())
            .await
        {
            Ok(out) => {
                return serde_json::from_str(&out).map_err(|_| {
                    ApiError::new(
                        502,
                        "plugin_error",
                        format!("plugin {name} returned invalid JSON"),
                    )
                });
            }
            Err(e) if e.to_string().contains("is not running") && server.querylog.enabled() => {}
            Err(e) => return Err(ApiError::new(502, "plugin_error", format!("{e:#}"))),
        }
    }
    if server.querylog.enabled() {
        return server.querylog.dispatch(method, params).ok_or_else(|| {
            ApiError::not_found(format!("unsupported local querylog method {method}"))
        });
    }
    Err(ApiError::not_found(
        "no query-log plugin or local querylog configured",
    ))
}

pub async fn querylog(
    state: &AppState,
    method: &str,
    q: &str,
    client: Option<&str>,
) -> ApiResult<ApiResponse> {
    let mut params: serde_json::Map<String, Value> = query_map(q)
        .into_iter()
        .map(|(k, v)| {
            let v = if NUMERIC.contains(&k.as_str()) {
                v.parse::<i64>()
                    .map(Value::from)
                    .unwrap_or(Value::String(v))
            } else if BOOLEAN.contains(&k.as_str()) {
                match v.as_str() {
                    "true" | "1" => Value::Bool(true),
                    "false" | "0" => Value::Bool(false),
                    _ => Value::String(v),
                }
            } else {
                Value::String(v)
            };
            (k, v)
        })
        .collect();
    if let Some(c) = client {
        params.insert("client".into(), json!(c));
    }
    ok(querylog_call(&state.server, method, &Value::Object(params)).await?)
}

// ---------------------------------------------------------------------------
// "What Just Broke?" Triage (`GET /api/v1/triage` & control socket `"triage"`)

#[derive(Debug, Clone)]
struct BlockedHit {
    domain: String,
    ts_secs: u64,
    rule: Option<String>,
    group: Option<String>,
}

const TELEMETRY_ZONES: &[&str] = &[
    "events.data.microsoft.com",
    "pipe.aria.microsoft.com",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "use-application-dns.net",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "app-measurement.com",
    "crashlytics.com",
    "scorecardresearch.com",
    "branch.io",
    "adjust.com",
    "appsflyer.com",
    "adsrvr.org",
];

const TELEMETRY_LABELS: &[&str] = &[
    "telemetry",
    "metrics",
    "beacon",
    "beacons",
    "doubleclick",
    "googlesyndication",
    "app-measurement",
    "crashlytics",
    "analytics",
    "pixel",
    "pixels",
    "adservice",
    "ads",
];

const APP_CRITICAL_LABELS: &[&str] = &[
    "api", "auth", "login", "checkout", "app", "cdn", "static", "assets", "media", "graph",
    "gateway", "edge", "play", "store", "stream", "video", "images", "img", "sso", "oauth",
    "accounts", "id", "cloud", "sync", "www",
];

/// True when `domain` is known background telemetry/ad noise rather than a likely app breakage.
pub(crate) fn is_telemetry_noise(domain: &str) -> bool {
    let norm = warren_dns_data::rewrite::normalize(domain);
    if norm.is_empty() {
        return true;
    }
    if TELEMETRY_ZONES
        .iter()
        .any(|z| warren_dns_data::rewrite::in_zone(&norm, z))
    {
        return true;
    }
    norm.split('.')
        .any(|label| TELEMETRY_LABELS.contains(&label))
}

/// Score a non-telemetry blocked domain for likelihood of causing a recent app breakage.
pub(crate) fn score_triage_candidate(
    domain: &str,
    count: u64,
    last_seen: u64,
    now_unix: u64,
    since_secs: u64,
    has_cname: bool,
) -> u64 {
    let mut score: u64 = 50;
    let age = now_unix.saturating_sub(last_seen);
    if let Some(recency) = since_secs
        .saturating_sub(age)
        .saturating_mul(40)
        .checked_div(since_secs)
    {
        score += recency.min(40);
    }
    score += count.saturating_sub(1).saturating_mul(10).min(40);

    let norm = warren_dns_data::rewrite::normalize(domain);
    let labels: Vec<&str> = norm.split('.').collect();
    if labels
        .first()
        .is_some_and(|l| APP_CRITICAL_LABELS.contains(l))
    {
        score += 20;
    } else if labels.len() <= 2 {
        score += 15;
    }
    if has_cname {
        score += 10;
    }
    score
}

fn extract_cname_chain(explain: &warren_pipeline::Explain) -> Vec<String> {
    let mut chain = Vec::new();
    let mut push_unique = |target: String| {
        let norm = warren_dns_data::rewrite::normalize(&target);
        if !norm.is_empty() && !chain.iter().any(|x| x == &norm) {
            chain.push(norm);
        }
    };
    for ans in &explain.answers {
        let parts: Vec<&str> = ans.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|p| p.eq_ignore_ascii_case("CNAME"))
            && let Some(target) = parts.get(pos + 1)
        {
            push_unique((*target).to_string());
        }
    }
    for step in &explain.trace.steps {
        if step.stage == warren_pipeline::Stage::Blocking
            && step.decision == "cname"
            && let Some(detail) = &step.detail
            && let Some(rest) = detail.strip_prefix("cname hop ")
        {
            // Format from pipeline.rs: "cname hop {hop} {target}: {source} (group {group})"
            let mut parts = rest.split_whitespace();
            let _hop = parts.next();
            if let Some(target) = parts.next() {
                push_unique(target.trim_end_matches(':').to_string());
            }
        }
    }
    chain
}

async fn fetch_recent_blocked(
    server: &Server,
    client: IpAddr,
    since_unix: u64,
) -> anyhow::Result<Vec<BlockedHit>> {
    let cfg = server.resolver.config();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(name) = querylog_plugin(&cfg) {
        let params = json!({
            "client": client.to_string(),
            "result": "blocked",
            "since": since_unix.saturating_mul(1000),
            "limit": 500,
        });
        match server
            .plugins
            .call(&name, "search", &params.to_string())
            .await
        {
            Ok(out) => {
                let v: Value = serde_json::from_str(&out)
                    .map_err(|_| anyhow::anyhow!("plugin {name} returned invalid JSON"))?;
                let hits = v["rows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| {
                        let domain = warren_dns_data::rewrite::normalize(row["name"].as_str()?);
                        if domain.is_empty() {
                            return None;
                        }
                        let ts_secs = row["ts"]
                            .as_str()
                            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
                            .map(|t| t.as_second().max(0) as u64)
                            .unwrap_or(now_unix);
                        Some(BlockedHit {
                            domain,
                            ts_secs,
                            rule: row["rule"].as_str().map(String::from),
                            group: row["group"].as_str().map(String::from),
                        })
                    })
                    .collect();
                return Ok(hits);
            }
            Err(e) if e.to_string().contains("is not running") && server.querylog.enabled() => {}
            Err(e) => return Err(e),
        }
    }
    if server.querylog.enabled() {
        let events =
            server
                .querylog
                .recent_blocked_for_client(&client.to_string(), since_unix, 500);
        return Ok(events
            .into_iter()
            .map(|ev| BlockedHit {
                domain: ev.qname,
                ts_secs: ev.timestamp_ms / 1000,
                rule: ev.rule,
                group: ev.group,
            })
            .collect());
    }
    anyhow::bail!("no query-log plugin or local querylog enabled")
}

/// Rank recent blocked domains for `client` within `since_secs`, filtering common background
/// telemetry noise and enriching top candidates via [`Resolver::explain`](warren_pipeline::Resolver::explain).
pub async fn run_triage(
    server: &Server,
    client: IpAddr,
    since_secs: u64,
    limit: usize,
) -> anyhow::Result<Value> {
    let limit = limit.clamp(1, 100);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let since_unix = now_unix.saturating_sub(since_secs);
    let hits = fetch_recent_blocked(server, client, since_unix).await?;

    struct Agg {
        count: u64,
        last_seen: u64,
        rule: Option<String>,
        group: Option<String>,
    }
    let mut by_domain: std::collections::HashMap<String, Agg> = std::collections::HashMap::new();
    for hit in hits {
        if is_telemetry_noise(&hit.domain) {
            continue;
        }
        by_domain
            .entry(hit.domain)
            .and_modify(|a| {
                a.count += 1;
                if hit.ts_secs >= a.last_seen {
                    a.last_seen = hit.ts_secs;
                    if hit.rule.is_some() {
                        a.rule = hit.rule.clone();
                    }
                    if hit.group.is_some() {
                        a.group = hit.group.clone();
                    }
                }
            })
            .or_insert(Agg {
                count: 1,
                last_seen: hit.ts_secs,
                rule: hit.rule,
                group: hit.group,
            });
    }

    let mut ranked: Vec<(String, Agg, u64)> = by_domain
        .into_iter()
        .map(|(domain, agg)| {
            let prelim = score_triage_candidate(
                &domain,
                agg.count,
                agg.last_seen,
                now_unix,
                since_secs,
                false,
            );
            (domain, agg, prelim)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then(b.1.last_seen.cmp(&a.1.last_seen))
            .then(b.1.count.cmp(&a.1.count))
            .then(a.0.cmp(&b.0))
    });
    ranked.truncate(limit.saturating_mul(2).clamp(10, 40));

    let mut candidates: Vec<(u64, u64, u64, String, Value)> = Vec::with_capacity(ranked.len());
    for (domain, agg, _) in ranked {
        let mut rule = agg.rule;
        let mut group = agg.group;
        let mut cname_chain = Vec::new();
        if let Ok(ex) = server
            .resolver
            .explain(&domain, RecordType::A, client)
            .await
        {
            cname_chain = extract_cname_chain(&ex);
            if ex.trace.group.is_some() {
                group = ex.trace.group.clone();
            }
            if let Some(stage) = ex.trace.decided_by
                && matches!(
                    stage,
                    warren_pipeline::Stage::Blocking | warren_pipeline::Stage::TempRules
                )
                && let Some(step) = ex.trace.steps.iter().rev().find(|s| s.stage == stage)
                && step.rule.is_some()
            {
                rule = step.rule.clone();
            }
        }
        let score = score_triage_candidate(
            &domain,
            agg.count,
            agg.last_seen,
            now_unix,
            since_secs,
            !cname_chain.is_empty(),
        );
        let suggestion = match &group {
            Some(g) if !g.is_empty() => format!("warren allow {domain} --for 1h --group {g}"),
            _ => format!("warren allow {domain} --for 1h"),
        };
        let entry = json!({
            "domain": domain,
            "count": agg.count,
            "last_seen": agg.last_seen,
            "rule": rule,
            "group": group,
            "cname_chain": cname_chain,
            "score": score,
            "suggestion": suggestion,
        });
        candidates.push((score, agg.last_seen, agg.count, domain, entry));
    }

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then(b.2.cmp(&a.2))
            .then(a.3.cmp(&b.3))
    });
    candidates.truncate(limit);

    Ok(json!({
        "client": client.to_string(),
        "since_secs": since_secs,
        "candidates": candidates.into_iter().map(|c| c.4).collect::<Vec<_>>(),
    }))
}

async fn triage(state: &AppState, q: &str) -> ApiResult<ApiResponse> {
    let m = query_map(q);
    let client_str = m
        .get("client")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("missing required query parameter `client`"))?;
    let client: IpAddr = client_str
        .parse()
        .map_err(|_| ApiError::bad_request(format!("bad client ip {client_str:?}")))?;
    let since_secs = match m.get("since").map(String::as_str).filter(|s| !s.is_empty()) {
        Some(s) => warren_dns_data::temp_rules::parse_duration(s)
            .map_err(|e| ApiError::bad_request(format!("bad since: {e:#}")))?
            .as_secs(),
        None => 300,
    };
    let limit = match m.get("limit").map(String::as_str).filter(|s| !s.is_empty()) {
        Some(s) => s
            .parse::<usize>()
            .map_err(|_| ApiError::bad_request(format!("bad limit {s:?}")))?
            .clamp(1, 100),
        None => 10,
    };
    let cfg = state.cfg();
    if querylog_plugin(&cfg).is_none() && !state.server.querylog.enabled() {
        return Err(ApiError::not_found(
            "no query-log plugin or local querylog configured",
        ));
    }
    let v = run_triage(&state.server, client, since_secs, limit)
        .await
        .map_err(|e| ApiError::new(502, "triage_error", format!("{e:#}")))?;
    ok(v)
}

// ---------------------------------------------------------------------------
// Schema

// ---------------------------------------------------------------------------
// Cluster config sync (`cluster.sync`, src/config_sync.rs)

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncPushReq {
    /// Overwrite peers even if they changed since the last common version (resolves a conflict).
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncPullReq {
    /// Peer URL from `cluster.peers` (default: the first peer).
    pub peer: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncModeReq {
    #[serde(default)]
    pub mode: Option<warren_server::config_sync::SyncMode>,
    #[serde(default)]
    pub sync_dnssec_keys: Option<bool>,
}

fn from_body_or_default<T: DeserializeOwned + Default>(b: &[u8]) -> ApiResult<T> {
    if b.iter().all(u8::is_ascii_whitespace) {
        Ok(T::default())
    } else {
        from_body(b)
    }
}

fn sync_err(e: warren_server::config_sync::SyncError) -> ApiError {
    use warren_server::config_sync::SyncError;
    match e {
        SyncError::Conflict { ours, theirs } => ApiError::new(
            409,
            "sync_conflict",
            format!(
                "this node changed since the last common version (ours {ours}, theirs {theirs}); not overwritten"
            ),
        ),
        SyncError::Disabled(m) => ApiError::conflict(m),
        SyncError::Invalid(m) => ApiError::bad_request(m),
        SyncError::Other(e) => ApiError::new(502, "sync_failed", format!("{e:#}")),
    }
}

fn sync_export(state: &AppState, who: Option<&Principal>) -> ApiResult<ApiResponse> {
    // Raw config text: admin only (same as what a push would send).
    if who.is_some_and(|w| w.role != ApiRole::Admin) {
        return Err(ApiError::new(403, "forbidden", "admin token required"));
    }
    ok(state.server.sync.export(&state.cfg()).map_err(sync_err)?)
}

async fn sync_push(state: &AppState, r: SyncPushReq) -> ApiResult<ApiResponse> {
    let results = state
        .server
        .sync
        .push_all(&state.server, r.force)
        .await
        .map_err(sync_err)?;
    ok(json!({"results": results, "status": state.server.sync.status(&state.cfg())}))
}

async fn sync_pull(state: &AppState, r: SyncPullReq) -> ApiResult<ApiResponse> {
    let (applied, hash, peer) = state
        .server
        .sync
        .pull(&state.server, r.peer.as_deref())
        .await
        .map_err(sync_err)?;
    ok(
        json!({"applied": applied, "hash": hash, "peer": peer, "status": state.server.sync.status(&state.cfg())}),
    )
}

async fn sync_receive(
    state: &AppState,
    p: warren_server::config_sync::Payload,
) -> ApiResult<ApiResponse> {
    let source = format!("peer:{}", p.node);
    match state.server.sync.receive(&state.server, p, &source).await {
        Ok((applied, hash)) => ok(
            json!({"applied": applied, "hash": hash, "node": warren_server::config_sync::node_name(&state.cfg())}),
        ),
        // `theirs` = the receiver's hash, from the sender's point of view.
        Err(warren_server::config_sync::SyncError::Conflict { ours, theirs }) => Ok(ApiResponse {
            status: 409,
            body: Some(
                json!({"error": {"code": "sync_conflict", "theirs": ours, "message": format!("receiver changed since the last common version; not overwritten (receiver {ours}, sender {theirs})")}}),
            ),
            raw: None,
            headers: vec![],
        }),
        Err(e) => Err(sync_err(e)),
    }
}

fn sync_temp_rules(
    state: &AppState,
    p: warren_server::config_sync::TempRulesPayload,
) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    if cfg.cluster.sync.mode == warren_server::config_sync::SyncMode::Off
        || !cfg.cluster.sync.sync_temp_rules
    {
        return Err(sync_err(warren_server::config_sync::SyncError::Disabled(
            "temp rule sync is disabled on this node".into(),
        )));
    }
    let peer = p.node.clone();
    let generation = p.generation;
    let res = state
        .server
        .sync
        .receive_temp_rules(state.server.resolver.temp_rules(), p);
    if res.stale {
        tracing::debug!(
            peer = %peer,
            generation = ?generation,
            "ignoring stale temp rules sync from peer"
        );
        return ok(json!({
            "applied": false,
            "stale": true,
            "added": 0,
            "removed": 0,
            "count": state.server.resolver.temp_rules().list().len(),
        }));
    }
    tracing::info!(
        peer = %peer,
        generation = ?generation,
        added = res.added,
        removed = res.removed,
        "temp rules synced from peer"
    );
    ok(json!({
        "applied": true,
        "stale": false,
        "added": res.added,
        "removed": res.removed,
        "count": state.server.resolver.temp_rules().list().len(),
    }))
}

async fn sync_mode(state: &AppState, r: SyncModeReq) -> ApiResult<ApiResponse> {
    state
        .server
        .sync
        .set_settings(&state.server, r.mode, r.sync_dnssec_keys)
        .await
        .map_err(sync_err)?;
    ok(state.server.sync.status(&state.cfg()))
}

/// JSON Schemas of request/response bodies (draft 2020-12), keyed by type name.
pub fn schema_json() -> String {
    let mut g = schemars::generate::SchemaSettings::draft2020_12().into_generator();
    let mut types = serde_json::Map::new();
    macro_rules! add {
        ($name:expr => $t:ty) => {{
            let s = g.subschema_for::<$t>();
            types.insert($name.to_string(), serde_json::to_value(s).unwrap());
        }};
        ($($t:ty),* $(,)?) => {$(
            let s = g.subschema_for::<$t>();
            types.insert(stringify!($t).to_string(), serde_json::to_value(s).unwrap());
        )*};
    }
    add!(
        LoginReq,
        LoginResp,
        AuthConfig,
        OidcInfo,
        Principal,
        Status,
        StatsQuery,
        Stats,
        UpstreamFailures,
        RecursorApiResp,
        DnscryptDecodeReq,
        DnscryptProbeReq,
        ExplainQuery,
        Group,
        AllowReq,
        TempRuleReq,
        Removed,
        BlockList,
        ListReq,
        RefreshResult,
        Rewrite,
        ConfigDoc,
        ConfigPut,
        ConfigApply,
        ConfigDiffReq,
        Rollback,
        HistoryQuery,
        SyncPushReq,
        SyncPullReq,
        SyncModeReq,
        topology::Topology
    );
    use catalog::{CatalogApplied, CatalogApply, CatalogResp, OverlapResp, TestQuery};
    add!(
        CatalogResp,
        CatalogApply,
        CatalogApplied,
        OverlapResp,
        TestQuery
    );
    use impact::{ImpactReq, Job as ImpactJob};
    add!(ImpactReq, ImpactJob);
    use warren_server::config_sync::{
        Payload as SyncPayload, PushResult as SyncPushResult, SyncStatus,
    };
    add!(SyncStatus, SyncPushResult, SyncPayload);
    {
        use onboarding::*;
        add!(
            Endpoints,
            AppleProfileReq,
            DownloadToken,
            CheckQuery,
            DeviceCheck,
            RecentClient
        );
    }
    {
        use clients::*;
        add!(
            Pause,
            PauseReq,
            PauseState,
            ClientInfo,
            ClientGroupReq,
            ClientBlockReq,
            RuleReq,
            RuleResult,
            RuleRemoveReq
        );
    }
    {
        use bypass::{BypassResp, BypassSettings, Toggles};
        add!(BypassResp, BypassSettings, Toggles);
    }
    add!(cache::CacheQuery, cache::CachePurge);
    add!("crate::cache::management::CachePage" => warren_dns_data::cache::management::CachePage);
    add!(rewrites::RewritesDocument);
    add!("crate::config::ViewConfig" => warren_config::ViewConfig);
    add!(settings::DnsSettingsChange, diagnostics::DnsQuery);
    add!(
        backups::Backup,
        backups::PreviewReq,
        backups::RestoreReq,
        backups::PreviewResp,
        backups::RestoreResp
    );
    add!(
        stale::StaleQuery,
        stale::StaleResp,
        stale::StaleRemoveReq,
        stale::StaleRemoved
    );
    add!(
        plugins::InspectReq,
        plugins::Inspected,
        plugins::PluginWrite,
        plugins::EnableReq,
        plugins::Permission,
        plugins::PluginDiff,
        plugins::PeerPlugin,
    );
    add!("crate::metrics::PluginCallStats" => warren_observability::metrics::PluginCallStats);
    {
        use warren_zones::ZoneSyncStatus;
        use warren_zones::dnssec::{
            DnssecKeyInfo, DsRecordInfo, KeyRole, KeyState, ZoneDnssecStatus,
        };
        use warren_zones::tsig::TsigKeyMeta;
        use zones::{
            DnssecRolloverReq, NotifyTargetResult, ReplicatePeerReq, ReplicatePeerResp,
            TsigCreateReq, TsigCreateResp, TsigListResp, ZoneDetailResp, ZoneExportResp,
            ZoneImportReq, ZoneNotifyResp, ZoneOkResp, ZoneRecordAddReq, ZoneRecordDeleteReq,
            ZoneRecordView, ZoneSummary, ZoneTransferResp, ZoneWriteReq, ZonesListResp,
        };
        add!(
            ZonesListResp,
            ZoneSummary,
            ZoneDetailResp,
            ZoneRecordView,
            ZoneWriteReq,
            ZoneOkResp,
            ZoneRecordAddReq,
            ZoneRecordDeleteReq,
            ZoneExportResp,
            ZoneImportReq,
            ZoneTransferResp,
            ZoneNotifyResp,
            NotifyTargetResult,
            ReplicatePeerReq,
            ReplicatePeerResp,
            DnssecRolloverReq,
            TsigListResp,
            TsigCreateReq,
            TsigCreateResp,
            ZoneSyncStatus,
            ZoneDnssecStatus,
            DnssecKeyInfo,
            DsRecordInfo,
            KeyRole,
            KeyState,
            TsigKeyMeta
        );
    }
    let defs = g.take_definitions(true);
    let mut s = serde_json::to_string_pretty(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "warren management API /api/v1 bodies",
        "types": types,
        "$defs": defs,
    }))
    .unwrap();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod wave5_tests {
    use super::*;

    async fn start_local_ql_server(
        dir: &std::path::Path,
        sync_temp_rules: bool,
    ) -> (Arc<Server>, Arc<AppState>) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("admin.tok"), "adm-secret\n").unwrap();
        let cfg_path = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{
    "listen": ["127.0.0.1:0"],
    "control_socket": "{d}/c.sock",
    "state_dir": "{d}"
  }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "querylog": {{ "enabled": true, "max_entries": 1000 }},
  "cluster": {{ "sync": {{ "sync_temp_rules": {sync_temp_rules} }} }},
  "blocking": {{
    "groups": [{{
      "name": "lan",
      "clients": ["192.168.0.0/24"],
      "block": ["api.example.com", "old.example.com", "telemetry.example.com"]
    }}]
  }},
  "api": {{
    "tokens": [{{ "name": "admin", "role": "admin", "secret": {{ "file": "admin.tok" }} }}]
  }}
}}"#,
                d = dir.display()
            ),
        )
        .unwrap();
        let cfg = Config::load(&cfg_path).unwrap();
        let server = crate::start_server(cfg, Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        (server, state)
    }

    #[test]
    fn triage_filters_telemetry_and_ranks_culprit_highest() {
        for noise in [
            "telemetry.example.com",
            "metrics.apple.com",
            "beacon.cdn.net",
            "pubads.g.doubleclick.net",
            "pagead2.googlesyndication.com",
            "app-measurement.com",
            "firebase-settings.crashlytics.com",
            "events.data.microsoft.com",
            "pipe.aria.microsoft.com",
            "mask.icloud.com",
            "use-application-dns.net",
        ] {
            assert!(is_telemetry_noise(noise), "expected telemetry: {noise}");
        }
        for app in [
            "api.example.com",
            "cdn.shopify.com",
            "auth.myapp.io",
            "example.org",
        ] {
            assert!(!is_telemetry_noise(app), "expected non-telemetry: {app}");
        }

        let now = 1_700_000_000;
        let culprit = score_triage_candidate("api.example.com", 4, now - 5, now, 300, false);
        let old_oneoff =
            score_triage_candidate("sub.obscure.example.net", 1, now - 250, now, 300, false);
        let cname_culprit = score_triage_candidate("api.example.com", 4, now - 5, now, 300, true);
        assert!(culprit > old_oneoff, "{culprit} <= {old_oneoff}");
        assert!(cname_culprit > culprit, "{cname_culprit} <= {culprit}");
    }

    #[test]
    fn extract_cname_chain_reads_answers_and_blocking_steps() {
        let ex = warren_pipeline::Explain {
            trace: warren_pipeline::Trace {
                name: "shop.example.com".into(),
                qtype: "A".into(),
                client: "192.168.0.5".parse().unwrap(),
                group: Some("lan".into()),
                steps: vec![warren_pipeline::TraceStep {
                    stage: warren_pipeline::Stage::Blocking,
                    decision: "cname".into(),
                    rule: Some("list:hagezi".into()),
                    detail: Some("cname hop 1 tracker.cdn.net: list:hagezi (group lan)".into()),
                }],
                decided_by: Some(warren_pipeline::Stage::Blocking),
                tags: 0,
            },
            rcode: "NXDOMAIN".into(),
            answers: vec!["shop.example.com. 300 IN CNAME alias.example.net.".into()],
        };
        assert_eq!(
            extract_cname_chain(&ex),
            vec!["alias.example.net", "tracker.cdn.net"]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn local_querylog_fallback_and_triage_and_temp_rule_sync() {
        let dir = std::env::temp_dir().join(format!(
            "warren-api-wave5-{}-{}",
            std::process::id(),
            auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (server, state) = start_local_ql_server(&dir, true).await;

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        // Record telemetry noise, a repeated recent culprit, an older single-hit domain, and a search leak.
        for i in 0..4 {
            server
                .querylog
                .record(warren_dns_data::querylog::LocalQueryEvent {
                    id: 0,
                    timestamp_ms: now_ms - i * 1_000,
                    client: "192.168.0.5".into(),
                    qname: "api.example.com".into(),
                    qtype: 1,
                    rcode: Some(3),
                    answers: vec![],
                    decision: "blocking:nxdomain".into(),
                    rule: Some("group:lan".into()),
                    group: Some("lan".into()),
                    latency_us: 15,
                    tags: 0,
                });
        }
        server
            .querylog
            .record(warren_dns_data::querylog::LocalQueryEvent {
                id: 0,
                timestamp_ms: now_ms - 200_000,
                client: "192.168.0.5".into(),
                qname: "old.example.com".into(),
                qtype: 1,
                rcode: Some(3),
                answers: vec![],
                decision: "blocking:nxdomain".into(),
                rule: Some("group:lan".into()),
                group: Some("lan".into()),
                latency_us: 15,
                tags: 0,
            });
        server
            .querylog
            .record(warren_dns_data::querylog::LocalQueryEvent {
                id: 0,
                timestamp_ms: now_ms,
                client: "192.168.0.5".into(),
                qname: "telemetry.example.com".into(),
                qtype: 1,
                rcode: Some(3),
                answers: vec![],
                decision: "blocking:nxdomain".into(),
                rule: Some("group:lan".into()),
                group: Some("lan".into()),
                latency_us: 15,
                tags: warren_plugins::bg::TAG_SEARCH_LEAK,
            });

        // 1. Status reports querylog = true via built-in LocalQueryLog.
        let st = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/status").bearer("adm-secret"),
        )
        .await;
        assert_eq!(st.status, 200);
        assert_eq!(st.body.as_ref().unwrap()["querylog"], true);

        // 2. All /querylog/* endpoints transparently fall back to LocalQueryLog.
        for path in [
            "/api/v1/querylog/search?limit=10",
            "/api/v1/querylog/stats?since=1h",
            "/api/v1/querylog/trends?range=1d",
            "/api/v1/querylog/search-leaks?since=1h",
            "/api/v1/querylog/upstreams?range=1h",
            "/api/v1/querylog/new-domains?since=1h",
            "/api/v1/querylog/clients/192.168.0.5",
            "/api/v1/querylog/client?client=192.168.0.5",
        ] {
            let r = handle(&state, ApiRequest::new("GET", path).bearer("adm-secret")).await;
            assert_eq!(r.status, 200, "{path}: {:?}", r.body);
        }

        // 3. GET /api/v1/triage filters telemetry and ranks api.example.com first.
        let tr = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/triage?client=192.168.0.5&since=5m&limit=5")
                .bearer("adm-secret"),
        )
        .await;
        assert_eq!(tr.status, 200, "{:?}", tr.body);
        let body = tr.body.unwrap();
        assert_eq!(body["client"], "192.168.0.5");
        assert_eq!(body["since_secs"], 300);
        let cands = body["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 2, "{cands:?}");
        assert_eq!(cands[0]["domain"], "api.example.com");
        assert_eq!(cands[0]["count"], 4);
        assert_eq!(cands[0]["group"], "lan");
        assert_eq!(
            cands[0]["suggestion"],
            "warren allow api.example.com --for 1h --group lan"
        );
        assert_eq!(cands[1]["domain"], "old.example.com");

        // 4. POST /api/v1/cluster/sync/temp-rules applies rules idempotently.
        let exp = (now_ms / 1000) + 1800;
        let payload = json!({
            "node": "peer-1",
            "rules": [{
                "id": 99,
                "domain": "api.example.com",
                "action": "allow",
                "group": "lan",
                "expires_at": exp,
                "reason": "from peer"
            }]
        });
        let r1 = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/cluster/sync/temp-rules")
                .bearer("adm-secret")
                .json(payload.clone()),
        )
        .await;
        assert_eq!(r1.status, 200, "{:?}", r1.body);
        assert_eq!(r1.body.as_ref().unwrap()["added"], 1);
        assert_eq!(r1.body.as_ref().unwrap()["removed"], 0);

        let r2 = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/cluster/sync/temp-rules")
                .bearer("adm-secret")
                .json(payload.clone()),
        )
        .await;
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body.as_ref().unwrap()["added"], 0);
        assert_eq!(r2.body.as_ref().unwrap()["removed"], 0);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);

        // 5. Disabled sync_temp_rules returns 409.
        let dir2 = std::env::temp_dir().join(format!(
            "warren-api-wave5-off-{}-{}",
            std::process::id(),
            auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&dir2);
        let (server2, state2) = start_local_ql_server(&dir2, false).await;
        let r3 = handle(
            &state2,
            ApiRequest::new("POST", "/api/v1/cluster/sync/temp-rules")
                .bearer("adm-secret")
                .json(payload),
        )
        .await;
        assert_eq!(r3.status, 409);
        server2.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir2);
    }
}

#[cfg(test)]
mod dnscrypt_api_tests {
    use super::*;

    async fn start_dnscrypt_server(
        dir: &std::path::Path,
        resolver_stamp: &str,
        relay_stamp: &str,
    ) -> (Arc<Server>, Arc<AppState>) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("admin.tok"), "dc-admin\n").unwrap();
        std::fs::write(dir.join("read.tok"), "dc-read\n").unwrap();
        let cfg_path = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{
    "listen": ["127.0.0.1:0"],
    "control_socket": "{d}/c.sock",
    "state_dir": "{d}"
  }},
  "upstream": {{
    "servers": ["{resolver_stamp}", "udp://127.0.0.1:9"],
    "timeout_ms": 500,
    "dnssec_check": {{ "enabled": false }},
    "dnscrypt": {{
      "relays": ["{relay_stamp}"],
      "require_anonymized": true,
      "cert_refresh_secs": 7200
    }}
  }},
  "cache": {{ "enabled": false }},
  "api": {{
    "tokens": [
      {{ "name": "admin", "role": "admin", "secret": {{ "file": "admin.tok" }} }},
      {{ "name": "reader", "role": "read", "secret": {{ "file": "read.tok" }} }}
    ]
  }}
}}"#,
                d = dir.display()
            ),
        )
        .unwrap();
        let cfg = Config::load(&cfg_path).unwrap();
        let server = crate::start_server(cfg, Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        (server, state)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dnscrypt_endpoints_rbac_decode_catalog_and_upstreams_metadata() {
        let dir = std::env::temp_dir().join(format!(
            "warren-api-dnscrypt-{}-{}",
            std::process::id(),
            auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let resolver_stamp = warren_upstream::stamp::encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [9u8; 32],
            true,
            true,
            false,
        );
        let relay_stamp =
            warren_upstream::stamp::encode_dnscrypt_relay_stamp("1.2.3.4:443".parse().unwrap());
        let (server, state) = start_dnscrypt_server(&dir, &resolver_stamp, &relay_stamp).await;

        // 1. GET /dnscrypt/catalog (Read role allowed) returns verified builtin catalog with Quad9 & AdGuard.
        let cat_resp = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/dnscrypt/catalog").bearer("dc-read"),
        )
        .await;
        assert_eq!(cat_resp.status, 200, "{:?}", cat_resp.body);
        let cat = cat_resp.body.unwrap();
        assert_eq!(cat["source"], "builtin");
        assert_eq!(cat["verified"], true);
        let resolvers = cat["resolvers"].as_array().unwrap();
        assert!(
            resolvers
                .iter()
                .any(|r| r["name"].as_str().unwrap_or("").contains("quad9")
                    && r["protocol"] == "dnscrypt"),
            "expected quad9 dnscrypt resolver in builtin catalog: {resolvers:?}"
        );
        assert!(
            resolvers
                .iter()
                .any(|r| r["name"].as_str().unwrap_or("").contains("adguard")
                    && r["protocol"] == "dnscrypt"),
            "expected adguard dnscrypt resolver in builtin catalog: {resolvers:?}"
        );

        // 2. POST /dnscrypt/decode (Read role allowed) decodes valid DNSCrypt & relay stamps, rejects bad stamp.
        let dec_res = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/decode")
                .bearer("dc-read")
                .json(json!({ "stamp": resolver_stamp })),
        )
        .await;
        assert_eq!(dec_res.status, 200, "{:?}", dec_res.body);
        let dec_body = dec_res.body.unwrap();
        assert_eq!(dec_body["protocol"], "dnscrypt");
        assert_eq!(dec_body["display_name"], "2.dnscrypt-cert.quad9.net");
        assert_eq!(dec_body["provider_name"], "2.dnscrypt-cert.quad9.net");
        assert_eq!(dec_body["addr"], "9.9.9.9:8443");
        assert_eq!(dec_body["dnssec"], true);
        assert_eq!(dec_body["no_log"], true);
        assert_eq!(dec_body["no_filter"], false);

        let dec_relay = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/decode")
                .bearer("dc-read")
                .json(json!({ "stamp": relay_stamp })),
        )
        .await;
        assert_eq!(dec_relay.status, 200, "{:?}", dec_relay.body);
        let dec_relay_body = dec_relay.body.unwrap();
        assert_eq!(dec_relay_body["protocol"], "dnscrypt-relay");
        assert_eq!(dec_relay_body["addr"], "1.2.3.4:443");

        let dec_bad = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/decode")
                .bearer("dc-read")
                .json(json!({ "stamp": "not-a-stamp" })),
        )
        .await;
        assert_eq!(dec_bad.status, 400, "{:?}", dec_bad.body);

        // 3. POST /dnscrypt/probe & POST /dnscrypt/catalog/sync enforce Admin RBAC (403 for Read role).
        let sync_forbidden = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/catalog/sync").bearer("dc-read"),
        )
        .await;
        assert_eq!(sync_forbidden.status, 403, "{:?}", sync_forbidden.body);

        let probe_forbidden = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/probe")
                .bearer("dc-read")
                .json(json!({ "stamp": resolver_stamp })),
        )
        .await;
        assert_eq!(probe_forbidden.status, 403, "{:?}", probe_forbidden.body);

        // Also check pre_auth matches route_access for Read vs Admin.
        assert!(
            pre_auth(
                &state,
                "GET",
                "/api/v1/dnscrypt/catalog",
                Some("Bearer dc-read")
            )
            .is_none()
        );
        assert!(
            pre_auth(
                &state,
                "POST",
                "/api/v1/dnscrypt/decode",
                Some("Bearer dc-read")
            )
            .is_none()
        );
        assert_eq!(
            pre_auth(
                &state,
                "POST",
                "/api/v1/dnscrypt/catalog/sync",
                Some("Bearer dc-read")
            )
            .unwrap()
            .status,
            403
        );
        assert_eq!(
            pre_auth(
                &state,
                "POST",
                "/api/v1/dnscrypt/probe",
                Some("Bearer dc-read")
            )
            .unwrap()
            .status,
            403
        );

        // 4. POST /dnscrypt/probe rejects non-DNSCrypt stamp and invalid relays with 400.
        let probe_non_dc = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/probe")
                .bearer("dc-admin")
                .json(json!({ "stamp": relay_stamp })),
        )
        .await;
        assert_eq!(probe_non_dc.status, 400, "{:?}", probe_non_dc.body);

        let probe_bad_relay = handle(
            &state,
            ApiRequest::new("POST", "/api/v1/dnscrypt/probe")
                .bearer("dc-admin")
                .json(json!({
                    "stamp": resolver_stamp,
                    "relays": ["sdns://invalid"]
                })),
        )
        .await;
        assert_eq!(probe_bad_relay.status, 400, "{:?}", probe_bad_relay.body);

        // 5. GET /upstreams returns display_name, protocol, stamp_info, dnscrypt metadata + top-level dnscrypt summary.
        let ups_resp = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/upstreams").bearer("dc-read"),
        )
        .await;
        assert_eq!(ups_resp.status, 200, "{:?}", ups_resp.body);
        let ups = ups_resp.body.unwrap();
        assert_eq!(ups["dnscrypt"]["relays"], json!([relay_stamp]));
        assert_eq!(ups["dnscrypt"]["require_anonymized"], true);
        assert_eq!(ups["dnscrypt"]["cert_refresh_secs"], 7200);

        let rows = ups["upstreams"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let dc_row = rows
            .iter()
            .find(|r| r["upstream"] == resolver_stamp)
            .expect("dnscrypt upstream row");
        assert_eq!(dc_row["display_name"], "2.dnscrypt-cert.quad9.net");
        assert_eq!(dc_row["protocol"], "dnscrypt");
        assert_eq!(dc_row["stamp_info"]["protocol"], "dnscrypt");
        assert_eq!(dc_row["stamp_info"]["addr"], "9.9.9.9:8443");
        assert_eq!(
            dc_row["dnscrypt"]["provider_name"],
            "2.dnscrypt-cert.quad9.net"
        );
        assert_eq!(dc_row["dnscrypt"]["resolver_addr"], "9.9.9.9:8443");
        assert_eq!(dc_row["dnscrypt"]["require_anonymized"], true);
        assert_eq!(
            dc_row["dnscrypt"]["configured_relays"],
            json!(["1.2.3.4:443"])
        );

        let udp_row = rows
            .iter()
            .find(|r| r["upstream"] == "udp://127.0.0.1:9")
            .expect("udp upstream row");
        assert_eq!(udp_row["display_name"], "127.0.0.1:9");
        assert_eq!(udp_row["protocol"], "udp");
        assert!(udp_row["stamp_info"].is_null());
        assert!(udp_row["dnscrypt"].is_null());

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
