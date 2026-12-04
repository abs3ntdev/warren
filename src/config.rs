//! JSONC configuration (single file or directory of `*.jsonc` / `*.json` fragments).
//!
//! JSONC is JSON with `//` and `/* */` comments and trailing commas. Every file may
//! start with `"$schema": "./warren.schema.json"` for editor completion.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// JSON Schema reference for editors (ignored).
    #[serde(rename = "$schema", default, skip_serializing)]
    pub schema: Option<String>,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub acl: AclConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub rebinding: RebindingConfig,
    /// Split-horizon client views, first match by client IP wins. A view without `clients`
    /// matches everyone (put it last). Clients matching no view use `default` answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<ViewConfig>,
    /// Static split-DNS rewrites. Most specific wins (exact > longer wildcard).
    #[serde(default)]
    pub rewrites: Vec<RewriteConfig>,
    /// Rewrite store behavior (`rewrites` itself is the rule list).
    #[serde(default)]
    pub rewrite: RewriteSettings,
    /// Conditional forwarders: zone suffix -> servers.
    #[serde(default)]
    pub forwarders: Vec<ForwarderConfig>,
    #[serde(default)]
    pub blocking: BlockingConfig,
    /// Dynamic rewrite providers (Pangolin, Docker).
    #[serde(default)]
    pub providers: ProvidersConfig,
    /// ntfy alerting.
    #[serde(default)]
    pub alerts: crate::alerts::AlertsConfig,
    /// Peer nodes for config-drift detection.
    #[serde(default)]
    pub cluster: crate::cluster::ClusterConfig,
    /// Sandboxed WebAssembly plugins (see PLUGINS.md). Rule output ranks below static
    /// rewrites and built-in providers: `static` > `pangolin` > `docker` > `plugin:<name>`.
    #[serde(default)]
    pub plugins: Vec<crate::plugins::PluginConfig>,
    /// Management REST API (`/api/v1`) on `server.http_listen`. Off unless tokens are set.
    #[serde(default)]
    pub api: ApiConfig,
    /// Per-client token-bucket rate limit on every DNS listener (UDP, TCP, DoT, DoH, DoQ).
    #[serde(default)]
    pub ratelimit: crate::ratelimit::RateLimitConfig,
    /// `GET /health` degraded detection (HTTP 503, `status: degraded`).
    #[serde(default)]
    pub health: HealthConfig,
    /// Bypass page traffic-vs-DNS cross-check (flows come from `hooks.flows` plugins).
    /// Never used on the DNS path.
    #[serde(default)]
    pub bypass: crate::bypass::BypassConfig,
    /// Query statistics: which traffic counts as `system` (health checks, the server itself).
    /// Tagged on the log drain thread, never on the query path.
    #[serde(default, skip_serializing_if = "StatsConfig::is_empty")]
    pub stats: StatsConfig,
    /// Search-domain leaks (`www.google.com.lan`): detection (query-log tag bit 2, `/querylog/search-leaks`)
    /// and optional local NXDOMAIN answers.
    #[serde(
        default,
        skip_serializing_if = "crate::search_leak::SearchLeaks::is_empty"
    )]
    pub search_leaks: crate::search_leak::SearchLeaks,
    /// Deprecated top-level `unifi` key (pre vendor-neutral bypass). Accepted with a warning:
    /// `exclude` / `traffic` map into `bypass` when `bypass` is absent, the rest is ignored.
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub unifi: Option<serde_json::Value>,
    /// Deprecation warnings found while loading (logged at load, printed by `validate`).
    #[serde(skip)]
    #[schemars(skip)]
    pub warnings: Vec<String>,
}

/// `stats`: statistics settings (never used for answers).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StatsConfig {
    /// Queries marked `system` (self / health-check noise). The dashboard, top lists and
    /// query-log stats hide them by default (toggle `include_system`); the query log keeps them
    /// with `system = true`.
    #[serde(skip_serializing_if = "SystemTraffic::is_empty")]
    pub system: SystemTraffic,
}

impl StatsConfig {
    pub fn is_empty(&self) -> bool {
        self.system.is_empty()
    }
}

/// `stats.system`: a query is system traffic when its client is in `clients` OR its name is
/// in `domains` (suffix match: `example.com` covers itself and every name below it).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SystemTraffic {
    /// Client IPs / CIDRs, e.g. `127.0.0.1/32`, the reverse proxy, the monitoring host.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<String>")]
    pub clients: Vec<IpNet>,
    /// Domains (suffix match), e.g. `warren-health.example.com`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

impl SystemTraffic {
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty() && self.domains.is_empty()
    }
}

/// Management API settings.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    /// Bearer tokens. The API is disabled while this is empty.
    pub tokens: Vec<ApiToken>,
    /// Lifetime of session tokens from `POST /api/v1/auth/login`.
    pub session_ttl_secs: u64,
    /// Origins allowed by CORS (`Access-Control-Allow-Origin`). Empty = CORS off (same-origin only).
    pub cors_origins: Vec<String>,
    /// Plugin serving `/querylog/*` (pg-querylog). Default: the first plugin named `querylog`
    /// or whose path/source mentions `pg-querylog`.
    pub querylog_plugin: Option<String>,
    /// Plugin serving `/devices` (default `devices`).
    pub devices_plugin: String,
    /// Plugin serving `/history` (default `config-history`).
    pub history_plugin: String,
    /// Extra `plugin:method` pairs (or `plugin:*`) a `read` token may call through
    /// `POST /plugins/{name}/call/{method}`. Built-in read methods are always allowed.
    pub read_methods: Vec<String>,
    /// Plain DNS addresses shown on the "Connect a device" page (e.g. keepalived VIPs). Default: the
    /// non-wildcard `server.listen` IPs.
    pub advertise_addresses: Vec<std::net::IpAddr>,
    /// Local users for `POST /auth/login` (username + password, argon2id PHC hashes). Manage with
    /// `warren user add|passwd|remove`. Tokens and users share one namespace for `/auth/login`.
    pub users: Vec<ApiUser>,
    /// OpenID Connect login (e.g. Pocket ID): `/auth/oidc/start` + `/auth/oidc/callback`.
    pub oidc: Option<OidcConfig>,
    /// Shared secret (`{file}` or `{env}`, at least 32 bytes) that signs session tokens. With the
    /// same secret on every node a session works through the VIP on either node. Unset: a random
    /// per-process key (sessions are node-local and end on restart).
    pub session_secret: Option<crate::plugins::config::SecretSource>,
    /// Failed `/auth/login` attempts per (client IP, username) before the lockout starts.
    pub login_max_failures: u32,
    /// First lockout after `login_max_failures`; doubles per further failure (max 1 h).
    pub login_lockout_secs: u64,
    /// Reverse proxies (e.g. Caddy) whose `X-Forwarded-For` is trusted: for requests from these
    /// addresses the last `X-Forwarded-For` entry is the client IP used for login rate limiting.
    #[schemars(with = "Vec<String>")]
    pub trusted_proxies: Vec<IpNet>,
    /// Registries the web UI may install plugins from (`POST /plugins/inspect`), matched against
    /// the host (`ghcr.io`, `localhost:5000`) of the OCI reference. Config files can still name any
    /// `source`; this only limits API installs and upgrades.
    pub plugin_registries: Vec<String>,
    /// Max plugin module size for API pulls and uploads, MiB.
    pub plugin_max_mb: u64,
    /// Time limit for one API plugin pull, seconds.
    pub plugin_pull_timeout_secs: u64,
    /// Serve the embedded web UI on `server.http_listen` (every path except `/api/*`, `/health`,
    /// `/metrics` and `/plugins/*`; unknown routes get `index.html`). Default true.
    pub ui: bool,
}

/// Local login user.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApiUser {
    pub name: String,
    #[serde(default)]
    pub role: ApiRole,
    /// Argon2id PHC string (`$argon2id$v=19$...`), written by `warren user add|passwd`.
    pub password_hash: String,
}

/// OpenID Connect relying party settings.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer URL (discovery at `{issuer}/.well-known/openid-configuration`), e.g. `https://pocket.asdf.cafe`.
    pub issuer: String,
    pub client_id: String,
    /// Client secret: `{ "file": "path" }` or `{ "env": "VAR" }`. Unset = public client (PKCE only).
    #[serde(default)]
    pub client_secret: Option<crate::plugins::config::SecretSource>,
    /// Must match the client's registered callback, e.g. `https://warren.asdf.cafe/api/v1/auth/oidc/callback`.
    pub redirect_url: String,
    /// Scopes besides `openid` (default `profile`, `email`, `groups`).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// ID token / userinfo claim holding the group list.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Claim used as the warren user name (`preferred_username`, falls back to `email`, then `sub`).
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Members of any of these groups get `admin`.
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Members of any of these groups get `read` (unless admin).
    #[serde(default)]
    pub read_groups: Vec<String>,
    /// Role for an allowed user in none of the groups above: `read`, `admin` or `deny` (default `deny`).
    #[serde(default)]
    pub default_role: OidcDefaultRole,
    /// If non-empty, only these user names (or `sub`s) may log in (groups still pick the role).
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Button label in the UI (default `Pocket ID`).
    #[serde(default)]
    pub display_name: Option<String>,
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["profile".into(), "email".into(), "groups".into()]
}
fn default_groups_claim() -> String {
    "groups".into()
}
fn default_username_claim() -> String {
    "preferred_username".into()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OidcDefaultRole {
    #[default]
    Deny,
    Read,
    Admin,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            tokens: vec![],
            session_ttl_secs: 12 * 3600,
            cors_origins: vec![],
            querylog_plugin: None,
            devices_plugin: "devices".into(),
            history_plugin: "config-history".into(),
            read_methods: vec![],
            advertise_addresses: vec![],
            users: vec![],
            oidc: None,
            session_secret: None,
            login_max_failures: 5,
            login_lockout_secs: 30,
            trusted_proxies: vec![],
            plugin_registries: vec!["ghcr.io".into()],
            plugin_max_mb: 32,
            plugin_pull_timeout_secs: 60,
            ui: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApiToken {
    /// Shown as the user (`/auth/me`) and used as `username` for `/auth/login`.
    pub name: String,
    #[serde(default)]
    pub role: ApiRole,
    /// Token value: `{ "env": "VAR" }` or `{ "file": "path" }` (relative to the config dir).
    pub secret: crate::plugins::config::SecretSource,
}

/// `read` = GET endpoints and read-only plugin methods; `admin` = everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ApiRole {
    #[default]
    Read,
    Admin,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// UDP+TCP listen addresses.
    pub listen: Vec<SocketAddr>,
    /// Unix control socket path.
    pub control_socket: PathBuf,
    /// HTTP listener for /health (and /metrics later). Empty disables.
    pub http_listen: Option<SocketAddr>,
    /// Directory for persisted cache and downloaded lists.
    pub state_dir: PathBuf,
    /// Encrypted client-facing DNS: DoT, DoH (RFC 8484), DoQ (RFC 9250). Off when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<crate::tls_listen::TlsConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:53".parse().unwrap()],
            control_socket: "/var/lib/warren/control.sock".into(),
            http_listen: Some("127.0.0.1:8053".parse().unwrap()),
            state_dir: "/var/lib/warren".into(),
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AclConfig {
    /// Client networks allowed to query. Everything else is silently dropped.
    #[schemars(with = "Vec<String>")]
    pub allow: Vec<IpNet>,
    /// Silently drop ANY queries.
    pub drop_any: bool,
    /// Clients (IPs or CIDRs) whose queries are always dropped, even inside `allow`
    /// ("block this client" in the UI).
    #[schemars(with = "Vec<String>")]
    pub deny: Vec<IpNet>,
}

impl Default for AclConfig {
    fn default() -> Self {
        Self {
            allow: ["127.0.0.1/32", "::1/128", "192.168.0.0/16", "100.64.0.0/10"]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect(),
            drop_any: true,
            deny: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamConfig {
    /// Literal DNS resolver IPs (optional port, optional `udp://`) used exclusively to bootstrap hostname upstreams. Empty disables hostname endpoints; no system DNS fallback.
    pub bootstrap_servers: Vec<String>,
    /// Primary upstream endpoints: UDP (bare IP or `udp://`), `tcp://`, `tls://`, `https://`, `h3://`, `quic://` or a supported `sdns://` stamp. Hostname endpoints need bootstrap servers.
    pub servers: Vec<String>,
    /// Optional second tier raced only if the default upstream race fails without a DNS response.
    /// Conditional forwarders never use it. Each tier uses the configured timeout independently.
    pub fallback_servers: Vec<String>,
    pub timeout_ms: u64,
    /// How long an idle pooled TCP/TLS upstream connection is kept for reuse (0 disables pooling).
    pub idle_timeout_ms: u64,
    /// `race_all`: query every upstream, first answer wins. `fastest_n`: query only the
    /// `fastest_n` best-scored upstreams (EWMA latency weighted by error/timeout/divergence).
    pub strategy: UpstreamStrategy,
    /// Upstreams raced per query with `strategy: fastest_n`.
    pub fastest_n: usize,
    /// `fastest_n`: probability of adding one random lower-ranked upstream (keeps scores fresh).
    pub explore: f64,
    /// Eject (circuit open) an upstream after this many consecutive failures. 0 (default) disables.
    pub eject_after: u32,
    /// Seconds an ejected upstream is skipped before a single half-open probe.
    pub eject_secs: u64,
    /// Fraction of upstream queries (0..1) raced against every upstream to compare answers
    /// (rcode, answer present, record types, 0.0.0.0 sinkholes; IPs/TTLs ignored for CDNs).
    /// Divergence raises an alert. 0 (default) disables; ~0.01 is a good value.
    pub consistency_sample: f64,
    /// Background DNSSEC validation check of every upstream (never on the query path).
    pub dnssec_check: crate::upstream::dnssec::DnssecCheckConfig,
}

/// `GET /health` reports `status: degraded` (HTTP 503) with a `reason` when every configured
/// upstream has failed `upstream_failures` times in a row AND has had no success for
/// `upstream_down_secs`. Evaluated only when `/health` is requested, never on the query path.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct HealthConfig {
    /// Minimum consecutive failures per upstream (values below 1 are treated as 1).
    pub upstream_failures: u32,
    /// Seconds since the start of each upstream's failure streak (0: no time requirement).
    pub upstream_down_secs: u64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            upstream_failures: 3,
            upstream_down_secs: 30,
        }
    }
}

/// Upstream routing strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamStrategy {
    RaceAll,
    FastestN,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            bootstrap_servers: Vec::new(),
            servers: vec![
                "tls://1.1.1.1:853#cloudflare-dns.com".into(),
                "tls://9.9.9.9:853#dns.quad9.net".into(),
            ],
            timeout_ms: 3000,
            fallback_servers: Vec::new(),
            idle_timeout_ms: 30_000,
            strategy: UpstreamStrategy::RaceAll,
            fastest_n: 2,
            explore: 0.05,
            eject_after: 0,
            eject_secs: 30,
            consistency_sample: 0.0,
            dnssec_check: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: u64,
    pub min_ttl: u32,
    pub max_ttl: u32,
    /// TTL for cached negative answers without SOA.
    pub negative_ttl: u32,
    /// How long past expiry an entry may be served stale (RFC 8767).
    pub serve_stale_secs: u64,
    /// TTL given to clients for stale answers.
    pub stale_answer_ttl: u32,
    /// Refresh entries in background when remaining TTL drops below this.
    pub prefetch_secs: u32,
    /// Persist cache to `state_dir/cache.bin` periodically and on shutdown.
    pub persist: bool,
    pub persist_interval_secs: u64,
    /// Predictive prefetch: learn hour-of-week popularity and refresh names before they
    /// are expected (or before expiry when likely re-queried soon). Off by default.
    pub predictive: PredictiveConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct PredictiveConfig {
    pub enabled: bool,
    /// Names tracked (top by query count; memory ~400 B per name, up to 2x while pruning).
    pub max_names: usize,
    /// Maximum predictive upstream refreshes per second.
    pub max_qps: u32,
    /// Seconds between prediction passes.
    pub interval_secs: u64,
    /// Refresh when the cached entry would expire within this many seconds (or is missing)
    /// and the name is expected in the current or next hour-of-week.
    pub lead_secs: u64,
    /// Minimum historical queries in the current/next hour-of-week slot to qualify.
    pub min_count: u16,
}

impl Default for PredictiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_names: 5000,
            max_qps: 20,
            interval_secs: 60,
            lead_secs: 300,
            min_count: 3,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 100_000,
            min_ttl: 10,
            max_ttl: 86_400,
            negative_ttl: 300,
            serve_stale_secs: 3 * 86_400,
            stale_answer_ttl: 30,
            prefetch_secs: 10,
            persist: true,
            persist_interval_secs: 300,
            predictive: PredictiveConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RebindingConfig {
    pub enabled: bool,
    /// Domains (suffix match) allowed to resolve to private addresses.
    pub private_domains: Vec<String>,
}

impl Default for RebindingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            private_domains: vec!["home.arpa".into(), "lan".into()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RewriteAction {
    /// Answer with the configured IPs.
    Answer,
    /// Skip remaining rewrites and resolve normally (overrides a wildcard).
    Upstream,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: Clone> OneOrMany<T> {
    pub fn to_vec(&self) -> Vec<T> {
        match self {
            Self::One(t) => vec![t.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RewriteConfig {
    /// `host.example.com` or `*.example.com`.
    pub name: String,
    #[serde(default)]
    pub answer: Option<OneOrMany<IpAddr>>,
    #[serde(default)]
    pub action: Option<RewriteAction>,
    #[serde(default)]
    pub ttl: Option<u32>,
    /// Per-view answers: `{"lan": "192.168.0.229", "tailnet": ["100.64.0.5"], "default": "..."}`.
    /// `default` answers clients whose view has no entry (and clients in no view). Without
    /// `default` (or `answer`), views lacking an entry fall through to less specific rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<BTreeMap<String, OneOrMany<IpAddr>>>,
    /// Only apply this rewrite to clients in these views (empty = everyone).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<String>,
}

/// Name of the implicit fallback view key in rewrite `answers`.
pub const DEFAULT_VIEW: &str = "default";

/// A split-horizon client view.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewConfig {
    pub name: String,
    /// Client networks in this view. Empty = every client (catch-all).
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub clients: Vec<IpNet>,
    /// Rewrite providers whose rules apply in this view (`static`, `pangolin`, `docker`,
    /// `tailscale`, `plugin:<name>`). Empty = all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwarderConfig {
    pub zone: String,
    /// AdGuard route semantics (DS matches its parent). Empty servers select the default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adguard: Option<AdguardMatch>,
    /// Upstream URLs (same syntax as `upstream.servers`); bare `ip` or `ip:port` means UDP.
    pub servers: Vec<String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AdguardMatch {
    Suffix,
    Subdomains,
    SingleLabel,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct BlockingConfig {
    pub enabled: bool,
    /// TTL of the synthetic NXDOMAIN (SOA minimum) for blocked names. Alias `blocked_ttl`.
    /// Groups can override it (`groups[].blocked_ttl`); `adaptive_ttl` raises it for retry storms.
    #[serde(alias = "blocked_ttl")]
    pub nxdomain_ttl: u32,
    /// Longer blocked-answer TTL for a (client, name) pair blocked more than
    /// `threshold_per_hour` times within an hour (apps that retry a blocked host in a loop).
    /// Off unless set. Counted off the query path from the query log (needs a query-log plugin).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adaptive_ttl: Option<AdaptiveTtl>,
    /// List refresh interval.
    pub refresh_secs: u64,
    /// Named domain lists referenced by groups.
    pub lists: BTreeMap<String, ListConfig>,
    /// Client groups; the longest matching CIDR selects the group.
    pub groups: Vec<GroupConfig>,
    /// Answer NXDOMAIN for Firefox's canary domain `use-application-dns.net` in every enabled
    /// group, which tells Firefox not to turn on its own DNS-over-HTTPS. Added as a group
    /// block rule (no extra lookup cost). Clients outside every group are not covered.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub firefox_canary: bool,
    /// Optional JSONC file `{"service": ["domain", ...]}` whose bundles replace or add to the
    /// built-in ones (`youtube`, `tiktok`, ...) by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_file: Option<PathBuf>,
    /// Optional JSONC file (same shape as the built-in blocklist catalog) whose providers and
    /// lists replace or add to the curated catalog by `id`. UI/API only; never used for lookups.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_file: Option<PathBuf>,
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            nxdomain_ttl: 30,
            refresh_secs: 86_400,
            lists: BTreeMap::new(),
            groups: Vec::new(),
            firefox_canary: true,
            adaptive_ttl: None,
            services_file: None,
            catalog_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    /// HTTP(S) URL of a domain list (gzip / zstd / xz bodies are decompressed).
    #[serde(default)]
    pub url: Option<String>,
    /// Local file path alternative to `url`.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// List format (default `auto`: detected from content).
    #[serde(default, skip_serializing_if = "is_default")]
    pub format: ListFormat,
    /// Maximum (decompressed) list size in bytes; larger lists are rejected.
    #[serde(
        default = "default_list_max_bytes",
        skip_serializing_if = "is_default_max_bytes"
    )]
    pub max_bytes: u64,
}

impl ListConfig {
    pub fn url(url: impl Into<String>) -> Self {
        Self {
            url: Some(url.into()),
            path: None,
            format: ListFormat::Auto,
            max_bytes: default_list_max_bytes(),
        }
    }
    pub fn path(path: impl Into<PathBuf>) -> Self {
        Self {
            url: None,
            path: Some(path.into()),
            format: ListFormat::Auto,
            max_bytes: default_list_max_bytes(),
        }
    }
}

pub const DEFAULT_LIST_MAX_BYTES: u64 = 256 << 20;

fn default_list_max_bytes() -> u64 {
    DEFAULT_LIST_MAX_BYTES
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_default_max_bytes(v: &u64) -> bool {
    *v == DEFAULT_LIST_MAX_BYTES
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// Blocklist format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListFormat {
    /// Detect from the first lines.
    #[default]
    Auto,
    /// One domain per line (suffix match; `*.d` also suffix).
    Domains,
    /// Hagezi wildcard: `*.d` = subdomains and apex, plain `d` = exact.
    Wildcard,
    /// `0.0.0.0 domain` hosts file (suffix match).
    Hosts,
    /// Hosts file with exact matching.
    HostsExact,
    /// Adblock `||d^`, `@@||d^` allow.
    Adblock,
    /// dnsmasq `local=/d/`, `address=/d/..`, `server=/d/`.
    Dnsmasq,
    /// RPZ zone (`CNAME .` block, `rpz-passthru.` allow).
    Rpz,
    /// Unbound `local-zone:`.
    Unbound,
    /// Clash / Surge rule sets.
    Clash,
    /// Pi-hole style regex, one per line.
    Regex,
    /// IP addresses / CIDRs, one per line (`#` comments). Answers whose A/AAAA records fall
    /// inside are blocked for groups using the list (answer-IP blocking).
    Ips,
}

impl From<ListFormat> for crate::blocking::parse::Format {
    fn from(f: ListFormat) -> Self {
        use crate::blocking::parse::Format as F;
        match f {
            ListFormat::Auto => F::Auto,
            ListFormat::Domains => F::Domains,
            ListFormat::Wildcard => F::Wildcard,
            ListFormat::Hosts => F::Hosts,
            ListFormat::HostsExact => F::HostsExact,
            ListFormat::Adblock => F::Adblock,
            ListFormat::Dnsmasq => F::Dnsmasq,
            ListFormat::Rpz => F::Rpz,
            ListFormat::Unbound => F::Unbound,
            ListFormat::Clash => F::Clash,
            ListFormat::Regex => F::Regex,
            ListFormat::Ips => F::Ips,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub name: String,
    #[schemars(with = "Vec<String>")]
    pub clients: Vec<IpNet>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub lists: Vec<String>,
    /// Domains (suffix match) never blocked for this group.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Domains (suffix match) always blocked for this group.
    #[serde(default)]
    pub block: Vec<String>,
    /// Built-in service bundles always blocked for this group (`youtube`, `tiktok`, ...;
    /// see `src/blocking/services.jsonc`).
    #[serde(default)]
    pub services: Vec<String>,
    /// Check every CNAME target in upstream answers against this group's rules (CNAME
    /// uncloaking). A blocked hop blocks the whole answer.
    #[serde(default = "yes")]
    pub cname_inspection: bool,
    /// Block answers whose A/AAAA addresses fall in these CIDRs (plus `ips` format lists).
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub block_ips: Vec<IpNet>,
    /// Time windows that add blocking while active.
    #[serde(default)]
    pub schedules: Vec<ScheduleConfig>,
    /// Block the built-in list of DNS-over-HTTPS / DoT / DoQ provider hostnames
    /// (`builtin:encrypted-dns`: dns.google, cloudflare-dns.com, dns.quad9.net, ...), so clients
    /// in this group cannot bypass warren with their own encrypted resolver.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_encrypted_dns: bool,
    /// Blocked-answer TTL for this group (default `blocking.nxdomain_ttl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_ttl: Option<u32>,
}

/// `blocking.adaptive_ttl`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AdaptiveTtl {
    #[serde(skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Blocked answers for the same client and name within one hour before the longer TTL applies.
    pub threshold_per_hour: u32,
    /// TTL (seconds) once over the threshold.
    pub ttl: u32,
    /// Tracked (client, name) pairs (bounded map on the log drain thread; expired, then the
    /// least-hit pairs are evicted).
    pub max_entries: usize,
}

impl Default for AdaptiveTtl {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold_per_hour: 60,
            ttl: 3600,
            max_entries: 65_536,
        }
    }
}

/// A recurring time window that adds blocking to its group while active.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    pub name: String,
    /// Days the window starts on (`mon`..`sun`). Empty = every day. An overnight window
    /// (`end` <= `start`) started on a listed day continues into the next morning.
    #[serde(default)]
    pub days: Vec<Weekday>,
    /// Local start time `HH:MM`.
    pub start: String,
    /// Local end time `HH:MM` (exclusive). Equal to `start` = all day.
    pub end: String,
    /// IANA time zone, e.g. `America/Los_Angeles`. Default: system local zone.
    #[serde(default)]
    pub tz: Option<String>,
    /// Extra domains (suffix match) blocked while active.
    #[serde(default)]
    pub block: Vec<String>,
    /// Built-in service bundles blocked while active.
    #[serde(default)]
    pub services: Vec<String>,
    /// Extra lists (names from `blocking.lists`) applied while active.
    #[serde(default)]
    pub lists: Vec<String>,
    /// Block every name (except the group's `allow`) while active.
    #[serde(default)]
    pub block_all: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl GroupConfig {
    /// Group with defaults (enabled, CNAME inspection on, no clients or rules).
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            clients: Vec::new(),
            enabled: true,
            lists: Vec::new(),
            allow: Vec::new(),
            block: Vec::new(),
            cname_inspection: true,
            block_ips: Vec::new(),
            services: Vec::new(),
            schedules: Vec::new(),
            block_encrypted_dns: false,
            blocked_ttl: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ProvidersConfig {
    pub pangolin: Option<PangolinConfig>,
    pub docker: Option<DockerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct PangolinConfig {
    pub enabled: bool,
    /// Integration API base URL, e.g. `https://pangolin-api.asdf.cafe` (`/v1` is appended).
    pub endpoint: String,
    /// File containing the API key. Otherwise `api_key_env` is read. Never put the key in config.
    pub api_key_file: Option<PathBuf>,
    /// Environment variable holding the API key.
    pub api_key_env: String,
    pub org_id: String,
    pub refresh_secs: u64,
    /// Site names considered local: their resources answer `local_answer`.
    pub sites: Vec<String>,
    /// IP(s) answered for resources on local sites (the local Caddy).
    #[schemars(with = "Vec<IpAddr>")]
    pub local_answer: Vec<IpAddr>,
    pub ttl: u32,
    pub timeout_ms: u64,
    /// Ignore the on-disk snapshot cache (`state_dir/providers/<name>.json`) at startup when
    /// it is older than this many seconds. Unset: no expiry.
    pub cache_max_age_secs: Option<u64>,
}

impl Default for PangolinConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: "https://pangolin-api.asdf.cafe".into(),
            api_key_file: None,
            api_key_env: "PANGOLIN_API_KEY".into(),
            org_id: "default".into(),
            refresh_secs: 60,
            sites: vec!["Home".into(), "Home Host".into()],
            local_answer: vec!["192.168.0.229".parse().unwrap()],
            ttl: 60,
            timeout_ms: 10_000,
            cache_max_age_secs: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DockerConfig {
    pub enabled: bool,
    /// Docker Engine API unix socket.
    pub socket: PathBuf,
    /// Only containers attached to this network are published.
    pub network: String,
    /// Names are `<label warren.host or container name>.<suffix>`.
    pub suffix: String,
    #[schemars(with = "Vec<IpAddr>")]
    pub answer: Vec<IpAddr>,
    pub ttl: u32,
    pub refresh_secs: u64,
    /// Opt-in: write a Caddy `map` snippet (`{local_services}`) to this file on change.
    pub caddy_map_out: Option<PathBuf>,
    /// Ignore the on-disk snapshot cache (`state_dir/providers/<name>.json`) at startup when
    /// it is older than this many seconds. Unset: no expiry.
    pub cache_max_age_secs: Option<u64>,
    /// Subscribe to the Docker `/events` stream (container start/stop/die/health_status) and
    /// refresh immediately. Polling every `refresh_secs` stays on as a fallback.
    pub events: bool,
    /// ntfy alerts (via `alerts.ntfy`) for containers that have DNS rules: `die`, `unhealthy`,
    /// `gone` (its name stopped resolving, i.e. the rule was removed). Empty: no alerts.
    pub alert_on: Vec<DockerAlert>,
    /// Minimum seconds between repeated alerts for the same container + kind.
    pub alert_cooldown_secs: u64,
}

/// Docker container conditions that can raise an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DockerAlert {
    Die,
    Unhealthy,
    Gone,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket: "/var/run/docker.sock".into(),
            network: "shipyard".into(),
            suffix: "asdf.cafe".into(),
            answer: vec!["192.168.0.229".parse().unwrap()],
            ttl: 60,
            refresh_secs: 30,
            caddy_map_out: None,
            cache_max_age_secs: None,
            events: true,
            alert_on: vec![DockerAlert::Die, DockerAlert::Unhealthy],
            alert_cooldown_secs: 900,
        }
    }
}

/// Rewrite store behavior.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RewriteSettings {
    /// Suppress exact rules (from config or any provider) whose name is already answered
    /// identically (same IP set and TTL, in every view) by a less specific rule, e.g.
    /// `app.asdf.cafe -> 192.168.0.229` under `*.asdf.cafe -> 192.168.0.229`. Suppressed
    /// rules come back automatically when the covering rule changes.
    #[serde(default = "yes")]
    pub dedupe: bool,
}

impl Default for RewriteSettings {
    fn default() -> Self {
        Self { dedupe: true }
    }
}

fn yes() -> bool {
    true
}

/// Relative `$schema` reference written at the top of every generated config file.
pub const SCHEMA_REF: &str = "./warren.schema.json";

/// Config file extensions loaded from a directory.
pub const CONFIG_EXTENSIONS: &[&str] = &["jsonc", "json"];

pub fn is_config_file(p: &Path) -> bool {
    // Schema files (`*.schema.json`) live next to the config for editors but are not config.
    let is_schema = p
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".schema.json"));
    p.is_file()
        && !is_schema
        && p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| CONFIG_EXTENSIONS.contains(&e))
}

fn parse_options() -> jsonc_parser::ParseOptions {
    // JSONC = JSON + comments + trailing commas. Everything else JSON5-ish stays off.
    jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    }
}

/// Parse JSONC text into `T`. Errors read `<origin>:<line>:<col>: <message>`.
pub fn parse_jsonc<T: serde::de::DeserializeOwned>(text: &str, origin: &str) -> Result<T> {
    jsonc_parser::parse_to_serde_value::<T>(text, &parse_options()).map_err(|e| {
        anyhow::anyhow!(
            "{origin}:{}:{}: {}",
            e.line_display(),
            e.column_display(),
            e.kind()
        )
    })
}

/// Recursively merge `b` into `a`: objects merge, arrays concatenate, scalars override.
pub fn merge_values(a: &mut serde_json::Value, b: serde_json::Value) {
    use serde_json::Value;
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => merge_values(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => a.extend(b),
        (a, b) => *a = b,
    }
}

/// Node-local overlay file. Loaded last with [`overlay_values`] semantics and never synced
/// to peers (`cluster.sync`). In directory mode it is `<dir>/local.jsonc`; with a single
/// config file it is the sibling `local.jsonc` next to it.
pub const LOCAL_FILE: &str = "local.jsonc";

/// Is `origin` (a path or file name) the node-local overlay?
pub fn is_local_origin(origin: &str) -> bool {
    origin == LOCAL_FILE || origin.ends_with(&format!("/{LOCAL_FILE}"))
}

/// Overlay `b` onto `a` (used for `local.jsonc`): objects merge, arrays of objects that all
/// have a string `name` merge element-wise by name (unknown names are appended), any other
/// value (including other arrays) replaces. So a node can override
/// `plugins[name=pg-querylog].capabilities.allow_net` without duplicating the plugin.
pub fn overlay_values(a: &mut serde_json::Value, b: serde_json::Value) {
    use serde_json::Value;
    fn named(v: &[Value]) -> bool {
        v.iter()
            .all(|e| e.get("name").and_then(Value::as_str).is_some())
    }
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => overlay_values(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (Value::Array(a), Value::Array(b)) if !b.is_empty() && named(a) && named(&b) => {
            for e in b {
                let n = e
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                match a
                    .iter_mut()
                    .find(|x| x.get("name").and_then(Value::as_str) == Some(n.as_str()))
                {
                    Some(x) => overlay_values(x, e),
                    None => a.push(e),
                }
            }
        }
        (a, b) => *a = b,
    }
}

/// Render a config as JSONC: `//` header comments, then `$schema` first.
pub fn to_jsonc(cfg: &Config, header: &[String]) -> Result<String> {
    let mut out = String::new();
    for h in header {
        for line in h.lines() {
            out += &format!("// {}\n", line.trim_end());
        }
    }
    let mut v = serde_json::to_value(cfg)?;
    let obj = v.as_object_mut().context("config is not an object")?;
    let mut ordered = serde_json::Map::new();
    ordered.insert("$schema".into(), SCHEMA_REF.into());
    ordered.append(obj);
    out += &serde_json::to_string_pretty(&serde_json::Value::Object(ordered))?;
    out.push('\n');
    Ok(out)
}

impl Config {
    /// Load from a file or a directory (all `*.jsonc` / `*.json` merged in lexical order).
    pub fn load(path: &Path) -> Result<Self> {
        let files: Vec<PathBuf> = if path.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(path)
                .with_context(|| format!("reading {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| is_config_file(p))
                .collect();
            v.sort();
            v
        } else {
            let mut v = vec![path.to_path_buf()];
            let local = path.with_file_name(LOCAL_FILE);
            if path.file_name().is_some_and(|n| n != LOCAL_FILE) && local.is_file() {
                v.push(local);
            }
            v
        };
        if files.is_empty() {
            bail!("no *.jsonc or *.json files in {}", path.display());
        }
        let mut sources = vec![];
        for f in files {
            let s =
                std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
            sources.push((f.display().to_string(), s));
        }
        Self::from_sources(&sources)
    }

    /// Parse and merge `(origin, text)` fragments in order, then validate. A `local.jsonc`
    /// fragment ([`LOCAL_FILE`]) is applied last with [`overlay_values`].
    pub fn from_sources(sources: &[(String, String)]) -> Result<Self> {
        let mut merged = serde_json::Value::Object(Default::default());
        let ordered = sources
            .iter()
            .filter(|(o, _)| !is_local_origin(o))
            .chain(sources.iter().filter(|(o, _)| is_local_origin(o)));
        for (origin, text) in ordered {
            // Typed pass per file: unknown fields / wrong types are reported with line:column.
            let _: Config = parse_jsonc(text, origin)?;
            let v: serde_json::Value = parse_jsonc(text, origin)?;
            if is_local_origin(origin) {
                overlay_values(&mut merged, v);
            } else {
                merge_values(&mut merged, v);
            }
        }
        if let Some(o) = merged.as_object_mut() {
            o.remove("$schema");
        }
        let origin = sources
            .iter()
            .map(|(o, _)| o.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let has_bypass = merged.get("bypass").is_some();
        let mut cfg: Config = serde_json::from_value(merged)
            .with_context(|| format!("{origin}: invalid merged config"))?;
        cfg.migrate_unifi(has_bypass)
            .with_context(|| format!("{origin}: deprecated `unifi`"))?;
        for w in &cfg.warnings {
            tracing::warn!("{origin}: {w}");
        }
        cfg.validate()
            .with_context(|| format!("{origin}: invalid config"))?;
        Ok(cfg)
    }

    /// Parse one JSONC document (e.g. sent over the control socket).
    pub fn from_jsonc(s: &str, origin: &str) -> Result<Self> {
        Self::from_sources(&[(origin.to_string(), s.to_string())])
    }

    /// Map the deprecated top-level `unifi` key: `exclude` / `traffic` into `bypass` unless the
    /// config already has `bypass`; `url`, `api_key`, `tls_pin`, ... are ignored. Adds a warning.
    fn migrate_unifi(&mut self, has_bypass: bool) -> Result<()> {
        let Some(u) = self.unifi.take() else {
            return Ok(());
        };
        let mut msg = "deprecated top-level `unifi` key: move `unifi.exclude` / `unifi.traffic` to `bypass.exclude` / `bypass.traffic` and set `hooks.flows: true` on the plugin that provides traffic flows (the devices plugin with its `unifi` source; see PLUGINS.md \"Integrating your router/controller\"). `url`, `api_key`, `tls_pin` are ignored".to_string();
        if has_bypass {
            msg.push_str("; `bypass` is set, so `unifi.exclude` / `unifi.traffic` are ignored too");
        } else {
            let mut b = serde_json::Map::new();
            for k in ["exclude", "traffic"] {
                if let Some(v) = u.get(k) {
                    b.insert(k.into(), v.clone());
                }
            }
            self.bypass = serde_json::from_value(serde_json::Value::Object(b))
                .context("unifi.exclude / unifi.traffic")?;
            msg.push_str("; using its `exclude` / `traffic` as `bypass` for now");
        }
        self.warnings.push(msg);
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let rl = &self.ratelimit;
        if !(rl.qps.is_finite() && rl.qps >= 0.0 && rl.burst.is_finite() && rl.burst >= 1.0) {
            bail!("ratelimit: `qps` must be >= 0 and `burst` >= 1");
        }
        let dc = &self.upstream.dnssec_check;
        if dc.enabled && (dc.interval_secs == 0 || dc.names.is_empty()) {
            bail!("upstream.dnssec_check: `interval_secs` must be > 0 and `names` non-empty");
        }
        let mut names = std::collections::HashSet::new();
        for t in &self.api.tokens {
            if t.secret.file.is_some() == t.secret.env.is_some() {
                bail!(
                    "api token {}: set exactly one of `secret.file` or `secret.env`",
                    t.name
                );
            }
            if t.name.is_empty() || !names.insert(&t.name) {
                bail!(
                    "api token names must be non-empty and unique ({:?})",
                    t.name
                );
            }
        }
        let mut user_names = std::collections::HashSet::new();
        for u in &self.api.users {
            if u.name.is_empty() || !user_names.insert(&u.name) {
                bail!("api user names must be non-empty and unique ({:?})", u.name);
            }
            if !u.password_hash.starts_with("$argon2id$") {
                bail!(
                    "api user {}: `password_hash` must be an argon2id PHC string (use `warren user passwd`)",
                    u.name
                );
            }
        }
        if let Some(s) = &self.api.session_secret
            && s.file.is_some() == s.env.is_some()
        {
            bail!("api.session_secret: set exactly one of `file` or `env`");
        }
        if let Some(o) = &self.api.oidc {
            if o.issuer.is_empty() || o.client_id.is_empty() || o.redirect_url.is_empty() {
                bail!("api.oidc: `issuer`, `client_id` and `redirect_url` are required");
            }
            if let Some(s) = &o.client_secret
                && s.file.is_some() == s.env.is_some()
            {
                bail!("api.oidc.client_secret: set exactly one of `file` or `env`");
            }
        }
        let mut view_names = std::collections::HashSet::new();
        for v in &self.views {
            if !view_names.insert(v.name.as_str()) {
                bail!("views: duplicate name {}", v.name);
            }
        }
        for r in &self.rewrites {
            let action = r.action.unwrap_or(RewriteAction::Answer);
            if action == RewriteAction::Answer
                && r.answer.is_none()
                && r.answers.as_ref().is_none_or(|a| a.is_empty())
            {
                bail!(
                    "rewrite {}: needs `answer`, `answers` or `\"action\": \"upstream\"`",
                    r.name
                );
            }
            if r.answers.is_some() && action == RewriteAction::Upstream {
                bail!("rewrite {}: `answers` needs an answer action", r.name);
            }
            if r.answer.is_some()
                && r.answers
                    .as_ref()
                    .is_some_and(|a| a.contains_key(DEFAULT_VIEW))
            {
                bail!(
                    "rewrite {}: set either `answer` or `answers.default`",
                    r.name
                );
            }
            for v in r
                .views
                .iter()
                .chain(r.answers.iter().flat_map(|a| a.keys()))
            {
                if v != DEFAULT_VIEW && !view_names.contains(v.as_str()) {
                    bail!("rewrite {}: unknown view {v}", r.name);
                }
            }
            if r.name.trim_start_matches("*.").contains('*') {
                bail!(
                    "rewrite {}: only a leading `*.` wildcard is supported",
                    r.name
                );
            }
        }
        let u = &self.upstream;
        for s in &u.bootstrap_servers {
            let a = crate::upstream::bootstrap::server(s)?;
            let local = self.server.listen.iter().any(|l| {
                l.port() == a.port()
                    && (l.ip() == a.ip()
                        || (l.ip().is_unspecified()
                            && (a.ip().is_loopback()
                                || std::net::UdpSocket::bind(SocketAddr::new(a.ip(), 0)).is_ok())))
            });
            if local {
                bail!("bootstrap server {a} points at a local DNS listener");
            }
        }
        if !(0.0..=1.0).contains(&u.explore) || !(0.0..=1.0).contains(&u.consistency_sample) {
            bail!("upstream: `explore` and `consistency_sample` must be within 0..1");
        }
        if u.fastest_n == 0 {
            bail!("upstream: `fastest_n` must be at least 1");
        }
        for s in self
            .upstream
            .servers
            .iter()
            .chain(&self.upstream.fallback_servers)
            .chain(self.forwarders.iter().flat_map(|f| f.servers.iter()))
        {
            crate::upstream::Upstream::parse_with_bootstrap(s, &u.bootstrap_servers)
                .with_context(|| format!("upstream {s}"))?;
        }
        // Lists may also come from `blocklist-source` plugins (`hooks.blocklist`).
        let plugin_lists: Vec<String> = self
            .plugins
            .iter()
            .filter(|p| p.enabled && p.hooks.blocklist.is_some())
            .map(|p| p.blocklist_name())
            .collect();
        // Installed process-wide so validation and the blocker see the same bundles.
        crate::blocking::services::set_override(self.blocking.services_file.as_deref())
            .context("blocking.services_file")?;
        crate::blocking::catalog::set_override(self.blocking.catalog_file.as_deref())
            .context("blocking.catalog_file")?;
        for g in &self.blocking.groups {
            let sched_lists = g.schedules.iter().flat_map(|s| s.lists.iter());
            for l in g.lists.iter().chain(sched_lists) {
                if !self.blocking.lists.contains_key(l)
                    && !plugin_lists.contains(l)
                    && l != crate::blocking::ENCRYPTED_DNS_LIST
                {
                    bail!("group {}: unknown list {l}", g.name);
                }
            }
            for s in g
                .services
                .iter()
                .chain(g.schedules.iter().flat_map(|s| s.services.iter()))
            {
                if crate::blocking::services::domains(s).is_none() {
                    bail!(
                        "group {}: unknown service {s} (known: {})",
                        g.name,
                        crate::blocking::services::names().join(", ")
                    );
                }
            }
            let mut names = std::collections::HashSet::new();
            for s in &g.schedules {
                if !names.insert(s.name.as_str()) {
                    bail!("group {}: duplicate schedule {}", g.name, s.name);
                }
                crate::blocking::schedule::Window::new(s)
                    .with_context(|| format!("group {} schedule {}", g.name, s.name))?;
            }
        }
        for (n, l) in &self.blocking.lists {
            if l.url.is_none() == l.path.is_none() {
                bail!("list {n}: set exactly one of `url` or `path`");
            }
        }
        if let Some(p) = self.providers.pangolin.as_ref().filter(|p| p.enabled) {
            if p.local_answer.is_empty() {
                bail!("providers.pangolin: `local_answer` must not be empty");
            }
            if !p.endpoint.starts_with("http://") && !p.endpoint.starts_with("https://") {
                bail!("providers.pangolin: endpoint must be an http(s) URL");
            }
        }
        if let Some(d) = self.providers.docker.as_ref().filter(|d| d.enabled)
            && d.answer.is_empty()
        {
            bail!("providers.docker: `answer` must not be empty");
        }
        if let Some(t) = &self.server.tls {
            t.validate().context("server.tls")?;
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.plugins {
            p.validate()?;
            if !seen.insert(p.name.as_str()) {
                bail!("plugins: duplicate name {}", p.name);
            }
        }
        let rule_plugins: Vec<&crate::plugins::PluginConfig> = self
            .plugins
            .iter()
            .filter(|p| p.hooks.rules.is_some())
            .collect();
        for (i, p) in rule_plugins.iter().enumerate() {
            let name = p.provider();
            if ["static", "pangolin", "docker"].contains(&name.as_str())
                || rule_plugins[..i].iter().any(|q| q.provider() == name)
            {
                bail!(
                    "plugin {}: rules provider name {name} is already used",
                    p.name
                );
            }
        }
        Ok(())
    }
}

/// JSON Schema (draft 2020-12) for the config, descriptions from doc comments.
pub fn schema_json() -> String {
    let mut s = serde_json::to_string_pretty(&schemars::schema_for!(Config)).unwrap();
    s.push('\n');
    s
}

#[cfg(test)]
mod overlay_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn overlay_merges_named_arrays_and_replaces_others() {
        let mut a = json!({
            "server": {"listen": ["0.0.0.0:53"], "state_dir": "/var/lib/warren"},
            "plugins": [
                {"name": "pg-querylog", "path": "pg.wasm", "capabilities": {"allow_net": ["postgres:5432"], "kv": true}},
                {"name": "insights", "path": "i.wasm"}
            ],
            "rewrites": [{"name": "a.lan", "answer": "1.1.1.1"}]
        });
        overlay_values(
            &mut a,
            json!({
                "server": {"listen": ["192.168.0.2:53"]},
                "plugins": [{"name": "pg-querylog", "capabilities": {"allow_net": ["192.168.0.10:5432"]}}],
            }),
        );
        assert_eq!(
            a["server"]["listen"],
            json!(["192.168.0.2:53"]),
            "plain arrays replace"
        );
        assert_eq!(
            a["server"]["state_dir"], "/var/lib/warren",
            "untouched keys stay"
        );
        assert_eq!(
            a["plugins"].as_array().unwrap().len(),
            2,
            "named arrays merge, no duplicate plugin"
        );
        assert_eq!(
            a["plugins"][0]["capabilities"]["allow_net"],
            json!(["192.168.0.10:5432"])
        );
        assert_eq!(a["plugins"][0]["capabilities"]["kv"], true);
        assert_eq!(a["plugins"][0]["path"], "pg.wasm");
        assert_eq!(a["rewrites"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn local_file_is_applied_last_in_directory_and_file_mode() {
        let d = std::env::temp_dir().join(format!("warren-overlay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("dir")).unwrap();
        // `local.jsonc` sorts before `zz.jsonc` but must still win.
        std::fs::write(
            d.join("dir/10-base.jsonc"),
            r#"{"cluster": {"peers": ["http://shared:1"]}, "cache": {"max_entries": 10}}"#,
        )
        .unwrap();
        std::fs::write(
            d.join("dir/local.jsonc"),
            r#"{"cluster": {"peers": ["http://other:1"]}}"#,
        )
        .unwrap();
        std::fs::write(
            d.join("dir/zz.jsonc"),
            r#"{"cluster": {"interval_secs": 30}}"#,
        )
        .unwrap();
        let c = Config::load(&d.join("dir")).unwrap();
        assert_eq!(c.cluster.peers, vec!["http://other:1".to_string()]);
        assert_eq!(c.cluster.interval_secs, 30);
        // Single-file mode picks up the sibling overlay.
        std::fs::write(
            d.join("config.jsonc"),
            r#"{"cluster": {"peers": ["http://shared:1"]}}"#,
        )
        .unwrap();
        assert_eq!(
            Config::load(&d.join("config.jsonc")).unwrap().cluster.peers,
            vec!["http://shared:1".to_string()]
        );
        std::fs::write(
            d.join("local.jsonc"),
            r#"{"cluster": {"peers": ["http://mine:1"]}}"#,
        )
        .unwrap();
        assert_eq!(
            Config::load(&d.join("config.jsonc")).unwrap().cluster.peers,
            vec!["http://mine:1".to_string()]
        );
        std::fs::remove_dir_all(&d).ok();
    }
}

#[cfg(test)]
mod bypass_migration_tests {
    use super::Config;

    #[test]
    fn old_unifi_key_warns_and_maps_into_bypass() {
        let old = r#"{ "unifi": { "url": "https://192.168.0.1", "api_key": { "file": "k" }, "tls_pin": "ab",
            "exclude": ["10.0.0.1"], "traffic": { "window_mins": 30, "min_score": 40 } } }"#;
        let c = Config::from_jsonc(old, "t.jsonc").unwrap();
        c.validate().unwrap();
        assert_eq!(c.bypass.exclude, vec!["10.0.0.1".to_string()]);
        assert_eq!(
            (
                c.bypass.traffic.window_mins,
                c.bypass.traffic.min_score,
                c.bypass.traffic.cache_secs
            ),
            (30, 40, 60)
        );
        assert_eq!(c.warnings.len(), 1);
        assert!(
            c.warnings[0].contains("deprecated") && c.warnings[0].contains("hooks.flows"),
            "{:?}",
            c.warnings
        );
        assert!(c.unifi.is_none() && !super::to_jsonc(&c, &[]).unwrap().contains("unifi"));
        // An explicit `bypass` wins; the old values are ignored.
        let both = Config::from_jsonc(
            r#"{ "unifi": { "exclude": ["10.0.0.1"] }, "bypass": { "exclude": ["10.0.0.2"] } }"#,
            "t.jsonc",
        )
        .unwrap();
        assert_eq!(both.bypass.exclude, vec!["10.0.0.2".to_string()]);
        assert!(both.warnings[0].contains("ignored too"));
        // Bad old values are still a clear error.
        assert!(
            Config::from_jsonc(r#"{ "unifi": { "traffic": { "bogus": 1 } } }"#, "t.jsonc").is_err()
        );
        let c = Config::from_jsonc(
            r#"{ "bypass": { "exclude": ["10.0.0.1"], "traffic": { "min_score": 30 } } }"#,
            "t.jsonc",
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.bypass.traffic.min_score, 30);
    }
}
