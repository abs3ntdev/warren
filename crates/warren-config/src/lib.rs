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

pub mod alerts;
pub mod bypass;
pub mod catalog;
pub mod cluster;
pub mod edit;
pub mod names;
pub mod plugins;
pub mod schedule;
pub mod search_leak;
pub mod sections;
pub mod services;
pub mod upstream_spec;

pub use alerts::{AlertsConfig, NtfyConfig};
pub use cluster::{ClusterConfig, SyncConfig, SyncMode, config_hash};
pub use names::{
    CanonicalName, ENCRYPTED_DNS_LIST, canonical_name, in_zone, is_private_ip, normalize,
    normalize_name, parse_fqdn, suffixes,
};
pub use plugins::{
    BlocklistHook, CapabilitiesConfig, FailurePolicy, HooksConfig, KNOWN_HOOKS, LimitsConfig,
    LogHook, PluginConfig, RulesHook, SecretSource,
};
pub use sections::{
    AcmeConfig, BypassConfig, CloudflareConfig, DdrConfig, DnssecCheckConfig, LETSENCRYPT,
    RateLimitAction, RateLimitConfig, SearchLeaks, TlsConfig, TrafficConfig,
};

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
    pub alerts: AlertsConfig,
    /// Peer nodes for config-drift detection.
    #[serde(default)]
    pub cluster: ClusterConfig,
    /// Sandboxed WebAssembly plugins (see PLUGINS.md). Rule output ranks below static
    /// rewrites and built-in providers: `static` > `pangolin` > `docker` > `plugin:<name>`.
    #[serde(default)]
    pub plugins: Vec<PluginConfig>,
    /// Management REST API (`/api/v1`) on `server.http_listen`. Off unless tokens are set.
    #[serde(default)]
    pub api: ApiConfig,
    /// Per-client token-bucket rate limit on every DNS listener (UDP, TCP, DoT, DoH, DoQ).
    #[serde(default)]
    pub ratelimit: RateLimitConfig,
    /// `GET /health` degraded detection (HTTP 503, `status: degraded`).
    #[serde(default)]
    pub health: HealthConfig,
    /// Bypass page traffic-vs-DNS cross-check (flows come from `hooks.flows` plugins).
    /// Never used on the DNS path.
    #[serde(default)]
    pub bypass: BypassConfig,
    /// Query statistics: which traffic counts as `system` (health checks, the server itself).
    /// Tagged on the log drain thread, never on the query path.
    #[serde(default, skip_serializing_if = "StatsConfig::is_empty")]
    pub stats: StatsConfig,
    /// Search-domain leaks (`www.google.com.lan`): detection (query-log tag bit 2, `/querylog/search-leaks`)
    /// and optional local NXDOMAIN answers.
    #[serde(default, skip_serializing_if = "SearchLeaks::is_empty")]
    pub search_leaks: SearchLeaks,
    /// Built-in local query log ring buffer (no external database required).
    #[serde(default, skip_serializing_if = "is_default")]
    pub querylog: LocalQueryLogConfig,
    /// Shared-secret TSIG keys for authenticating zone transfers, NOTIFY, and dynamic updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tsig_keys: Vec<TsigKeyConfig>,
    /// Authoritative DNS zones (`primary`, `secondary`, and `stub`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ZoneConfig>,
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

/// Alert webhook payload format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    #[default]
    Generic,
    Discord,
    Slack,
    Gotify,
    Apprise,
}

/// Outbound alert webhook target (`alerts.webhooks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub format: WebhookFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

/// Resolve relative `token_file` paths on webhooks against the config directory.
pub fn resolve_webhook_paths(webhooks: &mut [WebhookConfig], base: &Path) {
    for w in webhooks {
        if let Some(f) = w.token_file.as_mut()
            && f.is_relative()
        {
            *f = base.join(&*f);
        }
    }
}

/// Built-in local query log ring buffer settings (`querylog`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct LocalQueryLogConfig {
    pub enabled: bool,
    /// Maximum entries kept in memory (default 50,000).
    pub max_entries: usize,
    /// Persist entries to `state_dir` across restarts.
    pub persist: bool,
    /// Client IPs / CIDRs excluded from the local query log.
    #[schemars(with = "Vec<String>")]
    pub exclude_clients: Vec<IpNet>,
    /// Domains (suffix match) excluded from the local query log.
    pub exclude_domains: Vec<String>,
    /// Mask client IPs (/24 for IPv4, /56 for IPv6) before storing.
    pub anonymize_client_ip: bool,
}

impl Default for LocalQueryLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: 50_000,
            persist: false,
            exclude_clients: Vec::new(),
            exclude_domains: Vec::new(),
            anonymize_client_ip: false,
        }
    }
}

/// HMAC algorithm for TSIG authentication (RFC 8945).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TsigAlgorithm {
    /// HMAC-SHA256 (default).
    #[default]
    HmacSha256,
    /// HMAC-SHA384.
    HmacSha384,
    /// HMAC-SHA512.
    HmacSha512,
}

/// Shared-secret TSIG key definition (`tsig_keys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsigKeyConfig {
    /// TSIG key name (e.g. `transfer-key.example.com.`).
    pub name: String,
    /// HMAC algorithm used to sign and verify messages (default `hmac-sha256`).
    #[serde(default)]
    pub algorithm: TsigAlgorithm,
    /// Inline base64-encoded shared secret. Set exactly one of `secret`, `secret_env`, or `secret_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Name of the environment variable holding the base64-encoded shared secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// File path (relative to the config directory) containing the base64-encoded shared secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_file: Option<PathBuf>,
}

/// Role of an authoritative DNS zone (`zones[].kind`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// Primary (master) authoritative zone loaded from config and/or a BIND zone file.
    #[default]
    Primary,
    /// Secondary (slave) zone replicated from `primaries` via AXFR/IXFR.
    Secondary,
    /// Stub zone that forwards matching queries to `primaries`.
    Stub,
}

fn default_soa_serial() -> u32 {
    1
}
fn default_soa_refresh() -> u32 {
    3600
}
fn default_soa_retry() -> u32 {
    600
}
fn default_soa_expire() -> u32 {
    604800
}
fn default_soa_minimum() -> u32 {
    300
}
fn default_zone_ttl() -> u32 {
    3600
}

/// Start of Authority (SOA) record settings for a primary zone (`zones[].soa`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneSoaConfig {
    /// Primary nameserver domain name (MNAME), e.g. `ns1.example.com.`.
    pub mname: String,
    /// Responsible mailbox in DNS name form (RNAME), e.g. `hostmaster.example.com.`.
    pub rname: String,
    /// Initial zone serial number (default `1`).
    #[serde(default = "default_soa_serial")]
    pub serial: u32,
    /// Secondary refresh interval in seconds (default `3600`).
    #[serde(default = "default_soa_refresh")]
    pub refresh: u32,
    /// Secondary retry interval in seconds (default `600`).
    #[serde(default = "default_soa_retry")]
    pub retry: u32,
    /// Secondary expire interval in seconds (default `604800`).
    #[serde(default = "default_soa_expire")]
    pub expire: u32,
    /// Negative caching TTL (MINIMUM) in seconds (default `300`).
    #[serde(default = "default_soa_minimum")]
    pub minimum: u32,
    /// Optional explicit SOA record TTL in seconds (defaults to zone `default_ttl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

/// Inline resource record definition inside `zones[].records`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneRecordConfig {
    /// Record owner name (`"@"` for the zone apex, relative label, or FQDN).
    pub name: String,
    /// DNS record type mnemonic (e.g. `A`, `AAAA`, `CNAME`, `NS`, `TXT`, `MX`, `SRV`, `PTR`, `CAA`, `HTTPS`, `SVCB`, `NAPTR`, `DS`, `SOA`).
    pub rtype: String,
    /// Optional TTL in seconds (defaults to the zone's `default_ttl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Record data in standard BIND presentation format.
    pub value: String,
}

/// Access control entry for zone transfers (`allow_transfer`) or dynamic updates (`allow_update`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneAclEntry {
    /// Optional client IP CIDR (e.g. `192.168.0.0/24` or `10.0.0.2/32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    /// Optional TSIG key name (must exist in `tsig_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsig_key: Option<String>,
}

/// Secondary server notified via DNS NOTIFY on zone changes (`zones[].also_notify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneNotifyTarget {
    /// Target IP address or `ip:port` (default port `53`).
    pub addr: String,
    /// Optional TSIG key name used to sign NOTIFY messages (must exist in `tsig_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsig_key: Option<String>,
}

/// DNSSEC signing algorithm for authoritative zones (`zones[].dnssec.algorithm`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DnssecAlgorithm {
    /// ECDSA Curve P-256 with SHA-256 (algorithm 13, default).
    #[default]
    EcdsaP256Sha256,
    /// ECDSA Curve P-384 with SHA-384 (algorithm 14).
    EcdsaP384Sha384,
    /// Ed25519 (algorithm 15).
    Ed25519,
}

/// Online DNSSEC signing settings for a primary zone (`zones[].dnssec`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ZoneDnssecConfig {
    /// Enable online DNSSEC signing for this zone (default `false`).
    pub enabled: bool,
    /// DNSSEC signing algorithm (default `ecdsa-p256-sha256`).
    pub algorithm: DnssecAlgorithm,
    /// Use NSEC3 authenticated denial of existence instead of NSEC (default `true`).
    pub nsec3: bool,
    /// Additional NSEC3 hash iterations (default `0`, max `100`).
    pub nsec3_iterations: u16,
    /// NSEC3 salt length in bytes (default `0`, max `32`).
    pub nsec3_salt_len: u8,
    /// RRSIG validity period in days (default `14`).
    pub sig_validity_days: u32,
    /// Re-sign RRSIGs when fewer than this many days remain before expiry (default `3`).
    pub resign_before_days: u32,
    /// Optional directory holding DNSSEC key material (relative to the config directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_dir: Option<PathBuf>,
}

impl Default for ZoneDnssecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            algorithm: DnssecAlgorithm::default(),
            nsec3: true,
            nsec3_iterations: 0,
            nsec3_salt_len: 0,
            sig_validity_days: 14,
            resign_before_days: 3,
            key_dir: None,
        }
    }
}

/// Authoritative DNS zone configuration (`zones`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    /// Zone apex domain name (e.g. `example.com` or `example.com.`).
    pub name: String,
    /// Zone role: `primary` (default), `secondary`, or `stub`.
    #[serde(default)]
    pub kind: ZoneKind,
    /// Whether this zone is active (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Default TTL in seconds for records without an explicit TTL (default `3600`).
    #[serde(default = "default_zone_ttl")]
    pub default_ttl: u32,
    /// Optional BIND master zone file path (relative to the config directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Optional SOA record settings for a primary zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soa: Option<ZoneSoaConfig>,
    /// Inline resource records for a primary zone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<ZoneRecordConfig>,
    /// Upstream primary server addresses (`ip`, `ip:port`, `tcp://ip[:port]`, or `tls://ip[:853][#sni]`
    /// for RFC 9103 XFR-over-TLS on secondary zones) for `secondary` or `stub` zones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primaries: Vec<String>,
    /// Optional TSIG key name used when transferring from `primaries` (must exist in `tsig_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_tsig: Option<String>,
    /// Access control list for AXFR/IXFR transfers from this zone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_transfer: Vec<ZoneAclEntry>,
    /// Secondary servers to send DNS NOTIFY messages to on zone changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_notify: Vec<ZoneNotifyTarget>,
    /// Access control list for RFC 2136 dynamic DNS updates to this primary zone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_update: Vec<ZoneAclEntry>,
    /// Online DNSSEC signing settings for this zone.
    #[serde(default, skip_serializing_if = "is_default")]
    pub dnssec: ZoneDnssecConfig,
    /// Optional list of top-level `views[]` names this zone applies to.
    /// Empty (together with empty `clients`) makes this the default unscoped zone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<String>,
    /// Optional direct client CIDRs this zone applies to (e.g. `["192.168.0.0/16"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
}

/// Parsed primary server endpoint for a `secondary` or `stub` zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZonePrimary {
    /// Target socket address (`ip:port`).
    pub addr: SocketAddr,
    /// Optional TLS Server Name Indication for RFC 9103 XFR-over-TLS (`tls://...`).
    /// `None` means plain TCP/UDP.
    pub tls_sni: Option<String>,
}

fn parse_addr_or_ip_with_default_port(s: &str, default_port: u16) -> Result<SocketAddr> {
    let trimmed = s.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    bail!("expected IP address or ip:port, got {s:?}")
}

/// Parse an `ip:port` or plain `ip` (defaulting to port 53) into a [`SocketAddr`].
pub fn parse_addr_or_ip(s: &str) -> Result<SocketAddr> {
    parse_addr_or_ip_with_default_port(s, 53)
}

/// Parse a zone primary endpoint:
/// - `tls://<ip>[:853][#<sni>]` (RFC 9103 XFR-over-TLS; default port `853`, default SNI = IP string)
/// - `tcp://<ip>[:53]` (plain TCP; default port `53`)
/// - `<ip>[:53]` (plain IP or `ip:port`; default port `53`)
pub fn parse_zone_primary(s: &str) -> Result<ZonePrimary> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host_port, sni) = match rest.split_once('#') {
            Some((hp, frag)) => {
                let frag = frag.trim();
                if frag.is_empty() {
                    bail!("expected non-empty TLS SNI after `#` in {s:?}");
                }
                (hp.trim(), Some(frag.to_string()))
            }
            None => (rest.trim(), None),
        };
        let addr = parse_addr_or_ip_with_default_port(host_port, 853)
            .with_context(|| format!("expected tls://<ip>[:port][#sni], got {s:?}"))?;
        let tls_sni = sni.unwrap_or_else(|| addr.ip().to_string());
        rustls_pki_types::ServerName::try_from(tls_sni.as_str())
            .map_err(|_| anyhow::anyhow!("invalid TLS SNI {tls_sni:?} in {s:?}"))?;
        return Ok(ZonePrimary {
            addr,
            tls_sni: Some(tls_sni),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        let addr = parse_addr_or_ip_with_default_port(rest.trim(), 53)
            .with_context(|| format!("expected tcp://<ip>[:port], got {s:?}"))?;
        return Ok(ZonePrimary {
            addr,
            tls_sni: None,
        });
    }
    let addr = parse_addr_or_ip(trimmed)?;
    Ok(ZonePrimary {
        addr,
        tls_sni: None,
    })
}

/// Management API settings.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    /// Bearer tokens. The API is disabled while this is empty.
    pub tokens: Vec<ApiToken>,
    /// Lifetime of session tokens from `POST /api/v1/auth/login`.
    pub session_ttl_secs: u64,
    /// Explicit origins allowed by CORS (`Access-Control-Allow-Origin`), e.g.
    /// `https://warren.example.com` or `http://localhost:5173`. Wildcards (`*`) are rejected.
    /// Empty = CORS off (same-origin only).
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
    pub session_secret: Option<SecretSource>,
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
    pub client_secret: Option<SecretSource>,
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
    pub secret: SecretSource,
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
    /// Encrypted client-facing DNS: DoT, DoH (RFC 8484), DoQ (RFC 9250), DoH3. Off when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    /// RFC 5001 DNS Name Server Identifier (NSID) returned when a client sends EDNS0 option 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsid: Option<String>,
    /// RFC 7873 DNS Cookies (EDNS0 option 10). Active only when a client sends a Cookie option.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub dns_cookies: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:53".parse().unwrap()],
            control_socket: "/var/lib/warren/control.sock".into(),
            http_listen: Some("127.0.0.1:8053".parse().unwrap()),
            state_dir: "/var/lib/warren".into(),
            tls: None,
            nsid: None,
            dns_cookies: true,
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

/// How warren resolves non-forwarded queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    /// Forward queries to configured `upstream.servers` (default).
    #[default]
    Forward,
    /// Resolve iteratively from the DNS root hints with optional local DNSSEC validation.
    Recursive,
}

impl UpstreamMode {
    pub fn is_forward(&self) -> bool {
        matches!(self, Self::Forward)
    }
}

fn default_true() -> bool {
    true
}

fn default_recursor_ns_cache() -> usize {
    4096
}

fn default_recursor_record_cache() -> usize {
    65536
}

fn default_recursor_validation_cache() -> usize {
    8192
}

fn default_recursion_limit() -> u8 {
    24
}

fn default_recursor_reprime_interval() -> u64 {
    21_600
}

/// RFC 7816 / 9156 QNAME minimization mode for the native recursive resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QNameMinimizationMode {
    /// Relaxed minimization (default): balances privacy and compatibility with broken zones.
    #[default]
    Relaxed,
    /// Strict minimization: minimizes every label strictly per RFC 9156.
    Strict,
}

/// Settings for native iterative recursive resolution (`upstream.mode: "recursive"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecursorConfig {
    /// Enable local cryptographic DNSSEC validation via ring and the IANA root trust anchor.
    #[serde(default = "default_true")]
    pub dnssec: bool,
    /// Maximum nameserver delegation entries cached by the recursor (default 4096).
    #[serde(default = "default_recursor_ns_cache")]
    pub ns_cache_size: usize,
    /// Maximum DNS response entries cached internally by the recursor (default 65536).
    #[serde(default = "default_recursor_record_cache")]
    pub record_cache_size: usize,
    /// Maximum DNSSEC cryptographic validation entries cached by the recursor (default 8192).
    #[serde(default = "default_recursor_validation_cache")]
    pub validation_cache_size: usize,
    /// Maximum recursion depth for iterative queries (default 24).
    #[serde(default = "default_recursion_limit")]
    pub max_recursion_depth: u8,
    /// Force IPv4-only outbound recursive queries (default false; when false, IPv6 availability
    /// is auto-detected from the host routing table and IPv6 nameservers are skipped if no IPv6
    /// route exists).
    #[serde(default)]
    pub ipv4_only: bool,
    /// Warm root and common TLD nameserver caches in the background on startup and reload (default true).
    #[serde(default = "default_true")]
    pub prime: bool,
    /// Optional path to a BIND-format root hints file (defaults to built-in IANA root hints).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hints_file: Option<PathBuf>,
    /// RFC 9156 QNAME minimization mode (`relaxed` default, or `strict`).
    #[serde(default)]
    pub qname_minimization: QNameMinimizationMode,
    /// Randomize query name letter casing (0x20 bit encoding) for outbound recursive queries (default false).
    #[serde(default)]
    pub case_randomization: bool,
    /// Attempt opportunistic DoT/DoQ encryption to authoritative nameservers when supported (default true).
    #[serde(default = "default_true")]
    pub opportunistic_encryption: bool,
    /// Periodic root/TLD re-priming interval in seconds (default 21600 = 6 hours; 0 disables periodic re-priming).
    #[serde(default = "default_recursor_reprime_interval")]
    pub reprime_interval_secs: u64,
    /// Maximum outbound recursive queries per second (default 0 = unlimited).
    #[serde(default)]
    pub max_outbound_qps: u32,
}

impl Default for RecursorConfig {
    fn default() -> Self {
        Self {
            dnssec: true,
            ns_cache_size: default_recursor_ns_cache(),
            record_cache_size: default_recursor_record_cache(),
            validation_cache_size: default_recursor_validation_cache(),
            max_recursion_depth: default_recursion_limit(),
            ipv4_only: false,
            prime: true,
            root_hints_file: None,
            qname_minimization: QNameMinimizationMode::default(),
            case_randomization: false,
            opportunistic_encryption: true,
            reprime_interval_secs: default_recursor_reprime_interval(),
            max_outbound_qps: 0,
        }
    }
}

impl RecursorConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// DNSCrypt & Anonymized DNSCrypt relay settings (`upstream.dnscrypt`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct DnscryptConfig {
    /// Global Anonymized DNSCrypt relay stamps (`sdns://...` protocol 0x81) applied to
    /// DNSCrypt upstreams unless overridden in `routes`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    /// Per-resolver relay overrides: key = exact DNSCrypt `sdns://` stamp or provider name;
    /// value = relay `sdns://` stamps, or `["direct"]` / empty list to bypass global relays.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<String>>,
    /// Fail closed if a DNSCrypt upstream has no valid anonymized relay (never fall back to direct).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub require_anonymized: bool,
    /// Certificate refresh interval in seconds (default 14400 = 4 hours, minimum 300).
    pub cert_refresh_secs: u64,
    /// Optional override URL for minisign-verified public-resolvers.md.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolvers_url: Option<String>,
    /// Optional override URL for minisign-verified relays.md.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relays_url: Option<String>,
}

impl Default for DnscryptConfig {
    fn default() -> Self {
        Self {
            relays: Vec::new(),
            routes: BTreeMap::new(),
            require_anonymized: false,
            cert_refresh_secs: 14_400,
            resolvers_url: None,
            relays_url: None,
        }
    }
}

impl DnscryptConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamConfig {
    /// Resolution mode: `forward` (default) or `recursive` (built-in root-hint iterative resolver).
    #[serde(default, skip_serializing_if = "UpstreamMode::is_forward")]
    pub mode: UpstreamMode,
    /// Native recursive resolver settings (used when `mode` is `recursive`).
    #[serde(default, skip_serializing_if = "RecursorConfig::is_default")]
    pub recursor: RecursorConfig,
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
    pub dnssec_check: DnssecCheckConfig,
    /// Named upstream routing pools assignable to client groups (`groups[].upstream`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pools: BTreeMap<String, UpstreamPoolConfig>,
    /// RFC 7871 EDNS Client Subnet forwarding for upstream queries. Off unless enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecs: Option<EcsConfig>,
    /// DNSCrypt & Anonymized DNSCrypt relay settings.
    #[serde(default, skip_serializing_if = "DnscryptConfig::is_default")]
    pub dnscrypt: DnscryptConfig,
}

/// Named upstream routing pool (`upstream.pools.<name>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamPoolConfig {
    pub servers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<UpstreamStrategy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallback_servers: Vec<String>,
}

/// RFC 7871 EDNS Client Subnet settings (`upstream.ecs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct EcsConfig {
    pub enabled: bool,
    /// IPv4 prefix length (0..=32, default 24).
    pub ipv4_prefix: u8,
    /// IPv6 prefix length (0..=128, default 56).
    pub ipv6_prefix: u8,
    /// Optional static IP to send instead of the client's IP (useful when clients are RFC 1918).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_ip: Option<IpAddr>,
}

impl Default for EcsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            custom_ip: None,
        }
    }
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
    StrictOrder,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            mode: UpstreamMode::Forward,
            recursor: RecursorConfig::default(),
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
            pools: BTreeMap::new(),
            ecs: None,
            dnscrypt: DnscryptConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: u64,
    pub min_ttl: u32,
    /// Maximum cached TTL in seconds (`0` = unlimited).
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
    /// Opt in on both peers to share up to 10 popular default-route A/AAAA names
    /// from MASTER to BACKUP over authenticated parity checks. Use trusted, encrypted links.
    /// Excludes stats.system and querylog exclusions. No clients, answers or routes are sent.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub share_popularity: bool,
    /// Names tracked (top by query count; memory ~400 B per name, up to 2x while pruning).
    pub max_names: usize,
    /// Maximum predictive upstream refreshes per second. BACKUP is capped at one per
    /// second, including peer hints. FAULT and STOP suspend prediction.
    pub max_qps: u32,
    /// Seconds between prediction passes.
    pub interval_secs: u64,
    /// Refresh when the cached entry would expire within this many seconds (or is missing)
    /// and the name is expected in the current or next hour-of-week.
    pub lead_secs: u64,
    /// Minimum historical queries in the current/next hour-of-week slot to qualify.
    pub min_count: u16,
}

impl PredictiveConfig {
    /// Only canonical ASCII hosts below a known public suffix. No DNS escapes,
    /// raw addresses, local suffixes, or cache-key/route syntax on the wire.
    pub fn valid_hint_name(name: &str) -> bool {
        name.len() <= 253
            && !in_zone(name, "arpa")
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            && psl::suffix(name.as_bytes()).is_some_and(|s| {
                s.typ() == Some(psl::Type::Icann)
                    && s.is_known()
                    && name.len() > s.as_bytes().len() + 1
            })
    }
}

impl Default for PredictiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            share_popularity: false,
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

/// MX record target in a static rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MxRecordConfig {
    pub preference: u16,
    pub exchange: String,
}

/// SRV record target in a static rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SrvRecordConfig {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// CAA record target in a static rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaaRecordConfig {
    #[serde(default)]
    pub flags: u8,
    pub tag: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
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
    /// Static CNAME target hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
    /// Static TXT record strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txt: Vec<String>,
    /// Static MX records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mx: Vec<MxRecordConfig>,
    /// Static SRV records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv: Vec<SrvRecordConfig>,
    /// Static PTR target hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptr: Option<String>,
    /// Static CAA records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa: Vec<CaaRecordConfig>,
}

impl RewriteConfig {
    /// True when any non-A/AAAA static record type is configured.
    pub fn has_rich_records(&self) -> bool {
        self.cname.is_some()
            || !self.txt.is_empty()
            || !self.mx.is_empty()
            || !self.srv.is_empty()
            || self.ptr.is_some()
            || !self.caa.is_empty()
    }
}

/// Name of the implicit fallback view key in rewrite `answers`.
pub const DEFAULT_VIEW: &str = "default";

/// A split-horizon client view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

/// How a blocked DNS query is answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockResponseMode {
    /// NXDOMAIN with synthetic SOA (default).
    #[default]
    Nxdomain,
    /// NOERROR with `0.0.0.0` (A) / `::` (AAAA) or NODATA for other qtypes.
    ZeroIp,
    /// NOERROR with empty answers and synthetic SOA.
    Nodata,
    /// REFUSED response.
    Refused,
    /// NOERROR with configured `response_ip` addresses (falling back to NODATA).
    CustomIp,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct BlockingConfig {
    pub enabled: bool,
    /// TTL of the synthetic NXDOMAIN (SOA minimum) for blocked names. Alias `blocked_ttl`.
    /// Groups can override it (`groups[].blocked_ttl`); `adaptive_ttl` raises it for retry storms.
    #[serde(alias = "blocked_ttl")]
    pub nxdomain_ttl: u32,
    /// How blocked queries are answered (`nxdomain`, `zero_ip`, `nodata`, `refused`, `custom_ip`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub response_mode: BlockResponseMode,
    /// IPv4/IPv6 answers used when `response_mode` is `custom_ip`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_ip: Vec<IpAddr>,
    /// Attach RFC 8914 Extended DNS Error (code 15 Blocked / 17 Filtered) to blocked responses
    /// when the client sent EDNS0.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ede: bool,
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
    /// Answer NXDOMAIN for Apple iCloud Private Relay canary domains (`mask.icloud.com`,
    /// `mask-h2.icloud.com`) in every enabled group (always NXDOMAIN per Apple's spec).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub icloud_private_relay: bool,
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
            response_mode: BlockResponseMode::Nxdomain,
            response_ip: Vec::new(),
            ede: false,
            refresh_secs: 86_400,
            lists: BTreeMap::new(),
            groups: Vec::new(),
            firefox_canary: true,
            icloud_private_relay: false,
            adaptive_ttl: None,
            services_file: None,
            catalog_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub name: String,
    #[serde(default)]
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
    /// Per-group override for `blocking.response_mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<BlockResponseMode>,
    /// Per-group override for `blocking.response_ip` (used when `response_mode` is `custom_ip`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_ip: Vec<IpAddr>,
    /// SafeSearch & YouTube Restricted Mode enforcement via VIP CNAME redirection.
    #[serde(default, skip_serializing_if = "is_default")]
    pub safesearch: SafeSearchConfig,
    /// DNS query types to answer with clean empty NODATA (e.g. `["AAAA", "HTTPS", "SVCB"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_qtypes: Vec<String>,
    /// Named upstream pool from `upstream.pools` for non-forwarded queries from this group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Client IDs (from DoH `/dns-query/<id>` or DoT/DoQ wildcard SNI) routed to this group
    /// with priority over IP/CIDR matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ids: Vec<String>,
    /// Default action when no allow or block rule matches (`allow` or `block` for allowlist mode).
    #[serde(default, skip_serializing_if = "is_default")]
    pub default_action: GroupDefaultAction,
    /// Blocklists evaluated in live shadow/audit mode: hits are logged and counted without blocking.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_lists: Vec<String>,
}

/// YouTube Restricted Mode enforcement level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafeSearchYoutube {
    Off,
    #[default]
    Moderate,
    Strict,
}

/// Per-group SafeSearch & YouTube Restricted Mode settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SafeSearchConfig {
    pub enabled: bool,
    pub google: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    pub youtube: SafeSearchYoutube,
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            google: true,
            bing: true,
            duckduckgo: true,
            youtube: SafeSearchYoutube::Moderate,
        }
    }
}

/// Default action for a blocking group when no allow/block rule matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupDefaultAction {
    #[default]
    Allow,
    Block,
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
            response_mode: None,
            response_ip: Vec::new(),
            safesearch: SafeSearchConfig::default(),
            block_qtypes: Vec::new(),
            upstream: None,
            client_ids: Vec::new(),
            default_action: GroupDefaultAction::Allow,
            audit_lists: Vec::new(),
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
    /// Resolves relative secret file paths (`alerts.ntfy.token_file`,
    /// `providers.pangolin.api_key_file`) against the config directory and installs process-wide
    /// `blocking.services_file` / `blocking.catalog_file` overrides.
    pub fn load(path: &Path) -> Result<Self> {
        let (cfg, _) = Self::load_for_edit(path)?;
        cfg.apply_overrides()?;
        Ok(cfg)
    }

    /// Load the effective configuration and the exact inputs used, keyed by file name.
    /// Includes the sibling `local.jsonc` even in file mode. Unlike `load`, a preflight
    /// must not install process-wide overrides from a not-yet-reloaded configuration.
    pub fn load_for_edit(path: &Path) -> Result<(Self, BTreeMap<String, String>)> {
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
        let mut cfg = Self::from_sources(&sources)?;
        let base = if path.is_dir() {
            path.to_path_buf()
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        if let Some(ntfy) = cfg.alerts.ntfy.as_mut()
            && let Some(f) = ntfy.token_file.as_mut()
            && f.is_relative()
        {
            *f = base.join(&*f);
        }
        resolve_webhook_paths(&mut cfg.alerts.webhooks, &base);
        if let Some(p) = cfg.providers.pangolin.as_mut()
            && let Some(f) = p.api_key_file.as_mut()
            && f.is_relative()
        {
            *f = base.join(&*f);
        }
        if let Some(f) = cfg.upstream.recursor.root_hints_file.as_mut()
            && f.is_relative()
        {
            *f = base.join(&*f);
        }
        for k in &mut cfg.tsig_keys {
            if let Some(f) = k.secret_file.as_mut()
                && f.is_relative()
            {
                *f = base.join(&*f);
            }
        }
        for z in &mut cfg.zones {
            if let Some(f) = z.file.as_mut()
                && f.is_relative()
            {
                *f = base.join(&*f);
            }
            if let Some(d) = z.dnssec.key_dir.as_mut()
                && d.is_relative()
            {
                *d = base.join(&*d);
            }
        }
        let files = sources
            .into_iter()
            .map(|(origin, text)| {
                let name = Path::new(&origin)
                    .file_name()
                    .context("config path has no file name")?;
                Ok((name.to_string_lossy().into_owned(), text))
            })
            .collect::<Result<_>>()?;
        Ok((cfg, files))
    }

    /// Install process-wide `blocking.services_file` and `blocking.catalog_file` overrides.
    /// Called by [`Config::load`] on live loads/reloads; [`Config::validate`] validates candidate
    /// files without mutating live global state.
    pub fn apply_overrides(&self) -> Result<()> {
        services::set_override(self.blocking.services_file.as_deref())
            .context("blocking.services_file")?;
        catalog::set_override(self.blocking.catalog_file.as_deref())
            .context("blocking.catalog_file")?;
        Ok(())
    }

    /// Parse and merge `(origin, text)` fragments in order, then validate. A `local.jsonc`
    /// fragment ([`LOCAL_FILE`]) is applied last with [`overlay_values`].
    pub fn from_sources(sources: &[(String, String)]) -> Result<Self> {
        let mut merged = serde_json::Value::Object(Default::default());
        let non_local: Vec<&(String, String)> = sources
            .iter()
            .filter(|(o, _)| !is_local_origin(o))
            .collect();
        let local: Vec<&(String, String)> =
            sources.iter().filter(|(o, _)| is_local_origin(o)).collect();
        for (origin, text) in non_local.iter().chain(local.iter()) {
            let v: serde_json::Value = parse_jsonc(text, origin)?;
            if !v.is_object() {
                bail!("{origin}:1:1: expected a JSON object");
            }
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
        let mut cfg: Config = match serde_json::from_value(merged) {
            Ok(c) => c,
            Err(err) => {
                // Re-parse non-overlay files with typed spans so unknown fields / wrong types
                // keep exact `file:line:col` reporting without parsing twice on the happy path.
                for (src_origin, text) in &non_local {
                    let _: Config = parse_jsonc(text, src_origin)?;
                }
                return Err(err).with_context(|| format!("{origin}: invalid merged config"));
            }
        };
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
        if self.cache.max_ttl > 0 && self.cache.min_ttl > self.cache.max_ttl {
            bail!(
                "cache: `min_ttl` ({}) must be <= `max_ttl` ({})",
                self.cache.min_ttl,
                self.cache.max_ttl
            );
        }
        if self.api.plugin_max_mb == 0 {
            bail!("api: `plugin_max_mb` must be > 0");
        }
        if self.api.session_ttl_secs == 0 {
            bail!("api: `session_ttl_secs` must be > 0");
        }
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
        for origin in &self.api.cors_origins {
            validate_cors_origin(origin)?;
        }
        if let Some(s) = &self.api.session_secret {
            if s.file.is_some() == s.env.is_some() {
                bail!("api.session_secret: set exactly one of `file` or `env`");
            }
            if s.file.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
                bail!("api.session_secret: `file` must not be empty");
            }
            if s.env.as_ref().is_some_and(|e| e.trim().is_empty()) {
                bail!("api.session_secret: `env` must not be empty");
            }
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
                && !r.has_rich_records()
            {
                bail!(
                    "rewrite {}: needs `answer`, `answers`, a record type (`cname`/`txt`/`mx`/`srv`/`ptr`/`caa`), or `\"action\": \"upstream\"`",
                    r.name
                );
            }
            if (r.answers.is_some() || r.has_rich_records()) && action == RewriteAction::Upstream {
                bail!(
                    "rewrite {}: `answers` and record fields need an answer action",
                    r.name
                );
            }
            let validate_host = |field: &str, h: &str, allow_root: bool| -> Result<()> {
                if allow_root && h == "." {
                    return Ok(());
                }
                let n = normalize(h);
                if n.is_empty() || hickory_proto::rr::Name::from_ascii(format!("{n}.")).is_err() {
                    bail!("rewrite {}: invalid {field} name {h:?}", r.name);
                }
                Ok(())
            };
            if let Some(c) = &r.cname {
                validate_host("cname", c, false)?;
            }
            if let Some(p) = &r.ptr {
                validate_host("ptr", p, false)?;
            }
            for mx in &r.mx {
                validate_host("mx.exchange", &mx.exchange, true)?;
            }
            for srv in &r.srv {
                validate_host("srv.target", &srv.target, true)?;
            }
            for caa in &r.caa {
                if caa.tag.is_empty() || !caa.tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    bail!("rewrite {}: invalid caa tag {:?}", r.name, caa.tag);
                }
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
        if u.mode == UpstreamMode::Forward && u.servers.is_empty() {
            bail!("upstream: `servers` must not be empty when `mode` is `forward`");
        }
        if u.recursor.ns_cache_size == 0
            || u.recursor.record_cache_size == 0
            || u.recursor.validation_cache_size == 0
            || u.recursor.max_recursion_depth == 0
        {
            bail!(
                "upstream.recursor: `ns_cache_size`, `record_cache_size`, `validation_cache_size` and `max_recursion_depth` must be > 0"
            );
        }
        if u.recursor.reprime_interval_secs != 0 && u.recursor.reprime_interval_secs < 60 {
            bail!(
                "upstream.recursor: `reprime_interval_secs` must be 0 (disabled) or >= 60 (got {})",
                u.recursor.reprime_interval_secs
            );
        }
        if u.dnscrypt.cert_refresh_secs < 300 {
            bail!(
                "upstream.dnscrypt: `cert_refresh_secs` must be >= 300 seconds (got {})",
                u.dnscrypt.cert_refresh_secs
            );
        }
        for relay in &u.dnscrypt.relays {
            upstream_spec::validate_dnscrypt_relay_stamp(relay)
                .with_context(|| format!("upstream.dnscrypt.relays entry {relay:?}"))?;
        }
        for (target, relays) in &u.dnscrypt.routes {
            for entry in relays {
                if entry.eq_ignore_ascii_case("direct") {
                    continue;
                }
                upstream_spec::validate_dnscrypt_relay_stamp(entry).with_context(|| {
                    format!("upstream.dnscrypt.routes[{target:?}] entry {entry:?}")
                })?;
            }
        }
        if let Some(url) = &u.dnscrypt.resolvers_url {
            validate_http_url("upstream.dnscrypt.resolvers_url", url)?;
        }
        if let Some(url) = &u.dnscrypt.relays_url {
            validate_http_url("upstream.dnscrypt.relays_url", url)?;
        }
        for s in &u.bootstrap_servers {
            let a = upstream_spec::parse_bootstrap_server(s)?;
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
        if let Some(ecs) = &u.ecs
            && (ecs.ipv4_prefix > 32 || ecs.ipv6_prefix > 128)
        {
            bail!("upstream.ecs: `ipv4_prefix` must be <= 32 and `ipv6_prefix` <= 128");
        }
        for (pool_name, pool) in &u.pools {
            if pool.servers.is_empty() {
                bail!("upstream.pools.{pool_name}: `servers` must not be empty");
            }
            for s in pool.servers.iter().chain(&pool.fallback_servers) {
                upstream_spec::validate_upstream_spec(s, &u.bootstrap_servers)
                    .with_context(|| format!("upstream pool {pool_name} server {s}"))?;
            }
        }
        for s in self
            .upstream
            .servers
            .iter()
            .chain(&self.upstream.fallback_servers)
            .chain(self.forwarders.iter().flat_map(|f| f.servers.iter()))
        {
            upstream_spec::validate_upstream_spec(s, &u.bootstrap_servers)
                .with_context(|| format!("upstream {s}"))?;
        }
        // Lists may also come from `blocklist-source` plugins (`hooks.blocklist`).
        let plugin_lists: Vec<String> = self
            .plugins
            .iter()
            .filter(|p| p.enabled && p.hooks.blocklist.is_some())
            .map(|p| p.blocklist_name())
            .collect();
        // Validate candidate service/catalog override files without mutating live global state.
        let services_map = services::load_from_override(self.blocking.services_file.as_deref())
            .context("blocking.services_file")?;
        catalog::validate_override(self.blocking.catalog_file.as_deref())
            .context("blocking.catalog_file")?;
        if self.blocking.response_mode == BlockResponseMode::CustomIp
            && self.blocking.response_ip.is_empty()
        {
            bail!("blocking: `response_mode: custom_ip` requires non-empty `response_ip`");
        }
        let mut group_names = std::collections::HashSet::new();
        for g in &self.blocking.groups {
            if !group_names.insert(g.name.as_str()) {
                bail!("blocking.groups: duplicate name {}", g.name);
            }
            if g.response_mode == Some(BlockResponseMode::CustomIp)
                && g.response_ip.is_empty()
                && self.blocking.response_ip.is_empty()
            {
                bail!(
                    "group {}: `response_mode: custom_ip` requires non-empty `response_ip`",
                    g.name
                );
            }
            if let Some(pool) = &g.upstream
                && !self.upstream.pools.contains_key(pool)
            {
                bail!("group {}: unknown upstream pool {pool}", g.name);
            }
            for qt in &g.block_qtypes {
                if qt.is_empty()
                    || qt
                        .to_ascii_uppercase()
                        .parse::<hickory_proto::rr::RecordType>()
                        .is_err()
                {
                    bail!("group {}: invalid block_qtypes entry {qt:?}", g.name);
                }
            }
            let sched_lists = g.schedules.iter().flat_map(|s| s.lists.iter());
            for l in g.lists.iter().chain(&g.audit_lists).chain(sched_lists) {
                if !self.blocking.lists.contains_key(l)
                    && !plugin_lists.contains(l)
                    && l != ENCRYPTED_DNS_LIST
                {
                    bail!("group {}: unknown list {l}", g.name);
                }
            }
            for s in g
                .services
                .iter()
                .chain(g.schedules.iter().flat_map(|s| s.services.iter()))
            {
                if !services_map.contains_key(&s.to_ascii_lowercase()) {
                    let known: Vec<&str> = services_map.keys().map(String::as_str).collect();
                    bail!(
                        "group {}: unknown service {s} (known: {})",
                        g.name,
                        known.join(", ")
                    );
                }
            }
            let mut names = std::collections::HashSet::new();
            for s in &g.schedules {
                if !names.insert(s.name.as_str()) {
                    bail!("group {}: duplicate schedule {}", g.name, s.name);
                }
                schedule::Window::new(s)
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
        let rule_plugins: Vec<&PluginConfig> = self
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
        self.validate_zones()?;
        Ok(())
    }

    fn validate_zones(&self) -> Result<()> {
        use base64::Engine as _;

        let mut tsig_names = std::collections::HashSet::new();
        for k in &self.tsig_keys {
            if k.name.trim().is_empty() {
                bail!("tsig_keys: key `name` must not be empty");
            }
            if !tsig_names.insert(k.name.as_str()) {
                bail!("tsig_keys: duplicate key name {:?}", k.name);
            }
            let sources = usize::from(k.secret.is_some())
                + usize::from(k.secret_env.is_some())
                + usize::from(k.secret_file.is_some());
            if sources != 1 {
                bail!(
                    "tsig_keys.{}: set exactly one of `secret`, `secret_env`, or `secret_file`",
                    k.name
                );
            }
            if let Some(sec) = &k.secret {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(sec.trim())
                    .with_context(|| format!("tsig_keys.{}: invalid base64 `secret`", k.name))?;
                if decoded.is_empty() {
                    bail!("tsig_keys.{}: `secret` must not be empty", k.name);
                }
            }
            if let Some(env_var) = &k.secret_env
                && env_var.trim().is_empty()
            {
                bail!("tsig_keys.{}: `secret_env` must not be empty", k.name);
            }
        }

        let view_names: std::collections::HashSet<&str> =
            self.views.iter().map(|v| v.name.as_str()).collect();
        let mut unscoped_zones = std::collections::HashSet::new();
        let mut scoped_zones = std::collections::HashSet::new();
        for z in &self.zones {
            let apex = parse_fqdn(&z.name)
                .with_context(|| format!("zones: invalid zone name {:?}", z.name))?;
            let key = canonical_name(&apex);

            for v in &z.views {
                if !view_names.contains(v.as_str()) {
                    bail!("zones.{}: unknown view {v:?}", z.name);
                }
            }
            let mut norm_clients: Vec<String> = Vec::with_capacity(z.clients.len());
            for c in &z.clients {
                let net = c
                    .parse::<IpNet>()
                    .with_context(|| format!("zones.{}.clients: invalid CIDR {c:?}", z.name))?;
                norm_clients.push(net.to_string());
            }

            if z.views.is_empty() && z.clients.is_empty() {
                if !unscoped_zones.insert(key) {
                    bail!("zones: duplicate unscoped zone name {:?}", z.name);
                }
            } else {
                let mut sorted_views = z.views.clone();
                sorted_views.sort();
                sorted_views.dedup();
                norm_clients.sort();
                norm_clients.dedup();
                if !scoped_zones.insert((key, sorted_views, norm_clients)) {
                    bail!(
                        "zones: duplicate scoped zone name {:?} with identical views/clients",
                        z.name
                    );
                }
            }

            if matches!(z.kind, ZoneKind::Secondary | ZoneKind::Stub) && z.primaries.is_empty() {
                bail!(
                    "zones.{}: `primaries` must not be empty for {:?} zones",
                    z.name,
                    z.kind
                );
            }
            for p in &z.primaries {
                let parsed = parse_zone_primary(p)
                    .with_context(|| format!("zones.{}: invalid primary address {p:?}", z.name))?;
                if z.kind == ZoneKind::Stub && parsed.tls_sni.is_some() {
                    bail!(
                        "zones.{}: stub zones do not support `tls://` primaries ({p:?}); use plain IP or `tcp://`",
                        z.name
                    );
                }
            }
            if let Some(k) = &z.primary_tsig
                && !tsig_names.contains(k.as_str())
            {
                bail!("zones.{}: unknown `primary_tsig` key {k:?}", z.name);
            }

            let validate_acl = |field: &str, entries: &[ZoneAclEntry]| -> Result<()> {
                for e in entries {
                    if e.cidr.is_none() && e.tsig_key.is_none() {
                        bail!(
                            "zones.{}.{field}: entry must specify at least one of `cidr` or `tsig_key`",
                            z.name
                        );
                    }
                    if let Some(c) = &e.cidr {
                        c.parse::<IpNet>().with_context(|| {
                            format!("zones.{}.{field}: invalid CIDR {c:?}", z.name)
                        })?;
                    }
                    if let Some(k) = &e.tsig_key
                        && !tsig_names.contains(k.as_str())
                    {
                        bail!("zones.{}.{field}: unknown `tsig_key` {k:?}", z.name);
                    }
                }
                Ok(())
            };
            validate_acl("allow_transfer", &z.allow_transfer)?;
            validate_acl("allow_update", &z.allow_update)?;

            for target in &z.also_notify {
                parse_addr_or_ip(&target.addr).with_context(|| {
                    format!(
                        "zones.{}.also_notify: invalid address {:?}",
                        z.name, target.addr
                    )
                })?;
                if let Some(k) = &target.tsig_key
                    && !tsig_names.contains(k.as_str())
                {
                    bail!("zones.{}.also_notify: unknown `tsig_key` {k:?}", z.name);
                }
            }

            if z.dnssec.nsec3_salt_len > 32 {
                bail!(
                    "zones.{}.dnssec: `nsec3_salt_len` ({}) must be <= 32",
                    z.name,
                    z.dnssec.nsec3_salt_len
                );
            }
            if z.dnssec.nsec3_iterations > 100 {
                bail!(
                    "zones.{}.dnssec: `nsec3_iterations` ({}) must be <= 100",
                    z.name,
                    z.dnssec.nsec3_iterations
                );
            }
            if z.dnssec.enabled && z.dnssec.sig_validity_days <= z.dnssec.resign_before_days {
                bail!(
                    "zones.{}.dnssec: `sig_validity_days` ({}) must be > `resign_before_days` ({})",
                    z.name,
                    z.dnssec.sig_validity_days,
                    z.dnssec.resign_before_days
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

    #[test]
    fn validate_does_not_mutate_global_services_or_catalog() {
        let dir = std::env::temp_dir().join(format!(
            "warren-cfg-nomut-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let svc = dir.join("services.jsonc");
        let cat = dir.join("catalog.jsonc");
        std::fs::write(&svc, r#"{ "customsvc": ["custom.example"] }"#).unwrap();
        std::fs::write(
            &cat,
            r#"{ "lists": [ { "id": "custom-cat-list", "name": "C", "provider": "hagezi", "group": "Custom", "description": "d", "entries": 1, "url": "https://example.com/custom-nomut.txt" } ] }"#,
        )
        .unwrap();
        // Reset thread-local services override to built-in defaults first.
        super::services::set_override(None).unwrap();
        assert!(super::services::domains("customsvc").is_none());

        let text = format!(
            r#"{{
              "blocking": {{
                "services_file": "{}",
                "catalog_file": "{}",
                "groups": [
                  {{ "name": "lan", "clients": ["192.168.0.0/24"], "services": ["customsvc"] }}
                ]
              }}
            }}"#,
            svc.display(),
            cat.display()
        );
        // from_jsonc calls validate(), which must validate against the candidate files
        // WITHOUT installing them globally.
        let cfg = Config::from_jsonc(&text, "candidate.jsonc").unwrap();
        assert!(
            super::services::domains("customsvc").is_none(),
            "validate() must not mutate global services override"
        );
        assert!(
            super::catalog::get().get("custom-cat-list").is_none(),
            "validate() must not mutate global catalog override"
        );
        // Explicit apply_overrides() installs them; then restore defaults.
        cfg.apply_overrides().unwrap();
        assert_eq!(
            super::services::domains("customsvc").unwrap(),
            vec!["custom.example"]
        );
        assert!(super::catalog::get().get("custom-cat-list").is_some());
        super::services::set_override(None).unwrap();
        super::catalog::set_override(None).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn local_jsonc_partial_named_array_overlay() {
        let base = r#"{
          "blocking": {
            "groups": [
              { "name": "lan", "clients": ["192.168.0.0/24"] }
            ]
          }
        }"#;
        // Partial group override in local.jsonc omits required `clients` field.
        let local = r#"{
          "blocking": {
            "groups": [
              { "name": "lan", "blocked_ttl": 30 }
            ]
          }
        }"#;
        let cfg = Config::from_sources(&[
            ("10-base.jsonc".into(), base.into()),
            ("local.jsonc".into(), local.into()),
        ])
        .unwrap();
        assert_eq!(cfg.blocking.groups.len(), 1);
        assert_eq!(cfg.blocking.groups[0].name, "lan");
        assert_eq!(
            cfg.blocking.groups[0].clients,
            vec!["192.168.0.0/24".parse().unwrap()]
        );
        assert_eq!(cfg.blocking.groups[0].blocked_ttl, Some(30));

        // Unknown fields in local.jsonc are still rejected on the merged Config.
        let bad_local = r#"{ "blocking": { "groups": [ { "name": "lan", "bogus": 1 } ] } }"#;
        let err = Config::from_sources(&[
            ("10-base.jsonc".into(), base.into()),
            ("local.jsonc".into(), bad_local.into()),
        ])
        .unwrap_err();
        assert!(format!("{err:#}").contains("bogus"), "{err:#}");
    }

    #[test]
    fn validation_rejects_duplicate_groups_bad_cache_ttl_and_zero_api_limits() {
        // Duplicate group name
        let dup_groups = r#"{
          "blocking": {
            "groups": [
              { "name": "lan", "clients": ["10.0.0.0/8"] },
              { "name": "lan", "clients": ["192.168.0.0/16"] }
            ]
          }
        }"#;
        let e = format!(
            "{:#}",
            Config::from_jsonc(dup_groups, "t.jsonc").unwrap_err()
        );
        assert!(e.contains("duplicate name lan"), "{e}");

        // cache.min_ttl > cache.max_ttl when max_ttl > 0
        let bad_ttl = r#"{ "cache": { "min_ttl": 100, "max_ttl": 50 } }"#;
        let e = format!("{:#}", Config::from_jsonc(bad_ttl, "t.jsonc").unwrap_err());
        assert!(e.contains("min_ttl") && e.contains("max_ttl"), "{e}");
        // max_ttl == 0 is still allowed
        Config::from_jsonc(r#"{ "cache": { "min_ttl": 10, "max_ttl": 0 } }"#, "t.jsonc").unwrap();

        // api.plugin_max_mb == 0
        let e = format!(
            "{:#}",
            Config::from_jsonc(r#"{ "api": { "plugin_max_mb": 0 } }"#, "t.jsonc").unwrap_err()
        );
        assert!(e.contains("plugin_max_mb"), "{e}");

        // api.session_ttl_secs == 0
        let e = format!(
            "{:#}",
            Config::from_jsonc(r#"{ "api": { "session_ttl_secs": 0 } }"#, "t.jsonc").unwrap_err()
        );
        assert!(e.contains("session_ttl_secs"), "{e}");
    }

    #[test]
    fn load_resolves_relative_secret_paths_against_config_dir() {
        let dir = std::env::temp_dir().join(format!(
            "warren-cfg-relpaths-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_file = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_file,
            r#"{
              "alerts": { "ntfy": { "url": "https://ntfy.example", "topic": "dns", "token_file": "ntfy.token" } },
              "providers": { "pangolin": { "api_key_file": "secrets/pangolin.key" } }
            }"#,
        )
        .unwrap();
        let cfg = Config::load(&cfg_file).unwrap();
        assert_eq!(
            cfg.alerts.ntfy.as_ref().unwrap().token_file.as_deref(),
            Some(dir.join("ntfy.token").as_path())
        );
        assert_eq!(
            cfg.providers
                .pangolin
                .as_ref()
                .unwrap()
                .api_key_file
                .as_deref(),
            Some(dir.join("secrets/pangolin.key").as_path())
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validates_core_dns_parity_and_shared_contract_configs() {
        use super::{WebhookConfig, WebhookFormat, resolve_webhook_paths};
        use std::path::Path;

        // LocalQueryLogConfig defaults
        let def = Config::default();
        assert!(!def.querylog.enabled);
        assert_eq!(def.querylog.max_entries, 50_000);
        assert!(!def.querylog.persist);

        // WebhookConfig + WebhookFormat round-trip & relative path resolution
        let mut wh: WebhookConfig = serde_json::from_str(
            r#"{"url":"https://hooks.example/x","format":"discord","token_file":"secrets/wh.tok","headers":{"X-Custom":"1"}}"#,
        )
        .unwrap();
        assert_eq!(wh.format, WebhookFormat::Discord);
        resolve_webhook_paths(std::slice::from_mut(&mut wh), Path::new("/etc/warren"));
        assert_eq!(
            wh.token_file.as_deref(),
            Some(Path::new("/etc/warren/secrets/wh.tok"))
        );

        // Reject invalid block_qtypes, unknown upstream pool, custom_ip without IPs, bad ECS prefix
        assert!(
            Config::from_jsonc(
                r#"{"blocking":{"groups":[{"name":"g","clients":["10.0.0.0/8"],"block_qtypes":["NOTATYPE"]}]}}"#,
                "t.jsonc"
            )
            .is_err()
        );
        assert!(
            Config::from_jsonc(
                r#"{"blocking":{"groups":[{"name":"g","clients":["10.0.0.0/8"],"upstream":"missing"}]}}"#,
                "t.jsonc"
            )
            .is_err()
        );
        assert!(
            Config::from_jsonc(r#"{"blocking":{"response_mode":"custom_ip"}}"#, "t.jsonc").is_err()
        );
        assert!(
            Config::from_jsonc(
                r#"{"upstream":{"ecs":{"enabled":true,"ipv4_prefix":33}}}"#,
                "t.jsonc"
            )
            .is_err()
        );
        assert!(
            Config::from_jsonc(
                r#"{"blocking":{"groups":[{"name":"g","clients":["10.0.0.0/8"],"audit_lists":["unknown"]}]}}"#,
                "t.jsonc"
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod zone_config_tests {
    use super::*;

    #[test]
    fn default_config_has_empty_zones_and_tsig_keys() {
        let cfg = Config::default();
        assert!(cfg.zones.is_empty());
        assert!(cfg.tsig_keys.is_empty());
    }

    #[test]
    fn valid_zones_and_tsig_keys_parse_and_resolve_relative_paths() {
        let dir = std::env::temp_dir().join(format!(
            "warren-zones-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_file = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_file,
            r#"{
              "tsig_keys": [
                { "name": "xfer-key", "algorithm": "hmac-sha256", "secret": "dGVzdC1zZWNyZXQ=" },
                { "name": "file-key", "algorithm": "hmac-sha512", "secret_file": "secrets/tsig.key" }
              ],
              "zones": [
                {
                  "name": "example.com",
                  "kind": "primary",
                  "file": "zones/example.com.zone",
                  "allow_transfer": [{ "cidr": "192.0.2.0/24", "tsig_key": "xfer-key" }],
                  "also_notify": [{ "addr": "192.0.2.2", "tsig_key": "xfer-key" }],
                  "allow_update": [{ "tsig_key": "file-key" }],
                  "dnssec": {
                    "enabled": true,
                    "algorithm": "ed25519",
                    "nsec3": true,
                    "nsec3_iterations": 10,
                    "nsec3_salt_len": 8,
                    "sig_validity_days": 14,
                    "resign_before_days": 3,
                    "key_dir": "keys/example.com"
                  }
                },
                {
                  "name": "sec.example.net",
                  "kind": "secondary",
                  "primaries": ["192.0.2.10", "192.0.2.11:5353"],
                  "primary_tsig": "xfer-key"
                }
              ]
            }"#,
        )
        .unwrap();

        let cfg = Config::load(&cfg_file).unwrap();
        assert_eq!(cfg.tsig_keys.len(), 2);
        assert_eq!(cfg.tsig_keys[0].algorithm, TsigAlgorithm::HmacSha256);
        assert_eq!(cfg.tsig_keys[1].algorithm, TsigAlgorithm::HmacSha512);
        assert_eq!(
            cfg.tsig_keys[1].secret_file.as_deref(),
            Some(dir.join("secrets/tsig.key").as_path())
        );
        assert_eq!(cfg.zones.len(), 2);
        assert_eq!(
            cfg.zones[0].file.as_deref(),
            Some(dir.join("zones/example.com.zone").as_path())
        );
        assert_eq!(
            cfg.zones[0].dnssec.key_dir.as_deref(),
            Some(dir.join("keys/example.com").as_path())
        );
        assert_eq!(cfg.zones[0].dnssec.algorithm, DnssecAlgorithm::Ed25519);
        assert_eq!(cfg.zones[1].kind, ZoneKind::Secondary);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validates_tsig_and_zone_errors() {
        let bad_cases = [
            // Duplicate TSIG key
            r#"{"tsig_keys":[{"name":"k","secret":"YWJj"},{"name":"k","secret":"ZGVm"}]}"#,
            // Multiple secret sources
            r#"{"tsig_keys":[{"name":"k","secret":"YWJj","secret_env":"VAR"}]}"#,
            // No secret source
            r#"{"tsig_keys":[{"name":"k"}]}"#,
            // Invalid base64 secret
            r#"{"tsig_keys":[{"name":"k","secret":"not!valid!base64"}]}"#,
            // Duplicate normalized zone name
            r#"{"zones":[{"name":"example.com"},{"name":"EXAMPLE.COM."}]}"#,
            // Secondary without primaries
            r#"{"zones":[{"name":"sec.example","kind":"secondary"}]}"#,
            // Stub without primaries
            r#"{"zones":[{"name":"stub.example","kind":"stub"}]}"#,
            // Invalid primary IP
            r#"{"zones":[{"name":"stub.example","kind":"stub","primaries":["not-an-ip"]}]}"#,
            // Unknown primary_tsig
            r#"{"zones":[{"name":"sec.example","kind":"secondary","primaries":["10.0.0.1"],"primary_tsig":"missing"}]}"#,
            // Empty allow_transfer entry
            r#"{"zones":[{"name":"a.example","allow_transfer":[{}]}]}"#,
            // Bad allow_transfer CIDR
            r#"{"zones":[{"name":"a.example","allow_transfer":[{"cidr":"999.0.0.0/24"}]}]}"#,
            // Unknown allow_update tsig_key
            r#"{"zones":[{"name":"a.example","allow_update":[{"tsig_key":"missing"}]}]}"#,
            // Bad also_notify addr
            r#"{"zones":[{"name":"a.example","also_notify":[{"addr":"bad-addr"}]}]}"#,
            // Unknown also_notify tsig_key
            r#"{"zones":[{"name":"a.example","also_notify":[{"addr":"10.0.0.1","tsig_key":"missing"}]}]}"#,
            // DNSSEC sig_validity_days <= resign_before_days when enabled
            r#"{"zones":[{"name":"a.example","dnssec":{"enabled":true,"sig_validity_days":3,"resign_before_days":3}}]}"#,
            // DNSSEC salt len > 32
            r#"{"zones":[{"name":"a.example","dnssec":{"nsec3_salt_len":33}}]}"#,
            // DNSSEC iterations > 100
            r#"{"zones":[{"name":"a.example","dnssec":{"nsec3_iterations":101}}]}"#,
        ];

        for case in bad_cases {
            assert!(
                Config::from_jsonc(case, "bad.jsonc").is_err(),
                "expected error for: {case}"
            );
        }
    }

    #[test]
    fn validates_view_scoped_zones_and_xot_primaries() {
        // Distinct scopes for the same zone apex (view-scoped, client-scoped, and default unscoped) are valid.
        let cfg = Config::from_jsonc(
            r#"{
              "views": [
                { "name": "lan", "clients": ["192.168.0.0/16"] },
                { "name": "vpn", "clients": ["100.64.0.0/10"] }
              ],
              "zones": [
                { "name": "example.com", "views": ["lan"] },
                { "name": "EXAMPLE.COM.", "clients": ["10.0.0.0/8"] },
                { "name": "example.com" },
                {
                  "name": "sec.example.net",
                  "kind": "secondary",
                  "primaries": [
                    "tls://192.0.2.10#ns1.example.net",
                    "tls://192.0.2.11:8853",
                    "tls://[::1]:853#v6.example.net",
                    "tcp://192.0.2.12:5353",
                    "192.0.2.13"
                  ]
                },
                {
                  "name": "stub.example.net",
                  "kind": "stub",
                  "primaries": ["tcp://10.0.0.53", "10.0.0.54:5353"]
                }
              ]
            }"#,
            "scoped.jsonc",
        )
        .unwrap();
        assert_eq!(cfg.zones.len(), 5);
        assert_eq!(cfg.zones[0].views, vec!["lan"]);
        assert_eq!(cfg.zones[1].clients, vec!["10.0.0.0/8"]);

        // Direct parse_zone_primary checks.
        let p1 = parse_zone_primary("tls://192.0.2.10#ns1.example.net").unwrap();
        assert_eq!(p1.addr, "192.0.2.10:853".parse().unwrap());
        assert_eq!(p1.tls_sni.as_deref(), Some("ns1.example.net"));

        let p2 = parse_zone_primary("tls://192.0.2.11:8853").unwrap();
        assert_eq!(p2.addr, "192.0.2.11:8853".parse().unwrap());
        assert_eq!(p2.tls_sni.as_deref(), Some("192.0.2.11"));

        let p3 = parse_zone_primary("tls://[::1]").unwrap();
        assert_eq!(p3.addr, "[::1]:853".parse().unwrap());
        assert_eq!(p3.tls_sni.as_deref(), Some("::1"));

        let p4 = parse_zone_primary("tcp://192.0.2.12").unwrap();
        assert_eq!(p4.addr, "192.0.2.12:53".parse().unwrap());
        assert_eq!(p4.tls_sni, None);

        // Invalid cases must be rejected.
        let bad = [
            // Unknown view name
            r#"{"zones":[{"name":"example.com","views":["missing"]}]}"#,
            // Invalid client CIDR
            r#"{"zones":[{"name":"example.com","clients":["not-a-cidr"]}]}"#,
            // Duplicate exact scoped zone (even with reordered views/clients)
            r#"{
              "views": [{"name":"a","clients":["10.0.0.0/8"]},{"name":"b","clients":["172.16.0.0/12"]}],
              "zones": [
                {"name":"example.com","views":["a","b"],"clients":["192.168.1.0/24","192.168.2.0/24"]},
                {"name":"EXAMPLE.COM.","views":["b","a"],"clients":["192.168.2.0/24","192.168.1.0/24"]}
              ]
            }"#,
            // tls:// rejected on Stub zone
            r#"{"zones":[{"name":"stub.example","kind":"stub","primaries":["tls://192.0.2.1#ns1.example"]}]}"#,
            // Empty SNI fragment
            r#"{"zones":[{"name":"sec.example","kind":"secondary","primaries":["tls://192.0.2.1#"]}]}"#,
            // Hostname instead of literal IP in tls://
            r#"{"zones":[{"name":"sec.example","kind":"secondary","primaries":["tls://ns1.example.com:853"]}]}"#,
        ];
        for case in bad {
            assert!(
                Config::from_jsonc(case, "bad-scoped.jsonc").is_err(),
                "expected error for: {case}"
            );
        }
    }

    #[test]
    fn validates_api_cors_origins_and_session_secret() {
        for ok_origin in [
            "https://warren.example.com",
            "https://warren.example.com:8443",
            "http://localhost:5173",
            "http://127.0.0.1:8053",
            "http://[::1]:8053",
            "http://ui.example",
        ] {
            let cfg = format!(r#"{{"api":{{"cors_origins":[{ok_origin:?}]}}}}"#);
            Config::from_jsonc(&cfg, "ok.jsonc")
                .unwrap_or_else(|e| panic!("expected valid cors_origin {ok_origin:?}: {e}"));
        }

        for bad_origin in [
            "*",
            "https://*.example.com",
            "http://*",
            "",
            "null",
            "example.com",
            "https://",
            "https://example.com/",
            "https://example.com/path",
            "https://user@example.com",
            "https://example.com:0",
            "https://example.com:notaport",
            "http://[not-ipv6]:8053",
        ] {
            let cfg = format!(r#"{{"api":{{"cors_origins":[{bad_origin:?}]}}}}"#);
            let err = Config::from_jsonc(&cfg, "bad.jsonc").expect_err(&format!(
                "expected cors_origin {bad_origin:?} to be rejected"
            ));
            assert!(
                format!("{err:#}").contains("api.cors_origins"),
                "unexpected error for {bad_origin:?}: {err:#}"
            );
        }

        for bad_secret in [
            r#"{"api":{"session_secret":{}}}"#,
            r#"{"api":{"session_secret":{"file":"a","env":"B"}}}"#,
            r#"{"api":{"session_secret":{"file":""}}}"#,
            r#"{"api":{"session_secret":{"env":"   "}}}"#,
            r#"{"api":{"session_secret":"inline-secret"}}"#,
        ] {
            assert!(
                Config::from_jsonc(bad_secret, "bad-secret.jsonc").is_err(),
                "expected error for: {bad_secret}"
            );
        }
    }
}

#[cfg(test)]
mod dnscrypt_and_recursor_config_tests {
    use super::*;

    /// Valid Anonymized DNSCrypt relay stamp (protocol 0x81, 137.74.223.234:443).
    const VALID_RELAY_STAMP: &str = "sdns://gQ4xMzcuNzQuMjIzLjIzNA";
    /// Valid DNSCrypt resolver stamp (protocol 0x01, Quad9) — NOT a relay stamp.
    const RESOLVER_STAMP: &str = "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0";

    #[test]
    fn defaults_and_backward_compatible_deserialization() {
        let cfg = Config::from_jsonc("{}", "empty.jsonc").unwrap();
        assert_eq!(
            cfg.upstream.recursor.qname_minimization,
            QNameMinimizationMode::Relaxed
        );
        assert!(!cfg.upstream.recursor.case_randomization);
        assert!(cfg.upstream.recursor.opportunistic_encryption);
        assert_eq!(cfg.upstream.recursor.reprime_interval_secs, 21_600);
        assert_eq!(cfg.upstream.recursor.max_outbound_qps, 0);
        assert!(cfg.upstream.recursor.is_default());

        assert!(cfg.upstream.dnscrypt.relays.is_empty());
        assert!(cfg.upstream.dnscrypt.routes.is_empty());
        assert!(!cfg.upstream.dnscrypt.require_anonymized);
        assert_eq!(cfg.upstream.dnscrypt.cert_refresh_secs, 14_400);
        assert!(cfg.upstream.dnscrypt.resolvers_url.is_none());
        assert!(cfg.upstream.dnscrypt.relays_url.is_none());
        assert!(cfg.upstream.dnscrypt.is_default());
    }

    #[test]
    fn recursor_new_fields_parse_and_validate() {
        let cfg = Config::from_jsonc(
            r#"{
              "upstream": {
                "mode": "recursive",
                "recursor": {
                  "qname_minimization": "strict",
                  "case_randomization": true,
                  "opportunistic_encryption": false,
                  "reprime_interval_secs": 3600,
                  "max_outbound_qps": 250
                }
              }
            }"#,
            "recursor.jsonc",
        )
        .unwrap();
        assert_eq!(
            cfg.upstream.recursor.qname_minimization,
            QNameMinimizationMode::Strict
        );
        assert!(cfg.upstream.recursor.case_randomization);
        assert!(!cfg.upstream.recursor.opportunistic_encryption);
        assert_eq!(cfg.upstream.recursor.reprime_interval_secs, 3600);
        assert_eq!(cfg.upstream.recursor.max_outbound_qps, 250);

        // 0 disables periodic re-priming and is valid.
        let disabled = Config::from_jsonc(
            r#"{"upstream":{"recursor":{"reprime_interval_secs":0}}}"#,
            "recursor-zero.jsonc",
        )
        .unwrap();
        assert_eq!(disabled.upstream.recursor.reprime_interval_secs, 0);

        // 1..=59 must be rejected.
        for bad in [1, 30, 59] {
            let err = Config::from_jsonc(
                &format!(r#"{{"upstream":{{"recursor":{{"reprime_interval_secs":{bad}}}}}}}"#),
                "bad-reprime.jsonc",
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("reprime_interval_secs"),
                "unexpected error for {bad}: {err:#}"
            );
        }
    }

    #[test]
    fn dnscrypt_config_validation() {
        // Valid relay stamps, routes (stamp, "direct", "DIRECT", empty list), cert_refresh_secs, URLs.
        let ok = Config::from_jsonc(
            &format!(
                r#"{{
                  "upstream": {{
                    "dnscrypt": {{
                      "relays": ["{VALID_RELAY_STAMP}"],
                      "routes": {{
                        "{RESOLVER_STAMP}": ["{VALID_RELAY_STAMP}"],
                        "2.dnscrypt-cert.quad9.net": ["DIRECT"],
                        "2.dnscrypt.default.ns1.adguard.com": ["direct"],
                        "bypass.example": []
                      }},
                      "require_anonymized": true,
                      "cert_refresh_secs": 300,
                      "resolvers_url": "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md",
                      "relays_url": "http://127.0.0.1:8080/relays.md"
                    }}
                  }}
                }}"#
            ),
            "dnscrypt-ok.jsonc",
        )
        .unwrap();
        assert_eq!(ok.upstream.dnscrypt.relays, vec![VALID_RELAY_STAMP]);
        assert!(ok.upstream.dnscrypt.require_anonymized);
        assert_eq!(ok.upstream.dnscrypt.cert_refresh_secs, 300);

        // Reject non-relay (0x01 resolver) stamp in relays.
        let err = Config::from_jsonc(
            &format!(r#"{{"upstream":{{"dnscrypt":{{"relays":["{RESOLVER_STAMP}"]}}}}}}"#),
            "bad-relay.jsonc",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("0x81"), "{err:#}");

        // Reject non-relay stamp in routes.
        assert!(
            Config::from_jsonc(
                &format!(
                    r#"{{"upstream":{{"dnscrypt":{{"routes":{{"quad9":["{RESOLVER_STAMP}"]}}}}}}}}"#
                ),
                "bad-route.jsonc",
            )
            .is_err()
        );

        // Reject cert_refresh_secs < 300 (including 0).
        for bad in [0, 1, 299] {
            let err = Config::from_jsonc(
                &format!(r#"{{"upstream":{{"dnscrypt":{{"cert_refresh_secs":{bad}}}}}}}"#),
                "bad-refresh.jsonc",
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("cert_refresh_secs"),
                "unexpected error for {bad}: {err:#}"
            );
        }

        // Reject bad resolvers_url / relays_url.
        for bad_url in [
            "ftp://example.com/resolvers.md",
            "https://",
            "https:///no-host.md",
            "not-a-url",
        ] {
            assert!(
                Config::from_jsonc(
                    &format!(r#"{{"upstream":{{"dnscrypt":{{"resolvers_url":{bad_url:?}}}}}}}"#),
                    "bad-url.jsonc",
                )
                .is_err(),
                "expected resolvers_url {bad_url:?} to fail"
            );
            assert!(
                Config::from_jsonc(
                    &format!(r#"{{"upstream":{{"dnscrypt":{{"relays_url":{bad_url:?}}}}}}}"#),
                    "bad-url.jsonc",
                )
                .is_err(),
                "expected relays_url {bad_url:?} to fail"
            );
        }

        // Direct validate_dnscrypt_relay_stamp checks.
        assert!(upstream_spec::validate_dnscrypt_relay_stamp(VALID_RELAY_STAMP).is_ok());
        assert!(upstream_spec::validate_dnscrypt_relay_stamp(RESOLVER_STAMP).is_err());
        assert!(upstream_spec::validate_dnscrypt_relay_stamp("not-a-stamp").is_err());
        assert!(upstream_spec::validate_dnscrypt_relay_stamp("sdns://!!!").is_err());
    }
}

fn validate_http_url(field: &str, raw: &str) -> Result<()> {
    let uri: http::Uri = raw
        .parse()
        .with_context(|| format!("{field}: invalid URL {raw:?}"))?;
    let scheme = uri.scheme_str().unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        bail!("{field}: URL {raw:?} must use http:// or https://");
    }
    if uri.host().unwrap_or_default().is_empty() {
        bail!("{field}: URL {raw:?} must include a host");
    }
    Ok(())
}

fn validate_cors_origin(origin: &str) -> Result<()> {
    if origin.contains('*') {
        bail!(
            "api.cors_origins: wildcard origin {origin:?} is not allowed; specify explicit origins (e.g. `https://example.com`, or `http://localhost:5173` / `http://127.0.0.1:8053` / `http://[::1]:8053` for local dev)"
        );
    }
    let Some(authority) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        bail!(
            "api.cors_origins: invalid origin {origin:?}; expected an explicit `https://` or `http://` origin (e.g. `https://example.com`, or `http://localhost:5173` for local dev)"
        );
    };
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        bail!(
            "api.cors_origins: invalid origin {origin:?}; must be `scheme://host[:port]` with no path, query, fragment, or whitespace"
        );
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            bail!("api.cors_origins: invalid IPv6 host in origin {origin:?}");
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("api.cors_origins: invalid IPv6 host in origin {origin:?}");
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            bail!("api.cors_origins: invalid authority in origin {origin:?}");
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        bail!("api.cors_origins: missing host in origin {origin:?}");
    }
    if let Some(p) = port {
        let parsed: u16 = p
            .parse()
            .map_err(|_| anyhow::anyhow!("api.cors_origins: invalid port in origin {origin:?}"))?;
        if parsed == 0 {
            bail!("api.cors_origins: port must be non-zero in origin {origin:?}");
        }
    }
    Ok(())
}
