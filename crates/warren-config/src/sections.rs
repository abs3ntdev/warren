//! Rate-limiting, bypass, search-leaks, TLS, ACME, and DNSSEC-check config structs.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::names::normalize;

// ---------------------------------------------------------------------------
// Rate limiting (`ratelimit`)
// ---------------------------------------------------------------------------

/// What to answer a client that is over its rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAction {
    /// Send nothing (cheapest, the client times out and retries).
    #[default]
    Drop,
    /// Answer REFUSED.
    Refused,
    /// Answer an empty response with TC=1 so real resolvers retry over TCP (spoofed sources
    /// cannot). UDP only: stream transports (TCP/DoT/DoH/DoQ) get REFUSED.
    Truncate,
}

/// Per-client token bucket. Off by default; when enabled: 200 qps, burst 400, LAN ranges not limited.
///
/// Off by default because the zero-lookup-regression rule is measured in instructions
/// (cachegrind, `benches/lookup.rs`, base 15,560 instr/lookup): disabled costs +13 (one atomic
/// load), enabled costs +37 for LAN clients and +285 for limited (public/tailnet) clients.
/// Turn it on for nodes whose listeners are reachable from the internet or a tailnet.
///
/// 200 qps sustained is ~10x what a busy household client produces (a browser cold start or
/// a smart TV boot is a burst of 50 to 150 names, absorbed by `burst`), so legitimate clients
/// never hit it, while a looping device, a compromised tailnet node or a reflection flood on an
/// exposed listener is capped. Private ranges (RFC 1918, loopback, link-local, ULA) skip the
/// limiter unless `limit_private`; literal-IP `cluster.peers` are always exempt (sibling nodes
/// legitimately aggregate many clients).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// Sustained queries per second per client IP.
    pub qps: f64,
    /// Bucket size: queries a client may send at once after being idle.
    pub burst: f64,
    /// Client CIDRs never limited (loopback and literal-IP `cluster.peers` are added automatically).
    #[schemars(with = "Vec<String>")]
    pub exempt: Vec<IpNet>,
    /// `drop` (default), `refused` or `truncate` (TC=1, UDP only).
    pub action: RateLimitAction,
    /// Tracked clients (fixed table, 48 bytes each, rounded up to a power of two).
    /// Idle clients are evicted first.
    pub max_clients: usize,
    /// Also limit RFC 1918 / loopback / link-local / ULA clients (default false: the LAN is trusted).
    /// 100.64.0.0/10 (CGNAT, tailnet) is always limited.
    pub limit_private: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            qps: 200.0,
            burst: 400.0,
            exempt: vec![],
            action: RateLimitAction::Drop,
            max_clients: 16_384,
            limit_private: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Bypass (`bypass`)
// ---------------------------------------------------------------------------

/// `bypass`: traffic-vs-DNS cross-check settings. Flows come from plugins with
/// `hooks.flows: true`; without one the cross-check is off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct BypassConfig {
    /// Hosts that are warren itself or other DNS servers (IPs, CIDRs or MACs): never
    /// suspects. warren's listen / advertise addresses, literal `cluster.peers` and the
    /// `exclude` entries a flow plugin returns (e.g. network gateways) are added automatically.
    pub exclude: Vec<String>,
    pub traffic: TrafficConfig,
}

/// Traffic-vs-DNS cross-check (`GET /bypass`): each client's flows (from `hooks.flows` plugins)
/// are matched against warren's recent answers for that client (pg-querylog, plus the answer cache).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TrafficConfig {
    pub enabled: bool,
    /// Flows from the last N minutes.
    pub window_mins: u64,
    /// Upper bound on flows read per analysis (passed to plugins as `limit`, applied in total).
    pub max_flows: usize,
    /// Answers given to the client in the last N hours count as "resolved".
    pub dns_lookback_hours: u64,
    /// Extra DoH/DoT resolver addresses (IPs or CIDRs) on top of the built-in list.
    #[schemars(with = "Vec<String>")]
    pub doh_ips: Vec<IpNet>,
    /// Suspects below this score are listed under `dismissed`.
    pub min_score: u32,
    /// Reuse an analysis for this long (a flow source call can take a few seconds).
    pub cache_secs: u64,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_mins: 60,
            max_flows: 10_000,
            dns_lookback_hours: 24,
            doh_ips: vec![],
            min_score: 20,
            cache_secs: 60,
        }
    }
}

// ---------------------------------------------------------------------------
// Search leaks (`search_leaks`)
// ---------------------------------------------------------------------------

/// `search_leaks` config.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SearchLeaks {
    /// Local search suffixes clients append (e.g. `lan`, `home.arpa`). Empty = detection off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suffixes: Vec<String>,
    /// Answer leaked names with NXDOMAIN locally (no forwarder / upstream round trip). Off by
    /// default: detection only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub answer: bool,
    /// Negative TTL (SOA minimum) of those NXDOMAIN answers.
    pub negative_ttl: u32,
}

impl Default for SearchLeaks {
    fn default() -> Self {
        Self {
            suffixes: vec![],
            answer: false,
            negative_ttl: 3600,
        }
    }
}

impl SearchLeaks {
    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty() && !self.answer && self.negative_ttl == 3600
    }
}

// ---------------------------------------------------------------------------
// TLS / DDR / ACME (`server.tls`)
// ---------------------------------------------------------------------------

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Certificate names (SANs), e.g. `["dns.example.com"]`. Wildcards (`*.example.com`) work with DNS-01.
    pub domains: Vec<String>,
    /// Account contact email (optional).
    #[serde(default)]
    pub email: Option<String>,
    /// ACME directory. Default: Let's Encrypt production. Staging:
    /// `https://acme-staging-v02.api.letsencrypt.org/directory`.
    #[serde(default = "default_directory")]
    pub directory_url: String,
    /// Renew when the certificate expires within this many days.
    #[serde(default = "default_renew")]
    pub renew_before_days: u64,
    /// Seconds to wait after creating the TXT records before asking the CA to validate.
    #[serde(default = "default_propagation")]
    pub propagation_secs: u64,
    pub cloudflare: CloudflareConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// Name of the environment variable holding a Cloudflare API token with `Zone.DNS:Edit`.
    /// The token itself never goes in the config and is never logged.
    pub api_token_env: String,
    /// Zone ID. If omitted it is looked up by walking the domain's parent names.
    #[serde(default)]
    pub zone_id: Option<String>,
    /// API base URL (override for testing).
    #[serde(default = "default_cf_api")]
    pub api_url: String,
}

fn default_directory() -> String {
    LETSENCRYPT.into()
}
fn default_renew() -> u64 {
    30
}
fn default_propagation() -> u64 {
    20
}
pub fn default_cf_api() -> String {
    "https://api.cloudflare.com/client/v4".into()
}

impl AcmeConfig {
    pub fn validate(&self) -> Result<()> {
        if self.domains.is_empty() {
            bail!("acme.domains must not be empty");
        }
        if self.cloudflare.api_token_env.is_empty() {
            bail!("acme.cloudflare.api_token_env must name an environment variable");
        }
        Ok(())
    }
}

/// RFC 9462 Discovery of Designated Resolvers (`_dns.resolver.arpa` SVCB synthesis).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DdrConfig {
    pub enabled: bool,
    /// Designated resolver target hostname (e.g. `dns.example.com`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// IPv4 address hints (`ipv4hint`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<std::net::Ipv4Addr>,
    /// IPv6 address hints (`ipv6hint`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<std::net::Ipv6Addr>,
    /// Advertised DoT port (defaults to the first `dot_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dot_port: Option<u16>,
    /// Advertised DoH port (defaults to the first `doh_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_port: Option<u16>,
    /// Advertised DoQ port (defaults to the first `doq_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doq_port: Option<u16>,
    /// Advertised DoH URI template path (defaults to `doh_path` + `{?dns}`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
    /// TTL for synthesized `_dns.resolver.arpa` SVCB records (default 3600).
    pub ttl: u32,
}

impl Default for DdrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            dot_port: None,
            doh_port: None,
            doq_port: None,
            doh_path: None,
            ttl: 3600,
        }
    }
}

impl DdrConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `server.tls`: encrypted listeners and their certificate source.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// DNS-over-TLS listen addresses, e.g. `["0.0.0.0:853"]`.
    #[serde(default)]
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listen addresses (HTTP/1.1 and HTTP/2 over TLS), e.g. `["0.0.0.0:443"]`.
    #[serde(default)]
    pub doh_listen: Vec<SocketAddr>,
    /// DoH request path (GET `?dns=` and POST `application/dns-message`).
    #[serde(default = "default_doh_path")]
    pub doh_path: String,
    /// DNS-over-QUIC listen addresses (UDP), e.g. `["0.0.0.0:853"]`. Optional.
    #[serde(default)]
    pub doq_listen: Vec<SocketAddr>,
    /// DNS-over-HTTP/3 listen addresses (QUIC/UDP, ALPN `h3`), e.g. `["0.0.0.0:443"]`. Optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh3_listen: Vec<SocketAddr>,
    /// Pad EDNS0 responses on encrypted transports to a multiple of 468 bytes (RFC 7830 / RFC 8467).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub pad_responses: bool,
    /// PEM certificate chain. Polled every 10 s, swapped in on change. Exclusive with `acme`.
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1). Required with `cert_file`.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Obtain and renew the certificate via ACME DNS-01 with Cloudflare. Exclusive with `cert_file`.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// Extra per-listener ACL for the encrypted listeners. Clients outside these networks are
    /// dropped before the pipeline (which still applies the global `acl.allow`). Empty = global ACL only.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub acl: Vec<IpNet>,
    /// Reverse proxies whose `X-Forwarded-For` header is trusted on DoH requests (right-to-left).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<String>")]
    pub trusted_proxies: Vec<IpNet>,
    /// Enable per-client ID routing via DoH `/dns-query/<client-id>` or DoT/DoQ wildcard SNI.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_id: bool,
    /// RFC 9462 Discovery of Designated Resolvers (`_dns.resolver.arpa` SVCB responses).
    #[serde(default, skip_serializing_if = "DdrConfig::is_default")]
    pub ddr: DdrConfig,
}

pub fn default_doh_path() -> String {
    "/dns-query".into()
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

impl TlsConfig {
    /// True when at least one encrypted listener (DoT, DoH, DoQ, or DoH3) is configured.
    pub fn any_listener(&self) -> bool {
        !self.dot_listen.is_empty()
            || !self.doh_listen.is_empty()
            || !self.doq_listen.is_empty()
            || !self.doh3_listen.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        match (&self.cert_file, &self.key_file, &self.acme) {
            (Some(_), Some(_), None) | (None, None, Some(_)) => {}
            (None, None, None) => bail!("set `cert_file` + `key_file` or `acme`"),
            (Some(_), None, _) | (None, Some(_), _) => {
                bail!("`cert_file` and `key_file` go together")
            }
            (Some(_), Some(_), Some(_)) => bail!("`cert_file` and `acme` are mutually exclusive"),
        }
        if !self.doh_path.starts_with('/') {
            bail!("`doh_path` must start with `/`");
        }
        if let Some(a) = &self.acme {
            a.validate()?;
        }
        if self.ddr.enabled {
            let host = self
                .ddr
                .hostname
                .as_deref()
                .map(normalize)
                .unwrap_or_default();
            if host.is_empty() || hickory_proto::rr::Name::from_ascii(format!("{host}.")).is_err() {
                bail!("`ddr.hostname` must be a valid DNS hostname when `ddr.enabled` is true");
            }
            if let Some(p) = &self.ddr.doh_path
                && !p.starts_with('/')
            {
                bail!("`ddr.doh_path` must start with `/`");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Upstream DNSSEC check (`upstream.dnssec_check`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DnssecCheckConfig {
    pub enabled: bool,
    /// Seconds between checks (default 600).
    #[serde(alias = "interval")]
    pub interval_secs: u64,
    /// Seconds after start before the first check (default 30).
    pub initial_delay_secs: u64,
    /// Signed names a validating upstream must answer with AD=1.
    pub names: Vec<String>,
    /// Names with broken signatures a validating upstream must answer SERVFAIL.
    pub bad_names: Vec<String>,
    /// Per-query timeout in ms.
    pub timeout_ms: u64,
    /// Multiply the routing score of non-validating upstreams by `penalty` (default off).
    pub penalize: bool,
    pub penalty: f64,
}

impl Default for DnssecCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 600,
            initial_delay_secs: 30,
            names: vec!["isc.org.".into(), "ietf.org.".into()],
            bad_names: vec!["dnssec-failed.org.".into()],
            timeout_ms: 3000,
            penalize: false,
            penalty: 3.0,
        }
    }
}
