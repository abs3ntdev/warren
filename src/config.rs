//! TOML configuration (single file or directory of `*.toml` fragments).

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
    /// Static split-DNS rewrites. Most specific wins (exact > longer wildcard).
    #[serde(default)]
    pub rewrites: Vec<RewriteConfig>,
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:53".parse().unwrap()],
            control_socket: "/run/splitdns/control.sock".into(),
            http_listen: Some("127.0.0.1:8053".parse().unwrap()),
            state_dir: "/var/lib/splitdns".into(),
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
}

impl Default for AclConfig {
    fn default() -> Self {
        Self {
            allow: ["127.0.0.1/32", "::1/128", "192.168.0.0/16", "100.64.0.0/10"]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect(),
            drop_any: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamConfig {
    /// Upstream URLs raced in parallel: `udp://1.1.1.1:53`, `tcp://...`, `tls://1.1.1.1:853#cloudflare-dns.com`.
    pub servers: Vec<String>,
    pub timeout_ms: u64,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                "tls://1.1.1.1:853#cloudflare-dns.com".into(),
                "tls://9.9.9.9:853#dns.quad9.net".into(),
            ],
            timeout_ms: 3000,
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
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwarderConfig {
    pub zone: String,
    /// Upstream URLs (same syntax as `upstream.servers`); bare `ip` or `ip:port` means UDP.
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct BlockingConfig {
    pub enabled: bool,
    /// TTL of the synthetic NXDOMAIN (SOA minimum).
    pub nxdomain_ttl: u32,
    /// List refresh interval.
    pub refresh_secs: u64,
    /// Named domain lists referenced by groups.
    pub lists: BTreeMap<String, ListConfig>,
    /// Client groups; the longest matching CIDR selects the group.
    pub groups: Vec<GroupConfig>,
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            nxdomain_ttl: 30,
            refresh_secs: 86_400,
            lists: BTreeMap::new(),
            groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    /// HTTP(S) URL of a domain list (plain, hosts, `*.domain` or `||domain^` formats).
    #[serde(default)]
    pub url: Option<String>,
    /// Local file path alternative to `url`.
    #[serde(default)]
    pub path: Option<PathBuf>,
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
    /// Names are `<label splitdns.host or container name>.<suffix>`.
    pub suffix: String,
    #[schemars(with = "Vec<IpAddr>")]
    pub answer: Vec<IpAddr>,
    pub ttl: u32,
    pub refresh_secs: u64,
    /// Opt-in: write a Caddy `map` snippet (`{local_services}`) to this file on change.
    pub caddy_map_out: Option<PathBuf>,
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
        }
    }
}

fn yes() -> bool {
    true
}

/// Same merge rule `Config::load` applies to directory fragments.
pub fn merge_values(a: &mut toml::Value, b: toml::Value) {
    merge(a, b)
}

/// Recursively merge `b` into `a`: tables merge, arrays concatenate, scalars override.
fn merge(a: &mut toml::Value, b: toml::Value) {
    match (a, b) {
        (toml::Value::Table(a), toml::Value::Table(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (toml::Value::Array(a), toml::Value::Array(b)) => a.extend(b),
        (a, b) => *a = b,
    }
}

impl Config {
    /// Load from a file or a directory (all `*.toml` merged in lexical order).
    pub fn load(path: &Path) -> Result<Self> {
        let files: Vec<PathBuf> = if path.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(path)
                .with_context(|| format!("reading {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "toml"))
                .collect();
            v.sort();
            v
        } else {
            vec![path.to_path_buf()]
        };
        if files.is_empty() {
            bail!("no *.toml files in {}", path.display());
        }
        let mut merged = toml::Value::Table(Default::default());
        for f in files {
            let s = std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
            let v: toml::Value = toml::from_str(&s).with_context(|| format!("parsing {}", f.display()))?;
            merge(&mut merged, v);
        }
        let cfg: Config = merged.try_into().context("invalid config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml(s: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        for r in &self.rewrites {
            let action = r.action.unwrap_or(RewriteAction::Answer);
            if action == RewriteAction::Answer && r.answer.is_none() {
                bail!("rewrite {}: needs `answer` or `action = \"upstream\"`", r.name);
            }
            if r.name.trim_start_matches("*.").contains('*') {
                bail!("rewrite {}: only a leading `*.` wildcard is supported", r.name);
            }
        }
        for s in self.upstream.servers.iter().chain(self.forwarders.iter().flat_map(|f| f.servers.iter())) {
            crate::upstream::Upstream::parse(s).with_context(|| format!("upstream {s}"))?;
        }
        for g in &self.blocking.groups {
            for l in &g.lists {
                if !self.blocking.lists.contains_key(l) {
                    bail!("group {}: unknown list {l}", g.name);
                }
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
        Ok(())
    }
}

pub fn schema_json() -> String {
    serde_json::to_string_pretty(&schemars::schema_for!(Config)).unwrap()
}
