//! `plugins: [...]` config entries.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// Unique plugin name (`[a-z0-9_-]`). Rules publish as provider `plugin:<name>`.
    pub name: String,
    /// Component file (`.wasm`, WASI 0.2 component). Relative paths resolve against the
    /// config directory (or the config file's directory).
    pub path: PathBuf,
    /// Expected SHA-256 (hex) of the file. Optional, but verified when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub capabilities: CapabilitiesConfig,
    /// Secrets handed to the plugin via `host.secret(name)`. Never put secret values in `config`.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSource>,
    #[serde(default)]
    pub limits: LimitsConfig,
    /// What a failing hot hook (error, timeout, trap, open breaker) does to the query:
    /// `fail_open` continues as if the plugin passed, `fail_closed` answers SERVFAIL.
    #[serde(default)]
    pub failure: FailurePolicy,
    /// Plugin-specific config, validated against the plugin's `config-schema` at load.
    #[serde(default = "empty_object")]
    #[schemars(with = "serde_json::Map<String, serde_json::Value>")]
    pub config: serde_json::Value,
}

fn yes() -> bool {
    true
}

fn empty_object() -> serde_json::Value {
    serde_json::Value::Object(Default::default())
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    #[default]
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct HooksConfig {
    /// `rules.refresh` timer (default 60 s when the plugin exports `rules`).
    pub rules: Option<RulesHook>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RulesHook {
    /// Seconds between `refresh` calls.
    pub interval_secs: u64,
    /// Ignore the on-disk rule cache at startup when older than this. Unset: no expiry.
    pub cache_max_age_secs: Option<u64>,
}

impl Default for RulesHook {
    fn default() -> Self {
        Self { interval_secs: 60, cache_max_age_secs: None }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CapabilitiesConfig {
    /// Hosts reachable through `wasi:http` (`host` or `host:port`, case-insensitive).
    /// Everything else is denied with `HTTP-request-denied`.
    pub allow_http: Vec<String>,
    /// Enable the persistent key/value store (`state_dir/plugins/<name>/kv.json`).
    pub kv: bool,
    /// `wasi:sockets` TCP/UDP destinations as `host:port` (IP literal or name, resolved at load).
    /// Empty = no sockets. Name lookup from inside the plugin is never available.
    pub allow_net: Vec<String>,
    /// Allow `dns.resolve` (lookups through this server's pipeline, plugins not re-entered).
    pub dns_resolve: bool,
}

/// Where a secret comes from: exactly one of `file` or `env`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretSource {
    /// File path (relative to the config directory). Trailing whitespace is trimmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Environment variable of the warren process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Max linear memory per instance.
    pub memory_mb: u64,
    /// Wall-clock limit for one background call (init + refresh), including HTTP.
    pub bg_timeout_ms: u64,
    /// Optional fuel (instruction budget) per call. Unset: unlimited (timeout still applies).
    pub fuel: Option<u64>,
    /// Deadline for one hot hook call (request.*, response.post), microseconds.
    pub hot_timeout_us: u64,
    /// Pre-instantiated instances kept for hot hooks (concurrent calls beyond this create
    /// temporary instances).
    pub instances: usize,
    /// Consecutive hot-call failures that open the circuit breaker.
    pub breaker_failures: u32,
    /// Seconds the breaker stays open (hooks skipped, `failure` policy applied, alert sent).
    pub breaker_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self { memory_mb: 64, bg_timeout_ms: 10_000, fuel: None, hot_timeout_us: 2000, instances: 4, breaker_failures: 5, breaker_secs: 30 }
    }
}

impl PluginConfig {
    pub fn validate(&self) -> Result<()> {
        let n = &self.name;
        if n.is_empty() || !n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
            bail!("plugin {n:?}: name must be non-empty [a-z0-9_-]");
        }
        if let Some(h) = &self.sha256
            && (h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()))
        {
            bail!("plugin {n}: sha256 must be 64 hex chars");
        }
        if self.hooks.rules.as_ref().is_some_and(|r| r.interval_secs == 0) {
            bail!("plugin {n}: hooks.rules.interval_secs must be > 0");
        }
        for (k, s) in &self.secrets {
            if s.file.is_some() == s.env.is_some() {
                bail!("plugin {n}: secret {k}: set exactly one of `file` or `env`");
            }
        }
        let l = &self.limits;
        if l.memory_mb == 0 || l.bg_timeout_ms == 0 || l.hot_timeout_us == 0 || l.instances == 0 || l.breaker_failures == 0 {
            bail!("plugin {n}: limits.memory_mb, bg_timeout_ms, hot_timeout_us, instances and breaker_failures must be > 0");
        }
        if l.instances > 64 {
            bail!("plugin {n}: limits.instances must be <= 64");
        }
        for a in &self.capabilities.allow_net {
            match a.rsplit_once(':') {
                Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0) => {}
                _ => bail!("plugin {n}: allow_net entry {a:?} must be host:port"),
            }
        }
        if !self.config.is_object() {
            bail!("plugin {n}: `config` must be an object");
        }
        Ok(())
    }
}
