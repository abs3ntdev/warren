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

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct HooksConfig {
    /// `rules.refresh` timer. Required for rule-provider plugins.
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
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self { memory_mb: 64, bg_timeout_ms: 10_000, fuel: None }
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
        if self.enabled && self.hooks.rules.is_none() {
            bail!("plugin {n}: no hooks configured (phase 1 supports `hooks.rules`)");
        }
        if self.hooks.rules.as_ref().is_some_and(|r| r.interval_secs == 0) {
            bail!("plugin {n}: hooks.rules.interval_secs must be > 0");
        }
        for (k, s) in &self.secrets {
            if s.file.is_some() == s.env.is_some() {
                bail!("plugin {n}: secret {k}: set exactly one of `file` or `env`");
            }
        }
        if self.limits.memory_mb == 0 || self.limits.bg_timeout_ms == 0 {
            bail!("plugin {n}: limits.memory_mb and limits.bg_timeout_ms must be > 0");
        }
        if !self.config.is_object() {
            bail!("plugin {n}: `config` must be an object");
        }
        Ok(())
    }
}
