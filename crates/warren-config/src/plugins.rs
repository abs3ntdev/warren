//! `plugins: [...]` config entries and lightweight path/validation helpers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const FILTER: &str = "request.filter";
pub const RESOLVE: &str = "request.resolve";
pub const BLOCK: &str = "request.block";
pub const POST: &str = "response.post";
pub const RULES: &str = "rules.refresh";
pub const LOG: &str = "log.batch";
pub const BLOCKLIST: &str = "blocklist.fetch";
pub const EVENTS: &str = "events.on";
pub const CONTROL: &str = "control.call";

/// Valid hook names for `hooks.allow`.
pub const KNOWN_HOOKS: &[&str] = &[
    RULES, FILTER, RESOLVE, BLOCK, POST, LOG, BLOCKLIST, EVENTS, CONTROL,
];

/// Provider name in the rewrite store / status map.
pub fn provider_name(plugin: &str) -> String {
    format!("plugin:{plugin}")
}

/// Directory relative plugin paths and secret files resolve against.
pub fn base_dir(config_path: Option<&Path>) -> PathBuf {
    match config_path {
        Some(p) if p.is_dir() => p.to_path_buf(),
        Some(p) => p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ".".into()),
        None => ".".into(),
    }
}

pub fn resolve_path(base_dir: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

pub fn validate_sha256(sha: &str) -> Result<String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest (expected 64 hex chars)");
    }
    Ok(sha.to_ascii_lowercase())
}

/// Checked [`store_path`] that rejects malformed digests (preventing path traversal).
pub fn try_store_path(state_dir: &Path, sha: &str) -> Result<PathBuf> {
    let clean = validate_sha256(sha)?;
    Ok(state_dir
        .join("plugins")
        .join("store")
        .join(format!("{clean}.wasm")))
}

pub fn store_path(state_dir: &Path, sha: &str) -> PathBuf {
    try_store_path(state_dir, sha).expect("store_path requires a 64-char hex sha256")
}

/// Lowercase, no brackets, no trailing dot.
fn norm_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Parse an `allow_net` entry (`host:port`, `[v6]:port`).
pub fn parse_net_entry(e: &str) -> Option<(String, u16)> {
    let (h, p) = e.rsplit_once(':')?;
    let port = p.parse::<u16>().ok().filter(|p| *p != 0)?;
    let host = norm_host(h);
    (!host.is_empty() && !host.chars().any(char::is_whitespace)).then_some((host, port))
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// Unique plugin name (`[a-z0-9_-]`). Rules publish as provider `plugin:<name>`.
    pub name: String,
    /// Component file (`.wasm`, WASI 0.2 component). Relative paths resolve against the
    /// config directory (or the config file's directory). Exactly one of `path` / `source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// OCI reference (`ghcr.io/owner/warren-plugin-x:1.0.0`). Requires `sha256`: the module is
    /// pulled once into `state_dir/plugins/store/<sha256>.wasm` and verified against the pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Expected SHA-256 (hex) of the module. Optional for `path`, required for `source`.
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
    /// `query-log.batch` batching (used when the plugin exports `query-log`).
    pub log: LogHook,
    /// `blocklist-source.fetch` timer and target list (used when the plugin exports it).
    pub blocklist: Option<BlocklistHook>,
    /// The plugin is a traffic-flow source for the bypass cross-check: `GET /bypass` calls its
    /// `control("flows")` with `{since, until, limit, clients?}` and expects
    /// `{"flows": [{client, dst_ip, dst_port, proto, bytes, ts, sni?}], "exclude": [{addr, reason}]}`
    /// (see PLUGINS.md "Integrating your router/controller"). Request time only, never per query.
    pub flows: bool,
    /// Hooks this plugin may run, by name (`rules.refresh`, `request.filter`, `request.resolve`,
    /// `request.block`, `response.post`, `log.batch`, `blocklist.fetch`, `events.on`,
    /// `control.call`). Exports not listed are ignored at load, so they cost nothing per query.
    /// Unset: every hook the module exports (the web UI always writes an explicit list).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
}

impl HooksConfig {
    /// Whether hook `name` may run (see `allow`).
    pub fn allows(&self, name: &str) -> bool {
        self.allow
            .as_ref()
            .is_none_or(|a| a.iter().any(|h| h == name))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct BlocklistHook {
    /// Seconds between `fetch` calls.
    pub interval_secs: u64,
    /// Blocklist name groups reference in `blocking.groups[].lists` (default: the plugin name).
    pub list_name: Option<String>,
    /// Ignore the on-disk list cache at startup when older than this. Unset: no expiry.
    pub cache_max_age_secs: Option<u64>,
}

impl Default for BlocklistHook {
    fn default() -> Self {
        Self {
            interval_secs: 3600,
            list_name: None,
            cache_max_age_secs: None,
        }
    }
}

impl PluginConfig {
    /// Name of the blocklist this plugin feeds (`hooks.blocklist.list_name` or the plugin name).
    pub fn blocklist_name(&self) -> String {
        self.hooks
            .blocklist
            .as_ref()
            .and_then(|b| b.list_name.clone())
            .unwrap_or_else(|| self.name.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LogHook {
    /// Max events per `batch` call.
    pub batch_size: usize,
    /// Flush at least this often (milliseconds) when events are pending.
    pub flush_ms: u64,
    /// Bounded queue between the query path and the plugin. Full = drop (counted in
    /// `warren_plugin_log_dropped_total`); queries never wait.
    pub queue: usize,
    /// On-disk spool for batches the plugin rejects (e.g. its database is down), in MiB at
    /// `state_dir/plugins/<name>/log-spool.jsonl`. Replayed oldest first once the plugin accepts
    /// batches again; over the cap the oldest events are dropped (`spool_full`). 0 = off.
    pub spool_max_mb: u64,
    /// Seconds between replay attempts while the spool is non-empty and no new events arrive.
    pub spool_retry_secs: u64,
}

impl Default for LogHook {
    fn default() -> Self {
        Self {
            batch_size: 500,
            flush_ms: 1000,
            queue: 10_000,
            spool_max_mb: 0,
            spool_retry_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RulesHook {
    /// Seconds between `refresh` calls.
    pub interval_secs: u64,
    /// Ignore the on-disk rule cache at startup when older than this. Unset: no expiry.
    pub cache_max_age_secs: Option<u64>,
    /// Provider name for the rules (Rewrites `source`, views' `providers`, `/health`).
    /// Default `plugin:<name>`; any label (e.g. `dhcp`, `unifi`, `opnsense`). Must not be a
    /// built-in provider or another plugin's.
    pub provider: Option<String>,
    /// Also publish PTR rules (`in-addr.arpa` / `ip6.arpa`) for the plugin's exact A/AAAA
    /// answers. The first rule naming an address owns its PTR; addresses answered by config
    /// `rewrites` get none (explicit config wins).
    pub ptr: bool,
    /// After each successful refresh call the plugin's `control("groups")` and apply the
    /// returned dynamic group membership (`{"members": [{ip, group, source?}]}`; `source` is an
    /// opaque plugin-defined label shown in the API, default `plugin:<name>`). Exact
    /// config entries (`/32`, `/128` in a group's `clients`) win; unknown groups are ignored.
    pub groups: bool,
}

impl Default for RulesHook {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            cache_max_age_secs: None,
            provider: None,
            ptr: false,
            groups: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CapabilitiesConfig {
    /// Hosts reachable through `wasi:http` (`host` or `host:port`, case-insensitive).
    /// Everything else is denied with `HTTP-request-denied`.
    pub allow_http: Vec<String>,
    /// HTTPS hosts (`host` or `host:port`, must also be in `allow_http`) whose certificate is
    /// checked against a pinned SHA-256 of the leaf certificate DER (hex, `:` allowed) instead
    /// of web PKI. For self-signed appliances (routers, controllers, NAS boxes). Get the value with
    /// `openssl s_client -connect host:443 </dev/null | openssl x509 -outform der | sha256sum`.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tls_pins: std::collections::BTreeMap<String, String>,
    /// HTTPS hosts whose certificate is not verified at all (handshake signature still is).
    /// Prefer `tls_pins`. Only for hosts that are also in `allow_http`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub insecure_tls: Vec<String>,
    /// Enable the persistent key/value store (`state_dir/plugins/<name>/kv.json`).
    pub kv: bool,
    /// `wasi:sockets` TCP/UDP destinations as `host:port` (IP literal or name). Names are
    /// resolved by warren with the system resolver (in docker: 127.0.0.11) at load and again
    /// when the plugin calls `net.resolve(host, port)` (background hooks only, 30 s cache,
    /// last good addresses kept on failure). Empty = no sockets. wasi name lookup stays off:
    /// only exact `host:port` entries listed here can be resolved.
    pub allow_net: Vec<String>,
    /// Allow `dns.resolve` (lookups through this server's pipeline, plugins not re-entered).
    pub dns_resolve: bool,
    /// `host.call-plugin` allowlist: target plugin name -> control methods it may call
    /// (`["*"]` = any method). Empty = no calls. Only from background hooks, never nested.
    pub call_plugins: std::collections::BTreeMap<String, Vec<String>>,
}

impl CapabilitiesConfig {
    /// Whether `host.call-plugin(target, method)` is allowed.
    pub fn may_call(&self, target: &str, method: &str) -> bool {
        self.call_plugins
            .get(target)
            .is_some_and(|m| m.iter().any(|x| x == "*" || x == method))
    }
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
    /// Wall-clock limit for one `control` call (API / CLI requests such as `flows`), ms.
    /// Unset: `bg_timeout_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_timeout_ms: Option<u64>,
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
        Self {
            memory_mb: 64,
            bg_timeout_ms: 10_000,
            fuel: None,
            control_timeout_ms: None,
            hot_timeout_us: 2000,
            instances: 4,
            breaker_failures: 5,
            breaker_secs: 30,
        }
    }
}

impl PluginConfig {
    /// Rewrite provider name of this plugin's rules (`hooks.rules.provider` or `plugin:<name>`).
    pub fn provider(&self) -> String {
        self.hooks
            .rules
            .as_ref()
            .and_then(|r| r.provider.clone())
            .unwrap_or_else(|| provider_name(&self.name))
    }

    /// File the module is loaded from: `path` (resolved against `base_dir`) or the store
    /// entry for `source`.
    pub fn module_path(&self, base_dir: &Path, state_dir: &Path) -> PathBuf {
        match (&self.path, &self.sha256) {
            (Some(p), _) => resolve_path(base_dir, p),
            (None, Some(sha)) => store_path(state_dir, sha),
            (None, None) => PathBuf::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let n = &self.name;
        if n.is_empty()
            || !n
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            bail!("plugin {n:?}: name must be non-empty [a-z0-9_-]");
        }
        match (&self.path, &self.source) {
            (Some(_), Some(_)) | (None, None) => {
                bail!("plugin {n}: set exactly one of path or source")
            }
            (None, Some(_)) if self.sha256.is_none() => {
                bail!("plugin {n}: source requires a sha256 pin")
            }
            _ => {}
        }
        if let Some(h) = &self.sha256
            && (h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()))
        {
            bail!("plugin {n}: sha256 must be 64 hex chars");
        }
        let lg = &self.hooks.log;
        if lg.batch_size == 0 || lg.flush_ms == 0 || lg.queue == 0 || lg.batch_size > lg.queue {
            bail!(
                "plugin {n}: hooks.log batch_size, flush_ms and queue must be > 0 and batch_size <= queue"
            );
        }
        if let Some(b) = &self.hooks.blocklist {
            if b.interval_secs == 0 {
                bail!("plugin {n}: hooks.blocklist.interval_secs must be > 0");
            }
            if b.list_name.as_ref().is_some_and(|l| {
                l.is_empty()
                    || !l
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
            }) {
                bail!("plugin {n}: hooks.blocklist.list_name must be non-empty [A-Za-z0-9-_.:]");
            }
        }
        if self
            .hooks
            .rules
            .as_ref()
            .is_some_and(|r| r.interval_secs == 0)
        {
            bail!("plugin {n}: hooks.rules.interval_secs must be > 0");
        }
        for (k, s) in &self.secrets {
            if s.file.is_some() == s.env.is_some() {
                bail!("plugin {n}: secret {k}: set exactly one of `file` or `env`");
            }
        }
        let l = &self.limits;
        if l.memory_mb == 0
            || l.bg_timeout_ms == 0
            || l.hot_timeout_us == 0
            || l.instances == 0
            || l.breaker_failures == 0
        {
            bail!(
                "plugin {n}: limits.memory_mb, bg_timeout_ms, hot_timeout_us, instances and breaker_failures must be > 0"
            );
        }
        if l.control_timeout_ms == Some(0) {
            bail!("plugin {n}: limits.control_timeout_ms must be > 0");
        }
        if l.instances > 64 {
            bail!("plugin {n}: limits.instances must be <= 64");
        }
        for (t, methods) in &self.capabilities.call_plugins {
            if t == n {
                bail!("plugin {n}: capabilities.call_plugins must not name the plugin itself");
            }
            if methods.is_empty() || methods.iter().any(|m| m.is_empty()) {
                bail!("plugin {n}: capabilities.call_plugins.{t} must list methods (or \"*\")");
            }
        }
        if let Some(allow) = &self.hooks.allow {
            for h in allow {
                if !KNOWN_HOOKS.contains(&h.as_str()) {
                    bail!(
                        "plugin {n}: unknown hook {h:?} in hooks.allow (expected one of: {})",
                        KNOWN_HOOKS.join(", ")
                    );
                }
            }
        }
        for (host, pin) in &self.capabilities.tls_pins {
            if host.trim().is_empty() {
                bail!("plugin {n}: capabilities.tls_pins host must not be empty");
            }
            let hex_pin: String = pin.chars().filter(|&c| c != ':').collect();
            if hex_pin.len() != 64 || !hex_pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!(
                    "plugin {n}: capabilities.tls_pins[{host:?}] must be a 64-char hex SHA-256 digest"
                );
            }
        }
        for a in &self.capabilities.allow_net {
            if parse_net_entry(a).is_none() {
                bail!("plugin {n}: allow_net entry {a:?} must be host:port");
            }
        }
        if !self.config.is_object() {
            bail!("plugin {n}: `config` must be an object");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_cfg(v: serde_json::Value) -> PluginConfig {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn validates_tls_pins_hooks_allow_and_allow_net() {
        let valid_pin = "a1".repeat(32);
        let colon_pin = vec!["AA"; 32].join(":");
        let ok = parse_cfg(serde_json::json!({
            "name": "p",
            "path": "p.wasm",
            "hooks": { "allow": ["rules.refresh", "control.call"] },
            "capabilities": {
                "allow_net": ["db:5432", "[::1]:5432"],
                "tls_pins": {
                    "192.168.0.1": valid_pin,
                    "192.168.0.2:443": colon_pin
                }
            }
        }));
        assert!(ok.validate().is_ok());

        // Bad tls_pins rejected.
        let bad_pin = parse_cfg(serde_json::json!({
            "name": "p",
            "path": "p.wasm",
            "capabilities": { "tls_pins": { "192.168.0.1": "not-a-sha256" } }
        }));
        assert!(bad_pin.validate().is_err());

        let short_pin = parse_cfg(serde_json::json!({
            "name": "p",
            "path": "p.wasm",
            "capabilities": { "tls_pins": { "192.168.0.1": "deadbeef" } }
        }));
        assert!(short_pin.validate().is_err());

        // Unknown hook in hooks.allow rejected.
        let bad_hook = parse_cfg(serde_json::json!({
            "name": "p",
            "path": "p.wasm",
            "hooks": { "allow": ["rules.refersh"] }
        }));
        assert!(bad_hook.validate().is_err());

        // Whitespace / empty host before `:` in allow_net rejected.
        for bad_net in ["  :5432", ":5432", "[]:5432", ".:5432", "db:0", "a b:5432"] {
            let c = parse_cfg(serde_json::json!({
                "name": "p",
                "path": "p.wasm",
                "capabilities": { "allow_net": [bad_net] }
            }));
            assert!(c.validate().is_err(), "should reject allow_net {bad_net:?}");
        }
    }
}
