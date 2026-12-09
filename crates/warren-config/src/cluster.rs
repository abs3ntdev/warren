//! Cluster and config-sync configuration structs and canonical config hash.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Config;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Push every local change to the peers (debounced) and accept peer pushes.
    #[default]
    Auto,
    /// Accept peer pushes; push only on `POST /api/v1/cluster/sync`.
    Manual,
    /// No sync in either direction.
    Off,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SyncConfig {
    /// `auto` (default), `manual` or `off`. Set it per node in `local.jsonc`.
    pub mode: SyncMode,
    /// Quiet period after a change before pushing (ms).
    pub debounce_ms: u64,
    /// Auto mode: poll the config files for changes made outside warren and reload + push them.
    pub watch_files: bool,
    /// Replicate temporary allow/block rules (`warren allow|block`, client pauses) to `cluster.peers`.
    #[serde(default = "default_true")]
    pub sync_temp_rules: bool,
    /// Include `state_dir/dnssec/` key files in authenticated HA peer sync so HA primary nodes
    /// sign with identical KSK/ZSK keys (default `false`).
    #[serde(default)]
    pub sync_dnssec_keys: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            mode: SyncMode::Auto,
            debounce_ms: 2000,
            watch_files: true,
            sync_temp_rules: true,
            sync_dnssec_keys: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterConfig {
    /// Peer HTTP base URLs, e.g. `["http://dietpi:8053"]`.
    pub peers: Vec<String>,
    /// Seconds between drift checks.
    pub interval_secs: u64,
    /// Consecutive mismatches before alerting.
    pub drift_grace_checks: u32,
    /// Also require the mismatch to have persisted this many minutes before
    /// alerting (0 = checks only).
    pub drift_alert_minutes: u64,
    /// Node name reported to peers (default: hostname). Node-local: set in `local.jsonc`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// File holding the shared peer token (secret, never logged). Peers authenticate config
    /// pushes with it, and it must also be listed as an `admin` token in `api.tokens` on every
    /// node. Relative paths resolve against the config dir.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_token_file: Option<std::path::PathBuf>,
    /// Config auto-sync between peers (see `src/config_sync.rs`). Files except `local.jsonc`
    /// are pushed by the node that changed them.
    pub sync: SyncConfig,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            peers: vec![],
            interval_secs: 60,
            drift_grace_checks: 3,
            drift_alert_minutes: 0,
            node_name: None,
            peer_token_file: None,
            sync: Default::default(),
        }
    }
}

/// Stable hash of the parts of the config that must match across nodes.
/// Node-local sections (`server`, `cluster`, `alerts.ntfy.node`) are excluded.
pub fn config_hash(cfg: &Config) -> String {
    let mut v = serde_json::to_value(cfg).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("server");
        o.remove("cluster");
        if let Some(n) = o
            .get_mut("alerts")
            .and_then(|a| a.get_mut("ntfy"))
            .and_then(|n| n.as_object_mut())
        {
            n.remove("node");
        }
    }
    // serde_json maps are sorted (no preserve_order), so this is canonical.
    let s = serde_json::to_string(&v).unwrap_or_default();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}
