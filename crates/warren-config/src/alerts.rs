//! Alerting config structs (`alerts`).

use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::WebhookConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AlertsConfig {
    pub ntfy: Option<NtfyConfig>,
    /// Multi-channel webhook targets (Generic JSON, Discord, Slack, Gotify, Apprise).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<WebhookConfig>,
}

impl AlertsConfig {
    /// True when no alert channel (neither ntfy nor any webhook) is configured.
    pub fn is_empty(&self) -> bool {
        self.ntfy.is_none() && self.webhooks.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig {
    /// ntfy server base URL, e.g. `https://ntfy.sh`.
    pub url: String,
    pub topic: String,
    /// File containing a bearer token (access token). Optional.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Suppress repeats of the same alert key within this window.
    #[serde(default = "default_dedupe")]
    pub dedupe_secs: u64,
    /// Global cap on alerts per rolling hour.
    #[serde(default = "default_max")]
    pub max_per_hour: u32,
    /// Prefix for titles (defaults to the hostname).
    #[serde(default)]
    pub node: Option<String>,
}

pub fn default_dedupe() -> u64 {
    3600
}
pub fn default_max() -> u32 {
    30
}
