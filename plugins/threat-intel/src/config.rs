//! Plugin configuration, JSON Schema, and CIDR matching.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const DEFAULT_HIGH_RISK_TLDS: &[&str] = &[
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click", "country", "work",
];

pub const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "mode": {
      "type": "string",
      "enum": ["alert", "block"],
      "default": "alert",
      "description": "alert = off-path query-log detection only (zero hot-path overhead); block = also enforce request-block on the hot path."
    },
    "entropy_threshold": {
      "type": "number",
      "minimum": 0,
      "maximum": 8,
      "default": 3.8,
      "description": "Shannon entropy threshold (bits/char) for high-entropy label and subdomain detection."
    },
    "min_label_len": {
      "type": "integer",
      "minimum": 4,
      "default": 18,
      "description": "Minimum label length before entropy/DGA heuristics trigger."
    },
    "max_qname_len": {
      "type": "integer",
      "minimum": 32,
      "default": 120,
      "description": "Total QNAME length threshold indicating potential DNS tunneling."
    },
    "tunnel_queries_per_min": {
      "type": "integer",
      "minimum": 0,
      "default": 20,
      "description": "Per-client 60s high-entropy query threshold for tunneling burst alerts (0 disables)."
    },
    "txt_queries_per_min": {
      "type": "integer",
      "minimum": 0,
      "default": 30,
      "description": "Per-client 60s TXT/NULL query threshold for tunneling burst alerts (0 disables)."
    },
    "alert_punycode": {
      "type": "boolean",
      "default": true,
      "description": "Detect and alert on xn-- punycode / IDN homograph labels."
    },
    "block_punycode": {
      "type": "boolean",
      "default": true,
      "description": "When mode is block, block xn-- punycode / IDN homograph labels."
    },
    "high_risk_tlds": {
      "type": "array",
      "items": { "type": "string", "minLength": 1 },
      "default": ["zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click", "country", "work"],
      "description": "TLDs flagged as high risk (set to [] to disable)."
    },
    "allow_domains": {
      "type": "array",
      "items": { "type": "string" },
      "default": [],
      "description": "Domain suffixes exempt from all threat heuristics."
    },
    "allow_clients": {
      "type": "array",
      "items": { "type": "string" },
      "default": [],
      "description": "Client IPs or CIDRs exempt from alerting and blocking."
    },
    "nrd_urls": {
      "type": "array",
      "items": { "type": "string" },
      "default": [],
      "description": "Optional Newly Registered Domain (NRD) feed URLs fetched in blocklist-source.fetch (hosts must be in capabilities.allow_http)."
    },
    "nrd_format": {
      "type": "string",
      "enum": ["hosts", "adblock", "domains"],
      "description": "Optional format hint for NRD feed URLs (default: auto-detect)."
    },
    "nrd_skip_failed_urls": {
      "type": "boolean",
      "default": false,
      "description": "Log and skip failing NRD feed URLs instead of failing the whole fetch."
    },
    "nrd_timeout_ms": {
      "type": "integer",
      "minimum": 500,
      "default": 15000,
      "description": "HTTP timeout in milliseconds for fetching NRD feeds."
    },
    "alert_cooldown_secs": {
      "type": "integer",
      "minimum": 0,
      "default": 300,
      "description": "Minimum seconds between host alerts for the same client and category."
    },
    "max_events": {
      "type": "integer",
      "minimum": 1,
      "maximum": 10000,
      "default": 500,
      "description": "Bounded in-memory ring buffer size for recent findings."
    },
    "max_clients": {
      "type": "integer",
      "minimum": 1,
      "default": 1024,
      "description": "Maximum tracked clients in the sliding-window detector (least recently seen evicted)."
    },
    "include_system": {
      "type": "boolean",
      "default": false,
      "description": "Analyze queries tagged as system traffic (default: skipped)."
    }
  }
}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Alert,
    Block,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Alert => "alert",
            Mode::Block => "block",
        }
    }
}

fn d_entropy_threshold() -> f64 {
    3.8
}
fn d_min_label_len() -> usize {
    18
}
fn d_max_qname_len() -> usize {
    120
}
fn d_tunnel_qpm() -> u32 {
    20
}
fn d_txt_qpm() -> u32 {
    30
}
fn d_true() -> bool {
    true
}
fn d_high_risk_tlds() -> Vec<String> {
    DEFAULT_HIGH_RISK_TLDS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}
fn d_nrd_timeout_ms() -> u64 {
    15_000
}
fn d_alert_cooldown_secs() -> u64 {
    300
}
fn d_max_events() -> usize {
    500
}
fn d_max_clients() -> usize {
    1024
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cfg {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "d_entropy_threshold")]
    pub entropy_threshold: f64,
    #[serde(default = "d_min_label_len")]
    pub min_label_len: usize,
    #[serde(default = "d_max_qname_len")]
    pub max_qname_len: usize,
    #[serde(default = "d_tunnel_qpm")]
    pub tunnel_queries_per_min: u32,
    #[serde(default = "d_txt_qpm")]
    pub txt_queries_per_min: u32,
    #[serde(default = "d_true")]
    pub alert_punycode: bool,
    #[serde(default = "d_true")]
    pub block_punycode: bool,
    #[serde(default = "d_high_risk_tlds")]
    pub high_risk_tlds: Vec<String>,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub allow_clients: Vec<String>,
    #[serde(default)]
    pub nrd_urls: Vec<String>,
    #[serde(default)]
    pub nrd_format: Option<String>,
    #[serde(default)]
    pub nrd_skip_failed_urls: bool,
    #[serde(default = "d_nrd_timeout_ms")]
    pub nrd_timeout_ms: u64,
    #[serde(default = "d_alert_cooldown_secs")]
    pub alert_cooldown_secs: u64,
    #[serde(default = "d_max_events")]
    pub max_events: usize,
    #[serde(default = "d_max_clients")]
    pub max_clients: usize,
    #[serde(default)]
    pub include_system: bool,
}

impl Default for Cfg {
    fn default() -> Self {
        Self {
            mode: Mode::Alert,
            entropy_threshold: d_entropy_threshold(),
            min_label_len: d_min_label_len(),
            max_qname_len: d_max_qname_len(),
            tunnel_queries_per_min: d_tunnel_qpm(),
            txt_queries_per_min: d_txt_qpm(),
            alert_punycode: true,
            block_punycode: true,
            high_risk_tlds: d_high_risk_tlds(),
            allow_domains: vec![],
            allow_clients: vec![],
            nrd_urls: vec![],
            nrd_format: None,
            nrd_skip_failed_urls: false,
            nrd_timeout_ms: d_nrd_timeout_ms(),
            alert_cooldown_secs: d_alert_cooldown_secs(),
            max_events: d_max_events(),
            max_clients: d_max_clients(),
            include_system: false,
        }
    }
}

impl Cfg {
    pub fn validate(&self) -> Result<Vec<Net>, String> {
        if !self.entropy_threshold.is_finite() || !(0.0..=8.0).contains(&self.entropy_threshold) {
            return Err(format!(
                "entropy_threshold must be between 0.0 and 8.0, got {}",
                self.entropy_threshold
            ));
        }
        if self.min_label_len < 4 {
            return Err(format!(
                "min_label_len must be >= 4, got {}",
                self.min_label_len
            ));
        }
        if self.max_qname_len < 32 {
            return Err(format!(
                "max_qname_len must be >= 32, got {}",
                self.max_qname_len
            ));
        }
        if self.max_events == 0 || self.max_events > 10_000 {
            return Err(format!(
                "max_events must be in 1..=10000, got {}",
                self.max_events
            ));
        }
        if self.max_clients == 0 {
            return Err("max_clients must be >= 1".into());
        }
        if self.nrd_timeout_ms < 500 {
            return Err(format!(
                "nrd_timeout_ms must be >= 500, got {}",
                self.nrd_timeout_ms
            ));
        }
        if let Some(fmt) = &self.nrd_format
            && !matches!(fmt.as_str(), "hosts" | "adblock" | "domains")
        {
            return Err(format!(
                "nrd_format must be hosts, adblock, or domains, got {fmt:?}"
            ));
        }
        self.allow_clients
            .iter()
            .map(|s| {
                Net::parse(s).ok_or_else(|| format!("allow_clients: invalid IP or CIDR {s:?}"))
            })
            .collect()
    }
}

/// Parsed IP or CIDR prefix for `allow_clients` matching (zero external crates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net(IpAddr, u8);

impl Net {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (ip, len) = match s.split_once('/') {
            Some((a, l)) => {
                let ip: IpAddr = a.trim().parse().ok()?;
                let len: u8 = l.trim().parse().ok()?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if len > max {
                    return None;
                }
                (ip, len)
            }
            None => {
                let ip: IpAddr = s.parse().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        Some(Self(ip, len))
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.0, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let m = if self.1 == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.1.min(32))
                };
                u32::from(n) & m == u32::from(*a) & m
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let m = if self.1 == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.1.min(128))
                };
                u128::from(n) & m == u128::from(*a) & m
            }
            _ => false,
        }
    }
}
