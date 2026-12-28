//! Device inventory plugin.
//!
//! - Passive discovery from `query-log.batch`: every client IP seen, first/last seen, query count.
//! - Names from PTR lookups through the server (`dns.resolve`, rate limited per refresh) and
//!   optional DHCP lease sources (dnsmasq leases text, JSON array, OpenWrt `luci-rpc`).
//! - State persisted in kv (`dev:<ip>`, `lease:<ip>`, `ptr:<ip>`, `label:<ip>`, `meta:started`).
//! - `host.alert` when a never-seen client shows up (after a learning period, minus ignored CIDRs).
//! - Optional UniFi Network source (`unifi`): active (`stat/sta`) and known (`rest/user`) clients
//!   give names, MAC, vendor, network/VLAN, IPv4 + IPv6 and online/last_seen (`unifi:<mac>`, plus
//!   `lease:<ip>` with source `unifi` so every name lookup sees them). Optional `<name>.<suffix>`
//!   A/AAAA records from those names (`unifi.records`).
//! - Bypass detector (`bypass` control method, computed on demand in the background instance,
//!   never per query): UniFi-active devices with traffic but no queries here, queries for
//!   DoH/DoT provider hostnames (`doh:<ip>` from `query-log`), Firefox canary lookups.
//! - `control` methods: `list`, `name`, `forget`, `label`, `bypass`, `unifi`, `names`, `groups`,
//!   `flows` (UniFi `v2 traffic-flows` for the host's `hooks.flows` bypass cross-check, fetched on
//!   every rules tick into kv `unifi:flows` and answered from there).
//!
//! Instances: `query-log` and `control` run on the host's shared background instance, which
//! keeps the activity map in memory (loaded from kv at init, written back throttled).
//! `rules.refresh` runs in a fresh instance and only writes `lease:` / `ptr:` keys, so the two
//! never overwrite each other. Secrets are never logged or put in errors.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use warren_plugin_sdk::host::{self, Level, Priority};
use warren_plugin_sdk::prelude::*;

mod names;
mod unifi;

const PTR: u16 = 12;
const UNIFI_SRC: &str = "unifi";

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "learning_secs": { "type": "integer", "minimum": 0, "default": 86400, "description": "No new-device alerts until this long after the plugin first started (kv `meta:started`)." },
    "alert": { "type": "boolean", "default": true, "description": "host.alert on never-seen clients." },
    "alert_ignore": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Client CIDRs that never alert (still tracked)." },
    "ignore": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Client CIDRs that are not tracked at all." },
    "max_devices": { "type": "integer", "minimum": 1, "default": 4096 },
    "persist_secs": { "type": "integer", "minimum": 0, "default": 60, "description": "Write a known device's activity to kv at most this often." },
    "ptr": { "type": "boolean", "default": true, "description": "Reverse-lookup device names via dns.resolve (needs capabilities.dns_resolve)." },
    "ptr_per_refresh": { "type": "integer", "minimum": 0, "default": 16 },
    "ptr_ttl_secs": { "type": "integer", "minimum": 1, "default": 3600, "description": "Re-check a device's PTR after this long." },
    "timeout_ms": { "type": "integer", "minimum": 500, "default": 10000 },
    "unifi": {
      "type": "object",
      "additionalProperties": false,
      "required": ["url", "api_key_secret"],
      "description": "UniFi Network API (UniFi OS gateway). Self-signed TLS: pin it with capabilities.tls_pins (or insecure_tls).",
      "properties": {
        "url": { "type": "string", "pattern": "^https?://", "description": "Gateway base URL, e.g. https://192.168.0.1 (also list the host in capabilities.allow_http)." },
        "site": { "type": "string", "default": "default" },
        "api_key_secret": { "type": "string", "description": "Secret holding the UniFi API key (sent as X-API-KEY)." },
        "known": { "type": "boolean", "default": true, "description": "Also read rest/user (known, possibly offline clients)." },
        "known_max_age_secs": { "type": "integer", "minimum": 0, "default": 2592000, "description": "Skip known clients not seen for this long (0 = keep all)." },
        "records": {
          "type": "object",
          "additionalProperties": false,
          "required": ["suffix"],
          "description": "DHCP name sync: publish <name>.<suffix> A/AAAA rewrites for UniFi clients (alias, hostname, fixed IP, current leases). Set hooks.rules.ptr for PTR records and hooks.rules.provider (e.g. \"unifi\") for the Rewrites source. Off when absent.",
          "properties": {
            "suffix": { "type": "string", "minLength": 1, "description": "Zone suffix, e.g. lan." },
            "ttl": { "type": "integer", "minimum": 0, "default": 300 },
            "online_only": { "type": "boolean", "default": false, "description": "Only clients online at the last poll (and fixed IPs) get names." },
            "aliases": { "type": "boolean", "default": true, "description": "Also publish the hostname when a UniFi alias is set and differs." },
            "grace_secs": { "type": "integer", "minimum": 0, "default": 86400, "description": "Keep names of clients that went offline or vanished from UniFi this long, then remove them." },
            "preferred_owners": {
              "type": "object", "default": {},
              "propertyNames": { "pattern": "^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*[.]?$" },
              "additionalProperties": { "type": "string", "pattern": "^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$" },
              "description": "Sanitized label or FQDN in this zone -> exclusive claimant MAC. Uses its current addresses, not a static IP. If absent, only its own stale record may survive grace; no fallback to another MAC."
            },
            "preferred_ipv4": {
              "type": "object", "default": {},
              "propertyNames": { "pattern": "^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*[.]?$" },
              "additionalProperties": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "type": "string", "format": "ipv4" } },
              "description": "Name pinned in preferred_owners -> preferred IPv4 followed by known alternates. Publish the first address for a single online dynamic lease in the list unless reserved or used by another MAC (see preferred_ipv4_peers)."
            },
            "preferred_ipv4_peers": {
              "type": "object", "default": {},
              "propertyNames": { "pattern": "^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*[.]?$" },
              "additionalProperties": { "type": "string", "pattern": "^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$" },
              "description": "Label or FQDN in preferred_ipv4 -> one different interface MAC. Allow that MAC as the sole online holder of the preferred address only if both hostnames sanitize to the label, neither interface has a fixed IP and nobody reserves the address. AAAA follows the pinned MAC."
            },
            "conflict": { "enum": ["skip", "mac_suffix"], "default": "skip", "description": "Unless pinned, prefer alias, primary hostname, extra hostname, then fixed IP, online, oldest first_seen, lowest MAC. skip = others get nothing, mac_suffix = others get <label>-<last 4 MAC hex>. Always reported (`names` method, metric unifi_name_conflicts)." },
            "reserved": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Labels or full names never generated." },
            "strip": { "type": "array", "items": { "type": "string" }, "default": ["local", "lan", "localdomain", "home.arpa"], "description": "Domain suffixes removed from hostnames before sanitizing (the zone suffix always is)." }
          }
        },
        "groups": {
          "type": "object",
          "additionalProperties": { "type": "string" },
          "default": {},
          "description": "Network-aware groups: UniFi network name, `vlan:<n>` or `ssid:<name>` -> blocking group. Online (and fixed-IP) clients join the group of their current network. Needs hooks.rules.groups: true. Exact config client entries win."
        },
        "flows": {
          "type": "object",
          "additionalProperties": false,
          "description": "Traffic flows for the host's bypass cross-check (`flows` method, hooks.flows: true). Fetched on every rules tick into kv `unifi:flows` so `flows` answers from memory.",
          "properties": {
            "cache": { "type": "boolean", "default": true, "description": "Refresh flows on every rules tick and serve `flows` from that cache. false = fetch live on every `flows` call (slow on busy networks)." },
            "window_mins": { "type": "integer", "minimum": 1, "maximum": 1440, "default": 60, "description": "Window fetched per rules tick (match bypass.traffic.window_mins)." },
            "max_flows": { "type": "integer", "minimum": 1, "maximum": 50000, "default": 20000, "description": "Newest outgoing flows kept in the rolling cache (kv `unifi:flows`, ~250 bytes each)." },
            "max_age_secs": { "type": "integer", "minimum": 0, "default": 300, "description": "`flows` answers from the cache while it is at most this old, else fetches live." },
            "budget_ms": { "type": "integer", "minimum": 500, "default": 6000, "description": "Stop paging after this long and keep the newest flows fetched so far (`truncated: true`). UniFi answers deep pages slowly." }
          }
        }
      }
    },
    "bypass": {
      "type": "object",
      "additionalProperties": false,
      "description": "Bypass detector settings for the `bypass` control method.",
      "properties": {
        "window_hours": { "type": "integer", "minimum": 1, "default": 6, "description": "UniFi-active devices with traffic in this window but no queries here are flagged." },
        "min_bytes": { "type": "integer", "minimum": 0, "default": 1048576, "description": "Ignore devices with less UniFi-reported traffic (tx + rx since connect)." },
        "ignore": { "type": "array", "items": { "type": "string" }, "default": [], "description": "MACs, CIDRs or UniFi network names never flagged for no queries." }
      }
    },
    "leases": {
      "type": "array",
      "default": [],
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "url", "format"],
        "properties": {
          "name": { "type": "string", "minLength": 1 },
          "url": { "type": "string", "pattern": "^https?://" },
          "format": { "enum": ["dnsmasq", "json", "openwrt"] },
          "bearer_secret": { "type": "string", "description": "Secret holding a bearer token." },
          "username_secret": { "type": "string", "description": "Secret holding a username (HTTP basic, or OpenWrt ubus login)." },
          "password_secret": { "type": "string" },
          "path": { "type": "string", "default": "", "description": "json: dotted path to the lease array (empty = top level)." },
          "fields": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
              "ip": { "type": "string", "default": "ip" },
              "mac": { "type": "string", "default": "mac" },
              "hostname": { "type": "string", "default": "hostname" }
            }
          }
        }
      }
    }
  }
}"#;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default = "d_learning")]
    learning_secs: u64,
    #[serde(default = "yes")]
    alert: bool,
    #[serde(default)]
    alert_ignore: Vec<String>,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default = "d_max")]
    max_devices: usize,
    #[serde(default = "d_persist")]
    persist_secs: u64,
    #[serde(default = "yes")]
    ptr: bool,
    #[serde(default = "d_ptr_n")]
    ptr_per_refresh: usize,
    #[serde(default = "d_ptr_ttl")]
    ptr_ttl_secs: u64,
    #[serde(default = "d_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    leases: Vec<LeaseSrc>,
    #[serde(default)]
    unifi: Option<Unifi>,
    #[serde(default)]
    bypass: Bypass,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Unifi {
    url: String,
    #[serde(default = "d_site")]
    site: String,
    api_key_secret: String,
    #[serde(default = "yes")]
    known: bool,
    #[serde(default = "d_known_age")]
    known_max_age_secs: u64,
    #[serde(default)]
    records: Option<names::NameCfg>,
    #[serde(default)]
    groups: BTreeMap<String, String>,
    #[serde(default)]
    flows: FlowsCfg,
}

/// `unifi.flows`: background traffic-flow cache for the `flows` method.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
struct FlowsCfg {
    cache: bool,
    window_mins: u64,
    max_flows: usize,
    max_age_secs: u64,
    budget_ms: u64,
}
impl Default for FlowsCfg {
    fn default() -> Self {
        Self { cache: true, window_mins: 60, max_flows: 20_000, max_age_secs: 300, budget_ms: 6_000 }
    }
}
fn d_site() -> String {
    "default".into()
}
fn d_known_age() -> u64 {
    30 * 86_400
}


#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
struct Bypass {
    window_hours: u64,
    min_bytes: u64,
    ignore: Vec<String>,
}
impl Default for Bypass {
    fn default() -> Self {
        Self { window_hours: 6, min_bytes: 1 << 20, ignore: vec![] }
    }
}
fn d_learning() -> u64 {
    86_400
}
fn yes() -> bool {
    true
}
fn d_max() -> usize {
    4096
}
fn d_persist() -> u64 {
    60
}
fn d_ptr_n() -> usize {
    16
}
fn d_ptr_ttl() -> u64 {
    3600
}
fn d_timeout() -> u64 {
    10_000
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct LeaseSrc {
    name: String,
    url: String,
    format: Format,
    #[serde(default)]
    bearer_secret: Option<String>,
    #[serde(default)]
    username_secret: Option<String>,
    #[serde(default)]
    password_secret: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    fields: Fields,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Format {
    Dnsmasq,
    Json,
    Openwrt,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
struct Fields {
    ip: String,
    mac: String,
    hostname: String,
}
impl Default for Fields {
    fn default() -> Self {
        Self { ip: "ip".into(), mac: "mac".into(), hostname: "hostname".into() }
    }
}

/// `dev:<ip>`: passive activity.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
struct Act {
    first_seen: u64,
    last_seen: u64,
    queries: u64,
}

/// `lease:<ip>`.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
struct Lease {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mac: Option<String>,
    source: String,
}

/// `ptr:<ip>`.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
struct Ptr {
    name: Option<String>,
    checked: u64,
}

struct Net(IpAddr, u8);

impl Net {
    fn parse(s: &str) -> Result<Net, String> {
        let (a, p) = s.split_once('/').unwrap_or((s, ""));
        let ip: IpAddr = a.trim().parse().map_err(|_| format!("bad CIDR {s:?}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let p = if p.is_empty() { max } else { p.trim().parse::<u8>().map_err(|_| format!("bad CIDR {s:?}"))? };
        if p > max {
            return Err(format!("bad CIDR {s:?}"));
        }
        Ok(Net(ip, p))
    }
    fn contains(&self, ip: &IpAddr) -> bool {
        let bits = |ip: &IpAddr| match ip {
            IpAddr::V4(v) => (u32::from(*v) as u128) << 96,
            IpAddr::V6(v) => u128::from(*v),
        };
        if self.0.is_ipv4() != ip.is_ipv4() {
            return false;
        }
        if self.1 == 0 {
            return true;
        }
        let mask = u128::MAX << (128 - self.1 as u32);
        bits(&self.0) & mask == bits(ip) & mask
    }
}

struct St {
    cfg: Cfg,
    ignore: Vec<Net>,
    alert_ignore: Vec<Net>,
    /// Loaded lazily from kv on the first batch / control call of this instance.
    acts: Option<BTreeMap<String, Act>>,
    /// Last persisted `(last_seen, snapshot)` per device so unchanged or non-due updates skip kv writes.
    persisted: BTreeMap<String, (u64, Act)>,
    /// Cached `doh:<ip>` entries (loaded lazily alongside `acts`).
    doh: Option<BTreeMap<String, Doh>>,
    /// Last persisted `(ts, snapshot)` per `doh:<ip>`.
    doh_persisted: BTreeMap<String, (u64, Doh)>,
    started: u64,
    /// Built-in DoH / DoT provider hostnames.
    encrypted: BTreeSet<&'static str>,
}

/// `doh:<ip>`: encrypted-DNS provider and Firefox canary lookups by a client.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
struct Doh {
    #[serde(default)]
    count: u64,
    #[serde(default)]
    last: u64,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    canary: u64,
    #[serde(default)]
    canary_last: u64,
}

/// kv `unifi:clients`: last good UniFi snapshot.
#[derive(Serialize, Deserialize, Clone, Default)]
struct UnifiSnap {
    polled_at: u64,
    clients: Vec<unifi::Client>,
}

thread_local! {
    static ST: RefCell<Option<St>> = const { RefCell::new(None) };
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn kv_json<T: for<'de> Deserialize<'de>>(key: &str) -> Option<T> {
    kv::get(key).and_then(|v| serde_json::from_str(&v).ok())
}

fn kv_put<T: Serialize>(key: &str, v: &T) -> Result<(), String> {
    let encoded = serde_json::to_string(v).map_err(|e| e.to_string())?;
    if kv::get(key).as_deref() == Some(encoded.as_str()) {
        return Ok(());
    }
    kv::set(key, &encoded)
}

fn kv_del_if_exists(key: &str) -> Result<(), String> {
    if kv::get(key).is_some() {
        kv::delete(key)?;
    }
    Ok(())
}

fn load_acts() -> BTreeMap<String, Act> {
    kv::keys("dev:").into_iter().filter_map(|k| Some((k["dev:".len()..].to_string(), kv_json::<Act>(&k)?))).collect()
}

fn load_doh() -> BTreeMap<String, Doh> {
    kv::keys("doh:").into_iter().filter_map(|k| Some((k["doh:".len()..].to_string(), kv_json::<Doh>(&k)?))).collect()
}

fn doh_retention_secs(cfg: &Cfg) -> u64 {
    cfg.bypass.window_hours.max(24 * 7) * 3600
}

fn is_doh_stale(d: &Doh, now_secs: u64, retention_secs: u64) -> bool {
    d.last.max(d.canary_last) < now_secs.saturating_sub(retention_secs)
}

fn should_persist_act(is_new: bool, cur: &Act, prev: Option<&(u64, Act)>, persist_secs: u64) -> bool {
    if is_new {
        return true;
    }
    match prev {
        None => true,
        Some((pt, last)) => last != cur && cur.last_seen.saturating_sub(*pt) >= persist_secs,
    }
}

fn should_persist_doh(cur: &Doh, prev: Option<&(u64, Doh)>, latest_ts: u64, persist_secs: u64) -> bool {
    match prev {
        None => true,
        Some((_, last)) if last == cur => false,
        Some((pt, last)) => last.names != cur.names || (last.canary == 0 && cur.canary > 0) || latest_ts.saturating_sub(*pt) >= persist_secs,
    }
}

/// Pick the least-recently-seen device to evict when `acts` reaches `max_devices`.
/// Prefers evicting an IP not active in the current batch when possible.
fn oldest_act_ip(acts: &BTreeMap<String, Act>, keep: &BTreeSet<String>) -> Option<String> {
    acts.iter()
        .filter(|(ip, _)| !keep.contains(*ip))
        .min_by_key(|(ip, a)| (a.last_seen, ip.as_str()))
        .or_else(|| acts.iter().min_by_key(|(ip, a)| (a.last_seen, ip.as_str())))
        .map(|(ip, _)| ip.clone())
}

fn with_st<R>(f: impl FnOnce(&mut St) -> Result<R, String>) -> Result<R, String> {
    ST.with(|s| {
        let mut g = s.borrow_mut();
        let st = g.as_mut().ok_or("not initialized")?;
        if st.acts.is_none() {
            st.persisted = BTreeMap::new();
            let acts = load_acts();
            for (ip, a) in &acts {
                st.persisted.insert(ip.clone(), (a.last_seen, a.clone()));
            }
            st.acts = Some(acts);
        }
        if st.doh.is_none() {
            st.doh_persisted = BTreeMap::new();
            let doh = load_doh();
            for (ip, d) in &doh {
                st.doh_persisted.insert(ip.clone(), (d.last.max(d.canary_last), d.clone()));
            }
            st.doh = Some(doh);
        }
        f(st)
    })
}

/// Canonical IP text (parses + re-prints so `::ffff:..` and case variants collapse), or None.
fn canon(ip: &str) -> Option<String> {
    let ip: IpAddr = ip.trim().parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v)),
        v => v,
    };
    Some(ip.to_string())
}

fn reverse_name(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => {
            let mut s = String::new();
            for b in v.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa"
        }
    }
}

fn clean_name(n: &str) -> Option<String> {
    let n = n.trim().trim_end_matches('.').to_string();
    (!n.is_empty() && n != "*" && n.len() <= 253).then_some(n)
}

fn clean_mac(m: &str) -> Option<String> {
    let m = m.trim().to_ascii_lowercase().replace('-', ":");
    (!m.is_empty() && m != "*").then_some(m)
}

// ---------- lease parsing ----------

/// dnsmasq leases file: `expiry mac ip hostname client-id` per line (`*` = unknown).
fn parse_dnsmasq(text: &str, source: &str) -> Vec<(String, Lease)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            Some((canon(f[2])?, Lease { name: clean_name(f[3]), mac: clean_mac(f[1]), source: source.into() }))
        })
        .collect()
}

fn at_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').filter(|p| !p.is_empty()).try_fold(v, |v, p| match v {
        Value::Array(a) => a.get(p.parse::<usize>().ok()?),
        _ => v.get(p),
    })
}

fn str_field<'a>(o: &'a Value, f: &str) -> Option<&'a str> {
    at_path(o, f).and_then(|v| v.as_str())
}

/// JSON array of objects with configurable field names (dotted paths allowed).
fn parse_json(text: &str, path: &str, fields: &Fields, source: &str) -> Result<Vec<(String, Lease)>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("{source}: decoding JSON: {e}"))?;
    let arr = at_path(&v, path).and_then(|v| v.as_array()).ok_or_else(|| format!("{source}: no array at path {path:?}"))?;
    Ok(arr
        .iter()
        .filter_map(|o| {
            let ip = canon(str_field(o, &fields.ip)?)?;
            Some((ip, Lease { name: str_field(o, &fields.hostname).and_then(clean_name), mac: str_field(o, &fields.mac).and_then(clean_mac), source: source.into() }))
        })
        .collect())
}

/// OpenWrt `luci-rpc getDHCPLeases` result object.
fn parse_openwrt(res: &Value, source: &str) -> Vec<(String, Lease)> {
    let mut out = vec![];
    let lease = |o: &Value, ip: &str| -> Option<(String, Lease)> {
        Some((canon(ip)?, Lease { name: str_field(o, "hostname").and_then(clean_name), mac: str_field(o, "macaddr").and_then(clean_mac), source: source.into() }))
    };
    for o in res.get("dhcp_leases").and_then(|v| v.as_array()).into_iter().flatten() {
        out.extend(str_field(o, "ipaddr").and_then(|ip| lease(o, ip)));
    }
    for o in res.get("dhcp6_leases").and_then(|v| v.as_array()).into_iter().flatten() {
        let ips: Vec<&str> = match o.get("ip6addrs").and_then(|v| v.as_array()) {
            Some(a) => a.iter().filter_map(|v| v.as_str()).collect(),
            None => str_field(o, "ip6addr").into_iter().collect(),
        };
        for ip in ips {
            out.extend(lease(o, ip.split('/').next().unwrap_or(ip)));
        }
    }
    out
}

// ---------- HTTP ----------

fn b64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn secret(name: &Option<String>, what: &str, src: &str) -> Result<Option<String>, String> {
    match name {
        None => Ok(None),
        Some(n) => host::secret(n).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).map(Some).ok_or_else(|| format!("{src}: secret {n} ({what}) is missing or empty")),
    }
}

async fn http(cfg: &Cfg, url: &str, body: Option<String>, auth: Option<String>, src: &str) -> Result<String, String> {
    http_h(cfg, url, body, auth.map(|a| ("authorization", a)), src).await
}

async fn http_h(cfg: &Cfg, url: &str, body: Option<String>, auth: Option<(&str, String)>, src: &str) -> Result<String, String> {
    use wstd::http::{Body, Client, Request};
    let mut client = Client::new();
    let t = Duration::from_millis(cfg.timeout_ms.max(500));
    client.set_connect_timeout(t);
    client.set_first_byte_timeout(t);
    client.set_between_bytes_timeout(t);
    let b = match &body {
        Some(_) => Request::post(url).header("content-type", "application/json"),
        None => Request::get(url),
    };
    let mut b = b.header("user-agent", "warren-plugin-devices/0.1");
    if let Some((h, v)) = auth {
        b = b.header(h, v);
    }
    let req = b.body(body.map(Body::from).unwrap_or_else(Body::empty)).map_err(|e| format!("{src}: building request: {e}"))?;
    let resp = client.send(req).await.map_err(|e| format!("{src}: request: {e:?}"))?;
    let status = resp.status();
    let mut body = resp.into_body();
    let text = body.str_contents().await.map_err(|e| format!("{src}: reading body: {e:?}"))?.to_string();
    if !status.is_success() {
        return Err(format!("{src}: HTTP {status}: {}", text.chars().take(200).collect::<String>()));
    }
    Ok(text)
}

async fn fetch_leases(cfg: &Cfg, s: &LeaseSrc) -> Result<Vec<(String, Lease)>, String> {
    let src = format!("lease:{}", s.name);
    let user = secret(&s.username_secret, "username", &src)?;
    let pass = secret(&s.password_secret, "password", &src)?;
    let bearer = secret(&s.bearer_secret, "bearer token", &src)?.map(|t| format!("Bearer {t}"));
    match s.format {
        Format::Openwrt => {
            let ubus = |sid: &str, obj: &str, method: &str, args: Value| {
                json!({ "jsonrpc": "2.0", "id": 1, "method": "call", "params": [sid, obj, method, args] }).to_string()
            };
            let result = |text: &str, what: &str| -> Result<Value, String> {
                let v: Value = serde_json::from_str(text).map_err(|e| format!("{src}: decoding {what}: {e}"))?;
                let r = v.get("result").and_then(|r| r.as_array()).ok_or_else(|| format!("{src}: {what}: no result"))?;
                match r.first().and_then(|c| c.as_u64()) {
                    Some(0) => Ok(r.get(1).cloned().unwrap_or(Value::Null)),
                    c => Err(format!("{src}: {what}: ubus status {c:?}")),
                }
            };
            let sid = match (&user, &pass) {
                (Some(u), Some(p)) => {
                    let t = http(cfg, &s.url, Some(ubus("00000000000000000000000000000000", "session", "login", json!({"username": u, "password": p}))), None, &src).await?;
                    let r = result(&t, "session login")?;
                    r.get("ubus_rpc_session").and_then(|v| v.as_str()).ok_or_else(|| format!("{src}: session login: no session"))?.to_string()
                }
                _ => "00000000000000000000000000000000".into(),
            };
            let t = http(cfg, &s.url, Some(ubus(&sid, "luci-rpc", "getDHCPLeases", json!({}))), bearer, &src).await?;
            Ok(parse_openwrt(&result(&t, "getDHCPLeases")?, &src))
        }
        f => {
            let auth = bearer.or_else(|| Some(format!("Basic {}", b64(format!("{}:{}", user.as_ref()?, pass.as_deref().unwrap_or("")).as_bytes()))));
            let t = http(cfg, &s.url, None, auth, &src).await?;
            if f == Format::Dnsmasq { Ok(parse_dnsmasq(&t, &src)) } else { parse_json(&t, &s.path, &s.fields, &src) }
        }
    }
}

// ---------- UniFi ----------

/// One UniFi traffic-flow fetch (kv `unifi:flows`).
#[derive(Serialize, Deserialize, Clone, Default)]
struct FlowSnap {
    fetched_at: u64,
    since: u64,
    until: u64,
    /// Paging stopped early (`budget_ms` / `max_flows`): older flows in the window are missing.
    truncated: bool,
    fetch_ms: u64,
    /// Rolling cache: oldest flow time (ms) the cache is complete from.
    #[serde(default)]
    complete_since: u64,
    flows: Vec<unifi::FlowRow>,
    exclude: Vec<Value>,
}

fn ms_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// LAN gateways from `rest/networkconf` as flow `exclude` entries.
async fn unifi_exclude(cfg: &Cfg, u: &Unifi, key: &str) -> Result<Vec<Value>, String> {
    let root = u.url.trim_end_matches('/');
    let t = http_h(cfg, &format!("{root}/proxy/network/api/s/{}/rest/networkconf", u.site), None, Some(("x-api-key", key.to_string())), "unifi rest/networkconf").await?;
    let nets: Value = serde_json::from_str(&t).map_err(|e| format!("unifi rest/networkconf: decoding JSON: {e}"))?;
    let nets = nets.get("data").and_then(|d| d.as_array()).cloned().unwrap_or_default();
    Ok(unifi::gateways(&nets).into_iter().map(|(ip, n)| json!({"addr": ip, "reason": format!("gateway of {n}")})).collect())
}

/// Outgoing internet flows in `[since, until]` (ms), walking backward from `until`.
///
/// UniFi OS returns at most ~5000 rows per query (newest first) and answers deep pages slowly
/// (seconds each: 13k flows/hour took ~18 s to page through), so every request is page 0 of a
/// shrinking window: `timestampTo` moves to the oldest row seen. `direction: [outgoing]` is
/// filtered on the controller, rows decode into small typed structs. Stops when the window is
/// done, after `limit` rows, or before a request that would overrun `deadline`. Returns the
/// rows and the time (ms) from which they are complete (`since` when nothing was cut).
async fn walk_flows(cfg: &Cfg, u: &Unifi, key: &str, since: u64, until: u64, limit: usize, deadline: std::time::Instant) -> Result<(Vec<unifi::FlowRow>, u64), String> {
    let url = format!("{}/proxy/network/v2/api/site/{}/traffic-flows", u.url.trim_end_matches('/'), u.site);
    let (mut flows, mut cursor, mut slowest) = (vec![], until, Duration::ZERO);
    loop {
        let tq = std::time::Instant::now();
        let body = json!({ "timestampFrom": since, "timestampTo": cursor, "pageNumber": 0, "pageSize": 5000, "direction": ["outgoing"] }).to_string();
        let t = http_h(cfg, &url, Some(body), Some(("x-api-key", key.to_string())), "unifi traffic-flows").await?;
        let p: unifi::FlowPage = serde_json::from_str(&t).map_err(|e| format!("unifi traffic-flows: decoding JSON: {e}"))?;
        drop(t);
        let n = p.data.len() as u64;
        let oldest = p.data.iter().filter_map(|r| r.time).min();
        flows.extend(p.data.iter().filter_map(unifi::flow_row));
        let capped = p.has_next || p.total_element_count.is_some_and(|c| c > n);
        let Some(oldest) = oldest.filter(|_| capped) else { return Ok((flows, since)) };
        // Rows at `oldest` may continue past the cap: re-read that millisecond (deduped later).
        let next = if oldest < cursor { oldest } else { cursor.saturating_sub(1) };
        slowest = slowest.max(tq.elapsed());
        if next <= since || flows.len() >= limit || std::time::Instant::now() + slowest * 2 >= deadline {
            return Ok((flows, next.max(since)));
        }
        cursor = next;
    }
}

/// One live fetch of `[since, until]` (no cache): the `cache: false` path.
async fn unifi_flows(cfg: &Cfg, u: &Unifi, since: u64, until: u64, limit: usize) -> Result<FlowSnap, String> {
    let t0 = std::time::Instant::now();
    let key = secret(&Some(u.api_key_secret.clone()), "UniFi API key", "unifi")?.ok_or("unifi: api_key_secret is empty")?;
    let exclude = unifi_exclude(cfg, u, &key).await?;
    let (rows, complete_since) = walk_flows(cfg, u, &key, since, until, limit, t0 + Duration::from_millis(u.flows.budget_ms.max(500))).await?;
    let flows = unifi::merge_flows(vec![], rows, since, limit);
    let fetch_ms = t0.elapsed().as_millis() as u64;
    host::gauge("unifi_flows_fetch_ms", &[], fetch_ms as f64);
    Ok(FlowSnap { fetched_at: now(), since, until, truncated: complete_since > since, fetch_ms, complete_since, flows, exclude })
}

/// Rules tick: roll kv `unifi:flows` forward. Fetches flows newer than the previous fetch (2 min
/// overlap for late rows, deduped), then backfills older parts of the window that are still
/// missing (first start, gaps) with whatever is left of `budget_ms`. A tick is usually one small
/// request. Errors go to `unifi:flows_error` and never fail the tick (the old cache stays).
fn refresh_flows(cfg: &Cfg, u: &Unifi) -> Result<(), String> {
    if !u.flows.cache {
        return Ok(());
    }
    let max = u.flows.max_flows.max(1);
    let until = ms_now();
    let since = until.saturating_sub(u.flows.window_mins.max(1) * 60_000);
    let prev: Option<FlowSnap> = kv_json::<FlowSnap>("unifi:flows").filter(|p| p.until > since && p.until <= until);
    let r: Result<FlowSnap, String> = wstd::runtime::block_on(async {
        let t0 = std::time::Instant::now();
        let deadline = t0 + Duration::from_millis(u.flows.budget_ms.max(500));
        let key = secret(&Some(u.api_key_secret.clone()), "UniFi API key", "unifi")?.ok_or("unifi: api_key_secret is empty")?;
        let exclude = unifi_exclude(cfg, u, &key).await?;
        let from = prev.as_ref().map_or(since, |p| p.until.saturating_sub(120_000).max(since));
        let (fwd, fwd_complete) = walk_flows(cfg, u, &key, from, until, max, deadline).await?;
        let (old, mut complete) = match prev {
            // Forward walk reached the previous fetch: completeness carries over.
            Some(p) if fwd_complete <= from => (p.flows, p.complete_since.max(since)),
            // Gap between the new rows and the old ones: complete only from the new rows.
            Some(p) => (p.flows, fwd_complete),
            None => (vec![], fwd_complete),
        };
        let mut flows = unifi::merge_flows(old, fwd, since, max);
        // Backfill: the window start is still missing and there is budget left.
        if complete > since && flows.len() < max && std::time::Instant::now() < deadline {
            let (back, back_complete) = walk_flows(cfg, u, &key, since, complete, max - flows.len(), deadline).await?;
            flows = unifi::merge_flows(flows, back, since, max);
            complete = back_complete;
        }
        // The cap dropped old rows: complete only from the oldest kept one.
        if flows.len() >= max {
            complete = complete.max(flows.last().map_or(0, |r| r.ts));
        }
        let fetch_ms = t0.elapsed().as_millis() as u64;
        Ok(FlowSnap { fetched_at: now(), since, until, truncated: complete > since, fetch_ms, complete_since: complete, flows, exclude })
    });
    match r {
        Ok(snap) => {
            host::gauge("unifi_flows", &[], snap.flows.len() as f64);
            host::gauge("unifi_flows_fetch_ms", &[], snap.fetch_ms as f64);
            kv_put("unifi:flows", &snap)?;
            kv_del_if_exists("unifi:flows_error")
        }
        Err(e) => {
            host::log(Level::Warn, &format!("devices plugin: flows: {e}"));
            kv::set("unifi:flows_error", &e)
        }
    }
}

/// `flows` control method (host `hooks.flows` contract). With `unifi.flows.cache` (default) it
/// answers from kv `unifi:flows`, first topping the cache up incrementally (one small page) when
/// it is older than `max_age_secs` or the host asks for `refresh`. Without the cache: live fetch.
fn flows_reply(cfg: &Cfg, u: &Unifi, since: u64, until: u64, limit: usize, clients: Option<BTreeSet<String>>, refresh: bool) -> Result<Value, String> {
    let snap = if u.flows.cache {
        let age_ok = |c: &FlowSnap| now().saturating_sub(c.fetched_at) <= u.flows.max_age_secs;
        if refresh || !kv_json::<FlowSnap>("unifi:flows").is_some_and(|c| age_ok(&c)) {
            refresh_flows(cfg, u)?;
        }
        match kv_json::<FlowSnap>("unifi:flows") {
            Some(c) => c,
            None => return Err(kv::get("unifi:flows_error").unwrap_or_else(|| "flows: no data yet".into())),
        }
    } else {
        wstd::runtime::block_on(unifi_flows(cfg, u, since, until, limit))?
    };
    let mut flows: Vec<&unifi::FlowRow> = snap
        .flows
        .iter()
        .filter(|r| r.ts == 0 || (since..=until).contains(&r.ts))
        .filter(|r| clients.as_ref().is_none_or(|c| c.contains(&r.client)))
        .collect();
    let capped = flows.len() > limit;
    flows.truncate(limit);
    // Incomplete when the source capped / budgeted, or the cache starts after the request
    // (one rules tick of lag is normal and ignored).
    let complete_since = if capped { flows.last().map_or(until, |r| r.ts) } else { snap.complete_since };
    let truncated = complete_since > since.saturating_add(u.flows.max_age_secs.max(120) * 1000);
    Ok(json!({
        "flows": flows, "exclude": snap.exclude, "cached_at": snap.fetched_at, "fetch_ms": snap.fetch_ms,
        "truncated": truncated, "complete_since": truncated.then_some(complete_since), "error": kv::get("unifi:flows_error"),
    }))
}

async fn fetch_unifi(cfg: &Cfg, u: &Unifi) -> Result<UnifiSnap, String> {
    let key = secret(&Some(u.api_key_secret.clone()), "UniFi API key", "unifi")?.ok_or("unifi: api_key_secret is empty")?;
    let base = format!("{}/proxy/network/api/s/{}", u.url.trim_end_matches('/'), u.site);
    let get = |path: &'static str| {
        let (base, key) = (base.clone(), key.clone());
        async move {
            let t = http_h(cfg, &format!("{base}/{path}"), None, Some(("x-api-key", key)), &format!("unifi {path}")).await?;
            unifi::data(&t, path)
        }
    };
    let active = get("stat/sta").await?;
    let known = if u.known { get("rest/user").await? } else { vec![] };
    let t = now();
    Ok(UnifiSnap { polled_at: t, clients: unifi::merge(&active, &known, t, u.known_max_age_secs) })
}

/// Persist the snapshot and mirror names/MACs into `lease:<ip>` (source `unifi`) so `name`,
/// `list` and every caller (insights, the API) see them. Leases from other sources win;
/// stale `unifi` leases are removed.
fn store_unifi(snap: &UnifiSnap) -> Result<(), String> {
    // Persist the full client snapshot BEFORE writing `lease:*` entries so concurrent `list`
    // readers (which read `lease:*` first, then `unifi:clients`) never observe a `source: unifi`
    // row without its matching vendor/network/vlan/online metadata.
    kv_put("unifi:clients", snap)?;
    let mut want: BTreeMap<String, Lease> = BTreeMap::new();
    for c in &snap.clients {
        for ip in &c.ips {
            want.entry(ip.clone()).or_insert(Lease { name: c.name.clone(), mac: Some(c.mac.clone()), source: UNIFI_SRC.into() });
        }
    }
    for k in kv::keys("lease:") {
        if kv_json::<Lease>(&k).is_some_and(|l| l.source == UNIFI_SRC) && !want.contains_key(&k["lease:".len()..]) {
            kv::delete(&k)?;
        }
    }
    for (ip, l) in want {
        let k = format!("lease:{ip}");
        match kv_json::<Lease>(&k) {
            Some(cur) if cur.source != UNIFI_SRC && cur.name.is_some() => {}
            Some(cur) if cur == l => {}
            _ => kv_put(&k, &l)?,
        }
    }
    Ok(())
}

/// DHCP name sync (`unifi.records`): plan names from the last good snapshot, persist the plan
/// (kv `unifi:names`, grace-period state) and return the A/AAAA rules (primary names first so
/// the host's PTR derivation picks them).
fn unifi_records(r: &names::NameCfg, snap: &UnifiSnap) -> Result<Vec<Rule>, String> {
    let prev: names::NamePlan = kv_json("unifi:names").unwrap_or_default();
    let plan = names::plan_names(r, &snap.clients, &prev.records, snap.polled_at, now());
    if plan != prev {
        kv_put("unifi:names", &plan)?;
    }
    host::gauge("unifi_names", &[], plan.records.len() as f64);
    host::gauge("unifi_name_conflicts", &[], plan.conflicts.len() as f64);
    Ok(plan.records.into_iter().map(|n| Rule { pattern: n.name, target: Target::Answer(Answer { ips: n.ips, ttl: r.ttl }) }).collect())
}

fn unifi_by_ip(snap: &Option<UnifiSnap>) -> BTreeMap<String, &unifi::Client> {
    snap.iter().flat_map(|s| s.clients.iter()).flat_map(|c| c.ips.iter().map(move |ip| (ip.clone(), c))).collect()
}

/// The `reasons` array of the suspect row `key`, creating the row on first use.
fn reasons<'a>(out: &'a mut BTreeMap<String, Value>, acts: &BTreeMap<String, Act>, key: &str, ip: &str, c: Option<&unifi::Client>) -> &'a mut Vec<Value> {
    let row = out.entry(key.to_string()).or_insert_with(|| {
        let n = name_of(ip);
        let ips: Vec<String> = c.map(|c| c.ips.clone()).unwrap_or_else(|| vec![ip.to_string()]);
        let q: u64 = ips.iter().filter_map(|i| acts.get(i)).map(|a| a.queries).sum();
        let lq = ips.iter().filter_map(|i| acts.get(i)).map(|a| a.last_seen).max();
        json!({
            "ip": ip, "ips": ips, "mac": c.map(|c| c.mac.clone()).or(n.mac), "name": n.name.or_else(|| c.and_then(|c| c.name.clone())),
            "vendor": c.and_then(|c| c.vendor.clone()), "network": c.and_then(|c| c.network.clone()),
            "vlan": c.and_then(|c| c.vlan), "online": c.map(|c| c.online),
            "queries": q, "last_query": lq, "reasons": [],
        })
    });
    match row.get_mut("reasons") {
        Some(Value::Array(r)) => r,
        _ => unreachable!("row built with a reasons array"),
    }
}

/// Bypass suspects (see PLUGINS.md `### devices`). Background only: reads kv + memory.
fn bypass(cfg: &Cfg, acts: &BTreeMap<String, Act>, doh: &BTreeMap<String, Doh>, window_hours: u64) -> Value {
    let t = now();
    let since = t.saturating_sub(window_hours * 3600);
    let snap: Option<UnifiSnap> = kv_json("unifi:clients");
    let b = &cfg.bypass;
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    // 1. Active in UniFi, real traffic, no queries here in the window.
    if let Some(s) = &snap {
        for c in s.clients.iter().filter(|c| c.online && c.bytes >= b.min_bytes && c.last_seen.is_some_and(|l| l >= since)) {
            if c.ips.is_empty() || unifi::ignored(&b.ignore, &c.mac, &c.ips, c.network.as_deref()) {
                continue;
            }
            if c.ips.iter().any(|ip| acts.get(ip).is_some_and(|a| a.last_seen >= since)) {
                continue;
            }
            {
                reasons(&mut out, acts, &c.mac, &c.ips[0], Some(c)).push(json!({"kind": "no_queries", "detail": format!("{} bytes via UniFi, 0 queries in {window_hours}h", c.bytes), "last_seen": c.last_seen}));
            }
        }
    }
    // 2 + 3. Encrypted DNS provider and Firefox canary lookups.
    let by_ip = unifi_by_ip(&snap);
    for (ip, d) in doh {
        let c = by_ip.get(ip.as_str()).copied();
        let key = c.map(|c| c.mac.clone()).unwrap_or_else(|| ip.to_string());
        if d.last >= since && d.count > 0 {
            {
                reasons(&mut out, acts, &key, ip, c).push(json!({"kind": "encrypted_dns", "detail": format!("looked up {}", d.names.join(", ")), "count": d.count, "last_seen": d.last}));
            }
        }
        if d.canary_last >= since && d.canary > 0 {
            {
                reasons(&mut out, acts, &key, ip, c).push(json!({"kind": "firefox_canary", "detail": "Firefox checked use-application-dns.net (NXDOMAIN keeps its DoH off when firefox_canary is on)", "count": d.canary, "last_seen": d.canary_last}));
            }
        }
    }
    let mut suspects: Vec<Value> = out.into_values().collect();
    let rank = |v: &Value| v["reasons"].as_array().map(|r| r.iter().filter(|x| x["kind"] != "firefox_canary").count()).unwrap_or(0);
    suspects.sort_by(|a, b| rank(b).cmp(&rank(a)).then(a["ip"].as_str().cmp(&b["ip"].as_str())));
    json!({
        "generated_at": t,
        "window_hours": window_hours,
        "source": cfg.unifi.as_ref().map(|_| json!({
            "name": UNIFI_SRC,
            "polled_at": snap.as_ref().map(|s| s.polled_at),
            "clients": snap.as_ref().map(|s| s.clients.len()).unwrap_or(0),
            "error": kv::get("unifi:error"),
        })),
        "suspects": suspects,
    })
}

// ---------- names ----------

struct Named {
    name: Option<String>,
    source: Option<String>,
    mac: Option<String>,
}

/// Name precedence: manual label > DHCP lease > PTR.
fn name_of(ip: &str) -> Named {
    let lease: Option<Lease> = kv_json(&format!("lease:{ip}"));
    let mac = lease.as_ref().and_then(|l| l.mac.clone());
    if let Some(l) = kv::get(&format!("label:{ip}")) {
        return Named { name: Some(l), source: Some("label".into()), mac };
    }
    if let Some(l) = lease.as_ref().filter(|l| l.name.is_some()) {
        return Named { name: l.name.clone(), source: Some(l.source.clone()), mac };
    }
    if let Some(n) = kv_json::<Ptr>(&format!("ptr:{ip}")).and_then(|p| p.name) {
        return Named { name: Some(n), source: Some("ptr".into()), mac };
    }
    Named { name: None, source: None, mac }
}

fn ip_param(params: &str) -> Result<(Value, String), String> {
    let v: Value = serde_json::from_str(if params.trim().is_empty() { "{}" } else { params }).map_err(|e| format!("params: {e}"))?;
    let ip = v.get("ip").and_then(|v| v.as_str()).ok_or("params: `ip` (string) is required")?;
    let ip = canon(ip).ok_or_else(|| format!("params: invalid ip {ip:?}"))?;
    Ok((v, ip))
}

struct Devices;

impl Plugin for Devices {
    const HOOKS: &'static [Hook] = &[Hook::QueryLog, Hook::Rules, Hook::Control];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let cfg: Cfg = parse_config(&config)?;
        let nets = |v: &[String]| v.iter().map(|s| Net::parse(s)).collect::<Result<Vec<_>, _>>();
        let (ignore, alert_ignore) = (nets(&cfg.ignore)?, nets(&cfg.alert_ignore)?);
        let mut names = BTreeSet::new();
        for l in &cfg.leases {
            if !names.insert(l.name.clone()) {
                return Err(format!("config: duplicate lease source name {:?}", l.name));
            }
            if l.username_secret.is_some() != l.password_secret.is_some() {
                return Err(format!("config: lease source {}: username_secret and password_secret go together", l.name));
            }
        }
        // First start: begin the learning period. Without kv, init still succeeds (so
        // `warren plugin verify` works) and every refresh reports the missing capability.
        let started = match kv::get("meta:started").and_then(|v| v.parse().ok()) {
            Some(t) => t,
            None => {
                let t = now();
                if let Err(e) = kv::set("meta:started", &t.to_string()) {
                    host::log(Level::Warn, &format!("devices plugin: kv: {e} (set capabilities.kv: true)"));
                }
                t
            }
        };
        host::log(Level::Info, &format!("devices plugin: {} lease source(s), ptr {}, learning until {}", cfg.leases.len(), cfg.ptr, started + cfg.learning_secs));
        ST.with(|s| {
            *s.borrow_mut() = Some(St {
                cfg,
                ignore,
                alert_ignore,
                acts: None,
                persisted: BTreeMap::new(),
                doh: None,
                doh_persisted: BTreeMap::new(),
                started,
                encrypted: unifi::encrypted_set(),
            })
        });
        Ok(Filters::default())
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        let mut seen: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut doh_hits: BTreeMap<String, Vec<(u64, &str)>> = BTreeMap::new();
        let encrypted = ST.with(|s| s.borrow().as_ref().map(|s| s.encrypted.clone())).unwrap_or_default();
        for e in &events {
            let Some(ip) = canon(&e.client) else { continue };
            let t = e.timestamp_ms / 1000;
            let s = seen.entry(ip.clone()).or_insert((t, 0));
            s.0 = s.0.max(t);
            s.1 += 1;
            if e.name == unifi::FIREFOX_CANARY || unifi::encrypted_match(&encrypted, &e.name).is_some() {
                doh_hits.entry(ip).or_default().push((t, e.name.as_str()));
            }
        }
        with_st(|st| {
            let max_devices = st.cfg.max_devices.max(1);
            let batch_ips: BTreeSet<String> = seen.keys().cloned().collect();
            let acts = st.acts.as_mut().expect("loaded");
            let doh_map = st.doh.as_mut().expect("loaded");
            let mut new = vec![];
            for (ip, (t, n)) in seen {
                let addr: IpAddr = ip.parse().expect("canonical");
                if st.ignore.iter().any(|c| c.contains(&addr)) {
                    continue;
                }
                let is_new = !acts.contains_key(&ip);
                if is_new {
                    // Evict oldest-last-seen device(s) instead of permanently halting discovery
                    // (e.g. rotating IPv6 privacy addresses filling `max_devices`).
                    while acts.len() >= max_devices {
                        let Some(victim) = oldest_act_ip(acts, &batch_ips) else { break };
                        acts.remove(&victim);
                        st.persisted.remove(&victim);
                        doh_map.remove(&victim);
                        st.doh_persisted.remove(&victim);
                        for p in ["dev", "ptr", "doh"] {
                            kv_del_if_exists(&format!("{p}:{victim}"))?;
                        }
                        host::counter("devices_evicted", &[], 1);
                    }
                }
                let a = acts.entry(ip.clone()).or_insert(Act { first_seen: t, last_seen: t, queries: 0 });
                a.last_seen = a.last_seen.max(t);
                a.queries += n;
                if should_persist_act(is_new, a, st.persisted.get(&ip), st.cfg.persist_secs) {
                    kv_put(&format!("dev:{ip}"), a)?;
                    st.persisted.insert(ip.clone(), (a.last_seen, a.clone()));
                }
                if is_new {
                    new.push((ip, addr, t));
                }
            }
            // Process DoH/canary hits AFTER `st.ignore` and `max_devices` checks above so ignored
            // or untracked clients never create unbounded `doh:<ip>` keys, and debounce KV writes.
            for (ip, hits) in doh_hits {
                let addr: IpAddr = ip.parse().expect("canonical");
                if st.ignore.iter().any(|c| c.contains(&addr)) || !acts.contains_key(&ip) {
                    continue;
                }
                let d = doh_map.entry(ip.clone()).or_default();
                let mut latest_ts = 0u64;
                for (t, name) in hits {
                    latest_ts = latest_ts.max(t);
                    if name == unifi::FIREFOX_CANARY {
                        d.canary += 1;
                        d.canary_last = d.canary_last.max(t);
                    } else {
                        d.count += 1;
                        d.last = d.last.max(t);
                        if !d.names.iter().any(|n| n == name) {
                            d.names.insert(0, name.to_string());
                            d.names.truncate(8);
                        }
                    }
                }
                host::counter("encrypted_dns_queries", &[], 1);
                if should_persist_doh(d, st.doh_persisted.get(&ip), latest_ts, st.cfg.persist_secs) {
                    kv_put(&format!("doh:{ip}"), d)?;
                    st.doh_persisted.insert(ip, (latest_ts, d.clone()));
                }
            }
            for (ip, addr, t) in new {
                host::counter("devices_new", &[], 1);
                let learning = t < st.started + st.cfg.learning_secs;
                if st.cfg.alert && !learning && !st.alert_ignore.iter().any(|c| c.contains(&addr)) {
                    let n = name_of(&ip);
                    let who = n.name.map(|n| format!("{n} ({ip})")).unwrap_or(ip.clone());
                    let mac = n.mac.map(|m| format!(", mac {m}")).unwrap_or_default();
                    host::alert(&format!("new device {ip}"), &format!("First query from {who}{mac}."), Priority::Default);
                }
            }
            host::gauge("devices", &[], acts.len() as f64);
            Ok(())
        })
    }

    /// Lease sources + rate-limited PTR lookups. Publishes no rules.
    fn refresh() -> Result<Vec<Rule>, String> {
        let (cfg, ignore) = ST
            .with(|s| {
                s.borrow().as_ref().map(|s| {
                    let nets = s.cfg.ignore.iter().filter_map(|c| Net::parse(c).ok()).collect::<Vec<_>>();
                    (s.cfg.clone(), nets)
                })
            })
            .ok_or("not initialized")?;
        if kv::get("meta:started").is_none() {
            kv::set("meta:started", &now().to_string()).map_err(|e| format!("kv: {e} (set capabilities.kv: true)"))?;
        }
        let mut errors = vec![];
        let mut rules = vec![];
        if let Some(u) = &cfg.unifi {
            match wstd::runtime::block_on(fetch_unifi(&cfg, u)) {
                Ok(snap) => {
                    store_unifi(&snap)?;
                    kv_del_if_exists("unifi:error")?;
                    host::gauge("unifi_clients", &[], snap.clients.len() as f64);
                }
                Err(e) => {
                    kv::set("unifi:error", &e)?;
                    errors.push(e);
                }
            }
            // Records from the last good snapshot (kept while the gateway is unreachable).
            let snap = kv_json::<UnifiSnap>("unifi:clients");
            if let (Some(r), Some(snap)) = (&u.records, &snap) {
                rules = unifi_records(r, snap)?;
            }
            let members = match &snap {
                Some(s) if !u.groups.is_empty() => names::plan_groups(&u.groups, &s.clients),
                _ => vec![],
            };
            if kv_json::<Vec<names::Member>>("unifi:groups").unwrap_or_default() != members {
                kv_put("unifi:groups", &members)?;
            }
            refresh_flows(&cfg, u)?;
        }
        for src in &cfg.leases {
            match wstd::runtime::block_on(fetch_leases(&cfg, src)) {
                Ok(ls) => {
                    host::gauge("leases", &[("source".into(), src.name.clone())], ls.len() as f64);
                    for (ip, l) in ls {
                        let k = format!("lease:{ip}");
                        if kv_json::<Lease>(&k).as_ref() != Some(&l) {
                            kv_put(&k, &l)?;
                        }
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        // Expire stale or ignored `doh:*` keys during periodic refresh.
        let t = now();
        let doh_ret = doh_retention_secs(&cfg);
        for k in kv::keys("doh:") {
            let ip = &k["doh:".len()..];
            let ignored = ip.parse::<IpAddr>().is_ok_and(|a| ignore.iter().any(|c| c.contains(&a)));
            let stale = kv_json::<Doh>(&k).is_none_or(|d| is_doh_stale(&d, t, doh_ret));
            if ignored || stale {
                kv::delete(&k)?;
            }
        }
        if cfg.ptr && cfg.ptr_per_refresh > 0 {
            let mut due: Vec<(u64, String, Option<Ptr>)> = kv::keys("dev:")
                .into_iter()
                .map(|k| k["dev:".len()..].to_string())
                .filter_map(|ip| {
                    let prev = kv_json::<Ptr>(&format!("ptr:{ip}"));
                    let checked = prev.as_ref().map(|p| p.checked).unwrap_or(0);
                    (t.saturating_sub(checked) >= cfg.ptr_ttl_secs).then_some((checked, ip, prev))
                })
                .collect();
            due.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, ip, prev) in due.into_iter().take(cfg.ptr_per_refresh) {
                let Ok(addr) = ip.parse::<IpAddr>() else { continue };
                let name = match dns::resolve(&reverse_name(&addr), PTR) {
                    Ok(rs) => rs.iter().find(|r| r.rtype == PTR).and_then(|r| clean_name(&r.data)),
                    Err(e) if e.contains("NXDomain") || e.contains("Non-Existent") => None,
                    Err(e) if e.contains("capability") => return Err(format!("ptr: {e} (set capabilities.dns_resolve: true or ptr: false)")),
                    Err(_) => prev.as_ref().and_then(|p| p.name.clone()),
                };
                host::counter("ptr_lookups", &[], 1);
                let next = Ptr { name, checked: t };
                if prev.as_ref() != Some(&next) {
                    kv_put(&format!("ptr:{ip}"), &next)?;
                }
            }
        }
        if errors.is_empty() { Ok(rules) } else { Err(errors.join("; ")) }
    }

    fn control(method: String, params: String) -> Result<String, String> {
        with_st(|st| {
            let acts = st.acts.as_mut().expect("loaded");
            let v = match method.as_str() {
                "list" => {
                    // Devices seen in queries plus lease-only devices.
                    let mut ips: BTreeSet<String> = acts.keys().cloned().collect();
                    ips.extend(kv::keys("lease:").into_iter().map(|k| k["lease:".len()..].to_string()));
                    ips.extend(kv::keys("label:").into_iter().map(|k| k["label:".len()..].to_string()));
                    let named: Vec<(String, Named)> = ips
                        .into_iter()
                        .map(|ip| {
                            let n = name_of(&ip);
                            (ip, n)
                        })
                        .collect();
                    // Read `unifi:clients` AFTER `lease:*` (paired with `store_unifi` writing
                    // `unifi:clients` before `lease:*`) so any UniFi lease seen above is
                    // guaranteed to have its matching client metadata present.
                    let snap: Option<UnifiSnap> = kv_json("unifi:clients");
                    let by_ip = unifi_by_ip(&snap);
                    let mut out: Vec<Value> = named
                        .into_iter()
                        .map(|(ip, n)| {
                            let a = acts.get(&ip).cloned().unwrap_or_default();
                            let mut v = json!({
                                "ip": ip, "mac": n.mac, "name": n.name, "source": n.source,
                                "first_seen": (a.first_seen > 0).then_some(a.first_seen),
                                "last_seen": (a.last_seen > 0).then_some(a.last_seen),
                                "queries": a.queries,
                            });
                            if let Some(c) = by_ip.get(&ip) {
                                v["vendor"] = json!(c.vendor);
                                v["network"] = json!(c.network);
                                v["vlan"] = json!(c.vlan);
                                v["online"] = json!(c.online);
                                v["seen_by_unifi"] = json!(c.last_seen);
                                v["hostname"] = json!(c.hostname);
                                v["ips"] = json!(c.ips);
                            }
                            v
                        })
                        .collect();
                    out.sort_by(|a, b| b["last_seen"].as_u64().cmp(&a["last_seen"].as_u64()).then(a["ip"].as_str().cmp(&b["ip"].as_str())));
                    Value::Array(out)
                }
                "name" => {
                    let (_, ip) = ip_param(&params)?;
                    let n = name_of(&ip);
                    json!({ "ip": ip, "name": n.name, "source": n.source, "mac": n.mac })
                }
                "forget" => {
                    let (_, ip) = ip_param(&params)?;
                    let doh_map = st.doh.as_mut().expect("loaded");
                    let existed = acts.remove(&ip).is_some()
                        | doh_map.remove(&ip).is_some()
                        | kv::get(&format!("lease:{ip}")).is_some()
                        | kv::get(&format!("label:{ip}")).is_some();
                    st.persisted.remove(&ip);
                    st.doh_persisted.remove(&ip);
                    for p in ["dev", "lease", "ptr", "label", "doh"] {
                        kv_del_if_exists(&format!("{p}:{ip}"))?;
                    }
                    json!({ "ip": ip, "forgotten": existed })
                }
                "label" => {
                    let (v, ip) = ip_param(&params)?;
                    match v.get("name").and_then(|v| v.as_str()).and_then(clean_name) {
                        Some(n) => {
                            let k = format!("label:{ip}");
                            if kv::get(&k).as_deref() != Some(n.as_str()) {
                                kv::set(&k, &n)?;
                            }
                        }
                        None => kv_del_if_exists(&format!("label:{ip}"))?,
                    }
                    let n = name_of(&ip);
                    json!({ "ip": ip, "name": n.name, "source": n.source })
                }
                "bypass" => {
                    let v: Value = serde_json::from_str(if params.trim().is_empty() { "{}" } else { &params }).map_err(|e| format!("params: {e}"))?;
                    let w = v.get("window_hours").and_then(|w| w.as_u64().or_else(|| w.as_str()?.parse().ok())).unwrap_or(st.cfg.bypass.window_hours).clamp(1, 24 * 30);
                    let doh_map = st.doh.as_ref().expect("loaded");
                    bypass(&st.cfg, acts, doh_map, w)
                }
                "unifi" => {
                    let snap: Option<UnifiSnap> = kv_json("unifi:clients");
                    json!({ "configured": st.cfg.unifi.is_some(), "polled_at": snap.as_ref().map(|s| s.polled_at), "error": kv::get("unifi:error"),
                            "clients": snap.map(|s| s.clients).unwrap_or_default() })
                }
                "names" => {
                    let plan: names::NamePlan = kv_json("unifi:names").unwrap_or_default();
                    let suffix = st.cfg.unifi.as_ref().and_then(|u| u.records.as_ref()).map(|r| r.suffix.clone());
                    json!({ "configured": suffix.is_some(), "suffix": suffix, "records": plan.records, "conflicts": plan.conflicts.iter().map(|c| json!({
                        "name": c.name, "owner": c.owner, "losers": c.losers.iter().map(|(mac, alt)| json!({"mac": mac, "alternative": alt})).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>() })
                }
                // Dynamic group membership for the host (`hooks.rules.groups`).
                "groups" => {
                    let m: Vec<names::Member> = if st.cfg.unifi.as_ref().is_some_and(|u| !u.groups.is_empty()) { kv_json("unifi:groups").unwrap_or_default() } else { vec![] };
                    json!({ "members": m })
                }
                // Traffic flows for the host's bypass cross-check (`hooks.flows`).
                "flows" => {
                    let v: Value = serde_json::from_str(if params.trim().is_empty() { "{}" } else { &params }).map_err(|e| format!("params: {e}"))?;
                    let u = st.cfg.unifi.clone().ok_or("flows: no flow source configured (set `unifi`)")?;
                    let until = v.get("until").and_then(|x| x.as_u64()).unwrap_or(now() * 1000);
                    let since = v.get("since").and_then(|x| x.as_u64()).unwrap_or(until.saturating_sub(3_600_000));
                    let limit = v.get("limit").and_then(|x| x.as_u64()).unwrap_or(10_000).clamp(1, 100_000) as usize;
                    let clients = v.get("clients").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().and_then(canon)).collect());
                    let refresh = v.get("refresh").and_then(|x| x.as_bool()).unwrap_or(false);
                    flows_reply(&st.cfg, &u, since, until, limit, clients, refresh)?
                }
                m => return Err(format!("unknown method {m} (list, name, forget, label, bypass, unifi, names, groups, flows)")),
            };
            Ok(v.to_string())
        })
    }
}

warren_plugin_sdk::export!(Devices);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn act_persist_debounce_and_change_detection() {
        let a1 = Act { first_seen: 100, last_seen: 100, queries: 1 };
        assert!(should_persist_act(true, &a1, None, 60));
        // Unchanged snapshot does not re-persist even when persist_secs == 0.
        assert!(!should_persist_act(false, &a1, Some(&(100, a1.clone())), 0));
        // Changed snapshot within debounce window does not persist.
        let a2 = Act { first_seen: 100, last_seen: 130, queries: 5 };
        assert!(!should_persist_act(false, &a2, Some(&(100, a1.clone())), 60));
        // Changed snapshot once debounce window elapses persists.
        let a3 = Act { first_seen: 100, last_seen: 160, queries: 6 };
        assert!(should_persist_act(false, &a3, Some(&(100, a1)), 60));
    }

    #[test]
    fn doh_persist_and_staleness() {
        let d1 = Doh { count: 1, last: 1000, names: vec!["dns.google".into()], canary: 0, canary_last: 0 };
        assert!(should_persist_doh(&d1, None, 1000, 60));
        assert!(!should_persist_doh(&d1, Some(&(1000, d1.clone())), 1000, 0));
        // Same provider hit within persist_secs is debounced.
        let d2 = Doh { count: 2, last: 1010, names: vec!["dns.google".into()], canary: 0, canary_last: 0 };
        assert!(!should_persist_doh(&d2, Some(&(1000, d1.clone())), 1010, 60));
        // New provider name persists immediately.
        let d3 = Doh { count: 3, last: 1015, names: vec!["cloudflare-dns.com".into(), "dns.google".into()], canary: 0, canary_last: 0 };
        assert!(should_persist_doh(&d3, Some(&(1000, d1.clone())), 1015, 60));
        // First canary hit persists immediately.
        let d4 = Doh { canary: 1, canary_last: 1020, ..d1.clone() };
        assert!(should_persist_doh(&d4, Some(&(1000, d1.clone())), 1020, 60));
        // Staleness check uses max(last, canary_last).
        assert!(!is_doh_stale(&d4, 1020 + 3600, 86400));
        assert!(is_doh_stale(&d4, 1020 + 86401, 86400));
    }

    #[test]
    fn oldest_eviction_prefers_non_batch_oldest_last_seen() {
        let acts = BTreeMap::from([
            ("10.0.0.1".to_string(), Act { first_seen: 1, last_seen: 50, queries: 10 }),
            ("10.0.0.2".to_string(), Act { first_seen: 2, last_seen: 10, queries: 1 }),
            ("10.0.0.3".to_string(), Act { first_seen: 3, last_seen: 30, queries: 2 }),
        ]);
        let keep = BTreeSet::from(["10.0.0.2".to_string()]);
        assert_eq!(oldest_act_ip(&acts, &keep).as_deref(), Some("10.0.0.3"));
        assert_eq!(oldest_act_ip(&acts, &BTreeSet::new()).as_deref(), Some("10.0.0.2"));
    }
}

