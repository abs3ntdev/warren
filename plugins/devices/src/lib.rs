//! Device inventory plugin.
//!
//! - Passive discovery from `query-log.batch`: every client IP seen, first/last seen, query count.
//! - Names from PTR lookups through the server (`dns.resolve`, rate limited per refresh) and
//!   optional DHCP lease sources (dnsmasq leases text, JSON array, OpenWrt `luci-rpc`).
//! - State persisted in kv (`dev:<ip>`, `lease:<ip>`, `ptr:<ip>`, `label:<ip>`, `meta:started`).
//! - `host.alert` when a never-seen client shows up (after a learning period, minus ignored CIDRs).
//! - `control` methods: `list`, `name`, `forget`, `label`.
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

const PTR: u16 = 12;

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
#[derive(Serialize, Deserialize, Clone, Default)]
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
#[derive(Serialize, Deserialize, Clone, Default)]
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
    /// Last persisted `last_seen` per device.
    persisted: BTreeMap<String, u64>,
    started: u64,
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
    kv::set(key, &serde_json::to_string(v).map_err(|e| e.to_string())?)
}

fn load_acts() -> BTreeMap<String, Act> {
    kv::keys("dev:").into_iter().filter_map(|k| Some((k["dev:".len()..].to_string(), kv_json::<Act>(&k)?))).collect()
}

fn with_st<R>(f: impl FnOnce(&mut St) -> Result<R, String>) -> Result<R, String> {
    ST.with(|s| {
        let mut g = s.borrow_mut();
        let st = g.as_mut().ok_or("not initialized")?;
        if st.acts.is_none() {
            st.persisted = BTreeMap::new();
            let acts = load_acts();
            for (ip, a) in &acts {
                st.persisted.insert(ip.clone(), a.last_seen);
            }
            st.acts = Some(acts);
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
    if let Some(a) = auth {
        b = b.header("authorization", a);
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
        ST.with(|s| *s.borrow_mut() = Some(St { cfg, ignore, alert_ignore, acts: None, persisted: BTreeMap::new(), started }));
        Ok(Filters::default())
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        let mut seen: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for e in &events {
            let Some(ip) = canon(&e.client) else { continue };
            let t = e.timestamp_ms / 1000;
            let s = seen.entry(ip).or_insert((t, 0));
            s.0 = s.0.max(t);
            s.1 += 1;
        }
        with_st(|st| {
            let acts = st.acts.as_mut().expect("loaded");
            let mut new = vec![];
            for (ip, (t, n)) in seen {
                let addr: IpAddr = ip.parse().expect("canonical");
                if st.ignore.iter().any(|c| c.contains(&addr)) {
                    continue;
                }
                let is_new = !acts.contains_key(&ip);
                if is_new && acts.len() >= st.cfg.max_devices {
                    host::counter("devices_dropped", &[], 1);
                    continue;
                }
                let a = acts.entry(ip.clone()).or_insert(Act { first_seen: t, last_seen: t, queries: 0 });
                a.last_seen = a.last_seen.max(t);
                a.queries += n;
                let due = st.persisted.get(&ip).is_none_or(|p| a.last_seen.saturating_sub(*p) >= st.cfg.persist_secs);
                if is_new || due {
                    kv_put(&format!("dev:{ip}"), a)?;
                    st.persisted.insert(ip.clone(), a.last_seen);
                }
                if is_new {
                    new.push((ip, addr, t));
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
        let cfg = ST.with(|s| s.borrow().as_ref().map(|s| s.cfg.clone())).ok_or("not initialized")?;
        if kv::get("meta:started").is_none() {
            kv::set("meta:started", &now().to_string()).map_err(|e| format!("kv: {e} (set capabilities.kv: true)"))?;
        }
        let mut errors = vec![];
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
        if cfg.ptr && cfg.ptr_per_refresh > 0 {
            let t = now();
            let mut due: Vec<(u64, String)> = kv::keys("dev:")
                .into_iter()
                .map(|k| k["dev:".len()..].to_string())
                .filter_map(|ip| {
                    let checked = kv_json::<Ptr>(&format!("ptr:{ip}")).map(|p| p.checked).unwrap_or(0);
                    (t.saturating_sub(checked) >= cfg.ptr_ttl_secs).then_some((checked, ip))
                })
                .collect();
            due.sort();
            for (_, ip) in due.into_iter().take(cfg.ptr_per_refresh) {
                let Ok(addr) = ip.parse::<IpAddr>() else { continue };
                let name = match dns::resolve(&reverse_name(&addr), PTR) {
                    Ok(rs) => rs.iter().find(|r| r.rtype == PTR).and_then(|r| clean_name(&r.data)),
                    Err(e) if e.contains("NXDomain") || e.contains("Non-Existent") => None,
                    Err(e) if e.contains("capability") => return Err(format!("ptr: {e} (set capabilities.dns_resolve: true or ptr: false)")),
                    Err(_) => None,
                };
                host::counter("ptr_lookups", &[], 1);
                kv_put(&format!("ptr:{ip}"), &Ptr { name, checked: t })?;
            }
        }
        if errors.is_empty() { Ok(vec![]) } else { Err(errors.join("; ")) }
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
                    let mut out: Vec<Value> = ips
                        .into_iter()
                        .map(|ip| {
                            let a = acts.get(&ip).cloned().unwrap_or_default();
                            let n = name_of(&ip);
                            json!({
                                "ip": ip, "mac": n.mac, "name": n.name, "source": n.source,
                                "first_seen": (a.first_seen > 0).then_some(a.first_seen),
                                "last_seen": (a.last_seen > 0).then_some(a.last_seen),
                                "queries": a.queries,
                            })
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
                    let existed = acts.remove(&ip).is_some() | kv::get(&format!("lease:{ip}")).is_some() | kv::get(&format!("label:{ip}")).is_some();
                    st.persisted.remove(&ip);
                    for p in ["dev", "lease", "ptr", "label"] {
                        kv::delete(&format!("{p}:{ip}"))?;
                    }
                    json!({ "ip": ip, "forgotten": existed })
                }
                "label" => {
                    let (v, ip) = ip_param(&params)?;
                    match v.get("name").and_then(|v| v.as_str()).and_then(clean_name) {
                        Some(n) => kv::set(&format!("label:{ip}"), &n)?,
                        None => kv::delete(&format!("label:{ip}"))?,
                    }
                    let n = name_of(&ip);
                    json!({ "ip": ip, "name": n.name, "source": n.source })
                }
                m => return Err(format!("unknown method {m} (list, name, forget, label)")),
            };
            Ok(v.to_string())
        })
    }
}

warren_plugin_sdk::export!(Devices);

