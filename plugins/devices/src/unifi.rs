//! UniFi Network API parsing (pure, unit-tested natively) and bypass/encrypted-DNS helpers.
//!
//! Shapes verified against a UniFi OS gateway (Network 9.x): `GET
//! /proxy/network/api/s/<site>/stat/sta` (active clients) and `.../rest/user` (known clients),
//! both `{"meta": {"rc": "ok"}, "data": [...]}`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One UniFi client, merged from `stat/sta` and `rest/user` (kv `unifi:<mac>`).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Client {
    pub mac: String,
    /// Alias set in UniFi (`name`), else `hostname`.
    pub name: Option<String>,
    pub hostname: Option<String>,
    /// Alias set by hand in UniFi (`name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// OUI vendor (`oui`), None when UniFi has none (randomized MACs).
    pub vendor: Option<String>,
    pub network: Option<String>,
    pub vlan: Option<u32>,
    /// IPv4 + non-link-local IPv6, canonical text.
    pub ips: Vec<String>,
    /// In `stat/sta` at the last poll.
    pub online: bool,
    /// UniFi `last_seen` (unix seconds).
    pub last_seen: Option<u64>,
    /// UniFi `first_seen` (unix seconds), used to keep name ownership stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<u64>,
    /// tx + rx bytes since connect (wifi or wired counters), active clients only.
    pub bytes: u64,
    pub wired: Option<bool>,
    /// Fixed (reserved) IPv4 from UniFi (`use_fixedip` + `fixed_ip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_ip: Option<String>,
    /// SSID (`essid`) of a wireless client at the last poll.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
}

/// Canonical IP text, skipping link-local IPv6 (never a DNS client address here).
pub fn usable_ip(ip: &str) -> Option<String> {
    let ip: IpAddr = ip.trim().split('/').next()?.parse().ok()?;
    match ip {
        IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80 => None,
        IpAddr::V6(v) => Some(v.to_ipv4_mapped().map(|a| a.to_string()).unwrap_or_else(|| v.to_string())),
        IpAddr::V4(v) => Some(v.to_string()),
    }
}

/// `data` array of a UniFi response, or an error naming `what` (never the response body).
pub fn data(text: &str, what: &str) -> Result<Vec<Value>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("unifi {what}: decoding JSON: {e}"))?;
    if let Some(rc) = v.pointer("/meta/rc").and_then(|r| r.as_str()).filter(|r| *r != "ok") {
        let msg = v.pointer("/meta/msg").and_then(|m| m.as_str()).unwrap_or("");
        return Err(format!("unifi {what}: rc {rc} {msg}"));
    }
    v.get("data").and_then(|d| d.as_array()).cloned().ok_or_else(|| format!("unifi {what}: no data array"))
}

fn client(o: &Value, online: bool) -> Option<Client> {
    let mac = s(o, "mac")?.to_ascii_lowercase();
    let mut ips: Vec<String> = Vec::new();
    let mut push = |ip: &str| {
        if let Some(ip) = usable_ip(ip)
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    };
    // Active clients: `ip`; known clients: `last_ip`. `fixed_ip` only while the reservation is
    // on (`use_fixedip`): UniFi keeps a stale `fixed_ip` (often in another network) after it is
    // turned off.
    let fixed = o.get("use_fixedip").and_then(|v| v.as_bool()).unwrap_or(false);
    for k in if online { &["ip", "fixed_ip"][..] } else { &["last_ip", "fixed_ip"][..] } {
        if *k == "fixed_ip" && !fixed {
            continue;
        }
        if let Some(ip) = s(o, k) {
            push(&ip);
        }
    }
    for k in ["ipv6_addresses", "_ipv6_addresses_by_uap", "_ipv6_addresses_by_usw", "last_ipv6"] {
        for ip in o.get(k).and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
            push(ip);
        }
    }
    let bytes = |a: &str, b: &str| u(o, a).unwrap_or(0) + u(o, b).unwrap_or(0);
    Some(Client {
        alias: s(o, "name"),
        name: s(o, "name").or_else(|| s(o, "hostname")),
        hostname: s(o, "hostname"),
        vendor: s(o, "oui"),
        network: s(o, "network").or_else(|| s(o, "last_connection_network_name")),
        vlan: u(o, "vlan").map(|v| v as u32),
        ips,
        online,
        last_seen: u(o, "last_seen"),
        first_seen: u(o, "first_seen"),
        bytes: if online { bytes("tx_bytes", "rx_bytes").max(bytes("wired-tx_bytes", "wired-rx_bytes")) } else { 0 },
        wired: o.get("is_wired").and_then(|v| v.as_bool()),
        fixed_ip: o.get("use_fixedip").and_then(|v| v.as_bool()).filter(|b| *b).and_then(|_| s(o, "fixed_ip")).and_then(|ip| usable_ip(&ip)),
        ssid: s(o, "essid"),
        mac,
    })
}

/// Merge active (`stat/sta`) and known (`rest/user`) clients by MAC. Active wins; known fills
/// gaps (alias name, last IP). Known clients older than `max_age` before `now` are dropped
/// (0 = keep all).
pub fn merge(active: &[Value], known: &[Value], now: u64, max_age: u64) -> Vec<Client> {
    let mut out: Vec<Client> = active.iter().filter_map(|o| client(o, true)).collect();
    let seen: BTreeSet<String> = out.iter().map(|c| c.mac.clone()).collect();
    for k in known.iter().filter_map(|o| client(o, false)) {
        if let Some(a) = out.iter_mut().find(|c| c.mac == k.mac) {
            // An alias set in UniFi (often only on the known-client row) beats the hostname.
            if a.alias.is_none() && k.alias.is_some() {
                a.alias = k.alias.clone();
                a.name = k.alias;
            } else if a.name.is_none() {
                a.name = k.name;
            }
            if a.vendor.is_none() {
                a.vendor = k.vendor;
            }
            if a.fixed_ip.is_none() {
                a.fixed_ip = k.fixed_ip;
            }
            if a.first_seen.is_none() {
                a.first_seen = k.first_seen;
            }
            continue;
        }
        // Fixed-IP clients are kept whatever their age (their address is reserved).
        if seen.contains(&k.mac) || k.ips.is_empty() || k.fixed_ip.is_none() && max_age > 0 && k.last_seen.is_none_or(|t| now.saturating_sub(t) > max_age) {
            continue;
        }
        out.push(k);
    }
    out.sort_by(|a, b| a.mac.cmp(&b.mac));
    out
}

/// A DNS label from a device name (`Living Room TV` -> `living-room-tv`), None if empty.
pub fn label(name: &str) -> Option<String> {
    let mut o = String::new();
    for c in name.trim().chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            o.push(c);
        } else if !o.ends_with('-') && !o.is_empty() {
            o.push('-');
        }
    }
    let o = o.trim_end_matches('-').chars().take(63).collect::<String>().trim_end_matches('-').to_string();
    (!o.is_empty()).then_some(o)
}

/// Built-in DoH / DoT provider hostnames (shared with the host's `builtin:encrypted-dns`).
pub const ENCRYPTED_DNS: &str =
    include_str!("../../../crates/warren-blocking/src/encrypted_dns.txt");
pub const FIREFOX_CANARY: &str = "use-application-dns.net";

pub fn encrypted_set() -> BTreeSet<&'static str> {
    ENCRYPTED_DNS.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

/// Provider entry that `name` falls under (suffix match), if any.
pub fn encrypted_match<'a>(set: &BTreeSet<&'a str>, name: &str) -> Option<&'a str> {
    let name = name.trim_end_matches('.');
    let mut n = name;
    loop {
        if let Some(e) = set.get(n) {
            return Some(e);
        }
        n = n.split_once('.')?.1;
    }
}

/// Whether `mac`, `ip` or `network` matches one of the `ignore` entries (MAC, CIDR or network name).
pub fn ignored(ignore: &[String], mac: &str, ips: &[String], network: Option<&str>) -> bool {
    ignore.iter().any(|e| {
        let e = e.trim();
        e.eq_ignore_ascii_case(mac) || network.is_some_and(|n| n.eq_ignore_ascii_case(e)) || ips.iter().any(|ip| cidr_contains(e, ip))
    })
}

fn cidr_contains(cidr: &str, ip: &str) -> bool {
    let (a, p) = cidr.split_once('/').unwrap_or((cidr, ""));
    let (Ok(net), Ok(ip)) = (a.parse::<IpAddr>(), ip.parse::<IpAddr>()) else { return false };
    let bits = |ip: &IpAddr| match ip {
        IpAddr::V4(v) => (u32::from(*v) as u128) << 96,
        IpAddr::V6(v) => u128::from(*v),
    };
    if net.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let max = if net.is_ipv4() { 32 } else { 128 };
    let p: u32 = if p.is_empty() { max } else { p.parse().unwrap_or(max + 1) };
    if p > max {
        return false;
    }
    p == 0 || bits(&net) & (u128::MAX << (128 - p)) == bits(&ip) & (u128::MAX << (128 - p))
}

// ---------- traffic flows (`flows` control method, host `hooks.flows` contract) ----------

/// The fields of one `v2 traffic-flows` row the plugin uses. Decoding into this (instead of a
/// `serde_json::Value` tree) skips the bulky fingerprint / policy / zone-id objects of every row.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RawFlow {
    pub direction: Option<String>,
    pub protocol: Option<String>,
    pub time: Option<u64>,
    pub source: Option<RawEnd>,
    pub destination: Option<RawEnd>,
    pub traffic_data: Option<RawTraffic>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RawEnd {
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub port: Option<u64>,
    pub zone_name: Option<String>,
    pub client_name: Option<String>,
    pub host_name: Option<String>,
    pub network_name: Option<String>,
    pub domains: Vec<String>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct RawTraffic {
    pub bytes_total: Option<u64>,
}
/// One `v2 traffic-flows` page.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct FlowPage {
    /// Newest first.
    pub data: Vec<RawFlow>,
    pub has_next: bool,
    /// Rows the controller will return for the query (UniFi caps it, e.g. 5001 outgoing).
    pub total_element_count: Option<u64>,
}

/// Merge a fresh fetch into the rolling cache: dedupe (same client, destination, protocol and
/// time), drop rows older than `since`, keep the newest `max`, newest first.
pub fn merge_flows(old: Vec<FlowRow>, new: Vec<FlowRow>, since: u64, max: usize) -> Vec<FlowRow> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<FlowRow> = new
        .into_iter()
        .chain(old)
        .filter(|r| r.ts == 0 || r.ts >= since)
        .filter(|r| seen.insert((r.client.clone(), r.dst_ip.clone(), r.dst_port, r.proto.clone(), r.ts)))
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.ts));
    out.truncate(max);
    out
}

/// The host's generic flow row (`hooks.flows` contract).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FlowRow {
    pub client: String,
    pub dst_ip: String,
    pub dst_port: u64,
    pub proto: String,
    pub bytes: u64,
    pub ts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

fn nz(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// One `v2 traffic-flows` row as the host's generic flow row (`client, dst_ip, dst_port, proto,
/// bytes, ts` plus optional `mac, name, network, domains`). Outgoing internet flows only
/// (`direction: outgoing`, destination zone not Internal/Gateway).
pub fn flow_row(v: &RawFlow) -> Option<FlowRow> {
    if v.direction.as_deref() != Some("outgoing") {
        return None;
    }
    let (src, dst) = (v.source.as_ref()?, v.destination.as_ref()?);
    if matches!(dst.zone_name.as_deref(), Some("Internal" | "Gateway")) {
        return None;
    }
    let client: IpAddr = src.ip.as_deref()?.trim().parse().ok()?;
    let dst_ip: IpAddr = dst.ip.as_deref()?.trim().parse().ok()?;
    Some(FlowRow {
        client: client.to_string(),
        dst_ip: dst_ip.to_string(),
        dst_port: dst.port.unwrap_or(0),
        proto: v.protocol.as_deref().unwrap_or_default().to_ascii_lowercase(),
        bytes: v.traffic_data.as_ref().and_then(|t| t.bytes_total).unwrap_or(0),
        ts: v.time.unwrap_or(0),
        mac: nz(&src.mac).map(|m| m.to_ascii_lowercase()),
        name: nz(&src.client_name).or_else(|| nz(&src.host_name)),
        network: nz(&src.network_name),
        domains: dst.domains.clone(),
    })
}

/// Gateway addresses of LANs in `rest/networkconf` (`purpose: corporate|guest`), as
/// `(ip, network name)`: flow-source `exclude` entries.
pub fn gateways(rows: &[Value]) -> Vec<(String, String)> {
    rows.iter()
        .filter(|v| matches!(v.get("purpose").and_then(|p| p.as_str()), Some("corporate" | "guest")))
        .filter_map(|v| {
            let name = s(v, "name")?;
            let ip: IpAddr = s(v, "ip_subnet")?.split('/').next()?.parse().ok()?;
            Some((ip.to_string(), name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Trimmed copies of real `stat/sta` and `rest/user` rows (MACs / IPs anonymized).
    fn fixtures() -> (Vec<Value>, Vec<Value>) {
        let sta = json!({"meta": {"rc": "ok"}, "data": [
            {"mac": "68:5e:1c:00:00:01", "hostname": "Lutron-04d04574", "oui": "Texas Instruments", "ip": "192.168.40.235",
             "last_ipv6": ["fe80::6a5e:1cff:fe00:1"], "network": "IoT", "network_id": "8f4f", "vlan": 40,
             "last_seen": 1796262327u64, "uptime": 176799, "is_wired": true, "wired-tx_bytes": 988318092u64, "wired-rx_bytes": 30772234u64,
             "use_fixedip": false, "fixed_ip": "192.168.0.235"},
            {"mac": "b4:23:a2:00:00:02", "name": "pioneer ecoasis", "oui": "", "ip": "192.168.40.50", "network": "IoT", "vlan": 40,
             "_ipv6_addresses_by_uap": ["fe80::b623:a2ff:fe00:2", "fd44:1169:b238:eaca:b623:a2ff:fe00:2"],
             "ipv6_addresses": ["fd44:1169:b238:eaca:b623:a2ff:fe00:2"],
             "last_seen": 1796262757u64, "is_wired": false, "tx_bytes": 2866837u64, "rx_bytes": 13471311u64}
        ]});
        let user = json!({"meta": {"rc": "ok"}, "data": [
            {"mac": "68:5e:1c:00:00:01", "name": "Hall dimmer", "hostname": "Lutron-04d04574", "oui": "Texas Instruments", "last_ip": "192.168.40.235", "last_seen": 1796262327u64},
            {"mac": "02:f8:90:00:00:03", "hostname": "iPhone", "oui": "", "last_ip": "192.168.0.77", "last_ipv6": ["fe80::c7:5856:8cef:d839"],
             "last_connection_network_name": "Default", "last_seen": 1796260000u64, "is_wired": false},
            {"mac": "02:f8:90:00:00:04", "hostname": "old", "last_ip": "192.168.0.78", "last_seen": 1700000000u64}
        ]});
        (data(&sta.to_string(), "sta").unwrap(), data(&user.to_string(), "user").unwrap())
    }

    #[test]
    fn merges_active_and_known() {
        let (a, k) = fixtures();
        let c = merge(&a, &k, 1796262800, 30 * 86400);
        assert_eq!(c.len(), 3, "old known client dropped: {c:?}");
        let lutron = c.iter().find(|c| c.mac == "68:5e:1c:00:00:01").unwrap();
        assert_eq!(lutron.name.as_deref(), Some("Hall dimmer"), "alias from rest/user beats the active hostname");
        assert_eq!(lutron.hostname.as_deref(), Some("Lutron-04d04574"));
        assert_eq!((lutron.vendor.as_deref(), lutron.network.as_deref(), lutron.vlan), (Some("Texas Instruments"), Some("IoT"), Some(40)));
        assert_eq!(lutron.ips, vec!["192.168.40.235"], "link-local and a stale (use_fixedip: false) fixed_ip skipped");
        assert_eq!(lutron.fixed_ip, None);
        assert!(lutron.online && lutron.bytes == 988318092 + 30772234);
        let p = c.iter().find(|c| c.mac == "b4:23:a2:00:00:02").unwrap();
        assert_eq!(p.ips, vec!["192.168.40.50", "fd44:1169:b238:eaca:b623:a2ff:fe00:2"]);
        assert_eq!(p.vendor, None);
        let phone = c.iter().find(|c| c.mac == "02:f8:90:00:00:03").unwrap();
        assert!(!phone.online && phone.ips == vec!["192.168.0.77"] && phone.network.as_deref() == Some("Default") && phone.bytes == 0);
        assert!(data(r#"{"meta":{"rc":"error","msg":"api.err.LoginRequired"},"data":[]}"#, "sta").unwrap_err().contains("LoginRequired"));
    }

    #[test]
    fn labels_matches_and_ignores() {
        assert_eq!(label("Living Room TV").as_deref(), Some("living-room-tv"));
        assert_eq!(label("  --ESP32_s3--").as_deref(), Some("esp32-s3"));
        assert_eq!(label("!!!"), None);
        let set = encrypted_set();
        assert!(set.len() > 40);
        assert_eq!(encrypted_match(&set, "mozilla.cloudflare-dns.com"), Some("cloudflare-dns.com"));
        assert_eq!(encrypted_match(&set, "dns.google."), Some("dns.google"));
        assert_eq!(encrypted_match(&set, "google.com"), None);
        assert!(ignored(&["192.168.30.0/24".into()], "aa", &["192.168.30.9".into()], None));
        assert!(ignored(&["cameras".into()], "aa", &[], Some("Cameras")));
        assert!(ignored(&["AA:BB".into()], "aa:bb", &[], None));
        assert!(!ignored(&["10.0.0.0/8".into()], "aa", &["192.168.0.1".into()], None));
    }
    #[test]
    fn flow_rows_and_gateways() {
        let page = r#"{"data": [{"direction": "outgoing", "time": 5, "protocol": "TCP", "risk": "low", "policies": [{"id": "x"}],
            "source": {"ip": "10.40.0.7", "mac": "B4:23:A2:00:00:07", "client_name": "pioneer", "network_name": "IoT", "client_fingerprint": {"dev_id": 1}},
            "destination": {"ip": "1.1.1.1", "port": 853, "zone_name": "External", "domains": ["one.one.one.one"]},
            "traffic_data": {"bytes_total": 4000, "packets_total": 3}},
            {"direction": "local", "source": {"ip": "10.0.0.1"}, "destination": {"ip": "10.0.0.2"}},
            {"direction": "outgoing", "source": {"ip": "10.0.0.1"}, "destination": {"ip": "10.0.0.2", "zone_name": "Internal"}},
            {"direction": "outgoing", "source": {"ip": "nope"}, "destination": {"ip": "1.1.1.1"}}], "has_next": true, "total_element_count": 4}"#;
        let p: FlowPage = serde_json::from_str(page).unwrap();
        assert!(p.has_next);
        let rows: Vec<FlowRow> = p.data.iter().filter_map(flow_row).collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(serde_json::to_value(&rows[0]).unwrap(), json!({"client": "10.40.0.7", "dst_ip": "1.1.1.1", "dst_port": 853, "proto": "tcp", "bytes": 4000, "ts": 5,
            "mac": "b4:23:a2:00:00:07", "name": "pioneer", "network": "IoT", "domains": ["one.one.one.one"]}));
        // Rolling cache merge: dedupe overlap, prune old, newest first, capped.
        let r = |c: &str, ts: u64| FlowRow { client: c.into(), dst_ip: "1.1.1.1".into(), dst_port: 443, proto: "tcp".into(), bytes: 1, ts, mac: None, name: None, network: None, domains: vec![] };
        let m = merge_flows(vec![r("a", 10), r("a", 20), r("b", 5)], vec![r("a", 20), r("a", 30)], 8, 10);
        assert_eq!(m.iter().map(|x| x.ts).collect::<Vec<_>>(), vec![30, 20, 10]);
        assert_eq!(merge_flows(m, vec![], 0, 2).len(), 2);
        let g = gateways(&[json!({"name": "IoT", "purpose": "corporate", "ip_subnet": "10.40.0.1/24"}), json!({"name": "WAN", "purpose": "wan"})]);
        assert_eq!(g, vec![("10.40.0.1".to_string(), "IoT".to_string())]);
    }
}
