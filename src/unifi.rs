//! Read-only UniFi Network controller access for the bypass page (`GET /api/v1/bypass`):
//! traffic flows and networks for the traffic-vs-DNS cross-check. Runs on API requests,
//! never on the DNS path. Only GET (and the read-only `traffic-flows` POST query) is sent.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// `unifi`: UniFi Network controller used by the bypass page traffic cross-check (read-only).
/// Off while `url` is unset.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct UnifiConfig {
    /// Controller root, e.g. `https://192.168.0.1` (UniFi OS; paths use `/proxy/network`).
    pub url: Option<String>,
    pub site: String,
    /// API key (UniFi Network > Control Plane > Integrations). `file` or `env`, never inline.
    pub api_key: crate::plugins::config::SecretSource,
    /// SHA-256 (hex) of the controller's leaf certificate (self-signed gateways).
    pub tls_pin: Option<String>,
    /// Accept any controller certificate (prefer `tls_pin`).
    pub insecure_tls: bool,
    pub timeout_ms: u64,
    /// Hosts that are warren itself or other DNS servers (IPs, CIDRs or MACs): never
    /// suspects. warren's listen / advertise addresses, literal `cluster.peers` and network
    /// gateways are added automatically.
    pub exclude: Vec<String>,
    pub traffic: TrafficConfig,
}

impl Default for UnifiConfig {
    fn default() -> Self {
        Self {
            url: None,
            site: "default".into(),
            api_key: Default::default(),
            tls_pin: None,
            insecure_tls: false,
            timeout_ms: 10_000,
            exclude: vec![],
            traffic: TrafficConfig::default(),
        }
    }
}

/// Traffic-vs-DNS cross-check (`GET /bypass`): UniFi traffic flows of each client are matched
/// against warren's recent answers for that client (pg-querylog, plus the answer cache).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TrafficConfig {
    pub enabled: bool,
    /// Flows from the last N minutes.
    pub window_mins: u64,
    /// Upper bound on flows read per analysis (pages of 2000).
    pub max_flows: usize,
    /// Answers given to the client in the last N hours count as "resolved".
    pub dns_lookback_hours: u64,
    /// Extra DoH/DoT resolver addresses (IPs or CIDRs) on top of the built-in list.
    #[schemars(with = "Vec<String>")]
    pub doh_ips: Vec<IpNet>,
    /// Suspects below this score are listed under `dismissed`.
    pub min_score: u32,
    /// Reuse an analysis for this long (the controller call takes a few seconds).
    pub cache_secs: u64,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self { enabled: true, window_mins: 60, max_flows: 10_000, dns_lookback_hours: 24, doh_ips: vec![], min_score: 20, cache_secs: 60 }
    }
}

/// Well-known public DoH/DoT resolver addresses (443 to these without a matching answer = DoH).
pub const DOH_IPS: &[&str] = &[
    "1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "1.1.1.3/32", "1.0.0.3/32",
    "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "9.9.9.10/32", "9.9.9.11/32", "149.112.112.112/32", "149.112.112.10/32", "149.112.112.11/32",
    "94.140.14.14/32", "94.140.15.15/32", "94.140.14.140/32", "94.140.14.141/32", "94.140.14.15/32", "94.140.15.16/32",
    "208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32",
    "45.90.28.0/24", "45.90.30.0/24", "185.228.168.9/32", "185.228.169.9/32", "76.76.2.0/24", "76.76.10.0/24",
    "194.242.2.2/32", "193.19.108.2/32", "86.54.11.1/32", "86.54.11.100/32", "77.88.8.8/32", "77.88.8.1/32",
    "2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
    "2620:fe::fe/128", "2620:fe::9/128", "2620:fe::10/128", "2a10:50c0::ad1:ff/128", "2a10:50c0::ad2:ff/128",
    "2620:119:35::35/128", "2620:119:53::53/128", "2a07:a8c0::/32", "2a07:a8c1::/32",
];

#[derive(Debug, Clone)]
pub struct DohSet(Vec<IpNet>);

impl DohSet {
    pub fn new(extra: &[IpNet]) -> Self {
        Self(DOH_IPS.iter().filter_map(|s| s.parse().ok()).chain(extra.iter().copied()).collect())
    }
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.0.iter().any(|n| n.contains(ip))
    }
}

/// Hosts excluded from detection (`unifi.exclude` + automatic entries).
#[derive(Debug, Clone, Default)]
pub struct Excluded {
    nets: Vec<(IpNet, String)>,
    macs: BTreeMap<String, String>,
}

impl Excluded {
    pub fn add_ip(&mut self, ip: IpAddr, why: &str) {
        if !ip.is_unspecified() && !ip.is_loopback() && !self.nets.iter().any(|(n, _)| n.contains(&ip)) {
            self.nets.push((IpNet::from(ip), why.into()));
        }
    }
    pub fn add(&mut self, s: &str, why: &str) {
        if let Ok(n) = s.parse::<IpNet>() {
            self.nets.push((n, why.into()));
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            self.add_ip(ip, why);
        } else if let Some(m) = norm_mac(s) {
            self.macs.insert(m, why.into());
        }
    }
    /// Why `ip` / `mac` is excluded, if it is.
    pub fn why(&self, ips: &[IpAddr], mac: Option<&str>) -> Option<String> {
        if let Some(w) = mac.and_then(norm_mac).and_then(|m| self.macs.get(&m)) {
            return Some(w.clone());
        }
        ips.iter().find_map(|ip| self.nets.iter().find(|(n, _)| n.contains(ip)).map(|(_, w)| w.clone()))
    }
    /// Single host IPs.
    pub fn host_ips(&self) -> Vec<IpAddr> {
        self.nets.iter().filter(|(n, _)| n.prefix_len() == n.max_prefix_len()).map(|(n, _)| n.addr()).collect()
    }
}

pub fn norm_mac(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    (hex.len() == 12 && s.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-'))
        .then(|| hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("00")).collect::<Vec<_>>().join(":"))
}

// ---------------------------------------------------------------------------
// HTTP client

pub struct Client {
    http: reqwest::Client,
    base: String,
    site: String,
    key: String,
}

impl Client {
    /// `None` when `unifi.url` is unset.
    pub fn new(cfg: &UnifiConfig, base_dir: &Path) -> Result<Option<Self>> {
        let Some(url) = cfg.url.as_deref().map(|u| u.trim_end_matches('/').to_string()) else { return Ok(None) };
        let key = match (&cfg.api_key.file, &cfg.api_key.env) {
            (Some(f), _) => {
                let p = if f.is_absolute() { f.clone() } else { base_dir.join(f) };
                std::fs::read_to_string(&p).with_context(|| format!("unifi.api_key: reading {}", p.display()))?
            }
            (None, Some(e)) => std::env::var(e).map_err(|_| anyhow!("unifi.api_key: env {e} is not set"))?,
            (None, None) => bail!("unifi.api_key: set `file` or `env`"),
        };
        let key = key.trim().to_string();
        if key.is_empty() {
            bail!("unifi.api_key is empty");
        }
        let mut b = reqwest::Client::builder().timeout(Duration::from_millis(cfg.timeout_ms.max(500))).user_agent(concat!("warren/", env!("CARGO_PKG_VERSION")));
        if let Some(pin) = &cfg.tls_pin {
            b = b.tls_backend_preconfigured(crate::plugins::tls_pin::client_config(crate::plugins::tls_pin::TlsMode::Pin(pin.clone())));
        } else if cfg.insecure_tls {
            b = b.tls_backend_preconfigured(crate::plugins::tls_pin::client_config(crate::plugins::tls_pin::TlsMode::Insecure));
        }
        Ok(Some(Self { http: b.build()?, base: url, site: cfg.site.clone(), key }))
    }

    fn v2(&self, rest: &str) -> String {
        format!("{}/proxy/network/v2/api/site/{}/{rest}", self.base, self.site)
    }
    fn v1(&self, rest: &str) -> String {
        format!("{}/proxy/network/api/s/{}/{rest}", self.base, self.site)
    }

    async fn send(&self, method: reqwest::Method, url: &str, body: Option<&Value>) -> Result<Value> {
        let mut r = self.http.request(method.clone(), url).header("X-API-KEY", &self.key).header("accept", "application/json");
        if let Some(b) = body {
            r = r.header("content-type", "application/json").body(b.to_string());
        }
        // reqwest errors carry the URL only (the key is a header), so they are safe to show.
        let resp = r.send().await.map_err(|e| anyhow!("unifi {method} {}: {}", path_of(url), e.without_url()))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            let msg: String = text.chars().take(300).collect();
            bail!("unifi {method} {}: HTTP {st}: {msg}", path_of(url));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| anyhow!("unifi {method} {}: invalid JSON: {e}", path_of(url)))
    }

    async fn get(&self, url: &str) -> Result<Value> {
        self.send(reqwest::Method::GET, url, None).await
    }

    /// Outgoing traffic flows in `[from_ms, to_ms]`, newest first, at most `max`.
    pub async fn flows(&self, from_ms: u64, to_ms: u64, max: usize) -> Result<Vec<Flow>> {
        let mut out = vec![];
        let size = 2000usize.min(max.max(1));
        for page in 0..(max.div_ceil(size)).max(1) {
            let body = json!({ "timestampFrom": from_ms, "timestampTo": to_ms, "pageNumber": page, "pageSize": size });
            let v = self.send(reqwest::Method::POST, &self.v2("traffic-flows"), Some(&body)).await?;
            let data = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            let n = data.len();
            out.extend(data.iter().filter_map(Flow::parse));
            if n < size || !v.get("has_next").and_then(Value::as_bool).unwrap_or(false) || out.len() >= max {
                break;
            }
        }
        out.truncate(max);
        Ok(out)
    }

    pub async fn networks(&self) -> Result<Vec<Network>> {
        let v = self.get(&self.v1("rest/networkconf")).await?;
        Ok(v.get("data").and_then(Value::as_array).map(|a| a.iter().filter_map(Network::parse).collect()).unwrap_or_default())
    }
}

fn path_of(url: &str) -> &str {
    url.find("/proxy/").map_or(url, |i| &url[i..])
}

// ---------------------------------------------------------------------------
// Controller data

/// One outgoing traffic flow (`v2 traffic-flows`).
#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    pub time_ms: u64,
    pub src_ip: IpAddr,
    pub src_mac: Option<String>,
    pub src_name: Option<String>,
    pub src_network: Option<String>,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: String,
    pub service: String,
    pub domains: Vec<String>,
    pub bytes: u64,
}

impl Flow {
    /// Outgoing flows to the internet only (`direction: outgoing`, destination zone not
    /// Internal/Gateway).
    pub fn parse(v: &Value) -> Option<Self> {
        if v.get("direction").and_then(Value::as_str) != Some("outgoing") {
            return None;
        }
        let s = v.get("source")?;
        let d = v.get("destination")?;
        if matches!(d.get("zone_name").and_then(Value::as_str), Some("Internal" | "Gateway")) {
            return None;
        }
        let st = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).filter(|x| !x.is_empty()).map(str::to_string);
        Some(Self {
            time_ms: v.get("time").and_then(Value::as_u64).unwrap_or(0),
            src_ip: st(s, "ip")?.parse().ok()?,
            src_mac: st(s, "mac").and_then(|m| norm_mac(&m)),
            src_name: st(s, "client_name").or_else(|| st(s, "host_name")),
            src_network: st(s, "network_name"),
            dst_ip: st(d, "ip")?.parse().ok()?,
            dst_port: d.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
            protocol: st(v, "protocol").unwrap_or_default(),
            service: st(v, "service").unwrap_or_default(),
            domains: d.get("domains").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
            bytes: v.pointer("/traffic_data/bytes_total").and_then(Value::as_u64).unwrap_or(0),
        })
    }
}

/// A LAN from `rest/networkconf` (`purpose: corporate|guest`).
#[derive(Debug, Clone, Serialize, PartialEq, JsonSchema)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub vlan: Option<u32>,
    /// Gateway address and prefix, e.g. `192.168.40.1/24`.
    pub subnet: Option<String>,
    /// IPv6 enabled (`ipv6_interface_type` not `none`).
    pub ipv6: bool,
}

impl Network {
    fn parse(v: &Value) -> Option<Self> {
        let purpose = v.get("purpose").and_then(Value::as_str).unwrap_or("");
        if !matches!(purpose, "corporate" | "guest") {
            return None;
        }
        Some(Self {
            id: v.get("_id")?.as_str()?.to_string(),
            name: v.get("name")?.as_str()?.to_string(),
            vlan: v.get("vlan").and_then(Value::as_u64).map(|x| x as u32),
            subnet: v.get("ip_subnet").and_then(Value::as_str).map(str::to_string),
            ipv6: v.get("ipv6_interface_type").and_then(Value::as_str).is_some_and(|t| t != "none"),
        })
    }
    pub fn gateway(&self) -> Option<IpAddr> {
        self.subnet.as_deref()?.split('/').next()?.parse().ok()
    }
    pub fn net(&self) -> Option<IpNet> {
        self.subnet.as_deref()?.parse::<IpNet>().ok().map(|n| n.trunc())
    }
}

// ---------------------------------------------------------------------------
// Traffic vs DNS analysis (pure, unit tested)

/// Per-device evidence from flows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct Traffic {
    pub mac: Option<String>,
    pub ips: Vec<String>,
    pub name: Option<String>,
    pub network: Option<String>,
    /// Outgoing internet flows in the window.
    pub flows: u64,
    pub bytes: u64,
    /// Distinct internet destinations.
    pub destinations: usize,
    /// Destinations answered to this client by warren (lookback window).
    pub resolved: usize,
    /// Destinations answered by warren to some other client (shared, weak evidence).
    pub resolved_elsewhere: usize,
    /// Web destinations (80/443/8080/8443) with no matching warren answer (sample, largest first).
    pub unresolved: Vec<Dest>,
    pub unresolved_count: usize,
    /// Unresolved destinations on other ports (P2P, NTP, games, VPN...): IP literals are normal
    /// there, so they are reported but not scored.
    #[serde(default)]
    pub unresolved_other: usize,
    /// DNS-over-TLS / DoQ (port 853) to non-warren resolvers.
    pub dot: Vec<Dest>,
    /// Plain DNS (port 53) to internet resolvers.
    pub plain_dns: Vec<Dest>,
    /// HTTPS to known DoH resolver IPs that warren never answered for this client.
    pub doh: Vec<Dest>,
    pub last_seen_ms: u64,
    /// Port 853/53 traffic goes only to warren's own upstream servers (a resolver host).
    #[serde(default)]
    pub upstream_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Dest {
    pub ip: String,
    pub port: u16,
    pub flows: u64,
    pub bytes: u64,
    /// Domains UniFi attached to the flow (DPI/SNI), if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

/// Ports where traffic normally follows a DNS lookup (hardcoded IPs here are suspicious).
pub const WEB_PORTS: &[u16] = &[80, 443, 8080, 8443];

/// Group flows by device (MAC, else source IP) and classify every destination.
/// `answers(ips)` returns the addresses warren answered to any of the device's IPs;
/// `global` holds addresses warren answered to anyone.
pub fn analyze(flows: &[Flow], answers: &dyn Fn(&[IpAddr]) -> HashSet<IpAddr>, global: &HashSet<IpAddr>, warren: &HashSet<IpAddr>, doh: &DohSet) -> Vec<Traffic> {
    let mut by_dev: BTreeMap<String, Vec<&Flow>> = BTreeMap::new();
    for f in flows {
        by_dev.entry(f.src_mac.clone().unwrap_or_else(|| f.src_ip.to_string())).or_default().push(f);
    }
    let mut out = vec![];
    for fs in by_dev.values() {
        let ips: BTreeSet<IpAddr> = fs.iter().map(|f| f.src_ip).collect();
        let ipv: Vec<IpAddr> = ips.iter().copied().collect();
        let mine = answers(&ipv);
        let mut t = Traffic {
            mac: fs[0].src_mac.clone(),
            ips: ipv.iter().map(IpAddr::to_string).collect(),
            name: fs.iter().find_map(|f| f.src_name.clone()),
            network: fs.iter().find_map(|f| f.src_network.clone()),
            ..Default::default()
        };
        let mut dests: HashMap<(IpAddr, u16), Dest> = HashMap::new();
        for f in fs {
            t.flows += 1;
            t.bytes += f.bytes;
            t.last_seen_ms = t.last_seen_ms.max(f.time_ms);
            let d = dests.entry((f.dst_ip, f.dst_port)).or_insert_with(|| Dest { ip: f.dst_ip.to_string(), port: f.dst_port, flows: 0, bytes: 0, domains: vec![] });
            d.flows += 1;
            d.bytes += f.bytes;
            for dm in &f.domains {
                if !d.domains.contains(dm) && d.domains.len() < 3 {
                    d.domains.push(dm.clone());
                }
            }
        }
        let distinct: HashSet<IpAddr> = dests.keys().map(|(ip, _)| *ip).collect();
        t.destinations = distinct.len();
        let mut unresolved: HashMap<IpAddr, Dest> = HashMap::new();
        for ((ip, port), d) in dests {
            if warren.contains(&ip) {
                continue;
            }
            let answered = mine.contains(&ip);
            if port == 853 {
                t.dot.push(d);
                continue;
            }
            if port == 53 {
                t.plain_dns.push(d);
                continue;
            }
            if port == 443 && doh.contains(&ip) && !answered {
                t.doh.push(d);
                continue;
            }
            if answered {
                continue;
            }
            match unresolved.entry(ip) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    let u = e.get_mut();
                    u.flows += d.flows;
                    u.bytes += d.bytes;
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(d);
                }
            }
        }
        t.resolved = distinct.iter().filter(|ip| mine.contains(ip)).count();
        let (elsewhere, none): (Vec<Dest>, Vec<Dest>) = unresolved.into_values().partition(|d| d.ip.parse().is_ok_and(|ip: IpAddr| global.contains(&ip)));
        t.resolved_elsewhere = elsewhere.len();
        let (mut none, other): (Vec<Dest>, Vec<Dest>) = none.into_iter().partition(|d| WEB_PORTS.contains(&d.port));
        t.unresolved_other = other.len();
        none.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.ip.cmp(&b.ip)));
        t.unresolved_count = none.len();
        none.truncate(10);
        t.unresolved = none;
        for v in [&mut t.dot, &mut t.plain_dns, &mut t.doh] {
            v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.ip.cmp(&b.ip)));
            v.truncate(10);
        }
        out.push(t);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(src: &str, mac: &str, dst: &str, port: u16, bytes: u64) -> Flow {
        Flow {
            time_ms: 1,
            src_ip: src.parse().unwrap(),
            src_mac: Some(mac.into()),
            src_name: Some("dev".into()),
            src_network: Some("IoT".into()),
            dst_ip: dst.parse().unwrap(),
            dst_port: port,
            protocol: "TCP".into(),
            service: String::new(),
            domains: vec![],
            bytes,
        }
    }

    #[test]
    fn classifies_dot_doh_plain_and_unresolved() {
        let flows = vec![
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "1.1.1.1", 853, 100),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "8.8.8.8", 443, 200),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "9.9.9.9", 53, 50),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.7", 443, 5000),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.8", 443, 10),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "198.51.100.1", 443, 10),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "192.168.0.101", 853, 10),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "198.51.100.77", 6881, 10),
        ];
        let mine: HashSet<IpAddr> = ["198.51.100.1".parse().unwrap()].into();
        let global: HashSet<IpAddr> = ["203.0.113.8".parse().unwrap()].into();
        let warren: HashSet<IpAddr> = ["192.168.0.101".parse().unwrap()].into();
        let t = analyze(&flows, &|_| mine.clone(), &global, &warren, &DohSet::new(&[]));
        assert_eq!(t.len(), 1);
        let t = &t[0];
        assert_eq!(t.dot.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>(), ["1.1.1.1"]);
        assert_eq!(t.doh[0].ip, "8.8.8.8");
        assert_eq!(t.plain_dns[0].ip, "9.9.9.9");
        assert_eq!(t.unresolved_count, 1);
        assert_eq!(t.unresolved[0].ip, "203.0.113.7");
        assert_eq!(t.resolved_elsewhere, 1);
        assert_eq!(t.resolved, 1);
        assert_eq!(t.unresolved_other, 1, "P2P port: reported, not a web destination");
        assert_eq!(t.destinations, 8);
    }

    #[test]
    fn doh_ip_answered_by_warren_is_not_doh() {
        let flows = vec![flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "8.8.8.8", 443, 200)];
        let mine: HashSet<IpAddr> = ["8.8.8.8".parse().unwrap()].into();
        let t = analyze(&flows, &|_| mine.clone(), &HashSet::new(), &HashSet::new(), &DohSet::new(&[]));
        assert!(t[0].doh.is_empty());
        assert_eq!(t[0].unresolved_count, 0);
    }

    #[test]
    fn excluded_and_mac() {
        let mut e = Excluded::default();
        e.add("192.168.0.100", "warren host");
        e.add("AA-BB-CC-DD-EE-FF", "listed");
        e.add("10.9.0.0/16", "cidr");
        assert_eq!(e.why(&["192.168.0.100".parse().unwrap()], None).as_deref(), Some("warren host"));
        assert_eq!(e.why(&[], Some("aa:bb:cc:dd:ee:ff")).as_deref(), Some("listed"));
        assert_eq!(e.why(&["10.9.3.3".parse().unwrap()], None).as_deref(), Some("cidr"));
        assert!(e.why(&["10.8.0.1".parse().unwrap()], None).is_none());
        assert_eq!(norm_mac("zz"), None);
    }
}
