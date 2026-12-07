//! Vendor-neutral bypass traffic cross-check (`GET /api/v1/bypass`): flows from any plugin that
//! declares `hooks.flows` (`control("flows")`, see PLUGINS.md "Integrating your router/controller")
//! are matched against warren's own answers. Runs on API requests, never on the DNS path.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `bypass`: traffic-vs-DNS cross-check settings. Flows come from plugins with
/// `hooks.flows: true`; without one the cross-check is off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct BypassConfig {
    /// Hosts that are warren itself or other DNS servers (IPs, CIDRs or MACs): never
    /// suspects. warren's listen / advertise addresses, literal `cluster.peers` and the
    /// `exclude` entries a flow plugin returns (e.g. network gateways) are added automatically.
    pub exclude: Vec<String>,
    pub traffic: TrafficConfig,
}

/// Traffic-vs-DNS cross-check (`GET /bypass`): each client's flows (from `hooks.flows` plugins)
/// are matched against warren's recent answers for that client (pg-querylog, plus the answer cache).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TrafficConfig {
    pub enabled: bool,
    /// Flows from the last N minutes.
    pub window_mins: u64,
    /// Upper bound on flows read per analysis (passed to plugins as `limit`, applied in total).
    pub max_flows: usize,
    /// Answers given to the client in the last N hours count as "resolved".
    pub dns_lookback_hours: u64,
    /// Extra DoH/DoT resolver addresses (IPs or CIDRs) on top of the built-in list.
    #[schemars(with = "Vec<String>")]
    pub doh_ips: Vec<IpNet>,
    /// Suspects below this score are listed under `dismissed`.
    pub min_score: u32,
    /// Reuse an analysis for this long (a flow source call can take a few seconds).
    pub cache_secs: u64,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_mins: 60,
            max_flows: 10_000,
            dns_lookback_hours: 24,
            doh_ips: vec![],
            min_score: 20,
            cache_secs: 60,
        }
    }
}

/// Well-known public DoH/DoT resolver addresses (443 to these without a matching answer = DoH).
pub const DOH_IPS: &[&str] = &[
    "1.1.1.1/32",
    "1.0.0.1/32",
    "1.1.1.2/32",
    "1.0.0.2/32",
    "1.1.1.3/32",
    "1.0.0.3/32",
    "8.8.8.8/32",
    "8.8.4.4/32",
    "9.9.9.9/32",
    "9.9.9.10/32",
    "9.9.9.11/32",
    "149.112.112.112/32",
    "149.112.112.10/32",
    "149.112.112.11/32",
    "94.140.14.14/32",
    "94.140.15.15/32",
    "94.140.14.140/32",
    "94.140.14.141/32",
    "94.140.14.15/32",
    "94.140.15.16/32",
    "208.67.222.222/32",
    "208.67.220.220/32",
    "208.67.222.123/32",
    "208.67.220.123/32",
    "45.90.28.0/24",
    "45.90.30.0/24",
    "185.228.168.9/32",
    "185.228.169.9/32",
    "76.76.2.0/24",
    "76.76.10.0/24",
    "194.242.2.2/32",
    "193.19.108.2/32",
    "86.54.11.1/32",
    "86.54.11.100/32",
    "77.88.8.8/32",
    "77.88.8.1/32",
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
    "2620:fe::fe/128",
    "2620:fe::9/128",
    "2620:fe::10/128",
    "2a10:50c0::ad1:ff/128",
    "2a10:50c0::ad2:ff/128",
    "2620:119:35::35/128",
    "2620:119:53::53/128",
    "2a07:a8c0::/32",
    "2a07:a8c1::/32",
];

#[derive(Debug, Clone)]
pub struct DohSet(Vec<IpNet>);

impl DohSet {
    pub fn new(extra: &[IpNet]) -> Self {
        Self(
            DOH_IPS
                .iter()
                .filter_map(|s| s.parse().ok())
                .chain(extra.iter().copied())
                .collect(),
        )
    }
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.0.iter().any(|n| n.contains(ip))
    }
}

/// Hosts excluded from detection (`bypass.exclude` + automatic entries).
#[derive(Debug, Clone, Default)]
pub struct Excluded {
    nets: Vec<(IpNet, String)>,
    macs: BTreeMap<String, String>,
}

impl Excluded {
    pub fn add_ip(&mut self, ip: IpAddr, why: &str) {
        if !ip.is_unspecified()
            && !ip.is_loopback()
            && !self.nets.iter().any(|(n, _)| n.contains(&ip))
        {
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
        ips.iter().find_map(|ip| {
            self.nets
                .iter()
                .find(|(n, _)| n.contains(ip))
                .map(|(_, w)| w.clone())
        })
    }
    /// Single host IPs.
    pub fn host_ips(&self) -> Vec<IpAddr> {
        self.nets
            .iter()
            .filter(|(n, _)| n.prefix_len() == n.max_prefix_len())
            .map(|(n, _)| n.addr())
            .collect()
    }
}

pub fn norm_mac(s: &str) -> Option<String> {
    let hex: String = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 12
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-'))
    .then(|| {
        hex.as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("00"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

// ---------------------------------------------------------------------------
// Flow contract (`control("flows")` of a `hooks.flows` plugin)

/// Request sent to `control("flows")`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FlowsRequest {
    /// Window start, unix milliseconds.
    pub since: u64,
    /// Window end, unix milliseconds.
    pub until: u64,
    /// Return at most this many flows (newest first).
    pub limit: usize,
    /// Only these client IPs, when set (absent = all clients).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<Vec<String>>,
    /// The user asked for fresh data (`GET /bypass?refresh=1`): caching sources should update
    /// before answering. Sources may ignore it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh: bool,
}

/// Reply of `control("flows")`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FlowsReply {
    /// Outgoing internet flows only (LAN-to-LAN and gateway traffic left out).
    #[serde(default)]
    pub flows: Vec<FlowRow>,
    /// Infrastructure the source knows about (gateways, its own resolvers): never suspects.
    #[serde(default)]
    pub exclude: Vec<FlowExclude>,
    /// Unix seconds the source fetched these flows (sources that cache), optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_at: Option<u64>,
    /// The source could not return every flow in the window (paging cap / budget), optional.
    #[serde(default)]
    pub truncated: bool,
    /// With `truncated`: unix ms from which the flows are complete, optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_since: Option<u64>,
    /// Last background refresh error of a caching source (the flows are older), optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One flow row (wire shape). Unknown fields are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FlowRow {
    /// Source (LAN client) IP.
    pub client: String,
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    /// `tcp`, `udp`, ... (free text).
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub bytes: u64,
    /// Unix milliseconds of the flow (last seen).
    #[serde(default)]
    pub ts: u64,
    /// TLS SNI / DPI hostname, if the source has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// More hostnames attached to the flow (DPI), optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Client MAC (groups a device's IPv4 + IPv6 flows), optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Client display name, optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Client network / VLAN name, optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct FlowExclude {
    /// IP, CIDR or MAC.
    pub addr: String,
    pub reason: String,
}

/// One outgoing flow, parsed.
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
    pub domains: Vec<String>,
    pub bytes: u64,
}

impl Flow {
    /// `None` for rows with unparsable addresses.
    pub fn from_row(r: &FlowRow) -> Option<Self> {
        let ne = |s: &Option<String>| {
            s.as_deref()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
        };
        let mut domains: Vec<String> = ne(&r.sni).into_iter().collect();
        for d in &r.domains {
            if !d.is_empty() && !domains.contains(d) {
                domains.push(d.clone());
            }
        }
        Some(Self {
            time_ms: r.ts,
            src_ip: canon(r.client.trim().parse().ok()?),
            src_mac: ne(&r.mac).and_then(|m| norm_mac(&m)),
            src_name: ne(&r.name),
            src_network: ne(&r.network),
            dst_ip: canon(r.dst_ip.trim().parse().ok()?),
            dst_port: r.dst_port,
            protocol: r.proto.clone(),
            domains,
            bytes: r.bytes,
        })
    }
}

fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v => v,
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
    /// Hostnames the flow source attached (SNI / DPI), if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

/// Ports where traffic normally follows a DNS lookup (hardcoded IPs here are suspicious).
pub const WEB_PORTS: &[u16] = &[80, 443, 8080, 8443];

/// Group flows by device (MAC, else source IP) and classify every destination.
/// `answers(ips)` returns the addresses warren answered to any of the device's IPs;
/// `global` holds addresses warren answered to anyone.
pub fn analyze(
    flows: &[Flow],
    answers: &dyn Fn(&[IpAddr]) -> HashSet<IpAddr>,
    global: &HashSet<IpAddr>,
    warren: &HashSet<IpAddr>,
    doh: &DohSet,
) -> Vec<Traffic> {
    let mut by_dev: BTreeMap<String, Vec<&Flow>> = BTreeMap::new();
    for f in flows {
        by_dev
            .entry(f.src_mac.clone().unwrap_or_else(|| f.src_ip.to_string()))
            .or_default()
            .push(f);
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
        let mut dests: BTreeMap<(IpAddr, u16), Dest> = BTreeMap::new();
        for f in fs {
            t.flows += 1;
            t.bytes += f.bytes;
            t.last_seen_ms = t.last_seen_ms.max(f.time_ms);
            let d = dests.entry((f.dst_ip, f.dst_port)).or_insert_with(|| Dest {
                ip: f.dst_ip.to_string(),
                port: f.dst_port,
                flows: 0,
                bytes: 0,
                domains: vec![],
            });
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
        // Track `(merged_dest, best_port_rank)` per IP so dual-port destinations are classified
        // deterministically regardless of map iteration order: higher `(flows, bytes)` wins; ties
        // prefer non-web ports (avoiding false positives on P2P/VPN hosts), then lower port.
        type PortRank = (u64, u64, bool, std::cmp::Reverse<u16>);
        let mut unresolved: BTreeMap<IpAddr, (Dest, PortRank)> = BTreeMap::new();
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
            let rank = (
                d.flows,
                d.bytes,
                !WEB_PORTS.contains(&port),
                std::cmp::Reverse(port),
            );
            match unresolved.entry(ip) {
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let (u, best_rank) = e.get_mut();
                    u.flows += d.flows;
                    u.bytes += d.bytes;
                    for dm in d.domains {
                        if !u.domains.contains(&dm) && u.domains.len() < 3 {
                            u.domains.push(dm);
                        }
                    }
                    if rank > *best_rank {
                        u.port = port;
                        *best_rank = rank;
                    }
                }
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert((d, rank));
                }
            }
        }
        t.resolved = distinct.iter().filter(|ip| mine.contains(ip)).count();
        let (elsewhere, none): (Vec<Dest>, Vec<Dest>) = unresolved
            .into_values()
            .map(|(d, _)| d)
            .partition(|d| d.ip.parse().is_ok_and(|ip: IpAddr| global.contains(&ip)));
        t.resolved_elsewhere = elsewhere.len();
        let (mut none, other): (Vec<Dest>, Vec<Dest>) =
            none.into_iter().partition(|d| WEB_PORTS.contains(&d.port));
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
        let t = analyze(
            &flows,
            &|_| mine.clone(),
            &global,
            &warren,
            &DohSet::new(&[]),
        );
        assert_eq!(t.len(), 1);
        let t = &t[0];
        assert_eq!(
            t.dot.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>(),
            ["1.1.1.1"]
        );
        assert_eq!(t.doh[0].ip, "8.8.8.8");
        assert_eq!(t.plain_dns[0].ip, "9.9.9.9");
        assert_eq!(t.unresolved_count, 1);
        assert_eq!(t.unresolved[0].ip, "203.0.113.7");
        assert_eq!(t.resolved_elsewhere, 1);
        assert_eq!(t.resolved, 1);
        assert_eq!(
            t.unresolved_other, 1,
            "P2P port: reported, not a web destination"
        );
        assert_eq!(t.destinations, 8);
    }

    #[test]
    fn doh_ip_answered_by_warren_is_not_doh() {
        let flows = vec![flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "8.8.8.8", 443, 200)];
        let mine: HashSet<IpAddr> = ["8.8.8.8".parse().unwrap()].into();
        let t = analyze(
            &flows,
            &|_| mine.clone(),
            &HashSet::new(),
            &HashSet::new(),
            &DohSet::new(&[]),
        );
        assert!(t[0].doh.is_empty());
        assert_eq!(t[0].unresolved_count, 0);
    }

    #[test]
    fn excluded_and_mac() {
        let mut e = Excluded::default();
        e.add("192.168.0.100", "warren host");
        e.add("AA-BB-CC-DD-EE-FF", "listed");
        e.add("10.9.0.0/16", "cidr");
        assert_eq!(
            e.why(&["192.168.0.100".parse().unwrap()], None).as_deref(),
            Some("warren host")
        );
        assert_eq!(
            e.why(&[], Some("aa:bb:cc:dd:ee:ff")).as_deref(),
            Some("listed")
        );
        assert_eq!(
            e.why(&["10.9.3.3".parse().unwrap()], None).as_deref(),
            Some("cidr")
        );
        assert!(e.why(&["10.8.0.1".parse().unwrap()], None).is_none());
        assert_eq!(norm_mac("zz"), None);
    }

    #[test]
    fn dual_port_unresolved_destination_is_classified_deterministically() {
        // Equal counts on web (443) and non-web (6881) must deterministically prefer non-web
        // regardless of input order.
        let a = vec![
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.9", 443, 500),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.9", 6881, 500),
        ];
        let b = vec![
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.9", 6881, 500),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.9", 443, 500),
        ];
        for flows in [a, b] {
            let t = analyze(
                &flows,
                &|_| HashSet::new(),
                &HashSet::new(),
                &HashSet::new(),
                &DohSet::new(&[]),
            );
            assert_eq!(t[0].unresolved_count, 0);
            assert_eq!(t[0].unresolved_other, 1);
        }

        // Higher flow count on 443 wins over a single flow on 6881 regardless of order.
        let c = vec![
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.10", 6881, 500),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.10", 443, 100),
            flow("10.0.0.5", "aa:aa:aa:aa:aa:01", "203.0.113.10", 443, 100),
        ];
        let t = analyze(
            &c,
            &|_| HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
            &DohSet::new(&[]),
        );
        assert_eq!(t[0].unresolved_count, 1);
        assert_eq!(t[0].unresolved[0].port, 443);
        assert_eq!(t[0].unresolved[0].flows, 3);
        assert_eq!(t[0].unresolved[0].bytes, 700);
        assert_eq!(t[0].unresolved_other, 0);
    }
}
