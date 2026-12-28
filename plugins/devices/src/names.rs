//! DHCP name sync and network-aware groups from UniFi clients (pure, unit-tested natively).
//!
//! `plan_names` turns the merged UniFi snapshot into `<label>.<suffix>` A/AAAA records:
//! UniFi alias (primary) and hostname (extra name), fixed IPs and current addresses, a stable
//! owner per name (configured MAC, otherwise alias over hostname > fixed IP > online > oldest
//! `first_seen` > MAC), conflicts reported, and records of clients that vanished from UniFi or
//! went stale kept for `grace_secs` before removal. The host derives PTR records
//! (`hooks.rules.ptr`) and lets explicit config rewrites win.
//!
//! `plan_groups` maps clients to groups by SSID / network name / VLAN.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::unifi::{Client, label};

/// Name sync settings (`unifi.records`).
#[derive(Deserialize, Clone, Debug)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct NameCfg {
    pub suffix: String,
    #[serde(default = "d_ttl")]
    pub ttl: u32,
    /// Only clients online at the last poll (plus fixed IPs) get names.
    #[serde(default)]
    pub online_only: bool,
    /// Also publish the hostname when an alias is set and differs.
    #[serde(default = "yes")]
    pub aliases: bool,
    /// Keep a name this long after its client went offline (UniFi `last_seen`) or vanished from
    /// UniFi. 0 = drop as soon as the client is not current.
    #[serde(default = "d_grace")]
    pub grace_secs: u64,
    /// `skip`: only the owner gets a contested name. `mac_suffix`: others get `<label>-<last 4
    /// MAC hex digits>`.
    #[serde(default)]
    pub conflict: Conflict,
    /// Exclusive owners, normalized to lowercase FQDN -> MAC at config load.
    #[serde(default)]
    pub preferred_owners: BTreeMap<String, String>,
    /// Labels or full names never generated (free them for config rewrites or other uses).
    #[serde(default)]
    pub reserved: Vec<String>,
    /// Domain suffixes removed from hostnames before sanitizing (`.local`, `.lan`, ...). The
    /// zone `suffix` is always stripped.
    #[serde(default = "d_strip")]
    pub strip: Vec<String>,
}

// Use the derived parser above, then validate keys against this records zone.
impl<'de> Deserialize<'de> for NameCfg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let mut cfg = Self::deserialize(deserializer)?;
        let zone = format!(".{}", cfg.suffix.trim_matches('.').to_ascii_lowercase());
        for (key, mac) in std::mem::take(&mut cfg.preferred_owners) {
            let name = key.strip_suffix('.').unwrap_or(&key).to_ascii_lowercase();
            let base = name.strip_suffix(&zone).unwrap_or(&name);
            if label(base).as_deref() != Some(base) {
                return Err(D::Error::custom(format!("unifi.records.preferred_owners: expected a sanitized label or name in {zone}, got {key:?}")));
            }
            if mac.len() != 17 || !mac.split(':').all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())) {
                return Err(D::Error::custom(format!("unifi.records.preferred_owners[{key:?}]: expected MAC like aa:bb:cc:dd:ee:ff")));
            }
            if cfg.preferred_owners.insert(format!("{base}{zone}"), mac.to_ascii_lowercase()).is_some() {
                return Err(D::Error::custom(format!("unifi.records.preferred_owners: duplicate name {base}{zone}")));
            }
        }
        Ok(cfg)
    }
}

#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Conflict {
    #[default]
    Skip,
    MacSuffix,
}

fn d_ttl() -> u32 {
    300
}
fn yes() -> bool {
    true
}
fn d_grace() -> u64 {
    86_400
}
fn d_strip() -> Vec<String> {
    vec!["local".into(), "lan".into(), "localdomain".into(), "home.arpa".into()]
}

/// One published name (kv `unifi:names`). `present` = last time the client was current.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NameRec {
    pub name: String,
    pub mac: String,
    pub ips: Vec<String>,
    /// `alias`, `hostname` or `mac_suffix`.
    pub kind: String,
    /// Last time (unix seconds) the client was current. Older than `grace_secs` = removed.
    pub present: u64,
    /// The client is not current any more; the record is kept until the grace period ends.
    #[serde(default)]
    pub stale: bool,
}

/// A contested name. The configured owner may be absent.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NameConflict {
    pub name: String,
    pub owner: String,
    /// MACs that lost (and what they got instead, if anything).
    pub losers: Vec<(String, Option<String>)>,
}

/// Name sync result: records (primary names first, so the host's PTR picks them) + conflicts.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct NamePlan {
    pub records: Vec<NameRec>,
    pub conflicts: Vec<NameConflict>,
}

/// Sanitize a device name into a DNS label: strip `suffix` / `strip` domains, then
/// [`label`] (lowercase, `[a-z0-9-]`, max 63).
pub fn sanitize(name: &str, cfg: &NameCfg) -> Option<String> {
    let mut n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let suffix = cfg.suffix.trim_matches('.').to_ascii_lowercase();
    for s in std::iter::once(&suffix).chain(cfg.strip.iter()) {
        let s = s.trim_matches('.').to_ascii_lowercase();
        if !s.is_empty()
            && let Some(rest) = n.strip_suffix(&format!(".{s}"))
        {
            n = rest.to_string();
        }
    }
    label(&n)
}

struct Want<'a> {
    c: &'a Client,
    kind: &'static str,
    /// alias = 0, hostname = 1 (primary names sort first).
    rank: u8,
    ips: Vec<String>,
}

/// Plan names from the snapshot. `prev` is the last plan's records (kv), `now` unix seconds.
pub fn plan_names(cfg: &NameCfg, clients: &[Client], prev: &[NameRec], polled_at: u64, now: u64) -> NamePlan {
    let suffix = cfg.suffix.trim_matches('.').to_ascii_lowercase();
    let reserved: BTreeSet<String> = cfg.reserved.iter().map(|r| r.trim_end_matches('.').to_ascii_lowercase()).collect();
    let is_reserved = |l: &str, full: &str| reserved.contains(l) || reserved.contains(full);
    let current = |c: &Client| c.online || c.fixed_ip.is_some() || !cfg.online_only && c.last_seen.is_some_and(|t| polled_at.saturating_sub(t) <= cfg.grace_secs);
    // Even an unnamed or losing client can have taken over a previous lease.
    let mut live_ips: BTreeSet<&str> = clients.iter().flat_map(|c| {
        c.ips.iter().filter(|_| c.online).chain(&c.fixed_ip).map(String::as_str)
    }).collect();

    // Wanted names per label.
    let mut want: BTreeMap<String, Vec<Want>> = BTreeMap::new();
    for c in clients.iter().filter(|c| current(c)) {
        let mut ips = c.ips.clone();
        if let Some(f) = &c.fixed_ip {
            if !c.online {
                // Offline with a reservation: the reservation is its address, not the last lease.
                ips = vec![f.clone()];
            } else if !ips.contains(f) {
                ips.insert(0, f.clone());
            }
        } else if !c.online {
            ips.retain(|ip| !live_ips.contains(ip.as_str()));
        }
        if ips.is_empty() {
            continue;
        }
        let alias = c.alias.as_deref().and_then(|a| sanitize(a, cfg));
        let host = c.hostname.as_deref().and_then(|h| sanitize(h, cfg));
        let mut names: Vec<(String, &'static str, u8)> = vec![];
        match (&alias, &host) {
            (Some(a), h) => {
                names.push((a.clone(), "alias", 0));
                if cfg.aliases
                    && let Some(h) = h.as_ref().filter(|h| *h != a)
                {
                    names.push((h.clone(), "hostname", 1));
                }
            }
            (None, Some(h)) => names.push((h.clone(), "hostname", 0)),
            (None, None) => {}
        }
        for (l, kind, rank) in names {
            let full = format!("{l}.{suffix}");
            if is_reserved(&l, &full) {
                continue;
            }
            want.entry(full).or_default().push(Want { c, kind, rank, ips: ips.clone() });
        }
    }

    let mut plan = NamePlan::default();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    let mut mac_has: BTreeSet<(String, u8)> = BTreeSet::new();
    let mut losers_out: Vec<(String, Want)> = vec![];
    for (name, mut ws) in want {
        // A client asking for the same name twice (alias == hostname label) counts once.
        ws.sort_by(|a, b| a.c.mac.cmp(&b.c.mac).then(a.rank.cmp(&b.rank)));
        ws.dedup_by(|a, b| a.c.mac == b.c.mac);
        ws.sort_by(|a, b| {
            (a.kind != "alias").cmp(&(b.kind != "alias"))
                .then(a.rank.cmp(&b.rank))
                .then(a.c.fixed_ip.is_none().cmp(&b.c.fixed_ip.is_none()))
                .then(b.c.online.cmp(&a.c.online))
                .then(a.c.first_seen.unwrap_or(u64::MAX).cmp(&b.c.first_seen.unwrap_or(u64::MAX)))
                .then(a.c.mac.cmp(&b.c.mac))
        });
        let owner = cfg.preferred_owners.get(&name).unwrap_or(&ws[0].c.mac);
        // An absent preferred owner still holds the name. All claimants are losers;
        // only the grace pass below can supply a record in that case.
        if let Some(index) = ws.iter().position(|w| w.c.mac == *owner) {
            let w = ws.remove(index);
            taken.insert(name.clone());
            mac_has.insert((w.c.mac.clone(), w.rank));
            plan.records.push(NameRec { name: name.clone(), mac: w.c.mac.clone(), ips: w.ips, kind: w.kind.into(), present: now, stale: false });
        }
        if !ws.is_empty() {
            plan.conflicts.push(NameConflict { name: name.clone(), owner: owner.clone(), losers: ws.iter().map(|w| (w.c.mac.clone(), None)).collect() });
            losers_out.extend(ws.into_iter().map(|w| (name.clone(), w)));
        }
    }
    if cfg.conflict == Conflict::MacSuffix {
        for (name, w) in losers_out {
            // Only for names the client has no other way to reach at that rank.
            if mac_has.contains(&(w.c.mac.clone(), w.rank)) {
                continue;
            }
            let hex: String = w.c.mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let tail = &hex[hex.len().saturating_sub(4)..];
            let base = name.strip_suffix(&format!(".{suffix}")).unwrap_or(&name);
            let l = format!("{}-{tail}", &base[..base.len().min(63 - 5)]).trim_start_matches('-').to_string();
            let alt = format!("{l}.{suffix}");
            if taken.contains(&alt) || is_reserved(&l, &alt) || cfg.preferred_owners.get(&alt).is_some_and(|mac| *mac != w.c.mac) {
                continue;
            }
            if let Some(cf) = plan.conflicts.iter_mut().find(|c| c.name == name)
                && let Some(x) = cf.losers.iter_mut().find(|x| x.0 == w.c.mac)
            {
                x.1 = Some(alt.clone());
            }
            taken.insert(alt.clone());
            mac_has.insert((w.c.mac.clone(), w.rank));
            plan.records.push(NameRec { name: alt, mac: w.c.mac.clone(), ips: w.ips.clone(), kind: "mac_suffix".into(), present: now, stale: false });
        }
    }

    // Grace: names from the previous plan whose client is no longer current stay until
    // `present + grace_secs`, unless someone else now owns the name or the IP.
    live_ips.extend(plan.records.iter().flat_map(|r| r.ips.iter().map(String::as_str)));
    let mut kept = vec![];
    for r in prev {
        if taken.contains(&r.name) || cfg.grace_secs == 0 || now.saturating_sub(r.present) > cfg.grace_secs
            || cfg.preferred_owners.get(&r.name).is_some_and(|mac| *mac != r.mac)
        {
            continue;
        }
        let ips: Vec<String> = r.ips.iter().filter(|ip| !live_ips.contains(ip.as_str())).cloned().collect();
        if ips.is_empty() || is_reserved(r.name.strip_suffix(&format!(".{suffix}")).unwrap_or(&r.name), &r.name) || !r.name.ends_with(&format!(".{suffix}")) {
            continue;
        }
        kept.push(NameRec { ips, stale: true, ..r.clone() });
    }
    plan.records.extend(kept);
    // Primary names (alias, or hostname without alias) first so the host's PTR picks them;
    // then extra hostnames, then MAC-suffixed and stale names.
    let order = |r: &NameRec| match (r.stale, r.kind.as_str()) {
        (true, _) => 3,
        (_, "mac_suffix") => 2,
        (_, "hostname") if plan_has_alias(&plan.records, &r.mac) => 1,
        _ => 0,
    };
    let mut keyed: Vec<(u8, NameRec)> = plan.records.iter().map(|r| (order(r), r.clone())).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.name.cmp(&b.1.name)));
    plan.records = keyed.into_iter().map(|(_, r)| r).collect();
    plan
}

fn plan_has_alias(recs: &[NameRec], mac: &str) -> bool {
    recs.iter().any(|r| r.mac == mac && r.kind == "alias" && !r.stale)
}

/// One dynamic group member for the host (`control("groups")`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Member {
    pub ip: String,
    pub group: String,
    /// `unifi:<network>`, `unifi:ssid:<ssid>` or `unifi:vlan:<n>`.
    pub source: String,
    pub mac: String,
}

/// Map clients to groups. Keys of `map`: `ssid:<name>`, `vlan:<n>` (or a bare number), or a
/// network name (case-insensitive). SSID beats network name beats VLAN. Only online and
/// fixed-IP clients join (a stale address may belong to someone else now).
pub fn plan_groups(map: &BTreeMap<String, String>, clients: &[Client]) -> Vec<Member> {
    let mut by_ssid = BTreeMap::new();
    let mut by_net = BTreeMap::new();
    let mut by_vlan = BTreeMap::new();
    for (k, g) in map {
        let k = k.trim();
        if let Some(s) = k.strip_prefix("ssid:") {
            by_ssid.insert(s.trim().to_ascii_lowercase(), g);
        } else if let Some(v) = k.strip_prefix("vlan:").or(Some(k)).and_then(|v| v.trim().parse::<u32>().ok()) {
            by_vlan.insert(v, g);
        } else {
            by_net.insert(k.to_ascii_lowercase(), g);
        }
    }
    let mut out = vec![];
    for c in clients.iter().filter(|c| c.online || c.fixed_ip.is_some()) {
        let hit = c
            .ssid
            .as_ref()
            .filter(|_| c.online)
            .and_then(|s| by_ssid.get(&s.to_ascii_lowercase()).map(|g| (*g, format!("unifi:ssid:{s}"))))
            .or_else(|| c.network.as_ref().and_then(|n| by_net.get(&n.to_ascii_lowercase()).map(|g| (*g, format!("unifi:{n}")))))
            .or_else(|| c.vlan.and_then(|v| by_vlan.get(&v).map(|g| (*g, format!("unifi:vlan:{v}")))));
        let Some((g, source)) = hit else { continue };
        let mut ips = if c.online { c.ips.clone() } else { vec![] };
        if let Some(f) = &c.fixed_ip
            && !ips.contains(f)
        {
            ips.push(f.clone());
        }
        for ip in ips {
            out.push(Member { ip, group: g.clone(), source: source.clone(), mac: c.mac.clone() });
        }
    }
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out.dedup_by(|a, b| a.ip == b.ip);
    out
}

#[cfg(test)]
mod live {
    //! `WARREN_UNIFI_LIVE_DIR=<dir with sta.json, user.json> cargo test live_preview -- --nocapture`:
    //! plan names/groups for saved controller responses (read-only, offline).
    use super::*;

    #[test]
    fn live_preview() {
        let Ok(dir) = std::env::var("WARREN_UNIFI_LIVE_DIR") else { return };
        let read = |f: &str| crate::unifi::data(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap(), f).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let clients = crate::unifi::merge(&read("sta.json"), &read("user.json"), now, 30 * 86_400);
        let cfg: NameCfg = serde_json::from_value(serde_json::json!({"suffix": "lan"})).unwrap();
        let plan = plan_names(&cfg, &clients, &[], now, now);
        let map: BTreeMap<String, String> = serde_json::from_value(serde_json::json!({"IoT": "iot", "Guests": "guest", "Cameras": "cameras"})).unwrap();
        let groups = plan_groups(&map, &clients);
        println!("clients={} names={} conflicts={} members={}", clients.len(), plan.records.len(), plan.conflicts.len(), groups.len());
        for r in &plan.records {
            println!("NAME {} {} {} {}", r.name, r.kind, r.ips.join(","), if r.stale { "stale" } else { "" });
        }
        for c in &plan.conflicts {
            println!("CONFLICT {} owner={} losers={}", c.name, c.owner, c.losers.len());
        }
        for m in &groups {
            println!("GROUP {} {} {}", m.ip, m.group, m.source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> NameCfg {
        serde_json::from_value(serde_json::json!({"suffix": "lan"})).unwrap()
    }

    fn client(mac: &str, alias: Option<&str>, host: Option<&str>, ips: &[&str]) -> Client {
        Client {
            mac: mac.into(),
            name: alias.or(host).map(String::from),
            alias: alias.map(String::from),
            hostname: host.map(String::from),
            ips: ips.iter().map(|s| s.to_string()).collect(),
            online: true,
            last_seen: Some(1000),
            first_seen: Some(10),
            ..Default::default()
        }
    }

    fn names(p: &NamePlan) -> Vec<(String, Vec<String>)> {
        p.records.iter().map(|r| (r.name.clone(), r.ips.clone())).collect()
    }

    #[test]
    fn sanitizes_and_strips() {
        let c = cfg();
        assert_eq!(sanitize("Living Room TV", &c).as_deref(), Some("living-room-tv"));
        assert_eq!(sanitize("printer.local.", &c).as_deref(), Some("printer"));
        assert_eq!(sanitize("nas.LAN", &c).as_deref(), Some("nas"));
        assert_eq!(sanitize("Café_Box", &c).as_deref(), Some("caf-box"));
        assert_eq!(sanitize("---", &c), None);
        assert_eq!(sanitize(&"x".repeat(80), &c).unwrap().len(), 63);
    }

    #[test]
    fn alias_hostname_fixed_ip_and_order() {
        let mut a = client("aa:00:00:00:00:01", Some("Hall Dimmer"), Some("Lutron-04d0"), &["192.168.40.5", "fd00::5"]);
        a.first_seen = Some(5);
        let mut f = client("aa:00:00:00:00:02", None, Some("nas.local"), &["192.168.40.20"]);
        f.online = false;
        f.fixed_ip = Some("192.168.0.20".into());
        f.last_seen = Some(1);
        let p = plan_names(&cfg(), &[a, f], &[], 1000, 1000);
        assert_eq!(
            names(&p),
            vec![
                ("hall-dimmer.lan".into(), vec!["192.168.40.5".into(), "fd00::5".into()]),
                ("nas.lan".into(), vec!["192.168.0.20".into()]),
                ("lutron-04d0.lan".into(), vec!["192.168.40.5".into(), "fd00::5".into()]),
            ],
            "primary names first (PTR owners), offline fixed-IP client keeps its reservation"
        );
        let no_alias = NameCfg { aliases: false, ..cfg() };
        let p = plan_names(&no_alias, &[client("aa:00:00:00:00:01", Some("Hall Dimmer"), Some("Lutron"), &["192.168.40.5"])], &[], 1000, 1000);
        assert_eq!(p.records.len(), 1);
    }

    #[test]
    fn conflicts_are_stable_and_reported() {
        let mut old = client("aa:00:00:00:00:09", None, Some("iPhone"), &["192.168.0.9"]);
        old.first_seen = Some(1);
        let new = client("aa:00:00:00:00:01", None, Some("iPhone"), &["192.168.0.8"]);
        let p = plan_names(&cfg(), &[new.clone(), old.clone()], &[], 1000, 1000);
        assert_eq!(names(&p), vec![("iphone.lan".into(), vec!["192.168.0.9".into()])], "oldest first_seen wins");
        assert_eq!(p.conflicts, vec![NameConflict { name: "iphone.lan".into(), owner: old.mac.clone(), losers: vec![(new.mac.clone(), None)] }]);
        // Two nodes saw different clients first. Neither history nor poll order breaks convergence.
        for first in [&new, &old] {
            let prev = plan_names(&cfg(), std::slice::from_ref(first), &[], 900, 900);
            assert_eq!(plan_names(&cfg(), &[old.clone(), new.clone()], &prev.records, 1000, 1000), p);
        }
        // An alias beats a hostname for the same label.
        let aliased = client("aa:00:00:00:00:05", Some("iphone"), None, &["192.168.0.5"]);
        assert_eq!(plan_names(&cfg(), &[old.clone(), aliased.clone()], &[], 1000, 1000).records[0].mac, aliased.mac);
        // mac_suffix gives losers a name.
        let ms = NameCfg { conflict: Conflict::MacSuffix, ..cfg() };
        let p = plan_names(&ms, &[new.clone(), old], &[], 1000, 1000);
        assert_eq!(names(&p), vec![("iphone.lan".into(), vec!["192.168.0.9".into()]), ("iphone-0001.lan".into(), vec!["192.168.0.8".into()])]);
        assert_eq!(p.conflicts[0].losers, vec![(new.mac, Some("iphone-0001.lan".into()))]);
    }

    #[test]
    fn rejects_invalid_preferred_owners() {
        let mac = "aa:bb:cc:dd:ee:ff";
        for owners in [
            serde_json::json!({"tv": "aa-bb-cc-dd-ee-ff"}),
            serde_json::json!({"tv": "aa:bb:cc:dd:ee:f"}),
            serde_json::json!({"tv": "aa:bb:cc:dd:ee:gg"}),
            serde_json::json!({"Living Room": mac}),
            serde_json::json!({"tv.other": mac}),
            serde_json::json!({"tv": mac, "TV.LAN.": "aa:bb:cc:dd:ee:00"}),
        ] {
            let err = serde_json::from_value::<NameCfg>(serde_json::json!({"suffix": "lan", "preferred_owners": owners})).unwrap_err();
            assert!(err.to_string().contains("preferred_owners"), "{owners}: {err}");
        }
    }

    #[test]
    fn preferred_owner_follows_leases_and_reservations() {
        let cfg: NameCfg = serde_json::from_value(serde_json::json!({
            "suffix": "lan", "preferred_owners": {"hall-tv": "AA:00:00:00:00:02"}
        })).unwrap();
        let other = client("aa:00:00:00:00:01", Some("Hall TV"), None, &["192.168.0.1"]);
        let mut tv = client("aa:00:00:00:00:02", None, Some("hall-tv.local"), &["192.168.0.2"]);
        let first = plan_names(&cfg, &[other.clone(), tv.clone()], &[], 1000, 1000);
        assert_eq!(names(&first), vec![("hall-tv.lan".into(), vec!["192.168.0.2".into()])]);
        tv.ips = vec!["192.168.0.3".into(), "fd00::3".into()];
        tv.fixed_ip = Some("192.168.0.4".into());
        let moved = plan_names(&cfg, &[other.clone(), tv.clone()], &first.records, 1010, 1010);
        assert_eq!(moved.records[0].ips, ["192.168.0.4", "192.168.0.3", "fd00::3"]);
        tv.online = false;
        let offline = plan_names(&cfg, &[other, tv], &moved.records, 1020, 1020);
        assert_eq!(offline.records[0].ips, ["192.168.0.4"]);
        assert!(!offline.records[0].stale);
    }

    #[test]
    fn missing_preferred_mac_never_hands_off_or_revives_a_different_owner() {
        let pinned: NameCfg = serde_json::from_value(serde_json::json!({
            "suffix": "lan", "grace_secs": 60, "preferred_owners": {"TV.Lan.": "aa:00:00:00:00:02"}
        })).unwrap();
        let mut other = client("aa:00:00:00:00:01", None, Some("tv"), &["192.168.0.1"]);
        let old = plan_names(&cfg(), std::slice::from_ref(&other), &[], 990, 990);
        assert!(plan_names(&pinned, &[], &old.records, 1000, 1000).records.is_empty());
        let tv = client("aa:00:00:00:00:02", None, Some("tv"), &["192.168.0.2", "fd00::2"]);
        let live = plan_names(&pinned, &[tv], &old.records, 1000, 1000);
        // A losing claimant still occupies its new IP, even with no published name or PTR.
        other.ips = vec!["192.168.0.2".into()];
        let stale = plan_names(&pinned, std::slice::from_ref(&other), &live.records, 1030, 1030);
        assert_eq!(names(&stale), vec![("tv.lan".into(), vec!["fd00::2".into()])]);
        assert!(stale.records[0].stale && stale.records[0].present == 1000);
        let gone = plan_names(&pinned, std::slice::from_ref(&other), &stale.records, 1061, 1061);
        assert!(gone.records.is_empty());
        assert_eq!(gone.conflicts, vec![NameConflict {
            name: "tv.lan".into(), owner: "aa:00:00:00:00:02".into(), losers: vec![(other.mac, None)]
        }]);
    }

    #[test]
    fn suffix_alternatives_cannot_take_another_pinned_name() {
        let cfg: NameCfg = serde_json::from_value(serde_json::json!({
            "suffix": "lan", "conflict": "mac_suffix",
            "preferred_owners": {"tv": "aa:00:00:00:00:03", "tv-0001": "aa:00:00:00:00:04"}
        })).unwrap();
        let a = client("aa:00:00:00:00:01", None, Some("tv"), &["192.168.0.1"]);
        let b = client("aa:00:00:00:00:02", None, Some("tv"), &["192.168.0.2"]);
        let plan = plan_names(&cfg, &[a, b], &[], 1000, 1000);
        assert_eq!(names(&plan), vec![("tv-0002.lan".into(), vec!["192.168.0.2".into()])]);
    }

    #[test]
    fn grace_period_and_reserved() {
        let c = client("aa:00:00:00:00:01", None, Some("tv"), &["192.168.0.7"]);
        let p1 = plan_names(&cfg(), std::slice::from_ref(&c), &[], 1000, 1000);
        // Client vanished: kept (stale) within the grace period, dropped after.
        let p2 = plan_names(&cfg(), &[], &p1.records, 1000 + 60, 1000 + 60);
        assert_eq!(names(&p2), names(&p1));
        assert!(p2.records[0].stale && p2.records[0].present == 1000);
        assert!(plan_names(&cfg(), &[], &p2.records, 1000 + 86_401, 1000 + 86_401).records.is_empty());
        // Offline beyond grace (UniFi last_seen): not current.
        let mut off = c.clone();
        off.online = false;
        off.last_seen = Some(1);
        assert!(plan_names(&cfg(), &[off.clone()], &[], 200_000, 200_000).records.is_empty());
        assert_eq!(plan_names(&cfg(), &[off.clone()], &[], 2000, 2000).records.len(), 1, "offline within grace");
        assert!(plan_names(&NameCfg { online_only: true, ..cfg() }, &[off], &[], 2000, 2000).records.is_empty());
        // A stale record loses an IP that a live client now uses.
        let other = client("aa:00:00:00:00:02", None, Some("laptop"), &["192.168.0.7"]);
        assert_eq!(names(&plan_names(&cfg(), &[other], &p1.records, 1100, 1100)), vec![("laptop.lan".into(), vec!["192.168.0.7".into()])]);
        let r = NameCfg { reserved: vec!["tv".into()], ..cfg() };
        assert!(plan_names(&r, &[c], &p1.records, 1000, 1000).records.is_empty());
    }

    #[test]
    fn groups_by_ssid_network_vlan() {
        let map: BTreeMap<String, String> =
            serde_json::from_value(serde_json::json!({"IoT": "iot", "Guests": "guest", "vlan:30": "cams", "ssid:Johnston": "trusted"})).unwrap();
        let mut iot = client("aa:00:00:00:00:01", None, Some("plug"), &["192.168.40.5", "fd00::5"]);
        iot.network = Some("IoT".into());
        iot.vlan = Some(40);
        iot.ssid = Some("Johnston-IOT".into());
        let mut iot_main_ssid = client("aa:00:00:00:00:02", None, None, &["192.168.40.6"]);
        iot_main_ssid.network = Some("IoT".into());
        iot_main_ssid.ssid = Some("johnston".into());
        let mut cam = client("aa:00:00:00:00:03", None, None, &["192.168.30.2"]);
        cam.network = Some("Cameras".into());
        cam.vlan = Some(30);
        let mut off = client("aa:00:00:00:00:04", None, None, &["192.168.20.9"]);
        off.network = Some("Guests".into());
        off.online = false;
        let mut def = client("aa:00:00:00:00:05", None, None, &["192.168.0.5"]);
        def.network = Some("Default".into());
        let m = plan_groups(&map, &[iot, iot_main_ssid, cam, off, def]);
        let got: Vec<(&str, &str, &str)> = m.iter().map(|m| (m.ip.as_str(), m.group.as_str(), m.source.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("192.168.30.2", "cams", "unifi:vlan:30"),
                ("192.168.40.5", "iot", "unifi:IoT"),
                ("192.168.40.6", "trusted", "unifi:ssid:johnston"),
                ("fd00::5", "iot", "unifi:IoT"),
            ]
        );
    }
}
