//! `import-technitium`: convert a Technitium appdata directory into warren JSONC.
//!
//! Reads `apps/*/dnsApp.config` (Advanced Blocking, DNS Rebinding Protection,
//! Drop Requests) and `zones/*.zone` (best effort, see [`zone`]). Anything that
//! cannot be mapped is emitted as a `// TODO:` comment so a human/agent can
//! review it. Apps that may hold secrets (e.g. the Postgres query logger) are
//! never read.

pub mod adguard;
pub mod pihole;
pub mod zone;

pub use adguard::import_adguard_yaml;
pub use pihole::import_pihole;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;

use warren_config::{
    AclConfig, BlockingConfig, Config, ForwarderConfig, GroupConfig, ListConfig, ListFormat,
    OneOrMany, RebindingConfig, RewriteConfig,
};
use zone::ZoneRecord;

/// Apps we know how to import. Everything else is listed as skipped (never read).
const BLOCKING_APP: &str = "Advanced Blocking";
const REBINDING_APP: &str = "DNS Rebinding Protection";
const DROP_APP: &str = "Drop Requests";

#[derive(Debug, Default)]
pub struct Import {
    pub config: Config,
    /// Human-readable notes emitted as `# TODO:` comments.
    pub todos: Vec<String>,
}

/// Alias matching importer documentation and Stage 4.2 wiring.
pub type ImportOutput = Import;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdvBlocking {
    #[serde(default = "yes")]
    enable_blocking: bool,
    #[serde(default)]
    blocking_answer_ttl: Option<u32>,
    #[serde(default)]
    block_list_url_update_interval_hours: Option<u64>,
    #[serde(default)]
    block_list_url_update_interval_minutes: Option<u64>,
    #[serde(default)]
    local_end_point_group_map: BTreeMap<String, String>,
    #[serde(default)]
    network_group_map: BTreeMap<String, String>,
    #[serde(default)]
    groups: Vec<AdvGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdvGroup {
    name: String,
    #[serde(default = "yes")]
    enable_blocking: bool,
    #[serde(default = "yes")]
    block_as_nx_domain: bool,
    #[serde(default)]
    blocking_addresses: Vec<String>,
    #[serde(default)]
    allowed: Vec<String>,
    #[serde(default)]
    blocked: Vec<String>,
    #[serde(default)]
    allow_list_urls: Vec<Value>,
    #[serde(default)]
    block_list_urls: Vec<Value>,
    #[serde(default)]
    allowed_regex: Vec<String>,
    #[serde(default)]
    blocked_regex: Vec<String>,
    #[serde(default)]
    regex_allow_list_urls: Vec<Value>,
    #[serde(default)]
    regex_block_list_urls: Vec<Value>,
    #[serde(default)]
    adblock_list_urls: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rebinding {
    #[serde(default = "yes")]
    enable_protection: bool,
    #[serde(default)]
    bypass_networks: Vec<String>,
    #[serde(default)]
    private_networks: Vec<String>,
    #[serde(default)]
    private_domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DropRequests {
    #[serde(default = "yes")]
    enable_blocking: bool,
    #[serde(default)]
    drop_malformed_requests: bool,
    #[serde(default)]
    allowed_networks: Vec<String>,
    #[serde(default)]
    blocked_networks: Vec<String>,
    #[serde(default)]
    blocked_questions: Vec<Value>,
}

fn yes() -> bool {
    true
}

/// Parse `192.168.0.0/24`, `[::]/0`, or a bare IP (-> host prefix).
pub(crate) fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    let cleaned = s.replace(['[', ']'], "");
    if let Ok(n) = cleaned.parse::<IpNet>() {
        return Some(n.trunc());
    }
    cleaned.parse::<IpAddr>().ok().map(IpNet::from)
}

/// Block list entries may be plain URL strings or `{ "url": ... }` objects.
fn url_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o.get("url").and_then(|u| u.as_str()).map(String::from),
        _ => None,
    }
}

/// Stable list name from a URL: last path segment without extension, slugified.
pub(crate) fn list_name(url: &str, taken: &BTreeMap<String, ListConfig>) -> String {
    list_name_for(url, ListFormat::Auto, taken)
}

fn list_name_for(url: &str, format: ListFormat, taken: &BTreeMap<String, ListConfig>) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let mut segs = path.trim_end_matches('/').rsplit('/');
    let last = segs.next().unwrap_or("list");
    let stem = last.rsplit_once('.').map(|(a, _)| a).unwrap_or(last);
    let stem = stem.trim_end_matches("-onlydomains");
    let mut slug: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if url.contains("hagezi") {
        slug = format!("hagezi-{slug}");
    }
    if slug.is_empty() {
        slug = "list".into();
    }
    let mut name = slug.clone();
    let mut i = 2;
    while taken
        .get(&name)
        .is_some_and(|l| l.url.as_deref() != Some(url) || l.format != format)
    {
        name = format!("{slug}-{i}");
        i += 1;
    }
    name
}

fn read_app<T: for<'de> Deserialize<'de>>(dir: &Path, app: &str) -> Result<Option<T>> {
    let p = dir.join("apps").join(app).join("dnsApp.config");
    if !p.exists() {
        return Ok(None);
    }
    let s = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    Ok(Some(
        serde_json::from_str(&s).with_context(|| format!("parsing {}", p.display()))?,
    ))
}

fn import_blocking(a: AdvBlocking, out: &mut Import) {
    let b = &mut out.config.blocking;
    *b = BlockingConfig {
        enabled: a.enable_blocking,
        ..BlockingConfig::default()
    };
    if let Some(ttl) = a.blocking_answer_ttl {
        b.nxdomain_ttl = ttl;
    }
    let secs = a.block_list_url_update_interval_hours.unwrap_or(0) * 3600
        + a.block_list_url_update_interval_minutes.unwrap_or(0) * 60;
    if secs > 0 {
        b.refresh_secs = secs;
    }
    if !a.local_end_point_group_map.is_empty() {
        out.todos.push(format!(
            "localEndPointGroupMap not supported: {:?}",
            a.local_end_point_group_map
        ));
    }
    let mut clients: BTreeMap<String, Vec<IpNet>> = BTreeMap::new();
    for (net, group) in &a.network_group_map {
        match parse_net(net) {
            Some(n) => {
                let v = clients.entry(group.clone()).or_default();
                if !v.contains(&n) {
                    v.push(n);
                }
            }
            None => out.todos.push(format!(
                "networkGroupMap: cannot parse network {net:?} (group {group})"
            )),
        }
    }
    for g in a.groups {
        let mut lists = vec![];
        for u in &g.block_list_urls {
            let Some(url) = url_of(u) else {
                out.todos.push(format!(
                    "group {}: unrecognized blockListUrls entry {u}",
                    g.name
                ));
                continue;
            };
            let name = list_name(&url, &b.lists);
            b.lists.entry(name.clone()).or_insert(ListConfig::url(url));
            if !lists.contains(&name) {
                lists.push(name);
            }
        }
        // adblock lists use the same suffix semantics in our parser (`||d^`).
        for u in &g.adblock_list_urls {
            if let Some(url) = url_of(u) {
                let name = list_name(&url, &b.lists);
                b.lists.entry(name.clone()).or_insert(ListConfig::url(url));
                if !lists.contains(&name) {
                    lists.push(name);
                }
            }
        }
        for u in &g.regex_block_list_urls {
            let Some(url) = url_of(u) else {
                out.todos.push(format!(
                    "group {}: unrecognized regexBlockListUrls entry {u}",
                    g.name
                ));
                continue;
            };
            let name = list_name_for(&url, ListFormat::Regex, &b.lists);
            let mut lc = ListConfig::url(url);
            lc.format = ListFormat::Regex;
            b.lists.entry(name.clone()).or_insert(lc);
            if !lists.contains(&name) {
                lists.push(name);
            }
        }
        let unsupported = [
            (
                "allowListUrls",
                g.allow_list_urls
                    .iter()
                    .filter_map(url_of)
                    .collect::<Vec<_>>(),
            ),
            (
                "regexAllowListUrls",
                g.regex_allow_list_urls.iter().filter_map(url_of).collect(),
            ),
            ("allowedRegex", g.allowed_regex.clone()),
            ("blockedRegex", g.blocked_regex.clone()),
        ];
        for (k, v) in unsupported {
            if !v.is_empty() {
                out.todos
                    .push(format!("group {}: {k} not supported: {v:?}", g.name));
            }
        }
        if !g.block_as_nx_domain {
            out.todos.push(format!(
                "group {}: blockAsNxDomain=false (blockingAddresses {:?}); warren always answers NXDOMAIN",
                g.name, g.blocking_addresses
            ));
        }
        let c = clients.remove(&g.name).unwrap_or_default();
        if c.is_empty() {
            out.todos.push(format!(
                "group {}: no networkGroupMap entry, group has no clients",
                g.name
            ));
        }
        b.groups.push(GroupConfig {
            name: g.name,
            clients: c,
            enabled: g.enable_blocking,
            lists,
            allow: g
                .allowed
                .iter()
                .map(|d| warren_config::normalize(d))
                .collect(),
            block: g
                .blocked
                .iter()
                .map(|d| warren_config::normalize(d))
                .collect(),
            ..GroupConfig::new("")
        });
    }
    for (g, nets) in clients {
        out.todos.push(format!(
            "networkGroupMap references unknown group {g} ({nets:?})"
        ));
    }
}

fn import_rebinding(r: Rebinding, out: &mut Import) {
    out.config.rebinding = RebindingConfig {
        enabled: r.enable_protection,
        private_domains: r
            .private_domains
            .iter()
            .map(|d| warren_config::normalize(d))
            .collect(),
    };
    // Our private-range set is built in; flag differences.
    let builtin = [
        "10.0.0.0/8",
        "127.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "100.64.0.0/10",
    ];
    let extra: Vec<_> = r
        .private_networks
        .iter()
        .filter(|n| !builtin.contains(&n.as_str()))
        .collect();
    if !extra.is_empty() {
        out.todos.push(format!(
            "rebinding privateNetworks not covered by built-in ranges: {extra:?}"
        ));
    }
    if !r.bypass_networks.is_empty() {
        out.todos.push(format!(
            "rebinding bypassNetworks not supported: {:?}",
            r.bypass_networks
        ));
    }
}

fn import_drop(d: DropRequests, out: &mut Import) {
    let mut acl = AclConfig {
        allow: vec![],
        drop_any: false,
        deny: vec![],
    };
    if d.enable_blocking {
        for n in &d.allowed_networks {
            match parse_net(n) {
                Some(n) => acl.allow.push(n),
                None => out.todos.push(format!(
                    "Drop Requests: cannot parse allowedNetworks entry {n:?}"
                )),
            }
        }
        for q in &d.blocked_questions {
            let ty = q.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let only_type = q.as_object().is_some_and(|o| o.keys().all(|k| k == "type"));
            if ty.eq_ignore_ascii_case("ANY") && only_type {
                acl.drop_any = true;
            } else {
                out.todos.push(format!(
                    "Drop Requests: blockedQuestions entry not supported: {q}"
                ));
            }
        }
        for n in &d.blocked_networks {
            match parse_net(n) {
                Some(n) => {
                    if !acl.deny.contains(&n) {
                        acl.deny.push(n);
                    }
                }
                None => out.todos.push(format!(
                    "Drop Requests: cannot parse blockedNetworks entry {n:?}"
                )),
            }
        }
        if !d.drop_malformed_requests {
            out.todos.push("Drop Requests: dropMalformedRequests=false, warren always drops malformed requests".into());
        }
    }
    if acl.allow.is_empty() {
        out.todos
            .push("Drop Requests: no allowedNetworks, keeping warren default ACL".into());
        acl.allow = AclConfig::default().allow;
    }
    out.config.acl = acl;
}

fn import_zones(dir: &Path, out: &mut Import) -> Result<()> {
    let zdir = dir.join("zones");
    if !zdir.is_dir() {
        return Ok(());
    }
    let mut files: Vec<_> = std::fs::read_dir(&zdir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "zone"))
        .collect();
    files.sort();
    for f in files {
        let bytes = std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let zone = zone::zone_name(&bytes, stem);
        let recs = zone::extract(&bytes, &zone);
        let fwd: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| match r {
                ZoneRecord::Fwd { name, server } if *name == zone => Some(server.clone()),
                _ => None,
            })
            .collect();
        if !fwd.is_empty() {
            let mut valid = Vec::new();
            for s in fwd {
                match warren_config::upstream_spec::validate_upstream_spec(
                    &s,
                    &out.config.upstream.bootstrap_servers,
                ) {
                    Ok(_) => valid.push(s),
                    Err(e) => out.todos.push(format!(
                        "zone {zone}: unsupported forwarder {s:?} not imported ({e:#})"
                    )),
                }
            }
            if !valid.is_empty() {
                out.config.forwarders.push(ForwarderConfig {
                    adguard: None,
                    zone: zone.clone(),
                    servers: valid,
                });
            }
            continue;
        }
        let mut answers: BTreeMap<String, (Vec<IpAddr>, u32)> = BTreeMap::new();
        for r in &recs {
            match r {
                ZoneRecord::A { name, ip, ttl } => {
                    push_ip(&mut answers, name, IpAddr::V4(*ip), *ttl)
                }
                ZoneRecord::Aaaa { name, ip, ttl } => {
                    push_ip(&mut answers, name, IpAddr::V6(*ip), *ttl)
                }
                ZoneRecord::Cname { name, target } => out.todos.push(format!(
                    "zone {zone}: CNAME {name} -> {target} not imported"
                )),
                ZoneRecord::Ptr { name, target } => out
                    .todos
                    .push(format!("zone {zone}: PTR {name} -> {target} not imported")),
                ZoneRecord::Fwd { name, server } => out.todos.push(format!(
                    "zone {zone}: forwarder for {name} -> {server} not imported"
                )),
            }
        }
        if answers.is_empty() {
            out.todos.push(format!(
                "zone {zone}: no A/AAAA records or forwarders recovered from {}; recreate manually",
                f.display()
            ));
            continue;
        }
        out.todos.push(format!(
            "zone {zone}: imported {} names as rewrites; Technitium answered NXDOMAIN for other names in this zone, warren forwards them upstream",
            answers.len()
        ));
        for (name, (ips, ttl)) in answers {
            let private = ips
                .iter()
                .filter(|ip| warren_config::is_private_ip(**ip))
                .count();
            if private > 0 && private < ips.len() {
                out.todos.push(format!("zone {zone}: {name} mixes private and public addresses {ips:?} (zone file may hold several record versions); check"));
            }
            out.config.rewrites.push(RewriteConfig {
                name,
                answer: Some(if ips.len() == 1 {
                    OneOrMany::One(ips[0])
                } else {
                    OneOrMany::Many(ips)
                }),
                action: None,
                ttl: Some(ttl),
                answers: None,
                views: vec![],
                ..RewriteConfig::default()
            });
        }
    }
    Ok(())
}

fn push_ip(m: &mut BTreeMap<String, (Vec<IpAddr>, u32)>, name: &str, ip: IpAddr, ttl: u32) {
    let e = m.entry(name.to_string()).or_insert((vec![], ttl));
    if !e.0.contains(&ip) {
        e.0.push(ip);
    }
    e.1 = e.1.min(ttl);
}

/// Import a Technitium appdata directory.
pub fn import(dir: &Path) -> Result<Import> {
    anyhow::ensure!(dir.is_dir(), "{} is not a directory", dir.display());
    let mut out = Import::default();
    if let Some(a) = read_app::<AdvBlocking>(dir, BLOCKING_APP)? {
        import_blocking(a, &mut out);
    }
    if let Some(r) = read_app::<Rebinding>(dir, REBINDING_APP)? {
        import_rebinding(r, &mut out);
    }
    if let Some(d) = read_app::<DropRequests>(dir, DROP_APP)? {
        import_drop(d, &mut out);
    }
    if let Ok(rd) = std::fs::read_dir(dir.join("apps")) {
        let mut skipped: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| ![BLOCKING_APP, REBINDING_APP, DROP_APP].contains(&n.as_str()))
            .collect();
        skipped.sort();
        for s in skipped {
            out.todos.push(format!(
                "app {s:?} not imported (not read: may contain secrets)"
            ));
        }
    }
    import_zones(dir, &mut out)?;
    out.config
        .validate()
        .context("imported config failed validation")?;
    Ok(out)
}

impl Import {
    /// Render JSONC with a header and `// TODO:` comments, `$schema` first.
    pub fn to_jsonc(&self) -> Result<String> {
        self.to_jsonc_with_source("warren import-technitium")
    }

    /// Render JSONC with a custom generator command in the header comment.
    pub fn to_jsonc_with_source(&self, cmd: &str) -> Result<String> {
        let mut header = vec![format!("Generated by `{cmd}`. Review the TODOs below.")];
        for t in &self.todos {
            let clean: String = t
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            header.push(format!("TODO: {clean}"));
        }
        warren_config::to_jsonc(&self.config, &header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nets() {
        assert_eq!(parse_net("[::]/0").unwrap().to_string(), "::/0");
        assert_eq!(parse_net("127.0.0.1").unwrap().to_string(), "127.0.0.1/32");
    }

    #[test]
    fn list_names() {
        let m = BTreeMap::new();
        assert_eq!(
            list_name(
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt",
                &m
            ),
            "hagezi-pro-plus"
        );
        assert_eq!(
            list_name(
                "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/refs/heads/master/SmartTV.txt",
                &m
            ),
            "smarttv"
        );
    }

    #[test]
    fn imports_blocked_networks_regex_lists_and_warns_on_unsupported_fwd() {
        let dir = std::env::temp_dir().join(format!(
            "warren-import-extra-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("apps/Drop Requests")).unwrap();
        std::fs::create_dir_all(dir.join("apps/Advanced Blocking")).unwrap();
        std::fs::create_dir_all(dir.join("zones")).unwrap();
        std::fs::write(
            dir.join("apps/Drop Requests/dnsApp.config"),
            r#"{
              "enableBlocking": true,
              "dropMalformedRequests": true,
              "allowedNetworks": ["192.168.0.0/16"],
              "blockedNetworks": ["192.168.99.5", "192.168.100.0/24"]
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("apps/Advanced Blocking/dnsApp.config"),
            r#"{
              "enableBlocking": true,
              "networkGroupMap": { "192.168.0.0/16": "lan" },
              "groups": [{
                "name": "lan",
                "regexBlockListUrls": ["https://example.com/ads-regex.txt"]
              }]
            }"#,
        )
        .unwrap();
        // Synthetic zone file with an unsupported Technitium "this-server" FWD record.
        let mut z = b"DZ\x01\x00\x0bexample.com".to_vec();
        z.extend_from_slice(
            b"\x07example\x03com\x00\xff\x01\x00\x01\x00\x00\x00\x00\x00\x0d\x00\x0bthis-server",
        );
        std::fs::write(dir.join("zones/example.com.zone"), z).unwrap();

        let imp = import(&dir).unwrap();
        assert_eq!(
            imp.config.acl.deny,
            vec![
                "192.168.99.5/32".parse().unwrap(),
                "192.168.100.0/24".parse().unwrap(),
            ]
        );
        let rx = imp.config.blocking.lists.get("ads-regex").unwrap();
        assert_eq!(rx.format, ListFormat::Regex);
        assert_eq!(rx.url.as_deref(), Some("https://example.com/ads-regex.txt"));
        assert_eq!(imp.config.blocking.groups[0].lists, vec!["ads-regex"]);
        assert!(imp.config.forwarders.is_empty());
        assert!(
            imp.todos
                .iter()
                .any(|t| t.contains("unsupported forwarder") && t.contains("this-server")),
            "{:?}",
            imp.todos
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
