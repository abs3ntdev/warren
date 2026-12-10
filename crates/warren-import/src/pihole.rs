//! Pi-hole v5 and v6 config/export directory importer.
//!
//! Supports both Pi-hole v6 (`pihole.toml`) and Pi-hole v5 flat/Teleporter files
//! (`adlists.list`, `custom.list`, `05-pihole-custom-cname.conf`, `whitelist.txt`,
//! `blacklist.txt`, `regex.list`, `setupVars.conf`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use crate::{Import, list_name};
use warren_config::{
    ForwarderConfig, GroupConfig, ListConfig, ListFormat, OneOrMany, RewriteConfig,
};

/// Import a Pi-hole v5 or v6 configuration / Teleporter export directory into warren config.
pub fn import_pihole(dir: &Path) -> Result<Import> {
    ensure!(dir.is_dir(), "{} is not a directory", dir.display());
    let mut out = Import::default();
    let mut host_answers: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut cnames: BTreeMap<String, (String, Option<u32>)> = BTreeMap::new();
    let mut upstreams: Vec<String> = Vec::new();
    let mut default_lists: Vec<String> = Vec::new();
    let mut default_allow: Vec<String> = Vec::new();
    let mut default_block: Vec<String> = Vec::new();
    let mut found_any = false;

    let mut v6_defined_upstreams = false;

    // 1. Pi-hole v6 `pihole.toml` (root or `etc-pihole/`).
    if let Some(toml_path) = find_file(dir, &["pihole.toml", "etc-pihole/pihole.toml"]) {
        found_any = true;
        let text = std::fs::read_to_string(&toml_path)
            .with_context(|| format!("reading {}", toml_path.display()))?;
        v6_defined_upstreams = import_pihole_toml(
            &text,
            &toml_path,
            &mut out,
            &mut upstreams,
            &mut host_answers,
            &mut cnames,
        )?;
    }

    // 2. Pi-hole v5 `setupVars.conf` (fallback upstreams / blocking toggle).
    if let Some(vars_path) = find_file(dir, &["setupVars.conf", "etc-pihole/setupVars.conf"]) {
        found_any = true;
        let text = std::fs::read_to_string(&vars_path)
            .with_context(|| format!("reading {}", vars_path.display()))?;
        import_setup_vars(&text, v6_defined_upstreams, &mut out, &mut upstreams);
    }

    // 3. `adlists.list` (v5 or exported list).
    if let Some(adlists_path) = find_file(dir, &["adlists.list", "etc-pihole/adlists.list"]) {
        found_any = true;
        let text = std::fs::read_to_string(&adlists_path)
            .with_context(|| format!("reading {}", adlists_path.display()))?;
        for raw in text.lines() {
            let line = strip_hash_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if !line.starts_with("http://") && !line.starts_with("https://") {
                out.todos
                    .push(format!("adlists.list: skipped non-URL entry {line:?}"));
                continue;
            }
            let name = list_name(line, &out.config.blocking.lists);
            out.config
                .blocking
                .lists
                .entry(name.clone())
                .or_insert_with(|| ListConfig::url(line));
            push_unique(&mut default_lists, name);
        }
    }

    // 4. `custom.list` (`<ip> <domain> [<domain2>...]`).
    if let Some(custom_path) = find_file(dir, &["custom.list", "etc-pihole/custom.list"]) {
        found_any = true;
        let text = std::fs::read_to_string(&custom_path)
            .with_context(|| format!("reading {}", custom_path.display()))?;
        for raw in text.lines() {
            parse_host_line(raw, "custom.list", &mut host_answers, &mut out.todos);
        }
    }

    // 5. `05-pihole-custom-cname.conf` (`cname=<alias>,<target>[,<ttl>]`).
    if let Some(cname_path) = find_file(
        dir,
        &[
            "05-pihole-custom-cname.conf",
            "dnsmasq.d/05-pihole-custom-cname.conf",
            "etc-dnsmasq.d/05-pihole-custom-cname.conf",
        ],
    ) {
        found_any = true;
        let text = std::fs::read_to_string(&cname_path)
            .with_context(|| format!("reading {}", cname_path.display()))?;
        for raw in text.lines() {
            let line = strip_hash_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("cname=") {
                parse_cname_spec(
                    rest,
                    "05-pihole-custom-cname.conf",
                    &mut cnames,
                    &mut out.todos,
                );
            } else {
                out.todos.push(format!(
                    "05-pihole-custom-cname.conf: unsupported directive {line:?}"
                ));
            }
        }
    }

    // 6. `whitelist.txt` / `white.list`.
    for candidate in [
        "whitelist.txt",
        "etc-pihole/whitelist.txt",
        "white.list",
        "etc-pihole/white.list",
    ] {
        let p = dir.join(candidate);
        if p.is_file() {
            found_any = true;
            let text =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            for raw in text.lines() {
                let d = strip_hash_comment(raw).trim();
                if !d.is_empty() {
                    push_unique(&mut default_allow, warren_config::normalize(d));
                }
            }
            break;
        }
    }

    // 7. `blacklist.txt` / `black.list`.
    for candidate in [
        "blacklist.txt",
        "etc-pihole/blacklist.txt",
        "black.list",
        "etc-pihole/black.list",
    ] {
        let p = dir.join(candidate);
        if p.is_file() {
            found_any = true;
            let text =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            for raw in text.lines() {
                let d = strip_hash_comment(raw).trim();
                if !d.is_empty() {
                    push_unique(&mut default_block, warren_config::normalize(d));
                }
            }
            break;
        }
    }

    // 8. `regex.list`.
    if let Some(regex_path) = find_file(dir, &["regex.list", "etc-pihole/regex.list"]) {
        found_any = true;
        let text = std::fs::read_to_string(&regex_path)
            .with_context(|| format!("reading {}", regex_path.display()))?;
        let mut valid_count = 0usize;
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match regex::Regex::new(line) {
                Ok(_) => valid_count += 1,
                Err(e) => out.todos.push(format!(
                    "regex.list:{}: invalid regex {line:?} ({e})",
                    idx + 1
                )),
            }
        }
        if valid_count > 0 {
            let mut lc = ListConfig::path(regex_path.clone());
            lc.format = ListFormat::Regex;
            let list_id = "pihole-regex".to_string();
            out.config.blocking.lists.insert(list_id.clone(), lc);
            push_unique(&mut default_lists, list_id);
            out.todos.push(format!(
                "regex.list: referenced local file {} ({valid_count} patterns); copy it alongside your warren config if moving hosts",
                regex_path.display()
            ));
        }
    }

    if !found_any {
        out.todos.push(format!(
            "no recognized Pi-hole v5/v6 files found in {}",
            dir.display()
        ));
    }

    if !upstreams.is_empty() {
        out.config.upstream.servers = upstreams;
    } else {
        let defaults = out.config.upstream.servers.join(", ");
        out.todos.push(format!(
            "upstream.servers: no valid Pi-hole upstreams were found; kept warren default fallback upstreams ({defaults}) — replace with your intended upstreams or set upstream.mode = \"recursive\""
        ));
    }

    // Emit host rewrites.
    for (name, ips) in host_answers {
        let answer = if ips.len() == 1 {
            OneOrMany::One(ips[0])
        } else {
            OneOrMany::Many(ips)
        };
        out.config.rewrites.push(RewriteConfig {
            name,
            answer: Some(answer),
            ..RewriteConfig::default()
        });
    }

    // Emit CNAME rewrites.
    for (alias, (target, ttl)) in cnames {
        out.config.rewrites.push(RewriteConfig {
            name: alias,
            cname: Some(target),
            ttl,
            ..RewriteConfig::default()
        });
    }

    // Create default group if any blocking rules/lists exist.
    if !default_lists.is_empty() || !default_allow.is_empty() || !default_block.is_empty() {
        let mut g = GroupConfig::new("default");
        g.clients = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        g.lists = default_lists;
        g.allow = default_allow;
        g.block = default_block;
        out.config.blocking.groups.push(g);
    }

    out.config
        .validate()
        .context("imported Pi-hole config failed validation")?;
    Ok(out)
}

fn find_file(dir: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(|c| dir.join(c)).find(|p| p.is_file())
}

fn push_unique(v: &mut Vec<String>, item: String) {
    if !v.contains(&item) {
        v.push(item);
    }
}

fn strip_hash_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or(line)
}

fn normalize_pihole_upstream(raw: &str) -> String {
    let s = raw.trim();
    if let Some((host, port)) = s.rsplit_once('#')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        if host.contains(':') && !host.starts_with('[') {
            return format!("[{host}]:{port}");
        }
        return format!("{host}:{port}");
    }
    s.to_string()
}

fn push_upstream(raw: &str, out: &mut Import, upstreams: &mut Vec<String>) {
    let norm = normalize_pihole_upstream(raw);
    if norm.is_empty() {
        return;
    }
    match warren_config::upstream_spec::validate_upstream_spec(
        &norm,
        &out.config.upstream.bootstrap_servers,
    ) {
        Ok(_) => push_unique(upstreams, norm),
        Err(e) => out.todos.push(format!(
            "upstream {raw:?} (normalized {norm:?}) not imported: {e:#}"
        )),
    }
}

fn parse_host_line(
    raw: &str,
    source: &str,
    hosts: &mut BTreeMap<String, Vec<IpAddr>>,
    todos: &mut Vec<String>,
) {
    let line = strip_hash_comment(raw).trim();
    if line.is_empty() {
        return;
    }
    let mut parts = line.split_whitespace();
    let Some(ip_str) = parts.next() else {
        return;
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        todos.push(format!("{source}: invalid IP in host entry {line:?}"));
        return;
    };
    let mut any_name = false;
    for domain in parts {
        let norm = warren_config::normalize(domain);
        if norm.is_empty() {
            continue;
        }
        any_name = true;
        let entry = hosts.entry(norm).or_default();
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }
    if !any_name {
        todos.push(format!("{source}: host entry missing domain {line:?}"));
    }
}

fn parse_cname_spec(
    spec: &str,
    source: &str,
    cnames: &mut BTreeMap<String, (String, Option<u32>)>,
    todos: &mut Vec<String>,
) {
    let parts: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        todos.push(format!("{source}: malformed CNAME record {spec:?}"));
        return;
    }
    let (aliases, target_raw, ttl) = if parts.len() >= 3
        && let Ok(t) = parts.last().unwrap().parse::<u32>()
    {
        (&parts[..parts.len() - 2], parts[parts.len() - 2], Some(t))
    } else {
        (&parts[..parts.len() - 1], *parts.last().unwrap(), None)
    };
    let target = warren_config::normalize(target_raw);
    if target.is_empty() || target.contains('*') {
        todos.push(format!("{source}: complex/invalid CNAME target {spec:?}"));
        return;
    }
    for alias_raw in aliases {
        let alias = warren_config::normalize(alias_raw);
        if alias.is_empty() || alias.trim_start_matches("*.").contains('*') {
            todos.push(format!("{source}: unsupported CNAME alias {spec:?}"));
            continue;
        }
        cnames.insert(alias, (target.clone(), ttl));
    }
}

fn import_setup_vars(
    text: &str,
    skip_upstreams: bool,
    out: &mut Import,
    upstreams: &mut Vec<String>,
) {
    let mut skipped_legacy_upstreams = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim().trim_matches('"').trim_matches('\'');
        if k.starts_with("PIHOLE_DNS_") && !v.is_empty() {
            if skip_upstreams {
                skipped_legacy_upstreams.push(v.to_string());
            } else {
                push_upstream(v, out, upstreams);
            }
        } else if k == "BLOCKING_ENABLED" && v.eq_ignore_ascii_case("false") {
            out.config.blocking.enabled = false;
        }
    }
    if !skipped_legacy_upstreams.is_empty() {
        out.todos.push(format!(
            "setupVars.conf: skipped {} legacy PIHOLE_DNS_* upstream(s) ({}) because pihole.toml [dns].upstreams took precedence",
            skipped_legacy_upstreams.len(),
            skipped_legacy_upstreams.join(", ")
        ));
    }
}

/// Returns `true` when `pihole.toml` explicitly defines `[dns].upstreams`.
fn import_pihole_toml(
    text: &str,
    source_path: &Path,
    out: &mut Import,
    upstreams: &mut Vec<String>,
    hosts: &mut BTreeMap<String, Vec<IpAddr>>,
    cnames: &mut BTreeMap<String, (String, Option<u32>)>,
) -> Result<bool> {
    let doc: toml::Value =
        toml::from_str(text).with_context(|| format!("parsing {}", source_path.display()))?;

    let defined_upstreams = if let Some(arr) = toml_string_array(
        &doc,
        &["dns", "upstreams"],
        "pihole.toml dns.upstreams",
        &mut out.todos,
    ) {
        for s in arr {
            push_upstream(s, out, upstreams);
        }
        true
    } else {
        false
    };

    if let Some(arr) = toml_string_array(
        &doc,
        &["dns", "hosts"],
        "pihole.toml dns.hosts",
        &mut out.todos,
    ) {
        for line in arr {
            parse_host_line(line, "pihole.toml dns.hosts", hosts, &mut out.todos);
        }
    }

    if let Some(arr) = toml_string_array(
        &doc,
        &["dns", "cnameRecords"],
        "pihole.toml dns.cnameRecords",
        &mut out.todos,
    ) {
        for spec in arr {
            parse_cname_spec(spec, "pihole.toml dns.cnameRecords", cnames, &mut out.todos);
        }
    }

    if let Some(arr) = toml_string_array(
        &doc,
        &["dns", "revServers"],
        "pihole.toml dns.revServers",
        &mut out.todos,
    ) {
        for spec in arr {
            let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
            if parts.len() < 3 {
                out.todos.push(format!(
                    "pihole.toml dns.revServers: malformed entry {spec:?}"
                ));
                continue;
            }
            if !parts[0].eq_ignore_ascii_case("true") {
                continue;
            }
            let server = normalize_pihole_upstream(parts[2]);
            let domain = parts.get(3).copied().unwrap_or("").trim();
            if domain.is_empty() {
                out.todos.push(format!(
                    "pihole.toml dns.revServers: reverse-only entry {spec:?} (add an in-addr.arpa forwarder if needed)"
                ));
                continue;
            }
            if warren_config::upstream_spec::validate_upstream_spec(
                &server,
                &out.config.upstream.bootstrap_servers,
            )
            .is_ok()
            {
                out.config.forwarders.push(ForwarderConfig {
                    zone: warren_config::normalize(domain),
                    adguard: None,
                    servers: vec![server],
                });
            } else {
                out.todos.push(format!(
                    "pihole.toml dns.revServers: invalid server {server:?} in {spec:?}"
                ));
            }
        }
    }

    if toml_path(&doc, &["dns", "domainNeeded"]).and_then(toml::Value::as_bool) == Some(true) {
        out.todos.push(
            "pihole.toml dns.domainNeeded=true: warren forwards single-label names unless handled by rewrites or a single_label forwarder".into(),
        );
    }

    if let Some(b) = toml_path(&doc, &["dns", "bogusPriv"]).and_then(toml::Value::as_bool) {
        out.config.rebinding.enabled = b;
        if !b {
            out.todos.push(
                "pihole.toml dns.bogusPriv=false: disabled warren rebinding protection; review if unintended".into(),
            );
        }
    }

    // Pi-hole v6 supports both `dns.blockICloudPR` and `dns.specialDomains.iCloudPrivateRelay`.
    if let Some(b) = toml_path(&doc, &["dns", "specialDomains", "iCloudPrivateRelay"])
        .or_else(|| toml_path(&doc, &["dns", "blockICloudPR"]))
        .and_then(toml::Value::as_bool)
    {
        out.config.blocking.icloud_private_relay = b;
    }

    if let Some(b) =
        toml_path(&doc, &["dns", "specialDomains", "mozillaCanary"]).and_then(toml::Value::as_bool)
    {
        out.config.blocking.firefox_canary = b;
    }

    if let Some(sz) = toml_path(&doc, &["dns", "cache", "size"]).and_then(toml::Value::as_integer)
        && sz > 0
    {
        out.config.cache.max_entries = sz as u64;
    }

    if let (Some(count), Some(interval)) = (
        toml_path(&doc, &["dns", "rateLimit", "count"]).and_then(toml::Value::as_integer),
        toml_path(&doc, &["dns", "rateLimit", "interval"]).and_then(toml::Value::as_integer),
    ) && count > 0
        && interval > 0
    {
        let qps = (count as f64) / (interval as f64);
        out.config.ratelimit.enabled = true;
        out.config.ratelimit.qps = qps;
        out.config.ratelimit.burst = (qps * 2.0).max(1.0);
    }

    if toml_path(&doc, &["dhcp", "active"]).and_then(toml::Value::as_bool) == Some(true) {
        out.todos.push(
            "pihole.toml dhcp.active=true: warren is DNS-only and does not run a DHCP server"
                .into(),
        );
    }

    Ok(defined_upstreams)
}

fn toml_path<'a>(root: &'a toml::Value, path: &[&str]) -> Option<&'a toml::Value> {
    let mut cur = root;
    for key in path {
        cur = cur.as_table()?.get(*key)?;
    }
    Some(cur)
}

fn toml_string_array<'a>(
    doc: &'a toml::Value,
    path: &[&str],
    label: &str,
    todos: &mut Vec<String>,
) -> Option<Vec<&'a str>> {
    let val = toml_path(doc, path)?;
    let Some(arr) = val.as_array() else {
        todos.push(format!("{label}: expected array of strings, got {val}"));
        return Some(Vec::new());
    };
    let mut items = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            items.push(s);
        } else {
            todos.push(format!("{label}: skipped non-string entry {item}"));
        }
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "warren-pihole-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn imports_pihole_v5_directory() {
        let dir = temp_dir("v5");
        std::fs::write(
            dir.join("adlists.list"),
            "# Default list\nhttps://raw.githubusercontent.com/StevenBlack/hosts/master/hosts\nhttps://big.oisd.nl/domainswild\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("custom.list"),
            "192.168.1.10 nas.lan\nfd00::10 nas.lan\n192.168.1.20 printer.lan\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("05-pihole-custom-cname.conf"),
            "cname=www.nas.lan,nas.lan\ncname=app.lan,nas.lan,300\n",
        )
        .unwrap();
        std::fs::write(dir.join("whitelist.txt"), "Good.Example.com.\n").unwrap();
        std::fs::write(dir.join("blacklist.txt"), "bad.tracker.test\n").unwrap();
        std::fs::write(
            dir.join("regex.list"),
            "^ads\\..*\\.example\\.com$\n[invalid\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("setupVars.conf"),
            "PIHOLE_DNS_1=1.1.1.1#53\nPIHOLE_DNS_2=9.9.9.9\n",
        )
        .unwrap();

        let imp = import_pihole(&dir).unwrap();
        assert_eq!(imp.config.upstream.servers, vec!["1.1.1.1:53", "9.9.9.9"]);
        assert!(imp.config.blocking.lists.contains_key("hosts"));
        assert!(imp.config.blocking.lists.contains_key("domainswild"));
        let rx = imp.config.blocking.lists.get("pihole-regex").unwrap();
        assert_eq!(rx.format, ListFormat::Regex);

        assert_eq!(imp.config.blocking.groups.len(), 1);
        let g = &imp.config.blocking.groups[0];
        assert_eq!(g.allow, vec!["good.example.com"]);
        assert_eq!(g.block, vec!["bad.tracker.test"]);
        assert!(g.lists.contains(&"pihole-regex".to_string()));

        let nas = imp
            .config
            .rewrites
            .iter()
            .find(|r| r.name == "nas.lan")
            .unwrap();
        assert_eq!(nas.answer.as_ref().unwrap().to_vec().len(), 2);

        let www = imp
            .config
            .rewrites
            .iter()
            .find(|r| r.name == "www.nas.lan")
            .unwrap();
        assert_eq!(www.cname.as_deref(), Some("nas.lan"));

        let app = imp
            .config
            .rewrites
            .iter()
            .find(|r| r.name == "app.lan")
            .unwrap();
        assert_eq!(app.cname.as_deref(), Some("nas.lan"));
        assert_eq!(app.ttl, Some(300));

        assert!(imp.todos.iter().any(|t| t.contains("invalid regex")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn imports_pihole_v6_toml() {
        let dir = temp_dir("v6");
        std::fs::write(
            dir.join("pihole.toml"),
            r#"
[dns]
  upstreams = [
    "1.1.1.1",
    "127.0.0.1#5335", # unbound
    "2606:4700:4700::1111#53"
  ]
  domainNeeded = true
  bogusPriv = true
  blockICloudPR = true
  hosts = [
    "192.168.0.50 router.home",
    "192.168.0.51 server.home media.home"
  ]
  cnameRecords = [
    "plex.home,server.home",
    "files.home,server.home,120"
  ]
  revServers = [
    "true,192.168.0.0/24,192.168.0.1,corp.local"
  ]

[dns.specialDomains]
  mozillaCanary = false
  iCloudPrivateRelay = true

[dns.cache]
  size = 25000

[dns.rateLimit]
  count = 1000
  interval = 60

[dhcp]
  active = true
"#,
        )
        .unwrap();

        let imp = import_pihole(&dir).unwrap();
        assert_eq!(
            imp.config.upstream.servers,
            vec!["1.1.1.1", "127.0.0.1:5335", "[2606:4700:4700::1111]:53"]
        );
        assert!(imp.config.blocking.icloud_private_relay);
        assert!(!imp.config.blocking.firefox_canary);
        assert!(imp.config.rebinding.enabled);
        assert_eq!(imp.config.cache.max_entries, 25_000);
        assert!(imp.config.ratelimit.enabled);
        assert_eq!(imp.config.forwarders.len(), 1);
        assert_eq!(imp.config.forwarders[0].zone, "corp.local");
        assert_eq!(imp.config.forwarders[0].servers, vec!["192.168.0.1"]);

        assert!(
            imp.config
                .rewrites
                .iter()
                .any(|r| r.name == "router.home" && r.answer.is_some())
        );
        assert!(
            imp.config
                .rewrites
                .iter()
                .any(|r| r.name == "plex.home" && r.cname.as_deref() == Some("server.home"))
        );
        assert!(imp.todos.iter().any(|t| t.contains("domainNeeded")));
        assert!(imp.todos.iter().any(|t| t.contains("DHCP")));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pihole_v6_toml_key_forms_parse_identically() {
        let cases = [
            (
                "bare",
                "[dns]\nupstreams = [\"127.0.0.1#5335\"]\n[dns.cache]\nsize = 12_345\n",
            ),
            (
                "quoted",
                "[\"dns\"]\n\"upstreams\" = [\"127.0.0.1#5335\"]\n\"cache\".\"size\" = 12345\n",
            ),
            (
                "dotted_multiline",
                "dns.upstreams = [\n  \"\\u003127.0.0.1#5335\", # unbound ]\"\n]\ndns.cache.size = 12345\n",
            ),
        ];

        for (label, content) in cases {
            let dir = temp_dir(&format!("toml-{label}"));
            std::fs::write(dir.join("pihole.toml"), content).unwrap();
            let imp = import_pihole(&dir).unwrap();
            assert_eq!(
                imp.config.upstream.servers,
                vec!["127.0.0.1:5335"],
                "case {label}"
            );
            assert_eq!(imp.config.cache.max_entries, 12_345, "case {label}");
            assert!(
                !imp.todos.iter().any(|t| t.contains("default fallback")),
                "case {label} unexpectedly emitted fallback TODO: {:?}",
                imp.todos
            );
            imp.config.validate().unwrap();
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn pihole_v6_upstreams_take_precedence_over_legacy_setup_vars() {
        // v6 pihole.toml defines [dns].upstreams -> must NOT merge setupVars.conf PIHOLE_DNS_*.
        let dir = temp_dir("mixed-precedence");
        std::fs::write(
            dir.join("pihole.toml"),
            "[dns]\nupstreams = [\"127.0.0.1#5335\"]\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("setupVars.conf"),
            "PIHOLE_DNS_1=9.9.9.9\nBLOCKING_ENABLED=false\n",
        )
        .unwrap();

        let imp = import_pihole(&dir).unwrap();
        assert_eq!(imp.config.upstream.servers, vec!["127.0.0.1:5335"]);
        assert!(!imp.config.blocking.enabled);
        assert!(
            imp.todos
                .iter()
                .any(|t| t.contains("setupVars.conf") && t.contains("precedence")),
            "expected skipped legacy setupVars TODO, got: {:?}",
            imp.todos
        );
        imp.config.validate().unwrap();
        std::fs::remove_dir_all(&dir).ok();

        // v6 pihole.toml omits [dns].upstreams -> falls back to setupVars.conf PIHOLE_DNS_*.
        let fallback_dir = temp_dir("mixed-fallback");
        std::fs::write(
            fallback_dir.join("pihole.toml"),
            "[dns]\nbogusPriv = true\n",
        )
        .unwrap();
        std::fs::write(
            fallback_dir.join("setupVars.conf"),
            "PIHOLE_DNS_1=9.9.9.9\n",
        )
        .unwrap();

        let imp = import_pihole(&fallback_dir).unwrap();
        assert_eq!(imp.config.upstream.servers, vec!["9.9.9.9"]);
        assert!(
            !imp.todos.iter().any(|t| t.contains("default fallback")),
            "unexpected fallback TODO: {:?}",
            imp.todos
        );
        imp.config.validate().unwrap();
        std::fs::remove_dir_all(&fallback_dir).ok();
    }

    #[test]
    fn pihole_empty_unparseable_upstreams_emit_todo_and_invalid_toml_errors() {
        // Empty [dns].upstreams -> keeps valid warren defaults AND emits explicit TODO.
        let empty_dir = temp_dir("empty-upstreams");
        std::fs::write(empty_dir.join("pihole.toml"), "[dns]\nupstreams = []\n").unwrap();

        let imp = import_pihole(&empty_dir).unwrap();
        assert!(!imp.config.upstream.servers.is_empty());
        assert!(
            imp.todos
                .iter()
                .any(|t| t.contains("upstream.servers") && t.contains("default fallback")),
            "expected fallback TODO for empty upstreams, got: {:?}",
            imp.todos
        );
        imp.config.validate().unwrap();
        std::fs::remove_dir_all(&empty_dir).ok();

        // Unparseable upstream entries -> emits per-entry TODO + fallback TODO, still validates.
        let bad_dir = temp_dir("bad-upstreams");
        std::fs::write(
            bad_dir.join("pihole.toml"),
            "[dns]\nupstreams = [\"not-a-valid-upstream\"]\n",
        )
        .unwrap();

        let imp = import_pihole(&bad_dir).unwrap();
        assert!(
            imp.todos
                .iter()
                .any(|t| t.contains("not-a-valid-upstream") && t.contains("not imported")),
            "expected invalid upstream TODO, got: {:?}",
            imp.todos
        );
        assert!(
            imp.todos
                .iter()
                .any(|t| t.contains("upstream.servers") && t.contains("default fallback")),
            "expected fallback TODO for unparseable upstreams, got: {:?}",
            imp.todos
        );
        imp.config.validate().unwrap();
        std::fs::remove_dir_all(&bad_dir).ok();

        // Malformed TOML syntax -> returns a clear error mentioning pihole.toml.
        let invalid_toml_dir = temp_dir("invalid-toml");
        std::fs::write(
            invalid_toml_dir.join("pihole.toml"),
            "[dns\nupstreams = [\"1.1.1.1\"\n",
        )
        .unwrap();

        let err = import_pihole(&invalid_toml_dir).unwrap_err();
        assert!(
            format!("{err:#}").contains("pihole.toml"),
            "expected clear parse error mentioning pihole.toml, got: {err:#}"
        );
        std::fs::remove_dir_all(&invalid_toml_dir).ok();
    }
}
