//! Pi-hole v5 and v6 config/export directory importer.
//!
//! Supports both Pi-hole v6 (`pihole.toml`) and Pi-hole v5 flat/Teleporter files
//! (`adlists.list`, `custom.list`, `05-pihole-custom-cname.conf`, `whitelist.txt`,
//! `blacklist.txt`, `regex.list`, `setupVars.conf`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use crate::config::{
    ForwarderConfig, GroupConfig, ListConfig, ListFormat, OneOrMany, RewriteConfig,
};
use crate::import::{Import, list_name};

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

    // 1. Pi-hole v6 `pihole.toml` (root or `etc-pihole/`).
    if let Some(toml_path) = find_file(dir, &["pihole.toml", "etc-pihole/pihole.toml"]) {
        found_any = true;
        let text = std::fs::read_to_string(&toml_path)
            .with_context(|| format!("reading {}", toml_path.display()))?;
        import_pihole_toml(
            &text,
            &mut out,
            &mut upstreams,
            &mut host_answers,
            &mut cnames,
        );
    }

    // 2. Pi-hole v5 `setupVars.conf` (fallback upstreams / blocking toggle).
    if let Some(vars_path) = find_file(dir, &["setupVars.conf", "etc-pihole/setupVars.conf"]) {
        found_any = true;
        let text = std::fs::read_to_string(&vars_path)
            .with_context(|| format!("reading {}", vars_path.display()))?;
        import_setup_vars(&text, &mut out, &mut upstreams);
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
                    push_unique(&mut default_allow, crate::rewrite::normalize(d));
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
                    push_unique(&mut default_block, crate::rewrite::normalize(d));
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
    match crate::upstream::Upstream::parse_with_bootstrap(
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
        let norm = crate::rewrite::normalize(domain);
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
    let target = crate::rewrite::normalize(target_raw);
    if target.is_empty() || target.contains('*') {
        todos.push(format!("{source}: complex/invalid CNAME target {spec:?}"));
        return;
    }
    for alias_raw in aliases {
        let alias = crate::rewrite::normalize(alias_raw);
        if alias.is_empty() || alias.trim_start_matches("*.").contains('*') {
            todos.push(format!("{source}: unsupported CNAME alias {spec:?}"));
            continue;
        }
        cnames.insert(alias, (target.clone(), ttl));
    }
}

fn import_setup_vars(text: &str, out: &mut Import, upstreams: &mut Vec<String>) {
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
            push_upstream(v, out, upstreams);
        } else if k == "BLOCKING_ENABLED" && v.eq_ignore_ascii_case("false") {
            out.config.blocking.enabled = false;
        }
    }
}

fn import_pihole_toml(
    text: &str,
    out: &mut Import,
    upstreams: &mut Vec<String>,
    hosts: &mut BTreeMap<String, Vec<IpAddr>>,
    cnames: &mut BTreeMap<String, (String, Option<u32>)>,
) {
    let map = parse_simple_toml(text);

    if let Some(TomlVal::Arr(arr)) = map.get("dns.upstreams") {
        for s in arr {
            push_upstream(s, out, upstreams);
        }
    }

    if let Some(TomlVal::Arr(arr)) = map.get("dns.hosts") {
        for line in arr {
            parse_host_line(line, "pihole.toml dns.hosts", hosts, &mut out.todos);
        }
    }

    if let Some(TomlVal::Arr(arr)) = map.get("dns.cnameRecords") {
        for spec in arr {
            parse_cname_spec(spec, "pihole.toml dns.cnameRecords", cnames, &mut out.todos);
        }
    }

    if let Some(TomlVal::Arr(arr)) = map.get("dns.revServers") {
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
            if crate::upstream::Upstream::parse_with_bootstrap(
                &server,
                &out.config.upstream.bootstrap_servers,
            )
            .is_ok()
            {
                out.config.forwarders.push(ForwarderConfig {
                    zone: crate::rewrite::normalize(domain),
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

    if let Some(TomlVal::Bool(true)) = map.get("dns.domainNeeded") {
        out.todos.push(
            "pihole.toml dns.domainNeeded=true: warren forwards single-label names unless handled by rewrites or a single_label forwarder".into(),
        );
    }

    if let Some(TomlVal::Bool(b)) = map.get("dns.bogusPriv") {
        out.config.rebinding.enabled = *b;
        if !b {
            out.todos.push(
                "pihole.toml dns.bogusPriv=false: disabled warren rebinding protection; review if unintended".into(),
            );
        }
    }

    // Pi-hole v6 supports both `dns.blockICloudPR` and `dns.specialDomains.iCloudPrivateRelay`.
    if let Some(TomlVal::Bool(b)) = map
        .get("dns.specialDomains.iCloudPrivateRelay")
        .or_else(|| map.get("dns.blockICloudPR"))
    {
        out.config.blocking.icloud_private_relay = *b;
    }

    if let Some(TomlVal::Bool(b)) = map.get("dns.specialDomains.mozillaCanary") {
        out.config.blocking.firefox_canary = *b;
    }

    if let Some(TomlVal::Int(sz)) = map.get("dns.cache.size")
        && *sz > 0
    {
        out.config.cache.max_entries = *sz as u64;
    }

    if let (Some(TomlVal::Int(count)), Some(TomlVal::Int(interval))) = (
        map.get("dns.rateLimit.count"),
        map.get("dns.rateLimit.interval"),
    ) && *count > 0
        && *interval > 0
    {
        let qps = (*count as f64) / (*interval as f64);
        out.config.ratelimit.enabled = true;
        out.config.ratelimit.qps = qps;
        out.config.ratelimit.burst = (qps * 2.0).max(1.0);
    }

    if let Some(TomlVal::Bool(true)) = map.get("dhcp.active") {
        out.todos.push(
            "pihole.toml dhcp.active=true: warren is DNS-only and does not run a DHCP server"
                .into(),
        );
    }
}

// ---------------------------------------------------------------------------
// Minimal TOML subset parser for `pihole.toml`

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlVal {
    Bool(bool),
    Int(i64),
    Arr(Vec<String>),
}

fn parse_simple_toml(text: &str) -> BTreeMap<String, TomlVal> {
    let mut out = BTreeMap::new();
    let mut section = String::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let stripped = strip_toml_comment(lines[i]).trim();
        i += 1;
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') && !stripped.starts_with("[[") {
            section = stripped[1..stripped.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, rhs)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let full_key = if section.is_empty() {
            key.to_string()
        } else {
            format!("{section}.{key}")
        };
        let mut val_text = rhs.trim().to_string();
        if val_text.starts_with('[') && !array_closed(&val_text) {
            while i < lines.len() {
                let next = strip_toml_comment(lines[i]).trim();
                i += 1;
                val_text.push(' ');
                val_text.push_str(next);
                if array_closed(&val_text) {
                    break;
                }
            }
        }
        if let Some(v) = parse_toml_value(&val_text) {
            out.insert(full_key, v);
        }
    }
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn array_closed(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => depth += 1,
            ']' if !in_double && !in_single => depth -= 1,
            _ => {}
        }
    }
    depth <= 0
}

fn parse_toml_value(raw: &str) -> Option<TomlVal> {
    let s = raw.trim();
    if s == "true" {
        return Some(TomlVal::Bool(true));
    }
    if s == "false" {
        return Some(TomlVal::Bool(false));
    }
    if let Ok(n) = s.replace('_', "").parse::<i64>() {
        return Some(TomlVal::Int(n));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut items = Vec::new();
        for tok in split_toml_array(inner) {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if let Some(u) = unquote_toml_str(tok) {
                items.push(u);
            } else {
                items.push(tok.to_string());
            }
        }
        return Some(TomlVal::Arr(items));
    }
    None
}

fn unquote_toml_str(s: &str) -> Option<String> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(s[1..s.len() - 1].to_string());
    }
    None
}

fn split_toml_array(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            ',' if !in_double && !in_single => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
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
}
