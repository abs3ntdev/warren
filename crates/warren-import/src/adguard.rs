//! AdGuard Home importers:
//! - [`snippet`]: text-only AdGuard upstream rules snippet importer (`import-adguard-upstreams`).
//! - [`import_adguard_yaml`] / [`import_adguard_yaml_str`]: full `AdGuardHome.yaml` importer.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::json;

use crate::{Import, list_name, parse_net};
use warren_config::{
    AdguardMatch, ForwarderConfig, GroupConfig, ListConfig, OneOrMany, RewriteConfig,
    SafeSearchConfig, SafeSearchYoutube,
};

/// Produce a config fragment; omit default servers when the input sets none.
pub fn snippet(text: &str, bootstrap: &[String]) -> Result<String> {
    let mut defaults = Vec::new();
    let mut routes = BTreeMap::<(String, AdguardMatch), Vec<String>>::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        parse_upstream_rule_line(line, bootstrap, &mut defaults, &mut routes)
            .with_context(|| format!("upstream rules line {}", i + 1))?;
    }
    let forwarders: Vec<_> = routes
        .into_iter()
        .map(|((zone, mode), servers)| ForwarderConfig {
            zone,
            adguard: Some(mode),
            servers,
        })
        .collect();
    let mut obj = json!({});
    if !forwarders.is_empty() {
        obj["forwarders"] = json!(forwarders);
    }
    if !defaults.is_empty() {
        obj["upstream"] = json!({"servers": defaults});
    }
    if !bootstrap.is_empty() {
        obj["upstream"]["bootstrap_servers"] = json!(bootstrap);
    }
    Ok(serde_json::to_string_pretty(&obj)?)
}

fn parse_upstream_rule_line(
    line: &str,
    bootstrap: &[String],
    defaults: &mut Vec<String>,
    routes: &mut BTreeMap<(String, AdguardMatch), Vec<String>>,
) -> Result<()> {
    let (domains, targets) = if let Some(rest) = line.strip_prefix("[/") {
        let (d, t) = rest
            .split_once("/]")
            .context("missing /] in domain selector")?;
        (Some(d), t)
    } else {
        (None, line)
    };
    // Split targets on whitespace and strip inline `#` comments (tokens starting with `#`),
    // while preserving `#` when it is the first target of a domain-scoped exception rule
    // (`[/domain/]#`) and `#sni` fragments inside URLs (`tls://1.1.1.1:853#host`).
    let mut raw_tokens = targets.split_whitespace();
    let mut tokens: Vec<&str> = Vec::new();
    if let Some(first) = raw_tokens.next()
        && ((first == "#" && domains.is_some()) || !first.starts_with('#'))
    {
        tokens.push(first);
        for t in raw_tokens {
            if t.starts_with('#') {
                break;
            }
            tokens.push(t);
        }
    }
    let exception = tokens.as_slice() == ["#"] && domains.is_some();
    let mut servers = Vec::new();
    if !exception {
        for target in tokens {
            ensure!(target != "#", "# must be the only target");
            warren_config::upstream_spec::validate_upstream_spec(target, bootstrap)?;
            if !servers.iter().any(|s| s == target) {
                servers.push(target.to_owned());
            }
        }
        ensure!(!servers.is_empty(), "missing upstream target");
    }
    if let Some(domains) = domains {
        for domain in domains.split('/') {
            let (zone, mode) = if domain.is_empty() {
                ("", AdguardMatch::SingleLabel)
            } else if let Some(z) = domain.strip_prefix("*.") {
                (z, AdguardMatch::Subdomains)
            } else {
                (domain, AdguardMatch::Suffix)
            };
            let zone = zone.strip_suffix('.').unwrap_or(zone).to_ascii_lowercase();
            if mode != AdguardMatch::SingleLabel {
                ensure!(
                    zone.len() <= 253
                        && zone.split('.').all(|l| !l.is_empty()
                            && l.len() <= 63
                            && l.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))),
                    "invalid domain selector: {domain}"
                );
            }
            let key = (zone, mode);
            if let Some(old) = routes.get(&key) {
                ensure!(
                    old.is_empty() == exception,
                    "conflicting default exception and upstream targets"
                );
            }
            let entry = routes.entry(key).or_default();
            for s in &servers {
                if !entry.contains(s) {
                    entry.push(s.clone());
                }
            }
        }
    } else {
        for s in servers {
            if !defaults.contains(&s) {
                defaults.push(s);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Full `AdGuardHome.yaml` importer

/// Import a full `AdGuardHome.yaml` file into a validated warren [`Import`].
pub fn import_adguard_yaml(path: &Path) -> Result<Import> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    import_adguard_yaml_str(&text)
}

/// Import `AdGuardHome.yaml` content from a string into a validated warren [`Import`].
pub fn import_adguard_yaml_str(text: &str) -> Result<Import> {
    let doc = parse_yaml(text);
    let mut out = Import::default();

    // 1. DNS settings (`bootstrap_dns`, `upstream_dns`, `fallback_dns`, `ratelimit`, cache, ACL).
    if let Some(dns) = doc.get("dns") {
        // Bootstrap servers first so hostname DoH/DoT upstreams validate.
        if let Some(boot) = dns.get("bootstrap_dns").and_then(YamlVal::as_seq) {
            for item in boot {
                if let Some(s) = item.as_scalar_str() {
                    let s = s.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    match warren_config::upstream_spec::parse_bootstrap_server(s) {
                        Ok(_) => push_unique(&mut out.config.upstream.bootstrap_servers, s.into()),
                        Err(e) => out
                            .todos
                            .push(format!("dns.bootstrap_dns: skipped {s:?} ({e:#})")),
                    }
                }
            }
        }

        if let Some(ups) = dns.get("upstream_dns").and_then(YamlVal::as_seq) {
            let mut defaults = Vec::new();
            let mut routes = BTreeMap::<(String, AdguardMatch), Vec<String>>::new();
            for item in ups {
                if let Some(line) = item.as_scalar_str() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Err(e) = parse_upstream_rule_line(
                        line,
                        &out.config.upstream.bootstrap_servers,
                        &mut defaults,
                        &mut routes,
                    ) {
                        out.todos
                            .push(format!("dns.upstream_dns: skipped {line:?} ({e:#})"));
                    }
                }
            }
            if !defaults.is_empty() {
                out.config.upstream.servers = defaults;
            }
            for ((zone, mode), servers) in routes {
                out.config.forwarders.push(ForwarderConfig {
                    zone,
                    adguard: Some(mode),
                    servers,
                });
            }
        }

        if let Some(fb) = dns.get("fallback_dns").and_then(YamlVal::as_seq) {
            for item in fb {
                if let Some(s) = item.as_scalar_str() {
                    let s = s.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    match warren_config::upstream_spec::validate_upstream_spec(
                        s,
                        &out.config.upstream.bootstrap_servers,
                    ) {
                        Ok(_) => push_unique(&mut out.config.upstream.fallback_servers, s.into()),
                        Err(e) => out
                            .todos
                            .push(format!("dns.fallback_dns: skipped {s:?} ({e:#})")),
                    }
                }
            }
        }

        if let Some(rl) = dns.get("ratelimit").and_then(YamlVal::as_int)
            && rl > 0
        {
            out.config.ratelimit.enabled = true;
            out.config.ratelimit.qps = rl as f64;
            out.config.ratelimit.burst = (rl as f64 * 2.0).max(1.0);
        }

        if let Some(min_ttl) = dns.get("cache_ttl_min").and_then(YamlVal::as_int)
            && min_ttl >= 0
        {
            out.config.cache.min_ttl = min_ttl as u32;
        }
        if let Some(max_ttl) = dns.get("cache_ttl_max").and_then(YamlVal::as_int)
            && max_ttl >= 0
        {
            out.config.cache.max_ttl = max_ttl as u32;
        }
        if out.config.cache.max_ttl > 0 && out.config.cache.min_ttl > out.config.cache.max_ttl {
            out.config.cache.min_ttl = out.config.cache.max_ttl;
        }

        if let Some(allowed) = dns.get("allowed_clients").and_then(YamlVal::as_seq) {
            let mut nets = Vec::new();
            for item in allowed {
                if let Some(s) = item.as_scalar_str() {
                    match parse_net(s) {
                        Some(n) => {
                            if !nets.contains(&n) {
                                nets.push(n);
                            }
                        }
                        None => out.todos.push(format!(
                            "dns.allowed_clients: non-IP entry {s:?} not imported into ACL"
                        )),
                    }
                }
            }
            if !nets.is_empty() {
                out.config.acl.allow = nets;
            }
        }

        if let Some(denied) = dns.get("disallowed_clients").and_then(YamlVal::as_seq) {
            for item in denied {
                if let Some(s) = item.as_scalar_str() {
                    match parse_net(s) {
                        Some(n) => {
                            if !out.config.acl.deny.contains(&n) {
                                out.config.acl.deny.push(n);
                            }
                        }
                        None => out.todos.push(format!(
                            "dns.disallowed_clients: non-IP entry {s:?} not imported into ACL"
                        )),
                    }
                }
            }
        }
    }

    // 2. Blocklists (`filters`) and whitelist filters.
    let mut default_lists: Vec<String> = Vec::new();
    if let Some(filters) = doc.get("filters").and_then(YamlVal::as_seq) {
        for f in filters {
            let enabled = f.get("enabled").and_then(YamlVal::as_bool).unwrap_or(true);
            if !enabled {
                continue;
            }
            let Some(url) = f.get("url").and_then(YamlVal::as_scalar_str) else {
                continue;
            };
            let url = url.trim();
            if url.is_empty() {
                continue;
            }
            if !url.starts_with("http://") && !url.starts_with("https://") {
                out.todos.push(format!(
                    "filters: non-HTTP filter {url:?} skipped (convert to local path if needed)"
                ));
                continue;
            }
            let preferred_name = f
                .get("name")
                .and_then(YamlVal::as_scalar_str)
                .map(slugify)
                .filter(|s| !s.is_empty());
            let name = match preferred_name {
                Some(slug) => unique_list_name(&slug, url, &out.config.blocking.lists),
                None => list_name(url, &out.config.blocking.lists),
            };
            out.config
                .blocking
                .lists
                .entry(name.clone())
                .or_insert_with(|| ListConfig::url(url));
            push_unique(&mut default_lists, name);
        }
    }

    if let Some(wl) = doc.get("whitelist_filters").and_then(YamlVal::as_seq) {
        for f in wl {
            if f.get("enabled").and_then(YamlVal::as_bool).unwrap_or(true)
                && let Some(url) = f.get("url").and_then(YamlVal::as_scalar_str)
            {
                out.todos.push(format!(
                    "whitelist_filters: remote allowlist {url:?} not supported; add specific domains to group allow"
                ));
            }
        }
    }

    // 3. `user_rules` (`@@||domain^` -> allow, `||domain^` -> block).
    let mut default_allow: Vec<String> = Vec::new();
    let mut default_block: Vec<String> = Vec::new();
    if let Some(rules) = doc.get("user_rules").and_then(YamlVal::as_seq) {
        for item in rules {
            let Some(raw) = item.as_scalar_str() else {
                continue;
            };
            let rule = raw.trim();
            if rule.is_empty() || rule.starts_with('!') || rule.starts_with('#') {
                continue;
            }
            if let Some((is_allow, domain)) = parse_adblock_user_rule(rule) {
                if is_allow {
                    push_unique(&mut default_allow, domain);
                } else {
                    push_unique(&mut default_block, domain);
                }
            } else {
                out.todos
                    .push(format!("user_rules: complex rule not imported: {rule:?}"));
            }
        }
    }

    // 4. `filtering` (`rewrites`, `safe_search`, `blocked_services`, enabled toggle).
    let mut default_enabled = true;
    let mut default_safesearch = SafeSearchConfig::default();
    let mut default_services: Vec<String> = Vec::new();
    let mut host_rewrites: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut cname_rewrites: BTreeMap<String, String> = BTreeMap::new();

    if let Some(filtering) = doc.get("filtering") {
        if filtering
            .get("protection_enabled")
            .and_then(YamlVal::as_bool)
            == Some(false)
            || filtering
                .get("filtering_enabled")
                .and_then(YamlVal::as_bool)
                == Some(false)
        {
            default_enabled = false;
        }

        if let Some(rewrites) = filtering.get("rewrites").and_then(YamlVal::as_seq) {
            for r in rewrites {
                if r.get("enabled").and_then(YamlVal::as_bool) == Some(false) {
                    continue;
                }
                let Some(dom_raw) = r.get("domain").and_then(YamlVal::as_scalar_str) else {
                    continue;
                };
                let Some(ans_raw) = r.get("answer").and_then(YamlVal::as_scalar_str) else {
                    continue;
                };
                let domain = warren_config::normalize(dom_raw.trim());
                let answer = ans_raw.trim();
                if domain.is_empty() || answer.is_empty() {
                    continue;
                }
                if domain.trim_start_matches("*.").contains('*') {
                    out.todos.push(format!(
                        "filtering.rewrites: unsupported wildcard pattern {dom_raw:?}"
                    ));
                    continue;
                }
                if let Ok(ip) = answer.parse::<IpAddr>() {
                    let entry = host_rewrites.entry(domain).or_default();
                    if !entry.contains(&ip) {
                        entry.push(ip);
                    }
                } else if answer.eq_ignore_ascii_case("A") || answer.eq_ignore_ascii_case("AAAA") {
                    out.todos.push(format!(
                        "filtering.rewrites: special answer {answer:?} for {domain:?} not imported"
                    ));
                } else {
                    cname_rewrites.insert(domain, warren_config::normalize(answer));
                }
            }
        }

        if let Some(ss) = filtering.get("safe_search") {
            default_safesearch = parse_safe_search(ss, "filtering.safe_search", &mut out.todos);
        }

        if let Some(bs) = filtering.get("blocked_services") {
            default_services =
                parse_blocked_services(bs, "filtering.blocked_services", &mut out.todos);
        }
    }

    // Some AdGuardHome.yaml versions place `blocked_services` at top level.
    if default_services.is_empty()
        && let Some(bs) = doc.get("blocked_services")
    {
        default_services = parse_blocked_services(bs, "blocked_services", &mut out.todos);
    }

    for (name, ips) in host_rewrites {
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
    for (name, target) in cname_rewrites {
        out.config.rewrites.push(RewriteConfig {
            name,
            cname: Some(target),
            ..RewriteConfig::default()
        });
    }

    // 5. `clients.persistent` -> per-client `GroupConfig`s.
    let mut client_groups: Vec<GroupConfig> = Vec::new();
    let mut used_group_names: HashSet<String> = HashSet::from(["default".to_string()]);
    if let Some(persistent) = doc
        .get("clients")
        .and_then(|c| c.get("persistent"))
        .and_then(YamlVal::as_seq)
    {
        for cl in persistent {
            let raw_name = cl
                .get("name")
                .and_then(YamlVal::as_scalar_str)
                .unwrap_or("client")
                .trim();
            let base_name = if raw_name.is_empty() {
                "client".to_string()
            } else {
                raw_name.to_string()
            };
            let mut gname = base_name.clone();
            let mut idx = 2usize;
            while !used_group_names.insert(gname.clone()) {
                gname = format!("{base_name}-{idx}");
                idx += 1;
            }

            let mut clients = Vec::new();
            let mut client_ids = Vec::new();
            if let Some(ids) = cl.get("ids").and_then(YamlVal::as_seq) {
                for id_val in ids {
                    let Some(id_str) = id_val.as_scalar_str() else {
                        continue;
                    };
                    let id_str = id_str.trim();
                    if id_str.is_empty() {
                        continue;
                    }
                    if let Some(net) = parse_net(id_str) {
                        if !clients.contains(&net) {
                            clients.push(net);
                        }
                    } else if is_mac_address(id_str) {
                        out.todos.push(format!(
                            "clients.persistent {gname:?}: MAC address {id_str:?} not supported (use IP/CIDR or static DHCP)"
                        ));
                    } else {
                        push_unique(&mut client_ids, id_str.to_string());
                    }
                }
            }
            if clients.is_empty() && client_ids.is_empty() {
                out.todos.push(format!(
                    "clients.persistent {gname:?}: no usable IP/CIDR or client IDs; skipped"
                ));
                continue;
            }

            let use_global = cl
                .get("use_global_settings")
                .and_then(YamlVal::as_bool)
                .unwrap_or(true);
            let enabled = if use_global {
                default_enabled
            } else {
                cl.get("filtering_enabled")
                    .and_then(YamlVal::as_bool)
                    .unwrap_or(true)
            };
            let use_global_services = cl
                .get("use_global_blocked_services")
                .and_then(YamlVal::as_bool)
                .unwrap_or(true);
            let services = if use_global_services {
                default_services.clone()
            } else if let Some(bs) = cl.get("blocked_services") {
                parse_blocked_services(
                    bs,
                    &format!("clients.persistent.{gname}.blocked_services"),
                    &mut out.todos,
                )
            } else {
                Vec::new()
            };
            let safesearch = if use_global {
                default_safesearch.clone()
            } else if let Some(ss) = cl.get("safe_search") {
                parse_safe_search(
                    ss,
                    &format!("clients.persistent.{gname}.safe_search"),
                    &mut out.todos,
                )
            } else {
                SafeSearchConfig::default()
            };

            let mut g = GroupConfig::new(gname);
            g.clients = clients;
            g.client_ids = client_ids;
            g.enabled = enabled;
            g.lists = default_lists.clone();
            g.allow = default_allow.clone();
            g.block = default_block.clone();
            g.services = services;
            g.safesearch = safesearch;
            client_groups.push(g);
        }
    }

    let need_default_group = !default_lists.is_empty()
        || !default_allow.is_empty()
        || !default_block.is_empty()
        || !default_services.is_empty()
        || default_safesearch.enabled
        || !client_groups.is_empty();

    if need_default_group {
        let mut g = GroupConfig::new("default");
        g.clients = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        g.enabled = default_enabled;
        g.lists = default_lists;
        g.allow = default_allow;
        g.block = default_block;
        g.services = default_services;
        g.safesearch = default_safesearch;
        out.config.blocking.groups.push(g);
    }
    out.config.blocking.groups.extend(client_groups);

    out.config
        .validate()
        .context("imported AdGuard Home config failed validation")?;
    Ok(out)
}

fn push_unique(v: &mut Vec<String>, item: String) {
    if !v.contains(&item) {
        v.push(item);
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn unique_list_name(slug: &str, url: &str, taken: &BTreeMap<String, ListConfig>) -> String {
    let mut name = slug.to_string();
    let mut i = 2usize;
    while taken
        .get(&name)
        .is_some_and(|l| l.url.as_deref() != Some(url))
    {
        name = format!("{slug}-{i}");
        i += 1;
    }
    name
}

fn is_mac_address(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Parse simple AdGuard `user_rules` entries: `@@||domain^` (allow) or `||domain^` (block).
fn parse_adblock_user_rule(rule: &str) -> Option<(bool, String)> {
    let (is_allow, rest) = if let Some(r) = rule.strip_prefix("@@||") {
        (true, r)
    } else {
        let r = rule.strip_prefix("||")?;
        (false, r)
    };
    let (body, opts) = match rest.split_once('$') {
        Some((b, o)) => (b, Some(o)),
        None => (rest, None),
    };
    if let Some(o) = opts
        && o.trim() != "important"
    {
        return None;
    }
    let dom = body.strip_suffix('^').unwrap_or(body).trim();
    if dom.is_empty() || dom.contains(['/', '*', '|', ' ', '\t']) {
        return None;
    }
    Some((is_allow, warren_config::normalize(dom)))
}

fn parse_safe_search(val: &YamlVal, ctx: &str, todos: &mut Vec<String>) -> SafeSearchConfig {
    let mut cfg = SafeSearchConfig::default();
    if let Some(b) = val.as_bool() {
        cfg.enabled = b;
        return cfg;
    }
    let Some(enabled) = val.get("enabled").and_then(YamlVal::as_bool) else {
        return cfg;
    };
    cfg.enabled = enabled;
    if !enabled {
        return cfg;
    }
    cfg.google = val.get("google").and_then(YamlVal::as_bool).unwrap_or(true);
    cfg.bing = val.get("bing").and_then(YamlVal::as_bool).unwrap_or(true);
    cfg.duckduckgo = val
        .get("duckduckgo")
        .and_then(YamlVal::as_bool)
        .unwrap_or(true);
    let yt = val
        .get("youtube")
        .and_then(YamlVal::as_bool)
        .unwrap_or(true);
    cfg.youtube = if yt {
        SafeSearchYoutube::Moderate
    } else {
        SafeSearchYoutube::Off
    };
    for extra in ["yandex", "pixabay"] {
        if val.get(extra).and_then(YamlVal::as_bool) == Some(true) {
            todos.push(format!(
                "{ctx}: {extra} SafeSearch is not built into warren (google/bing/duckduckgo/youtube imported)"
            ));
        }
    }
    cfg
}

/// Map an AdGuard Home blocked service ID to warren's built-in service name (`src/blocking/services.jsonc`).
fn map_adguard_service(id: &str) -> Option<&'static str> {
    match id.trim().to_ascii_lowercase().as_str() {
        "youtube" => Some("youtube"),
        "tiktok" => Some("tiktok"),
        "instagram" | "ig" => Some("instagram"),
        "facebook" | "fb" => Some("facebook"),
        "reddit" => Some("reddit"),
        "twitch" => Some("twitch"),
        "discord" => Some("discord"),
        "roblox" => Some("roblox"),
        "fortnite" | "epic_games" => Some("fortnite"),
        "netflix" => Some("netflix"),
        "snapchat" => Some("snapchat"),
        "twitter" | "x" => Some("x"),
        _ => None,
    }
}

fn parse_blocked_services(val: &YamlVal, ctx: &str, todos: &mut Vec<String>) -> Vec<String> {
    let seq = val
        .as_seq()
        .or_else(|| val.get("ids").and_then(YamlVal::as_seq));
    let Some(items) = seq else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(raw) = item.as_scalar_str() else {
            continue;
        };
        if let Some(mapped) = map_adguard_service(raw) {
            push_unique(&mut out, mapped.to_string());
        } else if !raw.trim().is_empty() {
            todos.push(format!(
                "{ctx}: AdGuard service {raw:?} has no built-in warren bundle; add domains manually or via blocking.services_file"
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Lightweight indentation-based YAML subset parser for `AdGuardHome.yaml`

#[derive(Debug, Clone, PartialEq)]
enum YamlVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<YamlVal>),
    Map(BTreeMap<String, YamlVal>),
}

impl YamlVal {
    fn get(&self, key: &str) -> Option<&YamlVal> {
        match self {
            YamlVal::Map(m) => m.get(key),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[YamlVal]> {
        match self {
            YamlVal::Seq(v) => Some(v),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            YamlVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            YamlVal::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_scalar_str(&self) -> Option<&str> {
        match self {
            YamlVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct YamlLine<'a> {
    indent: usize,
    content: &'a str,
}

fn parse_yaml(text: &str) -> YamlVal {
    let mut lines = Vec::new();
    for raw in text.lines() {
        let stripped = strip_yaml_comment(raw);
        let trimmed_end = stripped.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        lines.push(YamlLine {
            indent,
            content: trimmed,
        });
    }
    let mut pos = 0;
    if lines.is_empty() {
        return YamlVal::Map(BTreeMap::new());
    }
    parse_yaml_block(&lines, &mut pos, lines[0].indent)
}

fn parse_yaml_block(lines: &[YamlLine<'_>], pos: &mut usize, min_indent: usize) -> YamlVal {
    if *pos >= lines.len() || lines[*pos].indent < min_indent {
        return YamlVal::Null;
    }
    let base_indent = lines[*pos].indent;
    if is_seq_item(lines[*pos].content) {
        parse_yaml_seq(lines, pos, base_indent)
    } else {
        parse_yaml_map(lines, pos, base_indent)
    }
}

fn is_seq_item(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn parse_yaml_seq(lines: &[YamlLine<'_>], pos: &mut usize, indent: usize) -> YamlVal {
    let mut items = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == indent && is_seq_item(lines[*pos].content) {
        let rest = lines[*pos]
            .content
            .strip_prefix("- ")
            .unwrap_or("")
            .trim_start();
        *pos += 1;
        if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > indent {
                let next_indent = lines[*pos].indent;
                items.push(parse_yaml_block(lines, pos, next_indent));
            } else {
                items.push(YamlVal::Null);
            }
        } else if let Some((k, v_str)) = split_yaml_kv(rest) {
            // Inline map entry inside sequence item: `- key: val`, followed by indented sibling keys.
            let mut map = BTreeMap::new();
            let val = parse_yaml_entry_value(v_str, lines, pos, indent + 2);
            map.insert(k, val);
            // Parse remaining keys belonging to this object (indented deeper than `-`).
            if *pos < lines.len()
                && lines[*pos].indent > indent
                && !is_seq_item(lines[*pos].content)
            {
                let obj_indent = lines[*pos].indent;
                if let YamlVal::Map(more) = parse_yaml_map(lines, pos, obj_indent) {
                    map.extend(more);
                }
            }
            items.push(YamlVal::Map(map));
        } else {
            items.push(parse_yaml_scalar_or_flow(rest));
        }
    }
    YamlVal::Seq(items)
}

fn parse_yaml_map(lines: &[YamlLine<'_>], pos: &mut usize, indent: usize) -> YamlVal {
    let mut map = BTreeMap::new();
    while *pos < lines.len() && lines[*pos].indent == indent && !is_seq_item(lines[*pos].content) {
        let line = lines[*pos].content;
        let Some((k, v_str)) = split_yaml_kv(line) else {
            *pos += 1;
            continue;
        };
        *pos += 1;
        let val = parse_yaml_entry_value(v_str, lines, pos, indent);
        map.insert(k, val);
    }
    YamlVal::Map(map)
}

fn parse_yaml_entry_value(
    v_str: &str,
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    parent_indent: usize,
) -> YamlVal {
    let v_str = v_str.trim();
    if !v_str.is_empty() {
        return parse_yaml_scalar_or_flow(v_str);
    }
    if *pos < lines.len() {
        let next = &lines[*pos];
        // YAML allows block sequences at the same indent as the parent key (`filters:\n- enabled: true`).
        if next.indent > parent_indent
            || (next.indent == parent_indent && is_seq_item(next.content))
        {
            return parse_yaml_block(lines, pos, next.indent);
        }
    }
    YamlVal::Null
}

fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let mut in_single = false;
    let mut in_double = false;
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
            ':' if !in_single && !in_double => {
                let after = &line[idx + 1..];
                if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
                    let key_raw = line[..idx].trim();
                    let key = unquote_yaml(key_raw).unwrap_or_else(|| key_raw.to_string());
                    return Some((key, after.trim_start()));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_space = false;
            continue;
        }
        match ch {
            '\\' if in_double => {
                escaped = true;
                prev_space = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_space = false;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                prev_space = false;
            }
            '#' if !in_single && !in_double && prev_space => return &line[..idx],
            c => prev_space = c.is_ascii_whitespace(),
        }
    }
    line
}

fn parse_yaml_scalar_or_flow(s: &str) -> YamlVal {
    let s = s.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return YamlVal::Null;
    }
    if s == "[]" {
        return YamlVal::Seq(Vec::new());
    }
    if s == "{}" {
        return YamlVal::Map(BTreeMap::new());
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let items = split_flow_items(inner)
            .into_iter()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(parse_yaml_scalar_or_flow)
            .collect();
        return YamlVal::Seq(items);
    }
    if let Some(u) = unquote_yaml(s) {
        return YamlVal::Str(u);
    }
    if s == "true" {
        return YamlVal::Bool(true);
    }
    if s == "false" {
        return YamlVal::Bool(false);
    }
    if let Ok(n) = s.parse::<i64>() {
        return YamlVal::Int(n);
    }
    YamlVal::Str(s.to_string())
}

fn unquote_yaml(s: &str) -> Option<String> {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(s[1..s.len() - 1].replace("''", "'"));
    }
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
                    Some(o) => {
                        out.push('\\');
                        out.push(o);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    None
}

fn split_flow_items(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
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
            ',' if !in_single && !in_double => {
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

    #[test]
    fn strips_inline_comments_dedupes_targets_and_uses_bootstrap() {
        let input = r#"
            # full-line comment
            1.1.1.1 # cloudflare
            1.1.1.1 # duplicate default
            tls://1.1.1.1:853#cloudflare-dns.com # sni preserved
            [/corp.example/]10.0.0.1 10.0.0.2 # internal
            [/corp.example/]10.0.0.2 10.0.0.3 # merged and deduped
            [/public.corp.example/]# # exception with inline comment
            [/doh.example/]https://dns.example.com/dns-query # needs bootstrap
        "#;
        let out = snippet(input, &["9.9.9.9".into()]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["upstream"]["servers"],
            json!(["1.1.1.1", "tls://1.1.1.1:853#cloudflare-dns.com"])
        );
        assert_eq!(v["upstream"]["bootstrap_servers"], json!(["9.9.9.9"]));
        let fwds = v["forwarders"].as_array().unwrap();
        let find = |z: &str| fwds.iter().find(|f| f["zone"] == z).unwrap();
        assert_eq!(
            find("corp.example")["servers"],
            json!(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        );
        assert_eq!(find("public.corp.example")["servers"], json!([]));
        assert_eq!(
            find("doh.example")["servers"],
            json!(["https://dns.example.com/dns-query"])
        );

        // Without bootstrap, hostname targets must still fail.
        assert!(snippet("[/doh.example/]https://dns.example.com/dns-query", &[]).is_err());
        // `#` combined with a non-comment server on a domain rule must still fail.
        assert!(snippet("[/corp.example/]# 10.0.0.1", &[]).is_err());
    }

    #[test]
    fn imports_full_adguard_home_yaml() {
        let yaml = r#"
http:
  address: 0.0.0.0:3000
dns:
  bootstrap_dns:
    - 9.9.9.10
    - 1.1.1.1
  upstream_dns:
    - https://dns10.quad9.net/dns-query
    - tls://1.1.1.1:853#cloudflare-dns.com
    - '[/corp.local/]10.0.0.1'
  fallback_dns:
    - 8.8.8.8
  ratelimit: 25
  cache_ttl_min: 60
  cache_ttl_max: 3600
  allowed_clients:
    - 192.168.0.0/16
    - 10.0.0.0/8
  disallowed_clients:
    - 192.168.99.5
filtering:
  protection_enabled: true
  filtering_enabled: true
  rewrites:
    - domain: nas.lan
      answer: 192.168.0.10
    - domain: nas.lan
      answer: fd00::10
    - domain: files.lan
      answer: nas.lan
    - domain: '*.home.lan'
      answer: 192.168.0.229
  safe_search:
    enabled: true
    google: true
    bing: true
    duckduckgo: false
    youtube: true
    yandex: true
  blocked_services:
    schedule:
      time_zone: UTC
    ids:
      - youtube
      - twitter
      - unknown_svc
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
  - enabled: false
    url: https://example.com/disabled.txt
    name: Disabled list
    id: 2
whitelist_filters: []
user_rules:
  - '@@||good.example.com^'
  - '||ads.tracker.example^'
  - '||complex.example^$client=10.0.0.1'
  - '! comment'
clients:
  persistent:
    - name: Kids Tablet
      ids:
        - 192.168.1.50
        - aa:bb:cc:dd:ee:ff
        - kids-ipad
      use_global_settings: false
      filtering_enabled: true
      use_global_blocked_services: false
      blocked_services:
        ids:
          - tiktok
          - roblox
      safe_search:
        enabled: true
        google: true
        bing: true
        duckduckgo: true
        youtube: true
"#;
        let imp = import_adguard_yaml_str(yaml).unwrap();
        assert_eq!(
            imp.config.upstream.bootstrap_servers,
            vec!["9.9.9.10", "1.1.1.1"]
        );
        assert_eq!(
            imp.config.upstream.servers,
            vec![
                "https://dns10.quad9.net/dns-query",
                "tls://1.1.1.1:853#cloudflare-dns.com"
            ]
        );
        assert_eq!(imp.config.upstream.fallback_servers, vec!["8.8.8.8"]);
        assert_eq!(imp.config.forwarders.len(), 1);
        assert_eq!(imp.config.forwarders[0].zone, "corp.local");
        assert!(imp.config.ratelimit.enabled);
        assert_eq!(imp.config.ratelimit.qps, 25.0);
        assert_eq!(imp.config.cache.min_ttl, 60);
        assert_eq!(imp.config.cache.max_ttl, 3600);
        assert_eq!(imp.config.acl.deny.len(), 1);

        // Filters
        assert!(imp.config.blocking.lists.contains_key("adguard-dns-filter"));
        assert!(!imp.config.blocking.lists.contains_key("disabled-list"));

        // Rewrites (IPs + CNAME + wildcard)
        let nas = imp
            .config
            .rewrites
            .iter()
            .find(|r| r.name == "nas.lan")
            .unwrap();
        assert_eq!(nas.answer.as_ref().unwrap().to_vec().len(), 2);
        let files = imp
            .config
            .rewrites
            .iter()
            .find(|r| r.name == "files.lan")
            .unwrap();
        assert_eq!(files.cname.as_deref(), Some("nas.lan"));
        assert!(
            imp.config
                .rewrites
                .iter()
                .any(|r| r.name == "*.home.lan" && r.answer.is_some())
        );

        // Default group & Kids Tablet group
        assert_eq!(imp.config.blocking.groups.len(), 2);
        let def = &imp.config.blocking.groups[0];
        assert_eq!(def.name, "default");
        assert_eq!(def.allow, vec!["good.example.com"]);
        assert_eq!(def.block, vec!["ads.tracker.example"]);
        assert_eq!(def.services, vec!["youtube", "x"]);
        assert!(def.safesearch.enabled);
        assert!(!def.safesearch.duckduckgo);
        assert_eq!(def.safesearch.youtube, SafeSearchYoutube::Moderate);

        let kids = &imp.config.blocking.groups[1];
        assert_eq!(kids.name, "Kids Tablet");
        assert_eq!(kids.clients, vec!["192.168.1.50/32".parse().unwrap()]);
        assert_eq!(kids.client_ids, vec!["kids-ipad"]);
        assert_eq!(kids.services, vec!["tiktok", "roblox"]);
        assert!(kids.safesearch.enabled);

        // TODOs captured unsupported items cleanly.
        assert!(imp.todos.iter().any(|t| t.contains("unknown_svc")));
        assert!(imp.todos.iter().any(|t| t.contains("complex.example")));
        assert!(imp.todos.iter().any(|t| t.contains("aa:bb:cc:dd:ee:ff")));
        assert!(imp.todos.iter().any(|t| t.contains("yandex")));
    }
}
