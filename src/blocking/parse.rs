//! Blocklist parsers for common list formats.
//!
//! [`parse`] turns list text into normalized [`Entry`] values (plus Pi-hole
//! style regex patterns) and per-reason skip counters.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Whether an entry blocks or allows (exempts) a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Block,
    Allow,
}

/// How an entry's domain matches query names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    /// The domain itself and all subdomains.
    Suffix,
    /// Only the domain itself.
    Exact,
    /// Only strict subdomains (not the apex).
    SubdomainsOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// Normalized: lowercase, punycode, no trailing dot.
    pub domain: Box<str>,
    pub kind: Kind,
    pub matching: Match,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    #[default]
    Auto,
    Domains,
    Wildcard,
    Hosts,
    HostsExact,
    Adblock,
    Dnsmasq,
    Rpz,
    Unbound,
    Clash,
    Regex,
    /// IP addresses / CIDRs (answer-IP blocking).
    Ips,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseStats {
    pub lines: u64,
    pub entries: u64,
    pub skipped: BTreeMap<&'static str, u64>,
    pub detected: Format,
}

#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub entries: Vec<Entry>,
    pub regexes: Vec<String>,
    /// Networks from `ips` lists (blocked answer addresses).
    pub ips: Vec<ipnet::IpNet>,
    pub stats: ParseStats,
}

/// Normalize a domain name: trim, strip trailing dot, lowercase, IDNA to
/// punycode, and validate LDH/length rules. Returns `None` if invalid.
pub fn normalize_name(raw: &str) -> Option<Box<str>> {
    let s = raw.trim().trim_end_matches('.');
    if s.is_empty() {
        return None;
    }
    let ascii: String = if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(s).ok()?
    };
    if ascii.is_empty() || ascii.len() > 253 {
        return None;
    }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        // underscores appear in real lists (e.g. _dmarc, srv-style names); accept them.
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(ascii.into_boxed_str())
}

/// Strip a `#` comment that starts the line or follows whitespace.
fn strip_hash_comment(line: &str) -> &str {
    let b = line.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

const HOSTS_SKIP: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

enum Line {
    Ignore,
    Skip(&'static str),
    Entries(Vec<(String, Kind, Match)>),
    One(String, Kind, Match),
    Regex(String),
}

struct Ctx {
    rpz_origin: Option<String>,
    rpz_paren: bool,
}

pub fn parse(text: &str, format: Format) -> Parsed {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let detected = if format == Format::Auto {
        detect(text)
    } else {
        format
    };
    let mut out = Parsed {
        stats: ParseStats {
            detected,
            ..Default::default()
        },
        ..Default::default()
    };
    if detected == Format::Ips {
        parse_ips(text, &mut out);
        return out;
    }
    let mut ctx = Ctx {
        rpz_origin: None,
        rpz_paren: false,
    };
    for raw in text.lines() {
        out.stats.lines += 1;
        let mut line = parse_line(raw, detected, &mut ctx);
        if format == Format::Auto && line_rejected(&line) {
            let g = guess_line(raw);
            if g != detected {
                let retry = parse_line(raw, g, &mut ctx);
                if !line_rejected(&retry) {
                    line = retry;
                }
            }
        }
        let items = match line {
            Line::Ignore => continue,
            Line::Skip(r) => {
                *out.stats.skipped.entry(r).or_default() += 1;
                continue;
            }
            Line::Regex(p) => {
                if regex::Regex::new(&p).is_ok() {
                    out.regexes.push(p);
                    out.stats.entries += 1;
                } else {
                    *out.stats.skipped.entry("invalid_regex").or_default() += 1;
                }
                continue;
            }
            Line::One(d, k, m) => vec![(d, k, m)],
            Line::Entries(v) => v,
        };
        for (d, kind, matching) in items {
            match normalize_name(&d) {
                Some(domain) => {
                    out.entries.push(Entry {
                        domain,
                        kind,
                        matching,
                    });
                    out.stats.entries += 1;
                }
                None => *out.stats.skipped.entry("invalid_name").or_default() += 1,
            }
        }
    }
    out
}

/// `ips` format: one address or CIDR per line, `#` comments; a bare address is a host route.
fn parse_ips(text: &str, out: &mut Parsed) {
    for raw in text.lines() {
        out.stats.lines += 1;
        let t = strip_hash_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let net = t
            .parse::<ipnet::IpNet>()
            .ok()
            .or_else(|| t.parse::<IpAddr>().ok().map(ipnet::IpNet::from));
        match net {
            Some(n) => {
                out.ips.push(n.trunc());
                out.stats.entries += 1;
            }
            None => *out.stats.skipped.entry("invalid_ip").or_default() += 1,
        }
    }
}

/// Did the format reject this line (skip, or a name that fails normalization)?
fn line_rejected(l: &Line) -> bool {
    match l {
        Line::Skip(_) => true,
        Line::One(d, ..) => normalize_name(d).is_none(),
        Line::Entries(v) => v.iter().any(|(d, ..)| normalize_name(d).is_none()),
        Line::Ignore | Line::Regex(_) => false,
    }
}

/// Per-line format guess used in `Auto` mode for lines the detected format rejects.
fn guess_line(raw: &str) -> Format {
    let t = raw.trim();
    let first = t.split_whitespace().next().unwrap_or("");
    if first.parse::<IpAddr>().is_ok() {
        Format::Hosts
    } else if t.starts_with("||") || t.starts_with("@@||") {
        Format::Adblock
    } else if t.starts_with("*.") {
        Format::Wildcard
    } else if ["local=/", "server=/", "address=/"]
        .iter()
        .any(|p| t.starts_with(p))
    {
        Format::Dnsmasq
    } else if t.starts_with("local-zone:") {
        Format::Unbound
    } else if t.to_ascii_uppercase().starts_with("DOMAIN") {
        Format::Clash
    } else {
        Format::Domains
    }
}

fn parse_line(raw: &str, f: Format, ctx: &mut Ctx) -> Line {
    use Kind::*;
    use Match::*;
    let t = raw.trim();
    if t.is_empty() {
        return Line::Ignore;
    }
    match f {
        Format::Auto | Format::Domains => {
            let t = strip_hash_comment(t).trim();
            if t.is_empty() || t.starts_with('!') {
                return Line::Ignore;
            }
            let mut it = t.split_whitespace();
            let d = it.next().unwrap_or("");
            if it.next().is_some() {
                return Line::Skip("unsupported_syntax");
            }
            // Hagezi "wildcard domains" and plain lists: suffix semantics.
            if let Some(rest) = d.strip_prefix("*.") {
                return Line::One(rest.into(), Block, Suffix);
            }
            Line::One(d.trim_start_matches('.').into(), Block, Suffix)
        }
        Format::Wildcard => {
            let t = strip_hash_comment(t).trim();
            if t.is_empty() {
                return Line::Ignore;
            }
            match t.strip_prefix("*.") {
                Some(rest) if !rest.contains('*') => Line::One(rest.into(), Block, SubdomainsOnly),
                Some(_) => Line::Skip("unsupported_wildcard"),
                None if t.contains('*') => Line::Skip("unsupported_wildcard"),
                None => Line::One(t.into(), Block, Exact),
            }
        }
        Format::Hosts | Format::HostsExact => {
            let t = strip_hash_comment(t).trim();
            if t.is_empty() {
                return Line::Ignore;
            }
            let m = if f == Format::Hosts { Suffix } else { Exact };
            let mut it = t.split_whitespace();
            let ip = it.next().unwrap_or("");
            if ip.parse::<IpAddr>().is_err() {
                return Line::Skip("hosts_bad_ip");
            }
            let names: Vec<_> = it
                .filter(|n| !HOSTS_SKIP.contains(&n.to_ascii_lowercase().as_str()))
                .map(|n| (n.to_string(), Block, m))
                .collect();
            if names.is_empty() {
                Line::Skip("hosts_local")
            } else {
                Line::Entries(names)
            }
        }
        Format::Adblock => {
            if t.starts_with('!') || t.starts_with('#') || (t.starts_with('[') && t.ends_with(']'))
            {
                return Line::Ignore;
            }
            let (kind, body) = match t.strip_prefix("@@") {
                Some(b) => (Allow, b),
                None => (Block, t),
            };
            if body.starts_with('/') && body.len() > 1 {
                return Line::Skip("adblock_regex");
            }
            if body.contains('$') {
                return Line::Skip("adblock_modifier");
            }
            if body.contains("##") || body.contains("#@#") || body.contains("#?#") {
                return Line::Skip("adblock_cosmetic");
            }
            let Some(rest) = body.strip_prefix("||") else {
                return Line::Skip("adblock_unsupported");
            };
            let d = rest
                .strip_suffix('^')
                .or_else(|| rest.strip_suffix("^|"))
                .unwrap_or(rest);
            if d.contains('/') || d.contains('^') || d.contains(':') {
                return Line::Skip("adblock_path");
            }
            if d.contains('*') {
                return Line::Skip("adblock_wildcard");
            }
            Line::One(d.into(), kind, Suffix)
        }
        Format::Dnsmasq => {
            let t = strip_hash_comment(t).trim();
            if t.is_empty() {
                return Line::Ignore;
            }
            let Some((key, val)) = t.split_once('=') else {
                return Line::Skip("dnsmasq_unsupported");
            };
            if !matches!(key.trim(), "local" | "server" | "address") {
                return Line::Skip("dnsmasq_unsupported");
            }
            let Some(v) = val.trim().strip_prefix('/') else {
                return Line::Skip("dnsmasq_unsupported");
            };
            let mut parts: Vec<&str> = v.split('/').collect();
            parts.pop(); // trailing ip/upstream (possibly empty)
            let names: Vec<_> = parts
                .into_iter()
                .filter(|p| !p.is_empty())
                .map(|p| (p.to_string(), Block, Suffix))
                .collect();
            if names.is_empty() {
                Line::Skip("dnsmasq_unsupported")
            } else {
                Line::Entries(names)
            }
        }
        Format::Rpz => parse_rpz(t, ctx),
        Format::Unbound => {
            let t = strip_hash_comment(t).trim();
            if t.is_empty() || t == "server:" {
                return Line::Ignore;
            }
            if t.starts_with("local-data") {
                return Line::Skip("unbound_local_data");
            }
            let Some(rest) = t.strip_prefix("local-zone:") else {
                return Line::Skip("unbound_unsupported");
            };
            let mut it = rest.split_whitespace();
            let name = it.next().unwrap_or("").trim_matches('"');
            let ty = it
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_ascii_lowercase();
            let kind = match ty.as_str() {
                "transparent" | "typetransparent" => Allow,
                _ => Block,
            };
            Line::One(name.into(), kind, Suffix)
        }
        Format::Clash => parse_clash(t),
        Format::Regex => {
            // Pi-hole regex lists: `#` starts a comment only at line start.
            if t.starts_with('#') {
                return Line::Ignore;
            }
            Line::Regex(t.to_string())
        }
        // Handled by `parse_ips` before line parsing.
        Format::Ips => Line::Ignore,
    }
}

fn parse_rpz(t: &str, ctx: &mut Ctx) -> Line {
    use Kind::*;
    use Match::*;
    let t = t.split(';').next().unwrap_or("").trim();
    if t.is_empty() {
        return Line::Ignore;
    }
    if ctx.rpz_paren {
        if t.contains(')') {
            ctx.rpz_paren = false;
        }
        return Line::Ignore;
    }
    if let Some(o) = t.strip_prefix("$ORIGIN") {
        ctx.rpz_origin = Some(o.trim().trim_end_matches('.').to_ascii_lowercase());
        return Line::Ignore;
    }
    if t.starts_with('$') {
        return Line::Ignore;
    }
    let toks: Vec<&str> = t.split_whitespace().collect();
    let upper: Vec<String> = toks.iter().map(|s| s.to_ascii_uppercase()).collect();
    if upper.iter().any(|s| s == "SOA") {
        if t.contains('(') && !t.contains(')') {
            ctx.rpz_paren = true;
        }
        return Line::Ignore;
    }
    if upper.iter().any(|s| s == "NS") || toks[0] == "@" {
        return Line::Ignore;
    }
    let Some(ci) = upper.iter().position(|s| s == "CNAME") else {
        return Line::Skip("rpz_unsupported");
    };
    if ci == 0 || ci + 1 >= toks.len() {
        return Line::Skip("rpz_unsupported");
    }
    let target = toks[ci + 1].to_ascii_lowercase();
    let kind = match target.as_str() {
        "." | "*." => Block,
        "rpz-passthru." | "rpz-passthru" => Allow,
        _ => return Line::Skip("rpz_unsupported_action"),
    };
    let mut owner = toks[0].to_ascii_lowercase();
    if owner.ends_with('.') {
        owner.pop();
        if let Some(o) = &ctx.rpz_origin
            && let Some(s) = owner.strip_suffix(o.as_str())
        {
            owner = s.trim_end_matches('.').to_string();
        }
    }
    match owner.strip_prefix("*.") {
        Some(r) => Line::One(r.into(), kind, SubdomainsOnly),
        None => Line::One(owner, kind, Exact),
    }
}

fn parse_clash(t: &str) -> Line {
    use Kind::*;
    use Match::*;
    let t = strip_hash_comment(t).trim();
    if t.is_empty() {
        return Line::Ignore;
    }
    if t == "payload:" {
        return Line::Ignore;
    }
    if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix('-')) {
        let v = item.trim().trim_matches(|c| c == '\'' || c == '"');
        if v.contains(',') {
            return clash_rule(v);
        }
        if let Some(r) = v.strip_prefix("+.") {
            return Line::One(r.into(), Block, Suffix);
        }
        if let Some(r) = v.strip_prefix('.') {
            return Line::One(r.into(), Block, SubdomainsOnly);
        }
        if v.contains('*') {
            return Line::Skip("clash_wildcard");
        }
        return Line::One(v.into(), Block, Exact);
    }
    if t.contains(',') {
        return clash_rule(t);
    }
    Line::Skip("clash_unsupported")
}

fn clash_rule(v: &str) -> Line {
    let mut it = v.split(',').map(str::trim);
    let ty = it.next().unwrap_or("").to_ascii_uppercase();
    let name = it.next().unwrap_or("").to_string();
    match ty.as_str() {
        "DOMAIN" => Line::One(name, Kind::Block, Match::Exact),
        "DOMAIN-SUFFIX" | "HOST-SUFFIX" => Line::One(
            name.trim_start_matches('.').into(),
            Kind::Block,
            Match::Suffix,
        ),
        _ => Line::Skip("clash_unsupported_rule"),
    }
}

fn looks_like_domain(s: &str) -> bool {
    s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || !s.is_ascii()
}

/// Guess the format of a list from its first ~200 non-comment lines.
pub fn detect(text: &str) -> Format {
    let mut votes: BTreeMap<u8, u32> = BTreeMap::new();
    let order = [
        Format::Domains,
        Format::Wildcard,
        Format::Hosts,
        Format::Adblock,
        Format::Dnsmasq,
        Format::Rpz,
        Format::Unbound,
        Format::Clash,
        Format::Regex,
    ];
    let mut n = 0;
    let mut plain = 0u32;
    let mut stars = 0u32;
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.starts_with(';') {
            continue;
        }
        if t.starts_with("[Adblock") {
            *votes.entry(3).or_default() += 1000;
            continue;
        }
        n += 1;
        if n > 200 {
            break;
        }
        let first = t.split_whitespace().next().unwrap_or("");
        let upper = t.to_ascii_uppercase();
        let v: Option<usize> = if t.starts_with("||") || t.starts_with("@@||") {
            Some(3)
        } else if ["local=/", "server=/", "address=/"]
            .iter()
            .any(|p| t.starts_with(p))
        {
            Some(4)
        } else if t.starts_with("local-zone:") || t.starts_with("local-data:") || t == "server:" {
            Some(6)
        } else if t.starts_with('$')
            || upper.contains(" CNAME ")
            || upper.contains(" SOA ")
            || upper.split_whitespace().any(|w| w == "NS")
        {
            Some(5)
        } else if t == "payload:"
            || [
                "DOMAIN,",
                "DOMAIN-SUFFIX,",
                "DOMAIN-KEYWORD,",
                "IP-CIDR,",
                "DOMAIN-WILDCARD,",
            ]
            .iter()
            .any(|p| {
                upper.starts_with(p)
                    || upper
                        .trim_start_matches(['-', ' ', '\'', '"'])
                        .starts_with(p)
            })
            || t.starts_with("- '")
            || t.starts_with("- \"")
            || t.starts_with("- +.")
        {
            Some(7)
        } else if first.parse::<IpAddr>().is_ok() && t.split_whitespace().count() >= 2 {
            Some(2)
        } else if let Some(r) = t.strip_prefix("*.") {
            if looks_like_domain(r) {
                stars += 1;
                None
            } else {
                Some(8)
            }
        } else if looks_like_domain(first) && !t.contains(char::is_whitespace) {
            plain += 1;
            None
        } else if t.contains(['^', '$', '(', '\\', '[', '|', '+']) || t.contains(".*") {
            Some(8)
        } else {
            None
        };
        if let Some(i) = v {
            *votes.entry(i as u8).or_default() += 1;
        }
    }
    // Pure `*.x` lists are asterisk wildcard; mixed plain + `*.x` (or plain only) are domain lists.
    if stars > 0 && plain == 0 {
        *votes.entry(1).or_default() += stars;
    } else {
        *votes.entry(0).or_default() += plain + stars;
    }
    votes
        .into_iter()
        .max_by_key(|&(i, c)| (c, std::cmp::Reverse(i)))
        .filter(|&(_, c)| c > 0)
        .map(|(i, _)| order[i as usize])
        .unwrap_or(Format::Domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str, f: Format) -> Vec<(String, Kind, Match)> {
        parse(text, f)
            .entries
            .into_iter()
            .map(|e| (e.domain.into(), e.kind, e.matching))
            .collect()
    }

    #[test]
    fn normalize_rules() {
        assert_eq!(normalize_name("Foo.COM.").as_deref(), Some("foo.com"));
        assert_eq!(
            normalize_name("bücher.de").as_deref(),
            Some("xn--bcher-kva.de")
        );
        assert!(normalize_name("").is_none());
        assert!(normalize_name(&"a".repeat(64)).is_none());
        assert!(normalize_name(&format!("{}.com", vec!["a".repeat(60); 5].join("."))).is_none());
        assert!(normalize_name("bad name.com").is_none());
        assert!(normalize_name("a..b").is_none());
    }

    #[test]
    fn inline_hash() {
        assert_eq!(one("a.com # c\nb#c.com\n", Format::Domains).len(), 1);
        let p = parse("a.com # c\nb#c.com\n", Format::Domains);
        assert_eq!(p.stats.skipped.get("invalid_name"), Some(&1));
    }

    #[test]
    fn adblock_rules() {
        let p = parse(
            "[Adblock Plus]\n! c\n||a.com^\n@@||b.com^\n||c.com^$third-party\n||d.com/x^\n||*.e.com^\n/re/\n",
            Format::Adblock,
        );
        assert_eq!(p.entries.len(), 2);
        assert_eq!(p.entries[1].kind, Kind::Allow);
        assert_eq!(p.stats.skipped.len(), 4);
    }

    #[test]
    fn dnsmasq_multi() {
        let e = one(
            "local=/a.com/\nserver=/b.com/c.com/\naddress=/d.com/0.0.0.0\n",
            Format::Dnsmasq,
        );
        let names: Vec<_> = e.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(names, ["a.com", "b.com", "c.com", "d.com"]);
    }

    #[test]
    fn rpz_rules() {
        let z = "$TTL 3600\n$ORIGIN rpz.local.\n@ IN SOA ns. host. (\n 1 2 3\n 4 5 )\n NS localhost.\na.com CNAME .\n*.a.com CNAME .\nb.com.rpz.local. CNAME rpz-passthru.\nc.com A 1.2.3.4\n";
        let e = one(z, Format::Rpz);
        assert_eq!(
            e,
            vec![
                ("a.com".into(), Kind::Block, Match::Exact),
                ("a.com".into(), Kind::Block, Match::SubdomainsOnly),
                ("b.com".into(), Kind::Allow, Match::Exact),
            ]
        );
    }

    #[test]
    fn auto_falls_back_per_line_on_mixed_lists() {
        let p = parse("*.ads.example\n||tracker.example^\n", Format::Auto);
        let d: Vec<_> = p.entries.iter().map(|e| (&*e.domain, e.matching)).collect();
        assert_eq!(
            d,
            [
                ("ads.example", Match::SubdomainsOnly),
                ("tracker.example", Match::Suffix)
            ]
        );
        assert!(p.stats.skipped.is_empty(), "{:?}", p.stats);
        let p = parse(
            "# t\n0.0.0.0 ads.test\n0.0.0.0 tracker.test\n||adblock.test^\n",
            Format::Auto,
        );
        assert_eq!(p.entries.len(), 3, "{:?}", p.entries);
        assert!(p.stats.skipped.is_empty());
        // Explicit formats stay strict.
        let p = parse("0.0.0.0 ads.test\n||adblock.test^\n", Format::Hosts);
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.stats.skipped.get("hosts_bad_ip"), Some(&1));
    }
}
