//! BIND master zone file (RFC 1035 §5) import, inline record parsing, and deterministic export.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamValue};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;
use sha2::{Digest as _, Sha256};

use crate::canonical_name;
use warren_config::ZoneRecordConfig;

/// Parsed `ANAME` / `ALIAS` entry: `(owner_fqdn, target_fqdn, ttl)`.
pub type AnameEntry = (Name, Name, u32);

/// Parse a BIND master zone text document using `origin` and `default_ttl`.
///
/// Later `$ORIGIN` and `$TTL` directives inside `text` override the defaults cleanly.
/// Any `ANAME`/`ALIAS` lines are ignored here; use [`parse_bind_zone_extended`] to retrieve them.
pub fn parse_bind_zone(text: &str, origin: &Name, default_ttl: u32) -> Result<Vec<Record>> {
    let (records, _) = parse_bind_zone_inner(text, None, origin, default_ttl)?;
    Ok(records)
}

/// Parse a BIND master zone text document, returning both standard DNS records and any
/// `ANAME`/`ALIAS` apex-flattening entries `(owner_fqdn, target_fqdn, ttl)`.
pub fn parse_bind_zone_extended(
    text: &str,
    origin: &Name,
    default_ttl: u32,
) -> Result<(Vec<Record>, Vec<AnameEntry>)> {
    parse_bind_zone_inner(text, None, origin, default_ttl)
}

/// Parse a BIND master zone file on disk (allowing relative `$INCLUDE` directives).
pub fn parse_bind_zone_file(path: &Path, origin: &Name, default_ttl: u32) -> Result<Vec<Record>> {
    let (records, _) = parse_bind_zone_file_extended(path, origin, default_ttl)?;
    Ok(records)
}

/// Parse a BIND master zone file on disk, returning both standard DNS records and any
/// `ANAME`/`ALIAS` apex-flattening entries `(owner_fqdn, target_fqdn, ttl)`.
pub fn parse_bind_zone_file_extended(
    path: &Path,
    origin: &Name,
    default_ttl: u32,
) -> Result<(Vec<Record>, Vec<AnameEntry>)> {
    let (records, anames, _) = parse_bind_zone_file_extended_with_hash(path, origin, default_ttl)?;
    Ok((records, anames))
}

/// Parse a BIND master zone file on disk and return its raw SHA-256 digest alongside the
/// parsed records and `ANAME`/`ALIAS` entries (single read, avoiding TOCTOU between read and hash).
pub(crate) fn parse_bind_zone_file_extended_with_hash(
    path: &Path,
    origin: &Name,
    default_ttl: u32,
) -> Result<(Vec<Record>, Vec<AnameEntry>, [u8; 32])> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading zone file {}", path.display()))?;
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    let text = String::from_utf8(bytes)
        .with_context(|| format!("reading zone file {} as UTF-8", path.display()))?;
    let (records, anames) =
        parse_bind_zone_inner(&text, Some(path.to_path_buf()), origin, default_ttl)
            .with_context(|| format!("parsing zone file {}", path.display()))?;
    Ok((records, anames, hash))
}

fn parse_bind_zone_inner(
    text: &str,
    path: Option<std::path::PathBuf>,
    origin: &Name,
    default_ttl: u32,
) -> Result<(Vec<Record>, Vec<AnameEntry>)> {
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);

    let (filtered_text, anames) = extract_aname_lines(text, &fqdn_origin, default_ttl)?;

    // Prepend $ORIGIN and $TTL so records without an explicit TTL inherit `default_ttl`
    // while any $ORIGIN / $TTL directives in `text` override them in order.
    let prefixed = format!("$ORIGIN {fqdn_origin}\n$TTL {default_ttl}\n{filtered_text}\n");
    let parser = Parser::new(prefixed, path, Some(fqdn_origin));
    let (_parsed_origin, record_sets) = parser
        .parse()
        .map_err(|e| anyhow::anyhow!("BIND zone parse error: {e}"))?;

    let mut records = Vec::new();
    for (_key, rset) in record_sets {
        for rec in rset.records_without_rrsigs() {
            let mut r = rec.clone();
            r.name.set_fqdn(true);
            records.push(r);
        }
        for sig in rset.rrsigs() {
            let mut s = sig.clone();
            s.name.set_fqdn(true);
            records.push(s);
        }
    }
    Ok((records, anames))
}

fn strip_bind_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn update_paren_depth(uncommented: &str, depth: &mut usize) {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in uncommented.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '(' if !in_quotes => *depth = depth.saturating_add(1),
            ')' if !in_quotes => *depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

fn parse_bind_ttl(tok: &str) -> Option<u32> {
    if tok.is_empty() {
        return None;
    }
    if let Ok(secs) = tok.parse::<u32>() {
        return Some(secs);
    }
    let mut total: u64 = 0;
    let mut num: u64 = 0;
    let mut saw_digit = false;
    for ch in tok.chars() {
        if let Some(d) = ch.to_digit(10) {
            num = num.checked_mul(10)?.checked_add(u64::from(d))?;
            saw_digit = true;
        } else if saw_digit {
            let mult = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return None,
            };
            total = total.checked_add(num.checked_mul(mult)?)?;
            num = 0;
            saw_digit = false;
        } else {
            return None;
        }
    }
    if saw_digit {
        total = total.checked_add(num)?;
    }
    u32::try_from(total).ok()
}

fn is_bind_class(tok: &str) -> bool {
    tok.eq_ignore_ascii_case("IN")
        || tok.eq_ignore_ascii_case("CH")
        || tok.eq_ignore_ascii_case("HS")
}

fn resolve_bind_name(raw: &str, origin: &Name) -> Result<Name> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        bail!("invalid DNS name {raw:?}");
    }
    let mut name = if s == "@" {
        origin.clone()
    } else {
        Name::parse(s, Some(origin)).with_context(|| format!("invalid DNS name {raw:?}"))?
    };
    name.set_fqdn(true);
    Ok(name)
}

fn extract_aname_lines(
    text: &str,
    initial_origin: &Name,
    initial_ttl: u32,
) -> Result<(String, Vec<AnameEntry>)> {
    let mut cur_origin = initial_origin.clone();
    cur_origin.set_fqdn(true);
    let mut cur_ttl = initial_ttl;
    let mut last_owner: Option<Name> = None;
    let mut pending_owner_tok: Option<String> = None;
    let mut paren_depth: usize = 0;
    let mut filtered = String::with_capacity(text.len());
    let mut anames = Vec::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let uncommented = strip_bind_comment(raw_line);
        if paren_depth > 0 {
            update_paren_depth(uncommented, &mut paren_depth);
            filtered.push_str(raw_line);
            filtered.push('\n');
            continue;
        }

        let trimmed = uncommented.trim();
        if trimmed.is_empty() {
            filtered.push_str(raw_line);
            filtered.push('\n');
            continue;
        }

        let starts_ws = uncommented.starts_with(char::is_whitespace);
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();

        // Handle $ORIGIN / $TTL directives without stripping them from hickory's input.
        if !starts_ws && tokens[0].starts_with('$') {
            if tokens[0].eq_ignore_ascii_case("$ORIGIN")
                && let Some(&orig_tok) = tokens.get(1)
                && let Ok(new_orig) = resolve_bind_name(orig_tok, &cur_origin)
            {
                cur_origin = new_orig;
                pending_owner_tok = None;
            } else if tokens[0].eq_ignore_ascii_case("$TTL")
                && let Some(&ttl_tok) = tokens.get(1)
                && let Some(parsed_ttl) = parse_bind_ttl(ttl_tok)
            {
                cur_ttl = parsed_ttl;
            }
            update_paren_depth(uncommented, &mut paren_depth);
            filtered.push_str(raw_line);
            filtered.push('\n');
            continue;
        }

        // Parse optional leading owner token.
        let (owner_tok, mut idx) = if starts_ws {
            (None, 0usize)
        } else {
            (Some(tokens[0]), 1usize)
        };

        // Parse optional [TTL] [CLASS] or [CLASS] [TTL].
        let mut explicit_ttl: Option<u32> = None;
        let mut seen_class = false;
        for _ in 0..2 {
            let Some(&tok) = tokens.get(idx) else {
                break;
            };
            if explicit_ttl.is_none()
                && let Some(t) = parse_bind_ttl(tok)
            {
                explicit_ttl = Some(t);
                idx += 1;
            } else if !seen_class && is_bind_class(tok) {
                seen_class = true;
                idx += 1;
            } else {
                break;
            }
        }

        let is_aname = tokens
            .get(idx)
            .is_some_and(|t| t.eq_ignore_ascii_case("ANAME") || t.eq_ignore_ascii_case("ALIAS"));

        if is_aname {
            let line_no = line_idx + 1;
            let owner_name = match owner_tok {
                Some(tok) => {
                    let n = resolve_bind_name(tok, &cur_origin)
                        .with_context(|| format!("line {line_no}: invalid ANAME owner {tok:?}"))?;
                    last_owner = Some(n.clone());
                    pending_owner_tok = Some(tok.to_string());
                    n
                }
                None => last_owner.clone().ok_or_else(|| {
                    anyhow::anyhow!("line {line_no}: ANAME record missing owner name")
                })?,
            };
            let rest = &tokens[idx + 1..];
            if rest.len() != 1 {
                bail!(
                    "line {line_no}: ANAME record expects a single target domain, got {}",
                    rest.len()
                );
            }
            let target_name = resolve_bind_name(rest[0], &cur_origin)
                .with_context(|| format!("line {line_no}: invalid ANAME target {:?}", rest[0]))?;
            anames.push((owner_name, target_name, explicit_ttl.unwrap_or(cur_ttl)));
            // Keep line count aligned for hickory diagnostics.
            filtered.push('\n');
            continue;
        }

        // Standard RR line: keep `last_owner` updated and restore explicit owner if a stripped
        // ANAME line established the owner for a following indented RR line.
        if let Some(tok) = owner_tok {
            if let Ok(n) = resolve_bind_name(tok, &cur_origin) {
                last_owner = Some(n);
            }
            pending_owner_tok = None;
            filtered.push_str(raw_line);
            filtered.push('\n');
        } else if let Some(prev_owner) = pending_owner_tok.take() {
            filtered.push_str(&prev_owner);
            filtered.push(' ');
            filtered.push_str(raw_line);
            filtered.push('\n');
        } else {
            filtered.push_str(raw_line);
            filtered.push('\n');
        }

        update_paren_depth(uncommented, &mut paren_depth);
    }

    Ok((filtered, anames))
}

/// Parse an `ANAME` or `ALIAS` inline record config into `(owner_fqdn, target_fqdn, ttl)`.
///
/// Returns `Ok(None)` when `rec.rtype` is not `ANAME`/`ALIAS` so callers can fall through
/// to [`parse_record_config`].
pub fn parse_aname_config(
    origin: &Name,
    default_ttl: u32,
    rec: &ZoneRecordConfig,
) -> Result<Option<(Name, Name, u32)>> {
    let rtype = rec.rtype.trim();
    if !(rtype.eq_ignore_ascii_case("ANAME") || rtype.eq_ignore_ascii_case("ALIAS")) {
        return Ok(None);
    }
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);
    let owner = resolve_bind_name(&rec.name, &fqdn_origin)
        .with_context(|| format!("invalid ANAME owner name {:?}", rec.name))?;
    let target = resolve_bind_name(&rec.value, &fqdn_origin)
        .with_context(|| format!("invalid ANAME target {:?}", rec.value))?;
    Ok(Some((owner, target, rec.ttl.unwrap_or(default_ttl))))
}

/// Parse a single [`ZoneRecordConfig`] entry using the BIND master presentation parser.
///
/// Supports every DNS record type handled by `hickory-proto` (`A`, `AAAA`, `CNAME`, `NS`,
/// `TXT`, `MX`, `SRV`, `PTR`, `CAA`, `HTTPS`, `SVCB`, `NAPTR`, `DS`, `SOA`, etc.).
pub fn parse_record_config(
    origin: &Name,
    default_ttl: u32,
    rec: &ZoneRecordConfig,
) -> Result<Record> {
    let owner = rec.name.trim();
    if owner.is_empty() || owner.chars().any(char::is_whitespace) {
        bail!("invalid record owner name {:?}", rec.name);
    }
    let rtype_str = rec.rtype.trim().to_ascii_uppercase();
    if rtype_str.is_empty() || rtype_str.chars().any(char::is_whitespace) {
        bail!("invalid record type {:?}", rec.rtype);
    }
    let expected_type: RecordType = rtype_str
        .parse()
        .map_err(|e| anyhow::anyhow!("unknown record type {:?}: {e}", rec.rtype))?;
    let value = rec.value.trim();
    if value.is_empty() {
        bail!("empty record value for {} {}", owner, rtype_str);
    }
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);
    let expanded_value = if value == "@" {
        fqdn_origin.to_string()
    } else {
        value.to_string()
    };

    let ttl = rec.ttl.unwrap_or(default_ttl);
    let line = format!("{owner} {ttl} IN {rtype_str} {expanded_value}");
    let mut parsed = parse_bind_zone(&line, origin, default_ttl).with_context(|| {
        format!("invalid record `{owner} {ttl} IN {rtype_str} {value}` in zone {origin}")
    })?;
    if parsed.len() != 1 {
        bail!(
            "record `{owner} {rtype_str}` produced {} records (expected exactly 1)",
            parsed.len()
        );
    }
    let record = parsed.pop().unwrap();
    if record.record_type() != expected_type {
        bail!(
            "record `{owner} {rtype_str}` parsed as unexpected type {}",
            record.record_type()
        );
    }
    Ok(record)
}

/// Format a set of DNS records into a deterministic BIND master zone file.
///
/// Output starts with `$ORIGIN`, places apex `SOA` first, apex `NS` next, and orders all
/// remaining records by RFC 4034 canonical owner name, record type number, and canonical RDATA.
pub fn format_bind_zone(origin: &Name, records: &[Record]) -> String {
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);
    let apex_key = canonical_name(&fqdn_origin);

    let mut sorted: Vec<&Record> = records.iter().collect();
    sorted.sort_by(|a, b| {
        let ka = canonical_name(&a.name);
        let kb = canonical_name(&b.name);
        let rank = |k: &crate::CanonicalName, rt: RecordType| -> u8 {
            if *k == apex_key && rt == RecordType::SOA {
                0
            } else if *k == apex_key && rt == RecordType::NS {
                1
            } else {
                2
            }
        };
        rank(&ka, a.record_type())
            .cmp(&rank(&kb, b.record_type()))
            .then_with(|| ka.cmp(&kb))
            .then_with(|| u16::from(a.record_type()).cmp(&u16::from(b.record_type())))
            .then_with(|| a.cmp(b))
    });

    let mut out = String::new();
    let _ = writeln!(out, "$ORIGIN {fqdn_origin}");
    for rec in sorted {
        let owner = format_owner(&rec.name, &fqdn_origin);
        let rdata = format_rdata(&rec.data);
        let _ = writeln!(
            out,
            "{owner}\t{}\t{}\t{}\t{rdata}",
            rec.ttl,
            rec.dns_class,
            rec.record_type(),
        );
    }
    out
}

/// Format a set of DNS records plus `ANAME` apex-flattening entries into a deterministic BIND master zone file.
pub fn format_bind_zone_with_anames(
    origin: &Name,
    records: &[Record],
    anames: &std::collections::BTreeMap<crate::CanonicalName, Vec<crate::AnameTarget>>,
) -> String {
    let mut out = format_bind_zone(origin, records);
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);
    for (owner_key, targets) in anames {
        let owner_name = Name::from(owner_key.clone());
        let owner = format_owner(&owner_name, &fqdn_origin);
        for t in targets {
            let _ = writeln!(out, "{owner}\t{}\tIN\tANAME\t{}", t.ttl, t.target);
        }
    }
    out
}

pub fn format_owner(owner: &Name, origin: &Name) -> String {
    let owner_key = canonical_name(owner);
    let apex_key = canonical_name(origin);
    if owner_key == apex_key {
        return "@".to_string();
    }
    if !origin.is_root() && apex_key.zone_of(&owner_key) {
        let owner_labels = owner.iter().count();
        let origin_labels = origin.iter().count();
        if let Some(diff) = owner_labels.checked_sub(origin_labels)
            && diff > 0
            && let Ok(mut rel) = Name::from_labels(owner.iter().take(diff))
        {
            rel.set_fqdn(false);
            return rel.to_string();
        }
    }
    let mut fqdn = owner.clone();
    fqdn.set_fqdn(true);
    fqdn.to_string()
}

/// Format [`RData`] in valid, round-trippable BIND master presentation format.
pub fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::TXT(txt) => {
            if txt.txt_data.is_empty() {
                "\"\"".to_string()
            } else {
                txt.txt_data
                    .iter()
                    .map(|chunk| format_quoted_bytes(chunk))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }
        RData::CAA(caa) => {
            format!(
                "{} {} {}",
                caa.flags(),
                caa.tag,
                format_quoted_bytes(&caa.value)
            )
        }
        RData::NAPTR(naptr) => {
            format!(
                "{} {} {} {} {} {}",
                naptr.order,
                naptr.preference,
                format_quoted_bytes(&naptr.flags),
                format_quoted_bytes(&naptr.services),
                format_quoted_bytes(&naptr.regexp),
                naptr.replacement
            )
        }
        RData::HINFO(hinfo) => {
            format!(
                "{} {}",
                format_quoted_bytes(&hinfo.cpu),
                format_quoted_bytes(&hinfo.os)
            )
        }
        RData::SVCB(svcb) => format_svcb(svcb),
        RData::HTTPS(https) => format_svcb(&https.0),
        other => other.to_string(),
    }
}

fn format_svcb(svcb: &SVCB) -> String {
    let mut out = format!("{} {}", svcb.svc_priority, svcb.target_name);
    for (key, param) in &svcb.svc_params {
        match param {
            SvcParamValue::NoDefaultAlpn => {
                let _ = write!(out, " {key}");
            }
            _ => {
                let _ = write!(out, " {key}={param}");
            }
        }
    }
    out
}

fn format_quoted_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{:03}", b);
            }
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn origin() -> Name {
        Name::from_ascii("example.com.").unwrap()
    }

    #[test]
    fn parse_and_roundtrip_bind_zone_all_common_types() {
        let zone_text = r#"
$ORIGIN example.com.
$TTL 3600

@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026120801 ; serial
                3600       ; refresh
                600        ; retry
                604800     ; expire
                300 )      ; minimum

@       IN NS   ns1.example.com.
@       IN NS   ns2.example.com.
@       IN A    192.0.2.1
@       IN AAAA 2001:db8::1
@       IN MX   10 mail.example.com.
@       IN TXT  "v=spf1 include:_spf.example.com ~all"
@       IN CAA  0 issue "letsencrypt.org"
@       IN HTTPS 1 . alpn=h2,h3 ipv4hint=192.0.2.1

ns1     IN A    192.0.2.10
ns2     IN A    192.0.2.11
mail    IN A    192.0.2.20
www     300 IN CNAME example.com.
_sip._tcp IN SRV 10 60 5060 sip.example.com.
*       600 IN A 192.0.2.99
"#;

        let parsed = parse_bind_zone(zone_text, &origin(), 3600).unwrap();
        assert!(parsed.len() >= 15, "parsed {} records", parsed.len());

        let exported = format_bind_zone(&origin(), &parsed);
        let lines: Vec<&str> = exported.lines().collect();
        assert_eq!(lines[0], "$ORIGIN example.com.");
        assert!(
            lines[1].contains("\tSOA\t"),
            "SOA must appear first: {}",
            lines[1]
        );
        assert!(
            lines[2].contains("\tNS\t") && lines[3].contains("\tNS\t"),
            "apex NS must appear immediately after SOA:\n{exported}"
        );
        // Wildcard owner should be exported cleanly as `*`.
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("*\t600\tIN\tA\t192.0.2.99")),
            "wildcard record missing or malformed:\n{exported}"
        );

        // Round-trip: re-parse exported text and verify identical record set + TTLs.
        let reparsed = parse_bind_zone(&exported, &origin(), 3600).unwrap();
        assert_eq!(parsed.len(), reparsed.len());
        let set_a: BTreeSet<(Record, u32)> =
            parsed.into_iter().map(|r| (r.clone(), r.ttl)).collect();
        let set_b: BTreeSet<(Record, u32)> =
            reparsed.into_iter().map(|r| (r.clone(), r.ttl)).collect();
        assert_eq!(set_a, set_b);
    }

    #[test]
    fn parse_record_config_handles_diverse_types_and_ds() {
        let orig = origin();
        let cases = [
            ("@", "A", None, "192.0.2.1", RecordType::A, 3600),
            (
                "v6",
                "AAAA",
                Some(600),
                "2001:db8::42",
                RecordType::AAAA,
                600,
            ),
            ("alias", "CNAME", None, "www", RecordType::CNAME, 3600),
            (
                "@",
                "MX",
                None,
                "10 mail.example.com.",
                RecordType::MX,
                3600,
            ),
            (
                "@",
                "TXT",
                Some(120),
                "\"hello world\" \"second chunk\"",
                RecordType::TXT,
                120,
            ),
            (
                "_https._tcp",
                "SRV",
                None,
                "10 20 443 web.example.com.",
                RecordType::SRV,
                3600,
            ),
            (
                "1.2.0.192.in-addr.arpa.",
                "PTR",
                None,
                "host.example.com.",
                RecordType::PTR,
                3600,
            ),
            (
                "@",
                "CAA",
                None,
                "0 issue \"letsencrypt.org\"",
                RecordType::CAA,
                3600,
            ),
            (
                "@",
                "HTTPS",
                None,
                "1 . alpn=h2,h3",
                RecordType::HTTPS,
                3600,
            ),
            (
                "sub",
                "DS",
                None,
                "60485 13 2 2BB183AF5F22588179A53B0A98631FAD1A2921182BB183AF5F22588179A53B0A",
                RecordType::DS,
                3600,
            ),
        ];

        for (name, rtype, ttl, value, expected_ty, expected_ttl) in cases {
            let cfg = ZoneRecordConfig {
                name: name.into(),
                rtype: rtype.into(),
                ttl,
                value: value.into(),
            };
            let rec = parse_record_config(&orig, 3600, &cfg)
                .unwrap_or_else(|e| panic!("failed {name} {rtype}: {e:#}"));
            assert_eq!(rec.record_type(), expected_ty);
            assert_eq!(rec.ttl, expected_ttl);
            assert!(rec.name.is_fqdn());
        }
    }

    #[test]
    fn parse_record_config_rejects_multi_record_injection() {
        let cfg = ZoneRecordConfig {
            name: "www".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "192.0.2.1\nevil 300 IN A 192.0.2.2".into(),
        };
        assert!(parse_record_config(&origin(), 3600, &cfg).is_err());
    }

    #[test]
    fn parse_aname_config_and_bind_zone_extended() {
        let orig = origin();

        // Non-ANAME returns Ok(None).
        let a_cfg = ZoneRecordConfig {
            name: "www".into(),
            rtype: "A".into(),
            ttl: None,
            value: "192.0.2.1".into(),
        };
        assert_eq!(parse_aname_config(&orig, 3600, &a_cfg).unwrap(), None);

        // Apex ANAME and ALIAS.
        let apex_cfg = ZoneRecordConfig {
            name: "@".into(),
            rtype: "ANAME".into(),
            ttl: Some(120),
            value: "edge.cdn.net.".into(),
        };
        let (owner, target, ttl) = parse_aname_config(&orig, 3600, &apex_cfg).unwrap().unwrap();
        assert_eq!(owner, Name::from_ascii("example.com.").unwrap());
        assert_eq!(target, Name::from_ascii("edge.cdn.net.").unwrap());
        assert_eq!(ttl, 120);

        let alias_cfg = ZoneRecordConfig {
            name: "app".into(),
            rtype: "alias".into(),
            ttl: None,
            value: "lb".into(),
        };
        let (owner, target, ttl) = parse_aname_config(&orig, 3600, &alias_cfg)
            .unwrap()
            .unwrap();
        assert_eq!(owner, Name::from_ascii("app.example.com.").unwrap());
        assert_eq!(target, Name::from_ascii("lb.example.com.").unwrap());
        assert_eq!(ttl, 3600);

        // BIND zone text with ANAME, ALIAS, inherited owner, and standard RRs.
        let zone_text = r#"
$ORIGIN example.com.
$TTL 600
@       IN SOA  ns1.example.com. hostmaster.example.com. (
                1 3600 600 604800 300 )
@       IN NS   ns1.example.com.
@       300 IN ANAME edge.cdn.net.
        IN TXT  "v=spf1 -all"
sub     IN ALIAS lb.other.net. ; inline comment
"#;
        let (records, anames) = parse_bind_zone_extended(zone_text, &orig, 3600).unwrap();
        assert_eq!(anames.len(), 2);
        assert_eq!(
            anames[0],
            (
                Name::from_ascii("example.com.").unwrap(),
                Name::from_ascii("edge.cdn.net.").unwrap(),
                300
            )
        );
        assert_eq!(
            anames[1],
            (
                Name::from_ascii("sub.example.com.").unwrap(),
                Name::from_ascii("lb.other.net.").unwrap(),
                600
            )
        );
        // The indented TXT line right after `@ ... ANAME` must still belong to `example.com.`.
        assert!(records.iter().any(|r| {
            r.name == Name::from_ascii("example.com.").unwrap()
                && r.record_type() == RecordType::TXT
        }));
    }
}
