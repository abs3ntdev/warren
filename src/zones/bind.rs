//! BIND master zone file (RFC 1035 §5) import, inline record parsing, and deterministic export.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamValue};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;

use crate::config::ZoneRecordConfig;
use crate::zones::canonical_name;

/// Parse a BIND master zone text document using `origin` and `default_ttl`.
///
/// Later `$ORIGIN` and `$TTL` directives inside `text` override the defaults cleanly.
pub fn parse_bind_zone(text: &str, origin: &Name, default_ttl: u32) -> Result<Vec<Record>> {
    parse_bind_zone_inner(text, None, origin, default_ttl)
}

/// Parse a BIND master zone file on disk (allowing relative `$INCLUDE` directives).
pub fn parse_bind_zone_file(path: &Path, origin: &Name, default_ttl: u32) -> Result<Vec<Record>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading zone file {}", path.display()))?;
    parse_bind_zone_inner(&text, Some(path.to_path_buf()), origin, default_ttl)
        .with_context(|| format!("parsing zone file {}", path.display()))
}

fn parse_bind_zone_inner(
    text: &str,
    path: Option<std::path::PathBuf>,
    origin: &Name,
    default_ttl: u32,
) -> Result<Vec<Record>> {
    let mut fqdn_origin = origin.clone();
    fqdn_origin.set_fqdn(true);

    // Prepend $ORIGIN and $TTL so records without an explicit TTL inherit `default_ttl`
    // while any $ORIGIN / $TTL directives in `text` override them in order.
    let prefixed = format!("$ORIGIN {fqdn_origin}\n$TTL {default_ttl}\n{text}\n");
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
    Ok(records)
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
        let rank = |k: &crate::zones::CanonicalName, rt: RecordType| -> u8 {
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

pub(crate) fn format_owner(owner: &Name, origin: &Name) -> String {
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
}
