//! Best-effort reader for Technitium's binary `zones/*.zone` files.
//!
//! The format is undocumented and versioned, so instead of parsing it
//! structurally we scan for embedded resource records laid out as
//! `<uncompressed wire name> <type u16> <class u16 = IN> <ttl u32> <rdlen u16> <rdata>`
//! whose owner name is inside the zone. That reliably recovers A/AAAA/CNAME/PTR
//! records and Technitium's FWD pseudo-records (type 0xFF01) without needing
//! to understand the surrounding metadata.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
/// Technitium's forwarder pseudo-record.
const TYPE_FWD: u16 = 0xFF01;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZoneRecord {
    A {
        name: String,
        ip: Ipv4Addr,
        ttl: u32,
    },
    Aaaa {
        name: String,
        ip: Ipv6Addr,
        ttl: u32,
    },
    Cname {
        name: String,
        target: String,
    },
    Ptr {
        name: String,
        target: String,
    },
    /// Conditional forwarder on `name` (usually the zone apex).
    Fwd {
        name: String,
        server: String,
    },
}

/// Read a wire-format name starting at `i` (no compression). Returns (name, next offset).
fn read_name(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = vec![];
    loop {
        let len = *b.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || labels.len() > 32 {
            return None;
        }
        let l = b.get(i..i + len)?;
        if !l
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'*'))
        {
            return None;
        }
        labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
        i += len;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), i))
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

fn in_zone(name: &str, zone: &str) -> bool {
    crate::rewrite::in_zone(name, zone)
}

fn try_record(b: &[u8], i: usize, zone: &str) -> Option<ZoneRecord> {
    let (name, j) = read_name(b, i)?;
    if !in_zone(&name, zone) {
        return None;
    }
    let rtype = u16_at(b, j)?;
    if u16_at(b, j + 2)? != 1 {
        return None;
    }
    let ttl = u32_at(b, j + 4)?;
    let rdlen = u16_at(b, j + 8)? as usize;
    let rd = b.get(j + 10..j + 10 + rdlen)?;
    match rtype {
        TYPE_A if rdlen == 4 => Some(ZoneRecord::A {
            name,
            ip: Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]),
            ttl,
        }),
        TYPE_AAAA if rdlen == 16 => {
            let a: [u8; 16] = rd.try_into().ok()?;
            Some(ZoneRecord::Aaaa {
                name,
                ip: Ipv6Addr::from(a),
                ttl,
            })
        }
        TYPE_CNAME | TYPE_PTR => {
            let (target, end) = read_name(rd, 0)?;
            if end != rdlen {
                return None;
            }
            Some(if rtype == TYPE_CNAME {
                ZoneRecord::Cname { name, target }
            } else {
                ZoneRecord::Ptr { name, target }
            })
        }
        TYPE_FWD => {
            // rdata: protocol u8, then a length-prefixed forwarder string.
            let len = *rd.get(1)? as usize;
            let s = std::str::from_utf8(rd.get(2..2 + len)?).ok()?;
            if s.is_empty() || !s.chars().all(|c| c.is_ascii_graphic()) {
                return None;
            }
            let proto = rd[0];
            let server = match proto {
                0 => s.to_string(),
                1 => format!("tcp://{s}"),
                2 => format!("tls://{s}"),
                _ => s.to_string(),
            };
            Some(ZoneRecord::Fwd { name, server })
        }
        _ => None,
    }
}

/// Zone name from the file header, falling back to the file stem.
pub fn zone_name(bytes: &[u8], file_stem: &str) -> String {
    // Header: "DZ" magic, two version/flag bytes, then a length-prefixed zone name.
    if bytes.starts_with(b"DZ")
        && let Some(&len) = bytes.get(4)
        && let Some(n) = bytes.get(5..5 + len as usize)
        && let Ok(s) = std::str::from_utf8(n)
        && !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return s.trim_end_matches('.').to_ascii_lowercase();
    }
    file_stem.trim_end_matches('.').to_ascii_lowercase()
}

/// Extract unique records belonging to `zone`.
pub fn extract(bytes: &[u8], zone: &str) -> BTreeSet<ZoneRecord> {
    let mut out = BTreeSet::new();
    for i in 0..bytes.len() {
        if let Some(r) = try_record(bytes, i, zone) {
            out.insert(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_and_fwd() {
        let mut b = b"junk".to_vec();
        b.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\xa8\x00\x01");
        b.extend_from_slice(
            b"\x07example\x03com\x00\xff\x01\x00\x01\x00\x00\x00\x00\x00\x0b\x00\x09127.0.0.1",
        );
        let r = extract(&b, "example.com");
        assert!(r.contains(&ZoneRecord::A {
            name: "www.example.com".into(),
            ip: "192.168.0.1".parse().unwrap(),
            ttl: 3600
        }));
        assert!(r.contains(&ZoneRecord::Fwd {
            name: "example.com".into(),
            server: "127.0.0.1".into()
        }));
    }
}
