//! Shared DNS name normalization and zone helpers used by config and DNS layers.

use std::net::IpAddr;

use anyhow::{Result, bail};
use hickory_proto::rr::{LowerName, Name};

/// Canonical lowercase FQDN name ordered per RFC 4034 §6.1.
pub type CanonicalName = LowerName;

/// Name of the built-in encrypted DNS provider list (`blocking.groups[].block_encrypted_dns`).
pub const ENCRYPTED_DNS_LIST: &str = "builtin:encrypted-dns";

/// Normalize a DNS name: lowercase, no trailing dot.
pub fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `a.b.c` -> `a.b.c`, `b.c`, `c`.
pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(name);
    std::iter::from_fn(move || {
        let cur = next?;
        next = cur.split_once('.').map(|(_, r)| r);
        Some(cur)
    })
}

/// Does `name` equal `zone` or sit below it?
pub fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || (name.len() > zone.len()
            && name.ends_with(zone)
            && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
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

/// Normalize a DNS [`Name`] into a lowercase FQDN [`CanonicalName`].
pub fn canonical_name(name: &Name) -> CanonicalName {
    let mut fqdn = name.clone();
    fqdn.set_fqdn(true);
    LowerName::new(&fqdn)
}

/// Parse a domain name string (apex, owner, etc.) into a normalized FQDN [`Name`].
pub fn parse_fqdn(raw: &str) -> Result<Name> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty domain name");
    }
    let mut name = if s == "." {
        Name::root()
    } else if s.ends_with('.') {
        Name::from_ascii(s)?
    } else {
        Name::from_ascii(format!("{s}."))?
    };
    name.set_fqdn(true);
    Ok(name)
}

/// Address ranges treated as private by rebinding protection.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // 0.0.0.0/8 ("this" network, RFC 1122)
                || o[0] == 0
                // 100.64.0.0/10 (CGNAT / Tailscale)
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                // 192.0.0.0/24 (IETF Protocol Assignments)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                // 198.18.0.0/15 (Benchmarking)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                // 240.0.0.0/4 (Reserved)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                // ULA fc00::/7
                || (s[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfe80
                // Site-local fec0::/10 (deprecated RFC 3879)
                || (s[0] & 0xffc0) == 0xfec0
                // IPv4-compatible ::/96 (deprecated RFC 4291)
                || s[..6] == [0, 0, 0, 0, 0, 0]
                // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && (s[2..6] == [0, 0, 0, 0] || s[2] == 0x0001))
                // 6to4 2002::/16
                || s[0] == 0x2002
                // Teredo 2001::/32
                || (s[0] == 0x2001 && s[1] == 0x0000)
                // IPv4-mapped ::ffff:0:0/96
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_ip(IpAddr::V4(v4)))
        }
    }
}
