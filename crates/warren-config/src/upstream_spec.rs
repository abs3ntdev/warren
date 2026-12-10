//! Lightweight upstream URL / DNS-stamp / bootstrap-server syntax validator.
//!
//! Uses only `dns-stamp-parser`, `base64`, `rustls_pki_types`, and `http::uri` — no TLS, QUIC,
//! HTTP client, DNSCrypt, or resolver runtime dependencies — so `config` can validate upstream
//! specifications without depending on `upstream`, and `upstream` reuses the exact same parsers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dns_stamp_parser::{Addr, DnsStamp};
use http::uri::{Authority, PathAndQuery};
use rustls_pki_types::{DnsName, ServerName};

/// True when `a` is a routable non-zero destination socket address.
pub fn safe_socket_addr(a: SocketAddr) -> bool {
    let ip = a.ip().to_canonical();
    a.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST
}

/// Parse `IP`, `[IPv6]`, `IP:port`, or `[IPv6]:port`, falling back to `default_port`.
pub fn parse_addr(s: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    let ip: IpAddr = if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>()?.into()
    } else {
        s.parse().with_context(|| format!("bad address {s}"))?
    };
    Ok(SocketAddr::new(ip, default_port))
}

/// Parse and validate a literal `upstream.bootstrap_servers` entry (`IP[:port]` or `udp://IP[:port]`).
pub fn parse_bootstrap_server(s: &str) -> Result<SocketAddr> {
    let a = parse_addr(s.strip_prefix("udp://").unwrap_or(s), 53)
        .context("bootstrap server must be a literal IP[:port]")?;
    ensure!(safe_socket_addr(a), "invalid bootstrap destination {a}");
    Ok(a)
}

/// Validate a DNS hostname suitable for SNI / bootstrap resolution.
pub fn valid_host(host: &str) -> Result<()> {
    DnsName::try_from(host).context("invalid DNS hostname")?;
    ensure!(
        host.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
        "invalid hostname"
    );
    Ok(())
}

/// Parse a literal DoH/DoH3 endpoint after `https://` or `h3://`:
/// `IP[:port]/path[#dns-name]`, returning `(addr, sni, path)`.
pub fn parse_doh_literal(rest: &str) -> Result<(SocketAddr, String, String)> {
    let (endpoint, fragment) = rest
        .split_once('#')
        .map_or((rest, None), |(e, n)| (e, Some(n)));
    let slash = endpoint.find('/').context("HTTPS upstream needs /path")?;
    let (authority, path) = endpoint.split_at(slash);
    ensure!(
        !authority.contains('%'),
        "scoped HTTPS addresses unsupported"
    );
    let addr = if let Ok(socket) = authority.parse::<SocketAddr>() {
        socket
    } else if let Some(ip) = authority
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        SocketAddr::new(ip.parse::<Ipv6Addr>()?.into(), 443)
    } else {
        SocketAddr::new(
            authority
                .parse::<Ipv4Addr>()
                .context("HTTPS authority must be a literal IP address")?
                .into(),
            443,
        )
    };
    ensure!(addr.port() != 0, "HTTPS port must be nonzero");
    ensure!(
        !path.contains(['?', '\\']) && path.is_ascii(),
        "invalid HTTPS path"
    );
    path.parse::<PathAndQuery>().context("invalid HTTPS path")?;
    let sni = if let Some(name) = fragment {
        DnsName::try_from(name).context("invalid HTTPS DNS name")?;
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
            "invalid HTTPS DNS name"
        );
        name.to_owned()
    } else {
        addr.ip().to_string()
    };
    Ok((addr, sni, path.to_owned()))
}

fn take_lp<'a>(r: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (&len, tail) = r.split_first().context("DNSCrypt stamp is truncated")?;
    let (head, after) = tail
        .split_at_checked(usize::from(len))
        .context("DNSCrypt stamp is truncated")?;
    *r = after;
    Ok(head)
}

/// Validate a DNSCrypt stamp's wire layout without pulling in the `dnscrypt` transport crate.
fn validate_dnscrypt_stamp(raw: &[u8]) -> Result<()> {
    // raw[0] == 1 (DNSCrypt), raw[1..9] == props (8 bytes).
    let mut rest = raw.get(9..).context("DNSCrypt stamp is truncated")?;
    let addr_bytes = take_lp(&mut rest)?;
    let addr_str = std::str::from_utf8(addr_bytes).context("DNSCrypt address is not UTF-8")?;
    let addr = parse_addr(addr_str, 443).context("invalid DNSCrypt stamp address")?;
    ensure!(safe_socket_addr(addr), "invalid stamp destination {addr}");
    let pk = take_lp(&mut rest)?;
    ensure!(pk.len() == 32, "DNSCrypt provider key must be 32 bytes");
    let pname =
        std::str::from_utf8(take_lp(&mut rest)?).context("DNSCrypt provider name is not UTF-8")?;
    ensure!(rest.is_empty(), "trailing data after DNSCrypt stamp");
    DnsName::try_from(pname).context("invalid DNSCrypt provider name")?;
    Ok(())
}

/// Validate an Anonymized DNSCrypt relay stamp (`sdns://...`, protocol `0x81`).
pub fn validate_dnscrypt_relay_stamp(spec: &str) -> Result<()> {
    ensure!(spec.len() <= 8192, "oversized DNS stamp");
    ensure!(
        spec.starts_with("sdns://"),
        "DNSCrypt relay stamp must start with sdns://"
    );
    match DnsStamp::decode(spec).context("invalid DNSCrypt relay stamp")? {
        DnsStamp::AnonymizedDnsCryptRelay(relay) => {
            ensure!(
                safe_socket_addr(relay.addr),
                "invalid DNSCrypt relay destination {}",
                relay.addr
            );
            Ok(())
        }
        _ => bail!("expected an Anonymized DNSCrypt relay stamp (protocol 0x81)"),
    }
}

/// Validate a `sdns://` stamp and return whether it needs external `bootstrap_servers`.
fn validate_stamp_spec(stamp: &str, bootstrap_servers: &[String]) -> Result<()> {
    ensure!(stamp.len() <= 8192, "oversized DNS stamp");
    let raw = URL_SAFE_NO_PAD.decode(
        stamp
            .strip_prefix("sdns://")
            .context("missing stamp scheme")?,
    )?;
    let len = usize::from(*raw.get(9).context("missing stamp address")?);
    let address = std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
    if raw[0] == 0 {
        ensure!(raw.len() == 10 + len, "trailing plain stamp data");
        let addr = parse_addr(address, 53)?;
        ensure!(safe_socket_addr(addr), "invalid stamp destination {addr}");
        return Ok(());
    }
    match DnsStamp::decode(stamp)? {
        DnsStamp::DnsCrypt(_) => validate_dnscrypt_stamp(&raw),
        d @ (DnsStamp::DnsOverHttps(_) | DnsStamp::DnsOverTls(_) | DnsStamp::DnsOverQuic(_)) => {
            let (addr, hostname, ips, is_https) = match d {
                DnsStamp::DnsOverHttps(d) => {
                    ensure!(
                        d.path.starts_with('/')
                            && d.path.is_ascii()
                            && !d.path.contains(['#', '?', '\\']),
                        "invalid stamp path"
                    );
                    d.path.parse::<PathAndQuery>()?;
                    (d.addr, d.hostname, d.bootstrap_ipi, true)
                }
                DnsStamp::DnsOverTls(d) | DnsStamp::DnsOverQuic(d) => {
                    (d.addr, d.hostname, d.bootstrap_ipi, false)
                }
                _ => unreachable!(),
            };
            // An empty pin list must be exactly one zero byte.
            let mut index = 10 + usize::from(*raw.get(9).context("missing stamp address")?);
            let first = index;
            loop {
                let n = *raw.get(index).context("missing stamp pin list")?;
                ensure!(
                    (n == 0 && index == first) || n & 0x7f == 32,
                    "invalid stamp certificate hash"
                );
                index += 1 + usize::from(n & 0x7f);
                if n & 0x80 == 0 {
                    break;
                }
            }
            for ip in &ips {
                parse_bootstrap_server(&ip.to_string())?;
            }
            ensure!(!hostname.contains('@'), "invalid stamp authority");
            let authority = hostname.parse::<Authority>()?;
            let host = authority
                .host()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            ServerName::try_from(host.clone())?;
            let stamped_port = authority.port_u16();
            ensure!(
                authority.as_str() == authority.host() || stamped_port.is_some(),
                "invalid stamp authority port"
            );
            let default_port = if is_https { 443 } else { 853 };
            let (addr, port) = match addr {
                Some(Addr::SocketAddr(_)) => {
                    let a = parse_addr(address, default_port)?;
                    (Some(a), a.port())
                }
                Some(Addr::Port(p)) => (None, p),
                None => (None, default_port),
            };
            let port = stamped_port.unwrap_or(port);
            ensure!(port != 0, "invalid stamp port");
            let resolved_addr = addr
                .map(|a| SocketAddr::new(a.ip(), port))
                .or_else(|| host.parse().ok().map(|ip| SocketAddr::new(ip, port)));
            if let Some(a) = resolved_addr {
                ensure!(safe_socket_addr(a), "invalid stamp destination {a}");
            } else {
                // Hostname stamp needs bootstrap servers (either embedded or configured).
                if !bootstrap_servers.is_empty() || ips.is_empty() {
                    ensure!(
                        !bootstrap_servers.is_empty(),
                        "hostname upstream requires upstream.bootstrap_servers"
                    );
                    for s in bootstrap_servers {
                        parse_bootstrap_server(s)?;
                    }
                }
            }
            Ok(())
        }
        _ => bail!("unsupported DNS stamp protocol"),
    }
}

/// Validate an upstream server specification (including bootstrap requirements for hostname
/// endpoints and `sdns://` stamps) without initializing any transport or resolver runtime.
pub fn validate_upstream_spec(s: &str, bootstrap_servers: &[String]) -> Result<()> {
    if s.starts_with("sdns://") {
        return validate_stamp_spec(s, bootstrap_servers);
    }
    let (scheme, rest) = s.split_once("://").unwrap_or(("udp", s));
    let (base, fragment) = rest
        .split_once('#')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    let (authority, path) = base.find('/').map_or((base, ""), |i| base.split_at(i));
    let (is_http, is_tls_or_quic, default_port) = match scheme {
        "udp" | "tcp" => (false, false, 53),
        "tls" | "quic" => (false, true, 853),
        "https" | "h3" => {
            if parse_doh_literal(rest).is_ok() {
                return Ok(());
            }
            parse_doh_literal(&format!("127.0.0.1{path}"))?;
            (true, false, 443)
        }
        _ => bail!("unsupported upstream scheme {scheme}"),
    };
    ensure!(path.is_empty() || is_http, "unexpected path");
    if let Ok(addr) = parse_addr(authority, default_port) {
        ensure!(!is_http, "invalid HTTPS endpoint");
        ensure!(addr.port() != 0, "invalid port");
        if let Some(name) = fragment {
            ensure!(is_tls_or_quic, "unexpected fragment");
            valid_host(name)?;
        }
        return Ok(());
    }
    ensure!(
        fragment.is_none(),
        "#sni is only valid for literal endpoints"
    );
    let (host, port) = match authority.split_once(':') {
        Some((host, p)) => (host, p.parse::<u16>()?),
        None => (authority, default_port),
    };
    ensure!(port != 0, "invalid port");
    valid_host(host)?;
    ensure!(
        !bootstrap_servers.is_empty(),
        "hostname upstream requires upstream.bootstrap_servers"
    );
    for b in bootstrap_servers {
        parse_bootstrap_server(b)?;
    }
    Ok(())
}
