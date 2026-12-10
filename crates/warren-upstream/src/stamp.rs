//! DNS stamp (`sdns://...`) decoding, encoding, DNSCrypt/Anonymized-DNSCrypt client
//! lifecycle, and pinned/pooled secure transports.
//!
//! Stamp identity is distinct from the socket address. Pins constrain the authenticated
//! WebPKI path, not the arbitrary list of certificates supplied by the peer.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dns_stamp_parser::{Addr, DnsStamp, Props};
use hickory_proto::op::Message;
use quick_cache::sync::Cache;
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock, Weak},
    time::{Duration, Instant},
};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use warren_config::DnscryptConfig;

/// Default timeout (ms) used for stamps constructed via [`crate::Upstream::parse`].
pub(crate) const DEFAULT_STAMP_TIMEOUT_MS: u64 = 5_000;

/// Decoded metadata for any supported `sdns://` DNS stamp.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StampInfo {
    /// `"plain" | "dnscrypt" | "doh" | "dot" | "doq" | "dnscrypt-relay"`
    pub protocol: String,
    /// Human-friendly name, e.g. `"2.dnscrypt-cert.quad9.net"`, `"dns.quad9.net"`, or `"IP:port"`.
    pub display_name: String,
    /// DNSCrypt `provider_name` or DoH/DoT/DoQ hostname.
    pub provider_name: Option<String>,
    /// Embedded `IP:port` if present in the stamp.
    pub addr: Option<String>,
    /// DoH HTTP path if protocol is `"doh"`.
    pub path: Option<String>,
    pub dnssec: bool,
    pub no_log: bool,
    pub no_filter: bool,
    pub has_pins: bool,
    pub pin_count: usize,
}

/// Live status snapshot for a DNSCrypt upstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnscryptUpstreamStatus {
    pub provider_name: String,
    pub resolver_addr: String,
    pub anonymized: bool,
    pub require_anonymized: bool,
    pub configured_relays: Vec<String>,
    pub active_relay: Option<String>,
    pub cert_serial: Option<u32>,
    pub cipher_suite: Option<String>,
    pub cert_ts_start: Option<u32>,
    pub cert_ts_end: Option<u32>,
    pub last_refreshed_unix: Option<u64>,
    pub last_error: Option<String>,
}

/// Result of an on-demand DNSCrypt certificate handshake probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnscryptProbeResult {
    pub info: StampInfo,
    pub status: DnscryptUpstreamStatus,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TargetKey {
    stamp: String,
    bootstrap: Vec<String>,
    relays: Vec<String>,
    require_anonymized: bool,
    cert_refresh_secs: u64,
    timeout_ms: u64,
}

enum Target {
    Plain(SocketAddr),
    Crypt {
        client: dnscrypt::Client,
        require_anonymized: bool,
    },
    Secure {
        addr: Option<SocketAddr>,
        port: u16,
        host: String,
        protocol: Protocol,
        connector: TlsConnector,
    },
}

type PooledTlsEntry = (SocketAddr, Box<TlsStream<TcpStream>>, Instant);

struct PooledTls {
    conn: tokio::sync::Mutex<Option<PooledTlsEntry>>,
}

impl PooledTls {
    fn new() -> Self {
        Self {
            conn: tokio::sync::Mutex::new(None),
        }
    }
}

enum Protocol {
    Https(String),
    Tls(PooledTls),
    Quic,
}

struct ParsedSecure {
    protocol_name: &'static str,
    addr: Option<SocketAddr>,
    port: u16,
    host: String,
    path: Option<String>,
    hashes: Vec<[u8; 32]>,
    props: Props,
    bootstrap: super::bootstrap::Bootstrap,
}

fn decode_raw_stamp(spec: &str) -> Result<Vec<u8>> {
    ensure!(spec.len() <= 8192, "oversized DNS stamp");
    let encoded = spec
        .strip_prefix("sdns://")
        .context("missing stamp scheme")?;
    let raw = URL_SAFE_NO_PAD.decode(encoded)?;
    ensure!(!raw.is_empty(), "empty DNS stamp");
    Ok(raw)
}

fn parse_secure_fields(raw: &[u8], stamp: &str) -> Result<ParsedSecure> {
    let len = usize::from(*raw.get(9).context("missing stamp address")?);
    let address = std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
    let (props, addr, hashes, hostname, ips, path, protocol_name) = match DnsStamp::decode(stamp)? {
        DnsStamp::DnsOverHttps(d) => {
            ensure!(
                d.path.starts_with('/') && d.path.is_ascii() && !d.path.contains(['#', '?', '\\']),
                "invalid stamp path"
            );
            d.path.parse::<http::uri::PathAndQuery>()?;
            (
                d.props,
                d.addr,
                d.hashi,
                d.hostname,
                d.bootstrap_ipi,
                Some(d.path),
                "doh",
            )
        }
        DnsStamp::DnsOverTls(d) => (
            d.props,
            d.addr,
            d.hashi,
            d.hostname,
            d.bootstrap_ipi,
            None,
            "dot",
        ),
        DnsStamp::DnsOverQuic(d) => (
            d.props,
            d.addr,
            d.hashi,
            d.hostname,
            d.bootstrap_ipi,
            None,
            "doq",
        ),
        _ => bail!("unsupported DNS stamp protocol"),
    };

    // The upstream parser filters empty VLP entries. An empty pin list must be
    // exactly one zero byte: never normalize malformed entries into 'no pins'.
    let mut index = 10 + len;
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

    let bootstrap = if ips.is_empty() {
        Default::default()
    } else {
        super::bootstrap::Bootstrap::new(&ips.iter().map(ToString::to_string).collect::<Vec<_>>())?
    };
    ensure!(!hostname.contains('@'), "invalid stamp authority");
    let authority = hostname.parse::<http::uri::Authority>()?;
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
    let default_port = if protocol_name == "doh" { 443 } else { 853 };
    let (addr, port) = match addr {
        Some(Addr::SocketAddr(_)) => {
            let a = super::parse_addr(address, default_port)?;
            (Some(a), a.port())
        }
        Some(Addr::Port(p)) => (None, p),
        None => (None, default_port),
    };
    let port = stamped_port.unwrap_or(port);
    ensure!(port != 0, "invalid stamp port");
    let addr = addr
        .map(|a| SocketAddr::new(a.ip(), port))
        .or_else(|| host.parse().ok().map(|ip| SocketAddr::new(ip, port)));
    if let Some(a) = addr {
        safe(a)?;
    }

    Ok(ParsedSecure {
        protocol_name,
        addr,
        port,
        host,
        path,
        hashes,
        props,
        bootstrap,
    })
}

fn parse_props(raw: &[u8]) -> Result<Props> {
    let props_bytes: [u8; 8] = raw
        .get(1..9)
        .context("truncated DNS stamp props")?
        .try_into()
        .expect("8 bytes");
    Ok(Props::from_bits_truncate(u64::from_le_bytes(props_bytes)))
}

/// Decode a `sdns://` DNS stamp into structured metadata for UI, API, and catalog views.
///
/// Supports Plain (`0x00`), DNSCrypt (`0x01`), DoH (`0x02`), DoT (`0x03`), DoQ (`0x04`),
/// and Anonymized DNSCrypt Relay (`0x81`).
pub fn decode_stamp(spec: &str) -> Result<StampInfo> {
    let raw = decode_raw_stamp(spec)?;
    match raw[0] {
        0x00 => {
            let props = parse_props(&raw)?;
            let len = usize::from(*raw.get(9).context("missing stamp address")?);
            let address =
                std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
            ensure!(raw.len() == 10 + len, "trailing plain stamp data");
            let addr = super::parse_addr(address, 53)?;
            safe(addr)?;
            let addr_str = addr.to_string();
            Ok(StampInfo {
                protocol: "plain".to_owned(),
                display_name: addr_str.clone(),
                provider_name: None,
                addr: Some(addr_str),
                path: None,
                dnssec: props.contains(Props::DNSSEC),
                no_log: props.contains(Props::NO_LOGS),
                no_filter: props.contains(Props::NO_FILTER),
                has_pins: false,
                pin_count: 0,
            })
        }
        0x01 => {
            let props = parse_props(&raw)?;
            let resolver = dnscrypt::Resolver::from_stamp(spec)?;
            safe(resolver.addr)?;
            rustls::pki_types::DnsName::try_from(resolver.provider_name.as_ref())?;
            let provider_name = resolver.provider_name.into_owned();
            Ok(StampInfo {
                protocol: "dnscrypt".to_owned(),
                display_name: provider_name.clone(),
                provider_name: Some(provider_name),
                addr: Some(resolver.addr.to_string()),
                path: None,
                dnssec: props.contains(Props::DNSSEC),
                no_log: props.contains(Props::NO_LOGS),
                no_filter: props.contains(Props::NO_FILTER),
                has_pins: false,
                pin_count: 0,
            })
        }
        0x02..=0x04 => {
            let sec = parse_secure_fields(&raw, spec)?;
            let pin_count = sec.hashes.len();
            let addr_str = sec.addr.map(|a| a.to_string());
            let display_name = if !sec.host.is_empty() {
                sec.host.clone()
            } else {
                addr_str.clone().unwrap_or_default()
            };
            let provider_name = (!sec.host.is_empty()).then_some(sec.host);
            Ok(StampInfo {
                protocol: sec.protocol_name.to_owned(),
                display_name,
                provider_name,
                addr: addr_str,
                path: sec.path,
                dnssec: sec.props.contains(Props::DNSSEC),
                no_log: sec.props.contains(Props::NO_LOGS),
                no_filter: sec.props.contains(Props::NO_FILTER),
                has_pins: pin_count > 0,
                pin_count,
            })
        }
        0x81 => {
            let relay = dnscrypt::Relay::from_stamp(spec)?;
            safe(relay.addr)?;
            let addr_str = relay.addr.to_string();
            Ok(StampInfo {
                protocol: "dnscrypt-relay".to_owned(),
                display_name: addr_str.clone(),
                provider_name: None,
                addr: Some(addr_str),
                path: None,
                dnssec: false,
                no_log: false,
                no_filter: false,
                has_pins: false,
                pin_count: 0,
            })
        }
        _ => bail!("unsupported DNS stamp protocol"),
    }
}

fn encode_props(dnssec: bool, no_log: bool, no_filter: bool) -> [u8; 8] {
    let mut bits = 0u64;
    if dnssec {
        bits |= Props::DNSSEC.bits();
    }
    if no_log {
        bits |= Props::NO_LOGS.bits();
    }
    if no_filter {
        bits |= Props::NO_FILTER.bits();
    }
    bits.to_le_bytes()
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u8::try_from(bytes.len()).expect("DNS stamp field exceeds 255 bytes");
    buf.push(len);
    buf.extend_from_slice(bytes);
}

fn format_stamp_addr(addr: SocketAddr, default_port: u16) -> String {
    if addr.port() == default_port {
        match addr {
            SocketAddr::V4(v4) => v4.ip().to_string(),
            SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
        }
    } else {
        addr.to_string()
    }
}

/// Encode a DNSCrypt (`0x01`) `sdns://` stamp.
pub fn encode_dnscrypt_stamp(
    addr: SocketAddr,
    provider_name: &str,
    provider_pk: [u8; 32],
    dnssec: bool,
    no_log: bool,
    no_filter: bool,
) -> String {
    let mut buf = Vec::with_capacity(64 + provider_name.len());
    buf.push(0x01);
    buf.extend_from_slice(&encode_props(dnssec, no_log, no_filter));
    let addr_str = format_stamp_addr(addr, 443);
    push_lp(&mut buf, addr_str.as_bytes());
    push_lp(&mut buf, &provider_pk);
    push_lp(&mut buf, provider_name.as_bytes());
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(buf))
}

/// Encode an Anonymized DNSCrypt relay (`0x81`) `sdns://` stamp.
pub fn encode_dnscrypt_relay_stamp(addr: SocketAddr) -> String {
    let mut buf = Vec::with_capacity(32);
    buf.push(0x81);
    let addr_str = format_stamp_addr(addr, 443);
    push_lp(&mut buf, addr_str.as_bytes());
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(buf))
}

/// Encode a DNS-over-HTTPS (`0x02`) `sdns://` stamp without certificate pins.
pub fn encode_doh_stamp(
    addr: Option<SocketAddr>,
    host: &str,
    path: &str,
    dnssec: bool,
    no_log: bool,
    no_filter: bool,
) -> String {
    let mut buf = Vec::with_capacity(48 + host.len() + path.len());
    buf.push(0x02);
    buf.extend_from_slice(&encode_props(dnssec, no_log, no_filter));
    let addr_str = addr.map(|a| format_stamp_addr(a, 443)).unwrap_or_default();
    push_lp(&mut buf, addr_str.as_bytes());
    buf.push(0); // empty VLP pin list
    push_lp(&mut buf, host.as_bytes());
    push_lp(&mut buf, path.as_bytes());
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(buf))
}

/// Encode a DNS-over-TLS (`0x03`) `sdns://` stamp without certificate pins.
pub fn encode_dot_stamp(
    addr: Option<SocketAddr>,
    host: &str,
    dnssec: bool,
    no_log: bool,
    no_filter: bool,
) -> String {
    let mut buf = Vec::with_capacity(48 + host.len());
    buf.push(0x03);
    buf.extend_from_slice(&encode_props(dnssec, no_log, no_filter));
    let addr_str = addr.map(|a| format_stamp_addr(a, 853)).unwrap_or_default();
    push_lp(&mut buf, addr_str.as_bytes());
    buf.push(0); // empty VLP pin list
    push_lp(&mut buf, host.as_bytes());
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(buf))
}

/// Encode a DNS-over-QUIC (`0x04`) `sdns://` stamp without certificate pins.
pub fn encode_doq_stamp(
    addr: Option<SocketAddr>,
    host: &str,
    dnssec: bool,
    no_log: bool,
    no_filter: bool,
) -> String {
    let mut buf = Vec::with_capacity(48 + host.len());
    buf.push(0x04);
    buf.extend_from_slice(&encode_props(dnssec, no_log, no_filter));
    let addr_str = addr.map(|a| format_stamp_addr(a, 853)).unwrap_or_default();
    push_lp(&mut buf, addr_str.as_bytes());
    buf.push(0); // empty VLP pin list
    push_lp(&mut buf, host.as_bytes());
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(buf))
}

fn effective_relay_stamps(stamp: &str, provider_name: &str, cfg: &DnscryptConfig) -> Vec<String> {
    if let Some(route) = cfg
        .routes
        .get(stamp)
        .or_else(|| cfg.routes.get(provider_name))
    {
        if route.is_empty() || route.iter().any(|s| s.eq_ignore_ascii_case("direct")) {
            return Vec::new();
        }
        return route.clone();
    }
    cfg.relays.clone()
}

/// Resolve the Anonymized DNSCrypt relays applicable to a DNSCrypt resolver stamp.
///
/// Precedence:
/// 1. `cfg.routes` entry keyed by exact `stamp`.
/// 2. `cfg.routes` entry keyed by `provider_name`.
/// 3. Global `cfg.relays`.
///
/// A matching route that is empty or contains `"direct"` (case-insensitive) yields an
/// empty relay list (direct override; if `cfg.require_anonymized` is `true`, the built
/// `dnscrypt::Client` still enforces `require_relay(true)` and fails closed).
pub fn resolve_relays_for_stamp(
    stamp: &str,
    provider_name: &str,
    cfg: &DnscryptConfig,
) -> Result<Vec<dnscrypt::Relay>> {
    let stamps = effective_relay_stamps(stamp, provider_name, cfg);
    parse_relay_stamps(&stamps)
}

fn parse_relay_stamps(stamps: &[String]) -> Result<Vec<dnscrypt::Relay>> {
    if stamps.is_empty() || stamps.iter().any(|s| s.eq_ignore_ascii_case("direct")) {
        return Ok(Vec::new());
    }
    let mut relays = Vec::with_capacity(stamps.len());
    for s in stamps {
        let relay = dnscrypt::Relay::from_stamp(s)
            .with_context(|| format!("invalid DNSCrypt relay stamp: {s}"))?;
        safe(relay.addr)?;
        relays.push(relay);
    }
    Ok(relays)
}

fn dnscrypt_timeouts(timeout_ms: u64) -> dnscrypt::Timeouts {
    let mut t = dnscrypt::Timeouts::default();
    t.udp = Duration::from_millis(timeout_ms.clamp(500, 3_000));
    t.tcp = Duration::from_millis(timeout_ms.clamp(1_000, 10_000));
    t
}

fn build_dnscrypt_client(
    resolver: dnscrypt::Resolver,
    relays: Vec<dnscrypt::Relay>,
    require_anonymized: bool,
    cert_refresh_secs: u64,
    timeout_ms: u64,
) -> dnscrypt::Client {
    let mut builder = dnscrypt::Client::builder()
        .resolvers(vec![resolver])
        .require_relay(require_anonymized)
        .timeouts(dnscrypt_timeouts(timeout_ms))
        .cert_refresh(Duration::from_secs(cert_refresh_secs.max(300)));
    if !relays.is_empty() {
        builder = builder.relays(relays);
    }
    builder.build()
}

fn parse_target(stamp: &str, cfg: &DnscryptConfig, timeout_ms: u64) -> Result<Target> {
    let raw = decode_raw_stamp(stamp)?;
    if raw[0] == 0x00 {
        let len = usize::from(*raw.get(9).context("missing stamp address")?);
        let address = std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
        ensure!(raw.len() == 10 + len, "trailing plain stamp data");
        let addr = super::parse_addr(address, 53)?;
        safe(addr)?;
        return Ok(Target::Plain(addr));
    }
    match raw[0] {
        0x01 => {
            let resolver = dnscrypt::Resolver::from_stamp(stamp)?;
            safe(resolver.addr)?;
            rustls::pki_types::DnsName::try_from(resolver.provider_name.as_ref())?;
            let relays = resolve_relays_for_stamp(stamp, &resolver.provider_name, cfg)?;
            let client = build_dnscrypt_client(
                resolver,
                relays,
                cfg.require_anonymized,
                cfg.cert_refresh_secs,
                timeout_ms,
            );
            Ok(Target::Crypt {
                client,
                require_anonymized: cfg.require_anonymized,
            })
        }
        0x02..=0x04 => {
            let sec = parse_secure_fields(&raw, stamp)?;
            let connector = if sec.hashes.is_empty() {
                super::tls_connector()
            } else {
                connector(sec.hashes, webpki_roots::TLS_SERVER_ROOTS.to_vec())?
            };
            let protocol = match sec.protocol_name {
                "doh" => Protocol::Https(sec.path.unwrap_or_default()),
                "dot" => Protocol::Tls(PooledTls::new()),
                "doq" => Protocol::Quic,
                _ => unreachable!(),
            };
            Ok(Target::Secure {
                addr: sec.addr,
                port: sec.port,
                host: sec.host,
                protocol,
                connector,
            })
        }
        _ => bail!("unsupported DNS stamp protocol"),
    }
}

fn safe(addr: SocketAddr) -> Result<()> {
    ensure!(
        warren_config::upstream_spec::safe_socket_addr(addr),
        "invalid stamp destination {addr}"
    );
    Ok(())
}

static TARGETS: LazyLock<Cache<TargetKey, Arc<Target>>> = LazyLock::new(|| Cache::new(128));
static DNSCRYPT_TARGETS: LazyLock<std::sync::Mutex<Vec<Weak<Target>>>> =
    LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

fn register_dnscrypt_target(target: &Arc<Target>) {
    let mut guard = match DNSCRYPT_TARGETS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.retain(|w| w.strong_count() > 0);
    let weak = Arc::downgrade(target);
    if !guard.iter().any(|existing| Weak::ptr_eq(existing, &weak)) {
        guard.push(weak);
    }
}

fn target_key(
    stamp: &str,
    bootstrap: &[String],
    cfg: &DnscryptConfig,
    timeout_ms: u64,
) -> TargetKey {
    let relays = dnscrypt::Resolver::from_stamp(stamp)
        .ok()
        .map(|r| effective_relay_stamps(stamp, &r.provider_name, cfg))
        .unwrap_or_default();
    TargetKey {
        stamp: stamp.to_owned(),
        bootstrap: bootstrap.to_vec(),
        relays,
        require_anonymized: cfg.require_anonymized,
        cert_refresh_secs: cfg.cert_refresh_secs.max(300),
        timeout_ms,
    }
}

fn target_with_config(
    stamp: &str,
    bootstrap: &[String],
    cfg: &DnscryptConfig,
    timeout_ms: u64,
) -> Result<Arc<Target>> {
    let key = target_key(stamp, bootstrap, cfg, timeout_ms);
    TARGETS.get_or_insert_with(&key, || {
        let built = Arc::new(parse_target(stamp, cfg, timeout_ms)?);
        if matches!(&*built, Target::Crypt { .. }) {
            register_dnscrypt_target(&built);
        }
        Ok(built)
    })
}

fn target(stamp: &str) -> Result<Arc<Target>> {
    target_with_config(
        stamp,
        &[],
        &DnscryptConfig::default(),
        DEFAULT_STAMP_TIMEOUT_MS,
    )
}

fn validate_and_extract_bootstrap(
    stamp: &str,
    cfg: &DnscryptConfig,
) -> Result<Option<(String, u16, super::bootstrap::Bootstrap)>> {
    let raw = decode_raw_stamp(stamp)?;
    match raw[0] {
        0x00 => {
            let len = usize::from(*raw.get(9).context("missing stamp address")?);
            let address =
                std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
            ensure!(raw.len() == 10 + len, "trailing plain stamp data");
            let addr = super::parse_addr(address, 53)?;
            safe(addr)?;
            Ok(None)
        }
        0x01 => {
            let resolver = dnscrypt::Resolver::from_stamp(stamp)?;
            safe(resolver.addr)?;
            rustls::pki_types::DnsName::try_from(resolver.provider_name.as_ref())?;
            let _ = resolve_relays_for_stamp(stamp, &resolver.provider_name, cfg)?;
            Ok(None)
        }
        0x02..=0x04 => {
            let sec = parse_secure_fields(&raw, stamp)?;
            if sec.addr.is_none() {
                Ok(Some((sec.host, sec.port, sec.bootstrap)))
            } else {
                Ok(None)
            }
        }
        _ => bail!("unsupported DNS stamp protocol"),
    }
}

pub(super) fn bootstrap_host(
    stamp: &str,
) -> Result<Option<(String, u16, super::bootstrap::Bootstrap)>> {
    validate_and_extract_bootstrap(stamp, &DnscryptConfig::default())
}

pub(super) fn bootstrap_host_with_config(
    stamp: &str,
    _bootstrap: &[String],
    cfg: &DnscryptConfig,
    _timeout_ms: u64,
) -> Result<Option<(String, u16, super::bootstrap::Bootstrap)>> {
    validate_and_extract_bootstrap(stamp, cfg)
}

pub(super) async fn query_at(stamp: &str, addr: SocketAddr, req: &Message) -> Result<Message> {
    safe(addr)?;
    match &*target(stamp)? {
        Target::Secure {
            addr: None,
            port,
            host,
            protocol,
            connector,
            ..
        } if addr.port() == *port => protocol.exchange(stamp, addr, host, req, connector).await,
        _ => bail!("not a matching hostname stamp"),
    }
}

impl Protocol {
    async fn exchange(
        &self,
        stamp: &str,
        addr: SocketAddr,
        host: &str,
        req: &Message,
        connector: &TlsConnector,
    ) -> Result<Message> {
        match self {
            Self::Https(path) => super::doh::query(addr, host, path, req, connector.clone()).await,
            Self::Quic => {
                super::quic_client::exchange(addr, host, None, req, connector.config()).await
            }
            Self::Tls(pool) => {
                let mut bytes = req.to_vec()?;
                ensure!(bytes.len() >= 12, "DNS request shorter than header");
                let txid = super::random_txid()?;
                bytes[..2].copy_from_slice(&txid.to_be_bytes());

                let ttl = super::idle_timeout();
                let cached = {
                    let mut guard = pool.conn.lock().await;
                    guard.take().and_then(|(cached_addr, stream, at)| {
                        if cached_addr == addr && !ttl.is_zero() && at.elapsed() < ttl {
                            Some(stream)
                        } else {
                            None
                        }
                    })
                };
                if let Some(mut tls) = cached {
                    match super::stream_exchange(&mut tls, &bytes).await {
                        Ok(wire) => {
                            warren_observability::metrics::global().upstream_conn_reused(stamp);
                            if !ttl.is_zero() {
                                *pool.conn.lock().await = Some((addr, tls, Instant::now()));
                            }
                            return super::check_with_id(req, txid, Message::from_vec(&wire)?);
                        }
                        Err(e) => {
                            tracing::debug!(
                                upstream = %stamp,
                                "pooled DoT stamp connection dead, reconnecting: {e:#}"
                            );
                        }
                    }
                }

                let tcp = TcpStream::connect(addr).await?;
                let mut tls = Box::new(
                    connector
                        .connect(ServerName::try_from(host.to_owned())?, tcp)
                        .await?,
                );
                warren_observability::metrics::global().upstream_conn_opened(stamp);
                let wire = super::stream_exchange(&mut tls, &bytes).await?;
                if !ttl.is_zero() {
                    *pool.conn.lock().await = Some((addr, tls, Instant::now()));
                }
                super::check_with_id(req, txid, Message::from_vec(&wire)?)
            }
        }
    }
}

pub(super) async fn exchange(
    stamp: &str,
    bootstrap: &[String],
    cfg: &DnscryptConfig,
    timeout_ms: u64,
    req: &Message,
) -> Result<Message> {
    let target = target_with_config(stamp, bootstrap, cfg, timeout_ms)?;
    match &*target {
        Target::Plain(addr) => Box::pin(super::Upstream::udp(*addr).literal_query(req)).await,
        Target::Crypt { client, .. } => super::check(
            req,
            Message::from_vec(&client.raw_query(&req.to_vec()?).await?)?,
        ),
        Target::Secure {
            addr,
            host,
            protocol,
            connector,
            ..
        } => {
            let addr = addr.context("hostname stamp requires configured bootstrap")?;
            protocol.exchange(stamp, addr, host, req, connector).await
        }
    }
}

#[cfg(test)]
pub(super) async fn query(stamp: &str, req: &Message) -> Result<Message> {
    exchange(
        stamp,
        &[],
        &DnscryptConfig::default(),
        DEFAULT_STAMP_TIMEOUT_MS,
        req,
    )
    .await
}

fn status_from_client(
    st: dnscrypt::ClientStatus,
    require_anonymized: bool,
) -> DnscryptUpstreamStatus {
    DnscryptUpstreamStatus {
        provider_name: st.provider_name,
        resolver_addr: st.resolver_addr.to_string(),
        anonymized: st.anonymized,
        require_anonymized,
        configured_relays: st
            .configured_relays
            .into_iter()
            .map(|a| a.to_string())
            .collect(),
        active_relay: st.active_relay.map(|a| a.to_string()),
        cert_serial: st.cert_serial,
        cipher_suite: st.cipher_suite.map(str::to_owned),
        cert_ts_start: st.cert_ts_start,
        cert_ts_end: st.cert_ts_end,
        last_refreshed_unix: st.last_refreshed_unix,
        last_error: st.last_error,
    }
}

/// Return live DNSCrypt status for `spec` if it is a DNSCrypt (`0x01`) `sdns://` stamp.
///
/// Uses the live cached `dnscrypt::Client::status()` when active, or synthesizes an
/// uninitialized status from decoded stamp metadata + configured relays before the
/// first query has run.
pub fn dnscrypt_status_for(
    spec: &str,
    bootstrap: &[String],
    cfg: &DnscryptConfig,
    timeout_ms: u64,
) -> Option<DnscryptUpstreamStatus> {
    if !spec.starts_with("sdns://") {
        return None;
    }
    let resolver = dnscrypt::Resolver::from_stamp(spec).ok()?;
    let key = target_key(spec, bootstrap, cfg, timeout_ms);
    if let Some(cached) = TARGETS.get(&key)
        && let Target::Crypt {
            client,
            require_anonymized,
        } = &*cached
    {
        return Some(status_from_client(client.status(), *require_anonymized));
    }

    let relay_stamps = effective_relay_stamps(spec, &resolver.provider_name, cfg);
    let mut configured_relays = Vec::with_capacity(relay_stamps.len());
    let mut last_error = None;
    for s in &relay_stamps {
        match dnscrypt::Relay::from_stamp(s) {
            Ok(r) => configured_relays.push(r.addr.to_string()),
            Err(e) => {
                configured_relays.push(s.clone());
                if last_error.is_none() {
                    last_error = Some(format!("invalid relay stamp: {e}"));
                }
            }
        }
    }

    Some(DnscryptUpstreamStatus {
        provider_name: resolver.provider_name.into_owned(),
        resolver_addr: resolver.addr.to_string(),
        anonymized: false,
        require_anonymized: cfg.require_anonymized,
        configured_relays,
        active_relay: None,
        cert_serial: None,
        cipher_suite: None,
        cert_ts_start: None,
        cert_ts_end: None,
        last_refreshed_unix: None,
        last_error,
    })
}

/// Proactively refresh certificates across all live cached DNSCrypt clients.
///
/// Returns `(refreshed_or_ok, errors)`.
pub async fn refresh_dnscrypt_certs(force: bool) -> (usize, usize) {
    let clients: Vec<dnscrypt::Client> = {
        let mut guard = match DNSCRYPT_TARGETS.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.retain(|w| w.strong_count() > 0);
        guard
            .iter()
            .filter_map(|w| w.upgrade())
            .filter_map(|t| match &*t {
                Target::Crypt { client, .. } => Some(client.clone()),
                _ => None,
            })
            .collect()
    };

    let mut ok = 0usize;
    let mut errs = 0usize;
    for client in clients {
        match client.refresh_cert(force).await {
            Ok(_) => ok += 1,
            Err(e) => {
                tracing::warn!(error = %e, "DNSCrypt certificate refresh failed");
                errs += 1;
            }
        }
    }
    (ok, errs)
}

/// Run an ephemeral DNSCrypt certificate handshake probe against `stamp` using the
/// provided anonymized `relays` and `require_anonymized` policy.
pub async fn probe_dnscrypt(
    stamp: &str,
    relays: &[String],
    require_anonymized: bool,
    timeout_ms: u64,
) -> Result<DnscryptProbeResult> {
    let info = decode_stamp(stamp)?;
    ensure!(
        info.protocol == "dnscrypt",
        "expected a DNSCrypt (0x01) stamp, got {}",
        info.protocol
    );
    let resolver = dnscrypt::Resolver::from_stamp(stamp)?;
    safe(resolver.addr)?;
    let parsed_relays = parse_relay_stamps(relays)?;
    let clamped_ms = timeout_ms.clamp(500, 10_000);
    let client =
        build_dnscrypt_client(resolver, parsed_relays, require_anonymized, 300, clamped_ms);
    let started = Instant::now();
    let client_status =
        tokio::time::timeout(Duration::from_millis(clamped_ms), client.refresh_cert(true))
            .await
            .map_err(|_| anyhow::anyhow!("DNSCrypt handshake timed out after {clamped_ms} ms"))??;
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(DnscryptProbeResult {
        info,
        status: status_from_client(client_status, require_anonymized),
        latency_ms,
    })
}

#[derive(Debug)]
struct Pins {
    hashes: Vec<[u8; 32]>,
    roots: Vec<TrustAnchor<'static>>,
}

// ring is kept for static musl cross-compilation
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn connector(hashes: Vec<[u8; 32]>, roots: Vec<TrustAnchor<'static>>) -> Result<TlsConnector> {
    let cfg = ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pins { hashes, roots }))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

impl Pins {
    fn matches(&self, der: &[u8]) -> bool {
        x509_parser::parse_x509_certificate(der).is_ok_and(|(rest, cert)| {
            rest.is_empty()
                && self
                    .hashes
                    .contains(&Sha256::digest(cert.tbs_certificate.as_ref()).into())
        })
    }
}

impl ServerCertVerifier for Pins {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let map = |e: webpki::Error| {
            rustls::Error::General(format!("stamp certificate verification: {e}"))
        };
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(map)?;
        cert.verify_is_valid_for_subject_name(name).map_err(map)?;
        let leaf_matches = self.matches(leaf);
        cert.verify_for_usage(
            ring_provider().signature_verification_algorithms.all,
            &self.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(&|path| {
                if leaf_matches
                    || path
                        .intermediate_certificates()
                        .any(|c| self.matches(&c.der()))
                {
                    Ok(())
                } else {
                    Err(webpki::Error::UnknownIssuer)
                }
            }),
        )
        .map_err(map)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &ring_provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &ring_provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RecordType},
    };
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    fn crypt_stamp(addr: SocketAddr, key: &[u8; 32], provider: &str) -> String {
        encode_dnscrypt_stamp(addr, provider, *key, false, false, false)
    }

    /// Minimal loopback Anonymized DNSCrypt UDP relay matching the specification
    /// (`0xffffffffffffffff0000` + IPv6-mapped IP + big-endian port + payload).
    async fn spawn_loopback_relay(bind: &str) -> (SocketAddr, Arc<AtomicUsize>) {
        const ANON_MAGIC: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00];
        let sock = UdpSocket::bind(bind).await.unwrap();
        let addr = sock.local_addr().unwrap();
        let forwarded = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&forwarded);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok((len, client)) = sock.recv_from(&mut buf).await {
                let pkt = &buf[..len];
                if pkt.len() <= 28 || pkt[..10] != ANON_MAGIC {
                    continue;
                }
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[10..26]).unwrap());
                let port = u16::from_be_bytes([pkt[26], pkt[27]]);
                let target = SocketAddr::new(ip.to_canonical(), port);
                let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                upstream.connect(target).await.unwrap();
                upstream.send(&pkt[28..]).await.unwrap();
                let mut rbuf = vec![0u8; 8192];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), upstream.recv(&mut rbuf)).await
                {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.send_to(&rbuf[..n], client).await;
                }
            }
        });
        (addr, forwarded)
    }

    #[test]
    fn decode_stamp_all_protocols_and_props() {
        // Plain (0x00)
        let mut plain_wire = vec![0x00];
        plain_wire.extend_from_slice(&encode_props(true, true, false));
        push_lp(&mut plain_wire, b"9.9.9.9:5353");
        let plain_stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(plain_wire));
        let info = decode_stamp(&plain_stamp).unwrap();
        assert_eq!(info.protocol, "plain");
        assert_eq!(info.display_name, "9.9.9.9:5353");
        assert_eq!(info.addr.as_deref(), Some("9.9.9.9:5353"));
        assert!(info.dnssec);
        assert!(info.no_log);
        assert!(!info.no_filter);
        assert!(!info.has_pins);

        // DNSCrypt (0x01)
        let dc_stamp = encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [0x42; 32],
            true,
            true,
            false,
        );
        let info = decode_stamp(&dc_stamp).unwrap();
        assert_eq!(info.protocol, "dnscrypt");
        assert_eq!(info.display_name, "2.dnscrypt-cert.quad9.net");
        assert_eq!(
            info.provider_name.as_deref(),
            Some("2.dnscrypt-cert.quad9.net")
        );
        assert_eq!(info.addr.as_deref(), Some("9.9.9.9:8443"));
        assert!(info.dnssec && info.no_log && !info.no_filter);

        // DoH (0x02) with 1 pin
        let mut doh_pinned = vec![0x02];
        doh_pinned.extend_from_slice(&encode_props(true, true, true));
        push_lp(&mut doh_pinned, b"1.1.1.1");
        doh_pinned.push(32); // single 32-byte hash (no continuation bit)
        doh_pinned.extend_from_slice(&[0xaa; 32]);
        push_lp(&mut doh_pinned, b"cloudflare-dns.com");
        push_lp(&mut doh_pinned, b"/dns-query");
        let doh_stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(doh_pinned));
        let info = decode_stamp(&doh_stamp).unwrap();
        assert_eq!(info.protocol, "doh");
        assert_eq!(info.display_name, "cloudflare-dns.com");
        assert_eq!(info.addr.as_deref(), Some("1.1.1.1:443"));
        assert_eq!(info.path.as_deref(), Some("/dns-query"));
        assert!(info.dnssec && info.no_log && info.no_filter);
        assert!(info.has_pins);
        assert_eq!(info.pin_count, 1);

        // DoT (0x03)
        let dot_stamp = encode_dot_stamp(
            Some("9.9.9.9:853".parse().unwrap()),
            "dns.quad9.net",
            true,
            true,
            false,
        );
        let info = decode_stamp(&dot_stamp).unwrap();
        assert_eq!(info.protocol, "dot");
        assert_eq!(info.display_name, "dns.quad9.net");
        assert_eq!(info.addr.as_deref(), Some("9.9.9.9:853"));
        assert_eq!(info.path, None);
        assert!(!info.has_pins);

        // DoQ (0x04)
        let doq_stamp = encode_doq_stamp(
            Some("94.140.14.140:853".parse().unwrap()),
            "unfiltered.adguard-dns.com",
            true,
            true,
            true,
        );
        let info = decode_stamp(&doq_stamp).unwrap();
        assert_eq!(info.protocol, "doq");
        assert_eq!(info.display_name, "unfiltered.adguard-dns.com");
        assert_eq!(info.addr.as_deref(), Some("94.140.14.140:853"));
        assert!(info.no_filter);

        // Anonymized DNSCrypt Relay (0x81)
        let relay_stamp = encode_dnscrypt_relay_stamp("137.74.223.234:443".parse().unwrap());
        let info = decode_stamp(&relay_stamp).unwrap();
        assert_eq!(info.protocol, "dnscrypt-relay");
        assert_eq!(info.display_name, "137.74.223.234:443");
        assert_eq!(info.addr.as_deref(), Some("137.74.223.234:443"));
        assert_eq!(info.provider_name, None);

        // ODoH target (0x05) is rejected cleanly as unsupported
        let mut odoh = vec![0x05, 0, 0, 0, 0, 0, 0, 0, 0];
        push_lp(&mut odoh, b"odoh.example.com");
        push_lp(&mut odoh, b"/dns-query");
        let odoh_stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(odoh));
        assert!(decode_stamp(&odoh_stamp).is_err());
    }

    #[test]
    fn resolve_relays_for_stamp_precedence() {
        let global_relay = encode_dnscrypt_relay_stamp("192.0.2.10:443".parse().unwrap());
        let provider_relay = encode_dnscrypt_relay_stamp("192.0.2.20:443".parse().unwrap());
        let stamp_relay = encode_dnscrypt_relay_stamp("192.0.2.30:443".parse().unwrap());
        let resolver_stamp = encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [0x11; 32],
            true,
            true,
            false,
        );

        // 1. Global fallback
        let mut cfg = DnscryptConfig {
            relays: vec![global_relay.clone()],
            ..Default::default()
        };
        let resolved =
            resolve_relays_for_stamp(&resolver_stamp, "2.dnscrypt-cert.quad9.net", &cfg).unwrap();
        assert_eq!(
            resolved,
            vec![dnscrypt::Relay::new("192.0.2.10:443".parse().unwrap())]
        );

        // 2. Per-provider-name override
        cfg.routes.insert(
            "2.dnscrypt-cert.quad9.net".to_owned(),
            vec![provider_relay.clone()],
        );
        let resolved =
            resolve_relays_for_stamp(&resolver_stamp, "2.dnscrypt-cert.quad9.net", &cfg).unwrap();
        assert_eq!(
            resolved,
            vec![dnscrypt::Relay::new("192.0.2.20:443".parse().unwrap())]
        );

        // 3. Exact stamp override beats provider-name override
        cfg.routes
            .insert(resolver_stamp.clone(), vec![stamp_relay.clone()]);
        let resolved =
            resolve_relays_for_stamp(&resolver_stamp, "2.dnscrypt-cert.quad9.net", &cfg).unwrap();
        assert_eq!(
            resolved,
            vec![dnscrypt::Relay::new("192.0.2.30:443".parse().unwrap())]
        );

        // 4. Case-insensitive "direct" override returns empty
        cfg.routes
            .insert(resolver_stamp.clone(), vec!["DIRECT".to_owned()]);
        let resolved =
            resolve_relays_for_stamp(&resolver_stamp, "2.dnscrypt-cert.quad9.net", &cfg).unwrap();
        assert!(resolved.is_empty());

        // 5. Empty route list override returns empty
        cfg.routes.insert(resolver_stamp.clone(), Vec::new());
        let resolved =
            resolve_relays_for_stamp(&resolver_stamp, "2.dnscrypt-cert.quad9.net", &cfg).unwrap();
        assert!(resolved.is_empty());
    }

    #[tokio::test]
    async fn dnscrypt_loopback_authenticates_provider_and_preserves_transaction() {
        let (resolver, domain, ips) = dnscrypt::loopback_resolver().await;
        let stamp = crypt_stamp(
            resolver.addr,
            &resolver.provider_pk,
            &resolver.provider_name,
        );
        let mut req = Message::query();
        req.metadata.id = 0x7afe;
        req.add_query(Query::query(
            Name::from_ascii(format!("{domain}.")).unwrap(),
            RecordType::A,
        ));
        let response = query(&stamp, &req).await.unwrap();
        assert_eq!(response.metadata.id, req.metadata.id);
        assert_eq!(
            response
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .collect::<Vec<_>>(),
            ips.into_iter()
                .filter(|ip| ip.is_ipv4())
                .collect::<Vec<_>>()
        );
        let wrong = crypt_stamp(resolver.addr, &[0; 32], &resolver.provider_name);
        assert!(query(&wrong, &req).await.is_err());
    }

    #[tokio::test]
    async fn dnscrypt_anonymized_relay_end_to_end_status_and_probe() {
        let (resolver, domain, ips) = dnscrypt::loopback_resolver().await;
        let (relay_addr, forwarded) = spawn_loopback_relay("127.0.0.2:0").await;
        let stamp = encode_dnscrypt_stamp(
            resolver.addr,
            &resolver.provider_name,
            resolver.provider_pk,
            true,
            true,
            true,
        );
        let relay_stamp = encode_dnscrypt_relay_stamp(relay_addr);
        let cfg = DnscryptConfig {
            relays: vec![relay_stamp.clone()],
            require_anonymized: true,
            ..Default::default()
        };

        // Pre-query status still returns decoded metadata + configured relay.
        let pre = dnscrypt_status_for(&stamp, &[], &cfg, 2_000).unwrap();
        assert_eq!(pre.provider_name, resolver.provider_name.as_ref());
        assert_eq!(pre.configured_relays, vec![relay_addr.to_string()]);
        assert!(!pre.anonymized);
        assert!(pre.require_anonymized);
        assert!(pre.cert_serial.is_none());

        // Live exchange routes through the relay and updates cached status.
        let mut req = Message::query();
        req.metadata.id = 0x1234;
        req.add_query(Query::query(
            Name::from_ascii(format!("{domain}.")).unwrap(),
            RecordType::A,
        ));
        let response = exchange(&stamp, &[], &cfg, 2_000, &req).await.unwrap();
        assert_eq!(response.metadata.id, req.metadata.id);
        assert_eq!(
            response
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .collect::<Vec<_>>(),
            ips.into_iter()
                .filter(|ip| ip.is_ipv4())
                .collect::<Vec<_>>()
        );
        assert!(
            forwarded.load(Ordering::SeqCst) >= 2,
            "both cert fetch and DNS query should flow through relay"
        );

        let live = dnscrypt_status_for(&stamp, &[], &cfg, 2_000).unwrap();
        assert!(live.anonymized);
        assert!(live.require_anonymized);
        assert_eq!(
            live.active_relay.as_deref(),
            Some(relay_addr.to_string().as_str())
        );
        assert!(live.cert_serial.is_some());
        assert!(live.cipher_suite.is_some());
        assert!(live.last_refreshed_unix.is_some());

        // Proactive refresh refreshes cached clients (other parallel unit tests may
        // have registered intentionally-invalid mock clients in the shared cache, so
        // assert our live client refreshed cleanly and forwarded another cert fetch).
        let before_refresh = forwarded.load(Ordering::SeqCst);
        let (ok, _errs) = refresh_dnscrypt_certs(true).await;
        assert!(ok >= 1);
        assert!(
            forwarded.load(Ordering::SeqCst) > before_refresh,
            "forced refresh must re-fetch cert via relay"
        );

        // Ephemeral probe succeeds via relay.
        let probe = probe_dnscrypt(&stamp, &[relay_stamp], true, 2_000)
            .await
            .unwrap();
        assert_eq!(probe.info.protocol, "dnscrypt");
        assert!(probe.status.anonymized);
        assert!(probe.status.cert_serial.is_some());
        assert!(probe.latency_ms >= 0.0);

        // require_anonymized = true with empty/direct relays fails closed.
        let mut direct_cfg = cfg.clone();
        direct_cfg
            .routes
            .insert(stamp.clone(), vec!["direct".to_owned()]);
        assert!(
            exchange(&stamp, &[], &direct_cfg, 2_000, &req)
                .await
                .is_err()
        );
        assert!(probe_dnscrypt(&stamp, &[], true, 2_000).await.is_err());
    }

    #[tokio::test]
    async fn dot_stamp_pools_tls_connection_and_reconnects_on_eof() {
        let ck = rcgen::generate_simple_self_signed(vec!["dot-stamp.test".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(ring_provider());
        let srv = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let cli = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(cli));

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let acc = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                acc.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut s = acceptor.accept(tcp).await.unwrap();
                    // Close connection after 2 answers to force pooled reconnect.
                    for _ in 0..2 {
                        let Ok(len) = s.read_u16().await else { return };
                        let mut buf = vec![0u8; len as usize];
                        s.read_exact(&mut buf).await.unwrap();
                        let req = Message::from_vec(&buf).unwrap();
                        let resp = req.into_response().to_vec().unwrap();
                        s.write_u16(resp.len() as u16).await.unwrap();
                        s.write_all(&resp).await.unwrap();
                        s.flush().await.unwrap();
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let protocol = Protocol::Tls(PooledTls::new());
        let stamp_label = encode_dot_stamp(Some(addr), "dot-stamp.test", true, true, true);
        let mk_req = |id: u16| {
            let mut m = Message::query();
            m.metadata.id = id;
            m
        };

        assert_eq!(
            protocol
                .exchange(
                    &stamp_label,
                    addr,
                    "dot-stamp.test",
                    &mk_req(1),
                    &tls_connector
                )
                .await
                .unwrap()
                .metadata
                .id,
            1
        );
        assert_eq!(
            protocol
                .exchange(
                    &stamp_label,
                    addr,
                    "dot-stamp.test",
                    &mk_req(2),
                    &tls_connector
                )
                .await
                .unwrap()
                .metadata
                .id,
            2
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "first two queries must reuse one pooled TLS connection"
        );

        // Server closed after 2 answers; 3rd query must transparently reconnect once.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            protocol
                .exchange(
                    &stamp_label,
                    addr,
                    "dot-stamp.test",
                    &mk_req(3),
                    &tls_connector
                )
                .await
                .unwrap()
                .metadata
                .id,
            3
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(
            protocol
                .exchange(
                    &stamp_label,
                    addr,
                    "dot-stamp.test",
                    &mk_req(4),
                    &tls_connector
                )
                .await
                .unwrap()
                .metadata
                .id,
            4
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn doh_pins_bind_validated_chain_and_identity() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let ca = |name: &str| {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, name);
            (params, KeyPair::generate().unwrap())
        };
        let (root, key) = ca("root");
        let anchor = root.self_signed(&key).unwrap();
        let issuer = Issuer::new(root, key);
        let (sub, key) = ca("intermediate");
        let intermediate = sub.signed_by(&key, &issuer).unwrap();
        let cert = CertificateParams::new(vec!["resolver.test".to_owned()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &Issuer::new(sub, key))
            .unwrap()
            .der()
            .clone();
        let unrelated = rcgen::generate_simple_self_signed(vec!["unrelated.test".into()])
            .unwrap()
            .cert
            .der()
            .clone();
        let digest = |der: &CertificateDer<'_>| -> [u8; 32] {
            Sha256::digest(
                x509_parser::parse_x509_certificate(der)
                    .unwrap()
                    .1
                    .tbs_certificate
                    .as_ref(),
            )
            .into()
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(anchor.der().clone()).unwrap();
        for (host, pin, expected) in [
            ("resolver.test", digest(&cert), true),
            ("resolver.test", digest(intermediate.der()), true),
            ("wrong.test", digest(&cert), false),
            ("resolver.test", digest(&unrelated), false),
            ("resolver.test", Sha256::digest(&*cert).into(), false),
        ] {
            let verifier = Pins {
                hashes: vec![pin],
                roots: roots.roots.clone(),
            };
            let accepted = verifier
                .verify_server_cert(
                    &cert,
                    &[unrelated.clone(), intermediate.der().clone()],
                    &ServerName::try_from(host).unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .is_ok();
            assert_eq!(accepted, expected, "{host}, {}", hex::encode(pin));
        }
    }

    #[test]
    fn malformed_doh_stamps_never_downgrade_to_unpinned() {
        let make = |pins: &[u8]| {
            let mut wire = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            wire.extend_from_slice(pins);
            wire.extend_from_slice(b"\x0dresolver.test\x04/dns");
            format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire))
        };
        assert_eq!(
            bootstrap_host(&make(&[0])).unwrap(),
            Some(("resolver.test".into(), 443, Default::default()))
        );
        for malformed in [&[0x80, 0][..], &[31, 0], &[0xa0, 0], &[]] {
            assert!(super::super::Upstream::parse(&make(malformed)).is_err());
        }
    }

    #[test]
    fn stamp_bootstrap_is_literal_and_optional_only_with_another_source() {
        use crate::Upstream;
        for family in [2, 3, 4] {
            let make = |list: &[u8]| {
                let mut wire = vec![family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                wire.extend_from_slice(b"\x0dresolver.test");
                if family == 2 {
                    wire.extend_from_slice(b"\x04/dns");
                }
                wire.extend_from_slice(list);
                format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire))
            };
            let Upstream::Named {
                port, bootstrap, ..
            } = Upstream::parse_with_bootstrap(&make(b"\x89127.0.0.1\x05[::1]"), &[]).unwrap()
            else {
                panic!()
            };
            assert_eq!(port, if family == 2 { 443 } else { 853 });
            assert_eq!(
                bootstrap,
                crate::bootstrap::Bootstrap::new(&["127.0.0.1".into(), "::1".into()]).unwrap()
            );
            assert!(Upstream::parse_with_bootstrap(&make(&[]), &[]).is_err());
            assert!(Upstream::parse_with_bootstrap(&make(&[]), &["127.0.0.1".into()]).is_ok());
            for invalid in [
                b"\x070.0.0.0".as_slice(),
                b"\x09localhost",
                b"\x89127.0.0.1",
            ] {
                assert!(Upstream::parse(&make(invalid)).is_err());
            }
        }
    }

    #[test]
    fn plain_stamp_requires_a_safe_literal_destination() {
        for (address, expected) in [
            ("127.0.0.1", Some("127.0.0.1:53")),
            ("[::1]:5300", Some("[::1]:5300")),
            ("localhost", None),
            ("0.0.0.0", None),
        ] {
            let mut wire = vec![0; 9];
            wire.push(address.len() as u8);
            wire.extend_from_slice(address.as_bytes());
            let parsed = parse_target(
                &format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire)),
                &DnscryptConfig::default(),
                DEFAULT_STAMP_TIMEOUT_MS,
            );
            match expected {
                Some(a) => {
                    assert!(matches!(parsed, Ok(Target::Plain(addr)) if addr == a.parse().unwrap()))
                }
                None => assert!(parsed.is_err()),
            }
        }
    }
}
