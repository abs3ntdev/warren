//! Encrypted client-facing DNS: DNS-over-TLS (RFC 7858), DNS-over-HTTPS (RFC 8484, HTTP/1.1 + HTTP/2)
//! and DNS-over-QUIC (RFC 9250).
//!
//! Certificates come from PEM files (polled for changes and hot swapped) or from ACME DNS-01 via
//! Cloudflare ([`crate::tls_listen::acme`]), stored under `state_dir/acme` and renewed
//! `renew_before_days` before expiry. All listeners share one [`CertStore`], so a new certificate
//! applies to the next handshake without rebinding. The client IP handed to the pipeline (ACL,
//! blocking group) is the transport peer address. Listeners are bound at start; changing
//! `server.tls` needs a restart.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwapOption;
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

use crate::metrics::Transport;
use crate::pipeline::Resolver;

pub mod acme;

/// Maximum concurrent client connections per encrypted listener (DoT, DoH, DoQ).
const MAX_TLS_CONNS: usize = 1024;
/// Maximum concurrent bidirectional streams per DoQ / DoH3 connection.
const MAX_DOQ_STREAMS_PER_CONN: u32 = 100;
/// Maximum concurrent pipelined queries per DoT connection (RFC 7858 §3.3).
const MAX_DOT_INFLIGHT_PER_CONN: usize = 64;
/// RFC 8467 §4.1 response padding block length for encrypted transports.
const EDNS_PADDING_BLOCK: usize = 468;
/// Handshake deadline for DoT, DoH and DoQ.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// RFC 7858 idle timeout between DoT queries on an open connection.
const DOT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-frame body read / response write timeout for DoT.
const DOT_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-request POST body read timeout for DoH.
const DOH_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle timeout for DoH connections with zero in-flight requests.
const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Per-stream read / write timeout for DoQ.
const DOQ_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum valid DNS header length (RFC 1035).
const MIN_DNS_MSG_LEN: usize = 12;

/// RFC 9462 Discovery of Designated Resolvers (`_dns.resolver.arpa` SVCB synthesis).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DdrConfig {
    pub enabled: bool,
    /// Designated resolver target hostname (e.g. `dns.example.com`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// IPv4 address hints (`ipv4hint`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<std::net::Ipv4Addr>,
    /// IPv6 address hints (`ipv6hint`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<std::net::Ipv6Addr>,
    /// Advertised DoT port (defaults to the first `dot_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dot_port: Option<u16>,
    /// Advertised DoH port (defaults to the first `doh_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_port: Option<u16>,
    /// Advertised DoQ port (defaults to the first `doq_listen` port when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doq_port: Option<u16>,
    /// Advertised DoH URI template path (defaults to `doh_path` + `{?dns}`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
    /// TTL for synthesized `_dns.resolver.arpa` SVCB records (default 3600).
    pub ttl: u32,
}

impl Default for DdrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            dot_port: None,
            doh_port: None,
            doq_port: None,
            doh_path: None,
            ttl: 3600,
        }
    }
}

impl DdrConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `server.tls`: encrypted listeners and their certificate source.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// DNS-over-TLS listen addresses, e.g. `["0.0.0.0:853"]`.
    #[serde(default)]
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listen addresses (HTTP/1.1 and HTTP/2 over TLS), e.g. `["0.0.0.0:443"]`.
    #[serde(default)]
    pub doh_listen: Vec<SocketAddr>,
    /// DoH request path (GET `?dns=` and POST `application/dns-message`).
    #[serde(default = "default_doh_path")]
    pub doh_path: String,
    /// DNS-over-QUIC listen addresses (UDP), e.g. `["0.0.0.0:853"]`. Optional.
    #[serde(default)]
    pub doq_listen: Vec<SocketAddr>,
    /// DNS-over-HTTP/3 listen addresses (QUIC/UDP, ALPN `h3`), e.g. `["0.0.0.0:443"]`. Optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh3_listen: Vec<SocketAddr>,
    /// Pad EDNS0 responses on encrypted transports to a multiple of 468 bytes (RFC 7830 / RFC 8467).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub pad_responses: bool,
    /// PEM certificate chain. Polled every 10 s, swapped in on change. Exclusive with `acme`.
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1). Required with `cert_file`.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Obtain and renew the certificate via ACME DNS-01 with Cloudflare. Exclusive with `cert_file`.
    #[serde(default)]
    pub acme: Option<acme::AcmeConfig>,
    /// Extra per-listener ACL for the encrypted listeners. Clients outside these networks are
    /// dropped before the pipeline (which still applies the global `acl.allow`). Empty = global ACL only.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub acl: Vec<IpNet>,
    /// Reverse proxies whose `X-Forwarded-For` header is trusted on DoH requests (right-to-left).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<String>")]
    pub trusted_proxies: Vec<IpNet>,
    /// Enable per-client ID routing via DoH `/dns-query/<client-id>` or DoT/DoQ wildcard SNI.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_id: bool,
    /// RFC 9462 Discovery of Designated Resolvers (`_dns.resolver.arpa` SVCB responses).
    #[serde(default, skip_serializing_if = "DdrConfig::is_default")]
    pub ddr: DdrConfig,
}

fn default_doh_path() -> String {
    "/dns-query".into()
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

impl TlsConfig {
    /// True when at least one encrypted listener (DoT, DoH, DoQ, or DoH3) is configured.
    pub fn any_listener(&self) -> bool {
        !self.dot_listen.is_empty()
            || !self.doh_listen.is_empty()
            || !self.doq_listen.is_empty()
            || !self.doh3_listen.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        match (&self.cert_file, &self.key_file, &self.acme) {
            (Some(_), Some(_), None) | (None, None, Some(_)) => {}
            (None, None, None) => bail!("set `cert_file` + `key_file` or `acme`"),
            (Some(_), None, _) | (None, Some(_), _) => {
                bail!("`cert_file` and `key_file` go together")
            }
            (Some(_), Some(_), Some(_)) => bail!("`cert_file` and `acme` are mutually exclusive"),
        }
        if !self.doh_path.starts_with('/') {
            bail!("`doh_path` must start with `/`");
        }
        if let Some(a) = &self.acme {
            a.validate()?;
        }
        if self.ddr.enabled {
            let host = self
                .ddr
                .hostname
                .as_deref()
                .map(crate::rewrite::normalize)
                .unwrap_or_default();
            if host.is_empty() || hickory_proto::rr::Name::from_ascii(format!("{host}.")).is_err() {
                bail!("`ddr.hostname` must be a valid DNS hostname when `ddr.enabled` is true");
            }
            if let Some(p) = &self.ddr.doh_path
                && !p.starts_with('/')
            {
                bail!("`ddr.doh_path` must start with `/`");
            }
        }
        Ok(())
    }

    fn allows(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        self.acl.is_empty() || self.acl.iter().any(|n| n.contains(&ip))
    }
}

/// Valid client ID segment: 1..=64 ASCII alphanumeric, `-`, or `_`.
pub fn is_valid_client_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Match a DoH request path against `doh_path` (plus `/<client-id>` when `client_id` is enabled).
/// Returns `None` if the path does not match (404), `Some(None)` for exact match, or
/// `Some(Some(id))` for a client-ID path.
pub fn parse_doh_path(req_path: &str, doh_path: &str, client_id: bool) -> Option<Option<String>> {
    if req_path == doh_path {
        return Some(None);
    }
    if client_id {
        let base = doh_path.trim_end_matches('/');
        if let Some(rest) = req_path
            .strip_prefix(base)
            .and_then(|r| r.strip_prefix('/'))
            && is_valid_client_id(rest)
        {
            return Some(Some(rest.to_string()));
        }
    }
    None
}

/// Extract the real client IP from `X-Forwarded-For` right-to-left when `peer` is in `trusted_proxies`.
pub fn extract_xff_client(
    peer: IpAddr,
    headers: &http::HeaderMap,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer = normalize_ip(peer);
    if trusted_proxies.is_empty() || !trusted_proxies.iter().any(|n| n.contains(&peer)) {
        return peer;
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let Ok(s) = val.to_str() else { continue };
        for part in s.split(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                ips.push(normalize_ip(ip));
            }
        }
    }
    for &ip in ips.iter().rev() {
        if !trusted_proxies.iter().any(|n| n.contains(&ip)) {
            return ip;
        }
    }
    ips.first().copied().unwrap_or(peer)
}

/// Extract the first label from a TLS SNI matching `<client-id>.<base-domain>`.
pub fn extract_sni_client_id(sni: &str, base_domains: &[String]) -> Option<String> {
    let sni = sni.trim_end_matches('.').to_ascii_lowercase();
    for raw in base_domains {
        let base = raw.trim_end_matches('.').to_ascii_lowercase();
        let base = base.strip_prefix("*.").unwrap_or(&base);
        if base.is_empty() {
            continue;
        }
        if let Some(prefix) = sni.strip_suffix(base).and_then(|p| p.strip_suffix('.'))
            && !prefix.contains('.')
            && is_valid_client_id(prefix)
        {
            return Some(prefix.to_string());
        }
    }
    None
}

fn sni_base_domains(cfg: &TlsConfig, store: &CertStore) -> Vec<String> {
    let mut bases = Vec::new();
    if let Some(sans) = store.leaf_dns_names() {
        for san in sans {
            if san.starts_with("*.") {
                bases.push(san);
            }
        }
    }
    if let Some(h) = &cfg.ddr.hostname {
        bases.push(h.clone());
    }
    if let Some(a) = &cfg.acme {
        bases.extend(a.domains.iter().cloned());
    }
    bases
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        c => c,
    }
}

/// Check per-listener `tls.acl` and global `acl.allow` / `acl.deny` before accepting a TLS handshake.
fn client_allowed(tls: &TlsConfig, resolver: &Resolver, ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    if !tls.allows(ip) {
        return false;
    }
    let acl = resolver.config().acl;
    acl.allow.iter().any(|n| n.contains(&ip)) && !acl.deny.iter().any(|n| n.contains(&ip))
}

/// Bound encrypted listener addresses (useful with port 0).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Bound {
    pub dot: Vec<SocketAddr>,
    pub doh: Vec<SocketAddr>,
    pub doq: Vec<SocketAddr>,
    pub doh3: Vec<SocketAddr>,
}

/// Current certificate, swapped atomically on reload/renewal.
#[derive(Debug, Default)]
pub struct CertStore(ArcSwapOption<CertifiedKey>);

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.load_full()
    }
}

impl CertStore {
    /// Parse and install a PEM chain + key.
    pub fn install_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .context("parsing certificate PEM")?;
        if chain.is_empty() {
            bail!("no certificate in PEM");
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).context("parsing private key PEM")?;
        let ck = CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
            .context("loading key pair")?;
        self.0.store(Some(Arc::new(ck)));
        Ok(())
    }

    pub fn is_loaded(&self) -> bool {
        self.0.load().is_some()
    }

    /// `notAfter` of the current leaf certificate.
    pub fn not_after(&self) -> Option<SystemTime> {
        let ck = self.0.load_full()?;
        leaf_not_after(ck.cert.first()?.as_ref())
    }

    /// Lowercased SAN DNS names of the current leaf certificate.
    pub fn leaf_dns_names(&self) -> Option<BTreeSet<String>> {
        let ck = self.0.load_full()?;
        leaf_dns_names(ck.cert.first()?.as_ref())
    }
}

/// `notAfter` of a DER certificate.
pub fn leaf_not_after(der: &[u8]) -> Option<SystemTime> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let ts = c.validity().not_after.timestamp();
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(ts).ok()?))
}

/// Lowercased SAN DNS names of a DER certificate (trailing dot stripped).
pub fn leaf_dns_names(der: &[u8]) -> Option<BTreeSet<String>> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let mut names = BTreeSet::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = gn {
                names.insert(d.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    Some(names)
}

/// `notAfter` of the first certificate in a PEM file.
pub fn pem_not_after(pem: &[u8]) -> Option<SystemTime> {
    let der = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    leaf_not_after(der.as_ref())
}

fn server_config(
    store: Arc<CertStore>,
    alpn: &[&[u8]],
    tls13_only: bool,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(provider);
    let b = if tls13_only {
        b.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        b.with_safe_default_protocol_versions()?
    };
    let mut c = b.with_no_client_auth().with_cert_resolver(store);
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(c)
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Poll `cert`/`key` mtimes and reinstall on change (a bad pair keeps the previous certificate).
async fn watch_files(
    store: Arc<CertStore>,
    cert: PathBuf,
    key: PathBuf,
    every: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut seen = (mtime(&cert), mtime(&key));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(every) => {}
        }
        let now = (mtime(&cert), mtime(&key));
        if now == seen {
            continue;
        }
        seen = now;
        match load_files(&store, &cert, &key) {
            Ok(()) => tracing::info!("tls certificate reloaded from {}", cert.display()),
            Err(e) => tracing::warn!("tls certificate reload failed, keeping previous: {e:#}"),
        }
    }
}

fn load_files(store: &CertStore, cert: &Path, key: &Path) -> Result<()> {
    let c = std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?;
    let k = std::fs::read(key).with_context(|| format!("reading {}", key.display()))?;
    store.install_pem(&c, &k)
}

/// Bind all configured encrypted listeners and spawn them (plus the cert watcher / ACME renewer) on `tasks`.
pub async fn start(
    cfg: &TlsConfig,
    resolver: Resolver,
    state_dir: &Path,
    tasks: &mut JoinSet<()>,
    stop: watch::Receiver<bool>,
) -> Result<(Bound, Arc<CertStore>)> {
    let store = Arc::new(CertStore::default());
    if let (Some(c), Some(k)) = (&cfg.cert_file, &cfg.key_file) {
        load_files(&store, c, k)?;
        tasks.spawn(watch_files(
            store.clone(),
            c.clone(),
            k.clone(),
            Duration::from_secs(10),
            stop.clone(),
        ));
    }
    if let Some(a) = &cfg.acme {
        let dir = state_dir.join("acme");
        match acme::load_existing(&store, &dir) {
            Ok(true) => tracing::info!("acme: loaded stored certificate"),
            Ok(false) => tracing::info!("acme: no stored certificate yet, ordering one"),
            Err(e) => tracing::warn!("acme: stored certificate unusable: {e:#}"),
        }
        tasks.spawn(acme::renewer(a.clone(), dir, store.clone(), stop.clone()));
    }
    let cfg = Arc::new(cfg.clone());
    let mut bound = Bound::default();
    if !cfg.dot_listen.is_empty() {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
            store.clone(),
            &[b"dot"],
            false,
        )?));
        for a in &cfg.dot_listen {
            let l = TcpListener::bind(a)
                .await
                .with_context(|| format!("binding dot {a}"))?;
            let local = l.local_addr()?;
            tracing::info!("dot listening on {local}");
            bound.dot.push(local);
            tasks.spawn(serve_dot(
                l,
                acceptor.clone(),
                resolver.clone(),
                cfg.clone(),
                store.clone(),
                stop.clone(),
            ));
        }
    }
    if !cfg.doh_listen.is_empty() {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
            store.clone(),
            &[b"h2", b"http/1.1"],
            false,
        )?));
        for a in &cfg.doh_listen {
            let l = TcpListener::bind(a)
                .await
                .with_context(|| format!("binding doh {a}"))?;
            let local = l.local_addr()?;
            tracing::info!("doh listening on https://{local}{}", cfg.doh_path);
            bound.doh.push(local);
            tasks.spawn(serve_doh(
                l,
                acceptor.clone(),
                resolver.clone(),
                cfg.clone(),
                stop.clone(),
            ));
        }
    }
    if !cfg.doq_listen.is_empty() {
        let tls = server_config(store.clone(), &[b"doq"], true)?;
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).context("doq tls config")?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut tc = quinn::TransportConfig::default();
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_DOQ_STREAMS_PER_CONN));
        tc.max_concurrent_uni_streams(0u32.into());
        sc.transport_config(Arc::new(tc));
        for a in &cfg.doq_listen {
            let ep = quinn::Endpoint::server(sc.clone(), *a)
                .with_context(|| format!("binding doq {a}"))?;
            let local = ep.local_addr()?;
            tracing::info!("doq listening on {local}");
            bound.doq.push(local);
            tasks.spawn(serve_doq(
                ep,
                resolver.clone(),
                cfg.clone(),
                store.clone(),
                stop.clone(),
            ));
        }
    }
    if !cfg.doh3_listen.is_empty() {
        let tls = server_config(store.clone(), &[b"h3"], true)?;
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).context("doh3 tls config")?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut tc = quinn::TransportConfig::default();
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_DOQ_STREAMS_PER_CONN));
        // HTTP/3 requires unidirectional control + QPACK encoder/decoder streams.
        tc.max_concurrent_uni_streams(quinn::VarInt::from_u32(16));
        sc.transport_config(Arc::new(tc));
        for a in &cfg.doh3_listen {
            let ep = quinn::Endpoint::server(sc.clone(), *a)
                .with_context(|| format!("binding doh3 {a}"))?;
            let local = ep.local_addr()?;
            tracing::info!("doh3 listening on https://{local}{}", cfg.doh_path);
            bound.doh3.push(local);
            tasks.spawn(serve_doh3(ep, resolver.clone(), cfg.clone(), stop.clone()));
        }
    }
    Ok((bound, store))
}

/// Skip a DNS wire-format domain name (handling compression pointers).
fn skip_dns_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0u8;
    loop {
        let b = *wire.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if b & 0xC0 == 0xC0 {
            return (pos + 2 <= wire.len()).then_some(pos + 2);
        }
        if b & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(1 + b as usize)?;
        if pos > wire.len() {
            return None;
        }
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

/// RFC 7830 / RFC 8467 §4.1: pad an encrypted DNS wire response that already contains a
/// trailing EDNS0 OPT pseudo-RR to the next multiple of 468 bytes by appending EDNS0 Option 12
/// (`Padding`) zero bytes and updating the OPT `RDLENGTH` in place.
///
/// Leaves responses without an OPT record, already padded to a multiple of 468 bytes, already
/// carrying Option 12, or near `u16::MAX` untouched.
pub fn pad_edns_response(wire: &mut Vec<u8>) {
    let len = wire.len();
    if len < MIN_DNS_MSG_LEN || len.is_multiple_of(EDNS_PADDING_BLOCK) {
        return;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);
    let nscount = u16::from_be_bytes([wire[8], wire[9]]);
    let arcount = u16::from_be_bytes([wire[10], wire[11]]);
    if arcount == 0 {
        return;
    }
    let mut pos = MIN_DNS_MSG_LEN;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(wire, pos) else {
            return;
        };
        pos = next + 4;
        if pos > len {
            return;
        }
    }
    for _ in 0..(ancount as usize + nscount as usize) {
        let Some(after_name) = skip_dns_name(wire, pos) else {
            return;
        };
        if after_name + 10 > len {
            return;
        }
        let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
        pos = after_name + 10 + rdlen;
        if pos > len {
            return;
        }
    }
    for i in 0..arcount {
        let name_start = pos;
        let Some(after_name) = skip_dns_name(wire, pos) else {
            return;
        };
        if after_name + 10 > len {
            return;
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rdlen_pos = after_name + 8;
        let rdlen = u16::from_be_bytes([wire[rdlen_pos], wire[rdlen_pos + 1]]) as usize;
        let rdata_start = after_name + 10;
        let rr_end = rdata_start + rdlen;
        if rr_end > len {
            return;
        }
        // Only patch OPT when it is the final RR so earlier compression pointers stay valid.
        if rtype == 41
            && wire[name_start] == 0
            && after_name == name_start + 1
            && i + 1 == arcount
            && rr_end == len
        {
            // Verify existing OPT options and skip if Padding (code 12) is already present.
            let mut opt_pos = rdata_start;
            while opt_pos < rr_end {
                if opt_pos + 4 > rr_end {
                    return;
                }
                let code = u16::from_be_bytes([wire[opt_pos], wire[opt_pos + 1]]);
                let opt_len = u16::from_be_bytes([wire[opt_pos + 2], wire[opt_pos + 3]]) as usize;
                opt_pos += 4 + opt_len;
                if opt_pos > rr_end || code == 12 {
                    return;
                }
            }
            let min_padded = len + 4;
            let target = min_padded.div_ceil(EDNS_PADDING_BLOCK) * EDNS_PADDING_BLOCK;
            if target > u16::MAX as usize {
                return;
            }
            let pad_data_len = target - min_padded;
            let Ok(new_rdlen) = u16::try_from(rdlen + 4 + pad_data_len) else {
                return;
            };
            let Ok(pad_len_u16) = u16::try_from(pad_data_len) else {
                return;
            };
            wire[rdlen_pos..rdlen_pos + 2].copy_from_slice(&new_rdlen.to_be_bytes());
            wire.reserve(target - len);
            wire.extend_from_slice(&12u16.to_be_bytes());
            wire.extend_from_slice(&pad_len_u16.to_be_bytes());
            wire.resize(target, 0);
            return;
        }
        pos = rr_end;
    }
}

/// Write a 2-byte length-prefixed DNS frame via vectored I/O to avoid copying `payload`.
async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> std::io::Result<()> {
    let Ok(len) = u16::try_from(payload.len()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS frame exceeds 65535 bytes",
        ));
    };
    let hdr = len.to_be_bytes();
    let mut off = 0usize;
    let total = hdr.len() + payload.len();
    while off < total {
        let n = if off < hdr.len() {
            let bufs = [
                std::io::IoSlice::new(&hdr[off..]),
                std::io::IoSlice::new(payload),
            ];
            w.write_vectored(&bufs).await?
        } else {
            w.write(&payload[off - hdr.len()..]).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write DNS frame",
            ));
        }
        off += n;
    }
    Ok(())
}

async fn serve_dot(
    l: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    store: Arc<CertStore>,
    mut stop: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_TLS_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                if !client_allowed(&cfg, &resolver, peer.ip()) {
                    continue;
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::debug!("dot connection limit ({MAX_TLS_CONNS}) reached, dropping {}", peer.ip());
                    continue;
                };
                crate::api::onboarding::seen(peer.ip(), Transport::Dot);
                let (acceptor, resolver, cfg_c, store_c, stop_conn) = (
                    acceptor.clone(),
                    resolver.clone(),
                    cfg.clone(),
                    store.clone(),
                    stop.clone(),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(s)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                    else {
                        return;
                    };
                    let client_id: Option<Arc<str>> = if cfg_c.client_id {
                        s.get_ref()
                            .1
                            .server_name()
                            .and_then(|sni| {
                                extract_sni_client_id(sni, &sni_base_domains(&cfg_c, &store_c))
                            })
                            .map(Arc::from)
                    } else {
                        None
                    };
                    dot_conn(s, peer.ip(), resolver, cfg_c, client_id, stop_conn).await;
                });
            }
        }
    }
}

/// Outbound payload queued for the DoT connection writer (single response or contiguous XoT transfer batch).
enum DotOut {
    Single(Vec<u8>),
    Batch(Vec<Vec<u8>>),
}

/// Handle one DoT stream with RFC 7858 §3.3 request pipelining, out-of-order responses,
/// and RFC 9103 XFR-over-TLS (`AXFR`/`IXFR`) zone transfer framing.
async fn dot_conn<S>(
    tls: S,
    peer_ip: IpAddr,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    client_id: Option<Arc<str>>,
    mut stop: watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(tls);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<DotOut>(MAX_DOT_INFLIGHT_PER_CONN);
    let writer_task = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let write_ok = match out {
                DotOut::Single(resp) => {
                    let r = tokio::time::timeout(DOT_IO_TIMEOUT, async {
                        write_frame(&mut writer, &resp).await?;
                        writer.flush().await
                    })
                    .await;
                    matches!(r, Ok(Ok(())))
                }
                DotOut::Batch(frames) => {
                    let mut ok = true;
                    for frame in frames {
                        let r = tokio::time::timeout(DOT_IO_TIMEOUT, async {
                            write_frame(&mut writer, &frame).await?;
                            writer.flush().await
                        })
                        .await;
                        if !matches!(r, Ok(Ok(()))) {
                            ok = false;
                            break;
                        }
                    }
                    ok
                }
            };
            if !write_ok {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
    });

    let inflight = Arc::new(Semaphore::new(MAX_DOT_INFLIGHT_PER_CONN));
    let mut query_tasks = JoinSet::new();
    let pad = cfg.pad_responses;
    loop {
        let permit = tokio::select! {
            _ = stop.changed() => break,
            p = inflight.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        // RFC 7858 idle timeout: close after 30 s without a query.
        let len = tokio::select! {
            _ = stop.changed() => break,
            r = tokio::time::timeout(DOT_IDLE_TIMEOUT, reader.read_u16()) => match r {
                Ok(Ok(len)) => len,
                _ => break,
            },
        };
        if (len as usize) < MIN_DNS_MSG_LEN {
            break;
        }
        let mut buf = vec![0u8; len as usize];
        let read_res = tokio::select! {
            _ = stop.changed() => break,
            r = tokio::time::timeout(DOT_IO_TIMEOUT, reader.read_exact(&mut buf)) => r,
        };
        if !matches!(read_res, Ok(Ok(_))) || tx.is_closed() {
            break;
        }
        let (resolver_q, tx_q, client_id_q) = (resolver.clone(), tx.clone(), client_id.clone());
        query_tasks.spawn(async move {
            let _permit = permit;
            crate::metrics::global().transport(Transport::Dot);
            if resolver_q.zones().is_active() && Resolver::is_transfer_query(&buf) {
                if let Some(frames) = resolver_q.handle_transfer(peer_ip, &buf) {
                    let _ = tx_q.send(DotOut::Batch(frames)).await;
                }
                return;
            }
            let resp = if resolver_q.ratelimit().enabled() {
                resolver_q
                    .handle_bytes_limited_with_client_id(
                        peer_ip,
                        &buf,
                        true,
                        client_id_q.as_deref(),
                    )
                    .await
            } else {
                resolver_q
                    .handle_bytes_with_client_id(peer_ip, &buf, client_id_q.as_deref())
                    .await
            };
            let Some(mut resp) = resp else { return };
            if pad {
                pad_edns_response(&mut resp);
            }
            if u16::try_from(resp.len()).is_err() {
                return;
            }
            let _ = tx_q.send(DotOut::Single(resp)).await;
        });
        while query_tasks.try_join_next().is_some() {}
    }
    drop(tx);
    if *stop.borrow() {
        query_tasks.abort_all();
    } else {
        let _ = tokio::time::timeout(DOT_IO_TIMEOUT, async {
            while query_tasks.join_next().await.is_some() {}
        })
        .await;
    }
    let _ = writer_task.await;
}

/// RFC 8484 media type check: ignore parameters after `;`, compare ASCII case-insensitively.
fn is_dns_message_content_type(ct: &str) -> bool {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/dns-message")
}

type DohBody = http_body_util::Full<bytes::Bytes>;

fn doh_resp(
    status: http::StatusCode,
    ctype: &str,
    body: Vec<u8>,
    ttl: Option<u32>,
) -> hyper::Response<DohBody> {
    let mut b = hyper::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, ctype);
    if let Some(t) = ttl {
        b = b.header(http::header::CACHE_CONTROL, format!("max-age={t}"));
    }
    b.body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .expect("valid response")
}

/// RFC 8484 request handling: GET `?dns=<base64url>` or POST `application/dns-message`.
async fn doh_handle(
    req: hyper::Request<hyper::body::Incoming>,
    peer: IpAddr,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
) -> hyper::Response<DohBody> {
    use base64::Engine;
    use http_body_util::BodyExt;
    const MAX: usize = 65535;
    let bad = |m: &str| {
        doh_resp(
            http::StatusCode::BAD_REQUEST,
            "text/plain",
            m.as_bytes().to_vec(),
            None,
        )
    };
    let Some(client_id) = parse_doh_path(req.uri().path(), &cfg.doh_path, cfg.client_id) else {
        return doh_resp(
            http::StatusCode::NOT_FOUND,
            "text/plain",
            b"not found".to_vec(),
            None,
        );
    };
    let client_ip = extract_xff_client(peer, req.headers(), &cfg.trusted_proxies);
    let query = match *req.method() {
        http::Method::GET => {
            let Some(q) = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("dns=")))
            else {
                return bad("missing dns parameter");
            };
            match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(q.trim_end_matches('=')) {
                Ok(b) if b.len() <= MAX => b,
                _ => return bad("bad dns parameter"),
            }
        }
        http::Method::POST => {
            let ct = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !is_dns_message_content_type(ct) {
                return doh_resp(
                    http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "text/plain",
                    b"expected application/dns-message".to_vec(),
                    None,
                );
            }
            let limited = http_body_util::Limited::new(req.into_body(), MAX);
            match tokio::time::timeout(DOH_BODY_TIMEOUT, limited.collect()).await {
                Ok(Ok(b)) => b.to_bytes().to_vec(),
                Ok(Err(_)) => {
                    return doh_resp(
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        "text/plain",
                        b"too large".to_vec(),
                        None,
                    );
                }
                Err(_) => {
                    return doh_resp(
                        http::StatusCode::REQUEST_TIMEOUT,
                        "text/plain",
                        b"request body timeout".to_vec(),
                        None,
                    );
                }
            }
        }
        _ => {
            return doh_resp(
                http::StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                b"GET or POST".to_vec(),
                None,
            );
        }
    };
    if query.len() < MIN_DNS_MSG_LEN {
        return bad("malformed dns message");
    }
    crate::metrics::global().transport(Transport::Doh);
    let resp = if resolver.ratelimit().enabled() {
        resolver
            .handle_bytes_meta_limited_with_client_id(
                &query,
                client_ip,
                false,
                client_id.as_deref(),
            )
            .await
    } else {
        resolver
            .handle_bytes_meta_with_client_id(&query, client_ip, client_id.as_deref())
            .await
    };
    match resp {
        Some(mut resp) => {
            if cfg.pad_responses {
                pad_edns_response(&mut resp.bytes);
            }
            doh_resp(
                http::StatusCode::OK,
                "application/dns-message",
                resp.bytes,
                Some(resp.min_ttl),
            )
        }
        // Dropped by ACL / malformed: DoH has no silent drop, answer 400/403.
        None if hickory_proto::op::Message::from_vec(&query).is_err() => {
            bad("malformed dns message")
        }
        None => doh_resp(
            http::StatusCode::FORBIDDEN,
            "text/plain",
            b"refused".to_vec(),
            None,
        ),
    }
}

/// Tracks in-flight DoH requests and notifies the connection driver of activity so active
/// HTTP/2 sessions stay alive indefinitely while idle connections close gracefully.
struct ActiveGuard {
    active: Arc<AtomicUsize>,
    activity: Arc<Notify>,
}

impl ActiveGuard {
    fn enter(active: &Arc<AtomicUsize>, activity: &Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        activity.notify_one();
        Self {
            active: active.clone(),
            activity: activity.clone(),
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.activity.notify_one();
    }
}

async fn drive_doh_connection<I, S>(
    conn: hyper_util::server::conn::auto::Connection<'_, I, S, hyper_util::rt::TokioExecutor>,
    active: Arc<AtomicUsize>,
    activity: Arc<Notify>,
    idle_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: hyper::service::Service<
            hyper::Request<hyper::body::Incoming>,
            Response = hyper::Response<DohBody>,
        > + 'static,
    S::Future: Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut conn = std::pin::pin!(conn);
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut conn => return,
            _ = stop.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(5), &mut conn).await;
                return;
            }
            _ = activity.notified() => {
                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
            }
            _ = &mut sleep => {
                if active.load(Ordering::Acquire) == 0 {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(5), &mut conn).await;
                    return;
                }
                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
            }
        }
    }
}

async fn serve_doh(
    l: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    mut stop: watch::Receiver<bool>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    let sem = Arc::new(Semaphore::new(MAX_TLS_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                if !client_allowed(&cfg, &resolver, peer.ip()) {
                    continue;
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::debug!("doh connection limit ({MAX_TLS_CONNS}) reached, dropping {}", peer.ip());
                    continue;
                };
                crate::api::onboarding::seen(peer.ip(), Transport::Doh);
                let (acceptor, resolver, cfg_c, stop_conn) = (
                    acceptor.clone(),
                    resolver.clone(),
                    cfg.clone(),
                    stop.clone(),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(tls)) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else { return };
                    let active = Arc::new(AtomicUsize::new(0));
                    let activity = Arc::new(Notify::new());
                    let (svc_active, svc_activity) = (active.clone(), activity.clone());
                    let svc = hyper::service::service_fn(move |req| {
                        let (resolver, cfg_c) = (resolver.clone(), cfg_c.clone());
                        let guard = ActiveGuard::enter(&svc_active, &svc_activity);
                        async move {
                            let _guard = guard;
                            Ok::<_, std::convert::Infallible>(
                                doh_handle(req, peer.ip(), resolver, cfg_c).await,
                            )
                        }
                    });
                    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    b.http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10));
                    b.http2()
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Duration::from_secs(30))
                        .keep_alive_timeout(Duration::from_secs(10))
                        .max_concurrent_streams(100);
                    let conn = b.serve_connection(TokioIo::new(tls), svc);
                    drive_doh_connection(conn, active, activity, DOH_IDLE_TIMEOUT, stop_conn).await;
                });
            }
        }
    }
}

async fn serve_doq(
    ep: quinn::Endpoint,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    store: Arc<CertStore>,
    mut stop: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_TLS_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => {
                ep.close(0u32.into(), b"shutdown");
                return;
            }
            inc = ep.accept() => {
                let Some(inc) = inc else { return };
                if !client_allowed(&cfg, &resolver, inc.remote_address().ip()) {
                    inc.ignore();
                    continue;
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::debug!("doq connection limit ({MAX_TLS_CONNS}) reached, ignoring {}", inc.remote_address().ip());
                    inc.ignore();
                    continue;
                };
                let (resolver, cfg_c, store_c) = (resolver.clone(), cfg.clone(), store.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(conn)) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, async move { inc.await }).await else { return };
                    let peer = conn.remote_address().ip();
                    let client_id: Option<Arc<str>> = if cfg_c.client_id {
                        conn.handshake_data()
                            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                            .and_then(|h| h.server_name)
                            .and_then(|sni| {
                                extract_sni_client_id(&sni, &sni_base_domains(&cfg_c, &store_c))
                            })
                            .map(Arc::from)
                    } else {
                        None
                    };
                    crate::api::onboarding::seen(peer, Transport::Doq);
                    // RFC 9250: one query per client-initiated bidirectional stream.
                    let pad = cfg_c.pad_responses;
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let (resolver, client_id) = (resolver.clone(), client_id.clone());
                        tokio::spawn(async move {
                            let read_res = tokio::time::timeout(DOQ_STREAM_TIMEOUT, async {
                                let mut len = [0u8; 2];
                                recv.read_exact(&mut len).await.ok()?;
                                let frame_len = u16::from_be_bytes(len) as usize;
                                if frame_len < MIN_DNS_MSG_LEN {
                                    return None;
                                }
                                let mut buf = vec![0u8; frame_len];
                                recv.read_exact(&mut buf).await.ok()?;
                                Some(buf)
                            })
                            .await;
                            let Ok(Some(buf)) = read_res else {
                                let _ = send.reset(0x2u32.into()); // DOQ_PROTOCOL_ERROR
                                return;
                            };
                            crate::metrics::global().transport(Transport::Doq);
                            let resp = if resolver.ratelimit().enabled() {
                                resolver
                                    .handle_bytes_limited_with_client_id(
                                        peer,
                                        &buf,
                                        true,
                                        client_id.as_deref(),
                                    )
                                    .await
                            } else {
                                resolver
                                    .handle_bytes_with_client_id(peer, &buf, client_id.as_deref())
                                    .await
                            };
                            let Some(mut resp) = resp else {
                                let _ = send.reset(0x2u32.into()); // DOQ_PROTOCOL_ERROR-ish refusal
                                return;
                            };
                            if pad {
                                pad_edns_response(&mut resp);
                            }
                            let Ok(resp_len) = u16::try_from(resp.len()) else {
                                let _ = send.reset(0x2u32.into());
                                return;
                            };
                            let len_be = resp_len.to_be_bytes();
                            let _ = tokio::time::timeout(DOQ_STREAM_TIMEOUT, async {
                                let mut chunks = [
                                    bytes::Bytes::copy_from_slice(&len_be),
                                    bytes::Bytes::from(resp),
                                ];
                                if send.write_all_chunks(&mut chunks).await.is_ok() {
                                    let _ = send.finish();
                                    let _ = send.stopped().await;
                                }
                            })
                            .await;
                        });
                    }
                });
            }
        }
    }
}

/// Client-facing DNS-over-HTTP/3 (RFC 8484 over RFC 9114 HTTP/3 / QUIC).
async fn serve_doh3(
    ep: quinn::Endpoint,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    mut stop: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_TLS_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => {
                ep.close(0u32.into(), b"shutdown");
                return;
            }
            inc = ep.accept() => {
                let Some(inc) = inc else { return };
                if !client_allowed(&cfg, &resolver, inc.remote_address().ip()) {
                    inc.ignore();
                    continue;
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::debug!("doh3 connection limit ({MAX_TLS_CONNS}) reached, ignoring {}", inc.remote_address().ip());
                    inc.ignore();
                    continue;
                };
                let (resolver, cfg_c, mut stop_conn) = (resolver.clone(), cfg.clone(), stop.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, async move { inc.await }).await
                    else {
                        return;
                    };
                    let peer = conn.remote_address().ip();
                    crate::api::onboarding::seen(peer, Transport::Doh);
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    loop {
                        let next = tokio::select! {
                            _ = stop_conn.changed() => {
                                let _ = h3_conn.shutdown(0).await;
                                break;
                            }
                            r = h3_conn.accept() => r,
                        };
                        let Ok(Some(req_resolver)) = next else {
                            break;
                        };
                        let (resolver_q, cfg_q) = (resolver.clone(), cfg_c.clone());
                        tokio::spawn(async move {
                            let Ok(Ok((req, mut stream))) = tokio::time::timeout(
                                DOH_BODY_TIMEOUT,
                                req_resolver.resolve_request(),
                            )
                            .await
                            else {
                                return;
                            };
                            doh3_handle(req, &mut stream, peer, resolver_q, cfg_q).await;
                        });
                    }
                });
            }
        }
    }
}

async fn doh3_send(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    status: http::StatusCode,
    ctype: &str,
    body: Vec<u8>,
    ttl: Option<u32>,
) {
    let mut b = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, ctype);
    if let Some(t) = ttl {
        b = b.header(http::header::CACHE_CONTROL, format!("max-age={t}"));
    }
    let resp = b.body(()).expect("valid response");
    let _ = tokio::time::timeout(DOH_BODY_TIMEOUT, async {
        if stream.send_response(resp).await.is_ok() {
            if !body.is_empty() {
                let _ = stream.send_data(bytes::Bytes::from(body)).await;
            }
            let _ = stream.finish().await;
        }
    })
    .await;
}

async fn doh3_handle(
    req: http::Request<()>,
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    peer: IpAddr,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
) {
    use base64::Engine;
    use bytes::Buf;
    const MAX: usize = 65535;

    let Some(client_id) = parse_doh_path(req.uri().path(), &cfg.doh_path, cfg.client_id) else {
        doh3_send(
            stream,
            http::StatusCode::NOT_FOUND,
            "text/plain",
            b"not found".to_vec(),
            None,
        )
        .await;
        return;
    };
    let client_ip = extract_xff_client(peer, req.headers(), &cfg.trusted_proxies);
    let query = match *req.method() {
        http::Method::GET => {
            let Some(q) = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("dns=")))
            else {
                doh3_send(
                    stream,
                    http::StatusCode::BAD_REQUEST,
                    "text/plain",
                    b"missing dns parameter".to_vec(),
                    None,
                )
                .await;
                return;
            };
            match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(q.trim_end_matches('=')) {
                Ok(b) if b.len() <= MAX => b,
                _ => {
                    doh3_send(
                        stream,
                        http::StatusCode::BAD_REQUEST,
                        "text/plain",
                        b"bad dns parameter".to_vec(),
                        None,
                    )
                    .await;
                    return;
                }
            }
        }
        http::Method::POST => {
            let ct = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !is_dns_message_content_type(ct) {
                doh3_send(
                    stream,
                    http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "text/plain",
                    b"expected application/dns-message".to_vec(),
                    None,
                )
                .await;
                return;
            }
            let read_res = tokio::time::timeout(DOH_BODY_TIMEOUT, async {
                let mut body = Vec::new();
                while let Some(mut chunk) = stream
                    .recv_data()
                    .await
                    .map_err(|_| http::StatusCode::BAD_REQUEST)?
                {
                    if body.len().saturating_add(chunk.remaining()) > MAX {
                        return Err(http::StatusCode::PAYLOAD_TOO_LARGE);
                    }
                    while chunk.has_remaining() {
                        let s = chunk.chunk();
                        body.extend_from_slice(s);
                        let n = s.len();
                        chunk.advance(n);
                    }
                }
                Ok(body)
            })
            .await;
            match read_res {
                Ok(Ok(b)) => b,
                Ok(Err(http::StatusCode::PAYLOAD_TOO_LARGE)) => {
                    doh3_send(
                        stream,
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        "text/plain",
                        b"too large".to_vec(),
                        None,
                    )
                    .await;
                    return;
                }
                Ok(Err(_)) => {
                    doh3_send(
                        stream,
                        http::StatusCode::BAD_REQUEST,
                        "text/plain",
                        b"bad request body".to_vec(),
                        None,
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    doh3_send(
                        stream,
                        http::StatusCode::REQUEST_TIMEOUT,
                        "text/plain",
                        b"request body timeout".to_vec(),
                        None,
                    )
                    .await;
                    return;
                }
            }
        }
        _ => {
            doh3_send(
                stream,
                http::StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                b"GET or POST".to_vec(),
                None,
            )
            .await;
            return;
        }
    };
    if query.len() < MIN_DNS_MSG_LEN {
        doh3_send(
            stream,
            http::StatusCode::BAD_REQUEST,
            "text/plain",
            b"malformed dns message".to_vec(),
            None,
        )
        .await;
        return;
    }
    crate::metrics::global().transport(Transport::Doh);
    let resp = if resolver.ratelimit().enabled() {
        resolver
            .handle_bytes_meta_limited_with_client_id(
                &query,
                client_ip,
                false,
                client_id.as_deref(),
            )
            .await
    } else {
        resolver
            .handle_bytes_meta_with_client_id(&query, client_ip, client_id.as_deref())
            .await
    };
    match resp {
        Some(mut resp) => {
            if cfg.pad_responses {
                pad_edns_response(&mut resp.bytes);
            }
            doh3_send(
                stream,
                http::StatusCode::OK,
                "application/dns-message",
                resp.bytes,
                Some(resp.min_ttl),
            )
            .await;
        }
        None if hickory_proto::op::Message::from_vec(&query).is_err() => {
            doh3_send(
                stream,
                http::StatusCode::BAD_REQUEST,
                "text/plain",
                b"malformed dns message".to_vec(),
                None,
            )
            .await;
        }
        None => {
            doh3_send(
                stream,
                http::StatusCode::FORBIDDEN,
                "text/plain",
                b"refused".to_vec(),
                None,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str) -> (String, String) {
        let ck = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    }

    #[test]
    fn validate_cert_source() {
        let base = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            doh3_listen: vec![],
            pad_responses: true,
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec![],
            trusted_proxies: vec![],
            client_id: false,
            ddr: DdrConfig::default(),
        };
        assert!(!base.any_listener());
        assert!(
            TlsConfig {
                doh3_listen: vec!["127.0.0.1:443".parse().unwrap()],
                ..base.clone()
            }
            .any_listener()
        );
        assert!(base.validate().is_err());
        let files = TlsConfig {
            cert_file: Some("c".into()),
            key_file: Some("k".into()),
            ..base.clone()
        };
        files.validate().unwrap();
        assert!(
            TlsConfig {
                key_file: None,
                ..files.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            TlsConfig {
                doh_path: "dns".into(),
                ..files
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn store_installs_and_reports_expiry() {
        let (c, k) = pair("a.test");
        let s = CertStore::default();
        assert!(!s.is_loaded());
        s.install_pem(c.as_bytes(), k.as_bytes()).unwrap();
        assert!(s.not_after().unwrap() > SystemTime::now());
        assert_eq!(pem_not_after(c.as_bytes()), s.not_after());
        // Mismatched key is rejected and keeps the old cert.
        let (_, k2) = pair("b.test");
        assert!(s.install_pem(c.as_bytes(), k2.as_bytes()).is_err());
        assert!(s.is_loaded());
    }

    #[tokio::test]
    async fn watcher_hot_reloads_changed_files() {
        let dir = std::env::temp_dir().join(format!("warren-tlsw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cp, kp) = (dir.join("c.pem"), dir.join("k.pem"));
        let (c, k) = pair("one.test");
        std::fs::write(&cp, &c).unwrap();
        std::fs::write(&kp, &k).unwrap();
        let store = Arc::new(CertStore::default());
        load_files(&store, &cp, &kp).unwrap();
        let first = store.0.load_full().unwrap().cert[0].clone();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(watch_files(
            store.clone(),
            cp.clone(),
            kp.clone(),
            Duration::from_millis(20),
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (c2, k2) = pair("two.test");
        // Bump mtimes explicitly (coarse filesystem timestamps).
        std::fs::write(&cp, &c2).unwrap();
        std::fs::write(&kp, &k2).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&cp)
            .unwrap()
            .set_modified(later)
            .unwrap();
        for _ in 0..200 {
            if store.0.load_full().unwrap().cert[0] != first {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_ne!(store.0.load_full().unwrap().cert[0], first);
        let _ = tx.send(true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acl_filter() {
        let mut c = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            doh3_listen: vec![],
            pad_responses: true,
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec![],
            trusted_proxies: vec![],
            client_id: false,
            ddr: DdrConfig::default(),
        };
        assert!(c.allows("8.8.8.8".parse().unwrap()));
        c.acl = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(c.allows("10.1.1.1".parse().unwrap()));
        assert!(c.allows("::ffff:10.1.1.1".parse().unwrap()));
        assert!(!c.allows("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn doh_content_type_parsing() {
        assert!(is_dns_message_content_type("application/dns-message"));
        assert!(is_dns_message_content_type("APPLICATION/DNS-MESSAGE"));
        assert!(is_dns_message_content_type(
            "Application/Dns-Message; charset=utf-8"
        ));
        assert!(is_dns_message_content_type(
            "  application/dns-message ; version=1"
        ));
        assert!(!is_dns_message_content_type(
            "application/dns-message-extra"
        ));
        assert!(!is_dns_message_content_type("text/plain"));
        assert!(!is_dns_message_content_type(""));
        assert!(!is_dns_message_content_type(";application/dns-message"));
    }

    #[test]
    fn leaf_dns_names_extracts_lowercased_sans() {
        let ck = rcgen::generate_simple_self_signed(vec![
            "DNS.Example.Test".into(),
            "*.Sub.Example.Test".into(),
        ])
        .unwrap();
        let store = CertStore::default();
        store
            .install_pem(
                ck.cert.pem().as_bytes(),
                ck.signing_key.serialize_pem().as_bytes(),
            )
            .unwrap();
        assert_eq!(
            store.leaf_dns_names().unwrap(),
            BTreeSet::from([
                "*.sub.example.test".to_string(),
                "dns.example.test".to_string(),
            ])
        );
    }

    #[tokio::test]
    async fn write_frame_prefixes_and_rejects_oversized() {
        // Tiny duplex buffer forces multiple partial vectored writes.
        let (mut tx, mut rx) = tokio::io::duplex(4);
        let payload = b"0123456789abcdef".to_vec();
        let expected = payload.clone();
        let reader = tokio::spawn(async move {
            let len = rx.read_u16().await.unwrap();
            assert_eq!(len as usize, expected.len());
            let mut buf = vec![0u8; len as usize];
            rx.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expected);
        });
        write_frame(&mut tx, &payload).await.unwrap();
        tx.flush().await.unwrap();
        reader.await.unwrap();

        let oversized = vec![0u8; u16::MAX as usize + 1];
        let err = write_frame(&mut tx, &oversized).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn doh_idle_timeout_keeps_active_h2_alive_and_closes_idle() {
        use http_body_util::{BodyExt, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let active = Arc::new(AtomicUsize::new(0));
        let activity = Arc::new(Notify::new());
        let (svc_active, svc_activity) = (active.clone(), activity.clone());
        let (_stop_tx, stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            let svc =
                hyper::service::service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                    let guard = ActiveGuard::enter(&svc_active, &svc_activity);
                    async move {
                        let _guard = guard;
                        Ok::<_, std::convert::Infallible>(doh_resp(
                            http::StatusCode::OK,
                            "text/plain",
                            b"ok".to_vec(),
                            None,
                        ))
                    }
                });
            let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            b.http2()
                .timer(TokioTimer::new())
                .max_concurrent_streams(100);
            let conn = b.serve_connection(TokioIo::new(server_io), svc);
            drive_doh_connection(conn, active, activity, Duration::from_millis(120), stop_rx).await;
        });

        let (mut send, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let client_task = tokio::spawn(h2_conn);

        // Keep sending requests every 40 ms across 240 ms (> 2x idle_timeout): must stay alive.
        for _ in 0..6 {
            let req = hyper::Request::get("https://dns.test/dns-query")
                .body(Full::new(bytes::Bytes::new()))
                .unwrap();
            let resp = send.send_request(req).await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        // Now stay idle: server should gracefully close the connection shortly after 120 ms.
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("idle connection should close")
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
    }

    #[test]
    fn client_allowed_checks_tls_and_global_acl() {
        let mut cfg = crate::config::Config::default();
        cfg.acl.allow = vec!["10.0.0.0/8".parse().unwrap()];
        cfg.acl.deny = vec!["10.0.0.99/32".parse().unwrap()];
        let resolver = Resolver::new(&cfg).unwrap();
        let tls = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            doh3_listen: vec![],
            pad_responses: true,
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec!["10.0.0.0/24".parse().unwrap()],
            trusted_proxies: vec![],
            client_id: false,
            ddr: DdrConfig::default(),
        };
        assert!(client_allowed(&tls, &resolver, "10.0.0.1".parse().unwrap()));
        assert!(client_allowed(
            &tls,
            &resolver,
            "::ffff:10.0.0.1".parse().unwrap()
        ));
        // Blocked by global acl.deny
        assert!(!client_allowed(
            &tls,
            &resolver,
            "10.0.0.99".parse().unwrap()
        ));
        // Allowed by global acl.allow, blocked by tls.acl
        assert!(!client_allowed(
            &tls,
            &resolver,
            "10.1.0.1".parse().unwrap()
        ));
        // Blocked by global acl.allow
        assert!(!client_allowed(&tls, &resolver, "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn doh_path_client_id_and_xff_and_sni() {
        // DoH path parsing
        assert_eq!(
            parse_doh_path("/dns-query", "/dns-query", false),
            Some(None)
        );
        assert_eq!(
            parse_doh_path("/dns-query/kids-ipad", "/dns-query", false),
            None
        );
        assert_eq!(
            parse_doh_path("/dns-query/kids-ipad", "/dns-query", true),
            Some(Some("kids-ipad".into()))
        );
        assert_eq!(
            parse_doh_path("/dns-query/bad/extra", "/dns-query", true),
            None
        );
        assert_eq!(
            parse_doh_path("/dns-query/bad.id", "/dns-query", true),
            None
        );

        // X-Forwarded-For right-to-left with trusted_proxies
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            "x-forwarded-for",
            "198.51.100.1, 192.168.1.50, 10.0.0.2".parse().unwrap(),
        );
        let proxies = vec!["10.0.0.0/8".parse().unwrap()];
        // Untrusted peer ignores XFF
        assert_eq!(
            extract_xff_client("192.168.1.9".parse().unwrap(), &hdrs, &proxies),
            "192.168.1.9".parse::<IpAddr>().unwrap()
        );
        // Trusted peer walks right-to-left skipping trusted proxies
        assert_eq!(
            extract_xff_client("10.0.0.1".parse().unwrap(), &hdrs, &proxies),
            "192.168.1.50".parse::<IpAddr>().unwrap()
        );

        // Wildcard SNI extraction
        let bases = vec!["*.dns.example.com".to_string()];
        assert_eq!(
            extract_sni_client_id("kids-ipad.dns.example.com", &bases),
            Some("kids-ipad".into())
        );
        assert_eq!(
            extract_sni_client_id("a.b.dns.example.com", &bases),
            None,
            "multi-label prefix rejected"
        );
        assert_eq!(extract_sni_client_id("dns.example.com", &bases), None);
    }

    #[test]
    fn edns_response_padding_round_trip() {
        use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption, NSIDPayload};
        use hickory_proto::rr::{Name, RData, Record, RecordType};

        let make_resp = |with_edns: bool, extra_nsid: Option<&str>| {
            let mut m = Message::response(42, OpCode::Query);
            m.metadata.response_code = ResponseCode::NoError;
            let qname = Name::from_ascii("pad.example.").unwrap();
            m.add_query(Query::query(qname.clone(), RecordType::A));
            m.add_answer(Record::from_rdata(
                qname,
                60,
                RData::A(A("203.0.113.1".parse().unwrap())),
            ));
            if with_edns {
                let mut e = Edns::new();
                e.set_max_payload(1232);
                if let Some(nsid) = extra_nsid {
                    e.options_mut().insert(EdnsOption::NSID(
                        NSIDPayload::new(nsid.as_bytes().to_vec()).unwrap(),
                    ));
                }
                m.set_edns(e);
            }
            m
        };

        // 1. Response without EDNS0 is untouched.
        let mut no_edns = make_resp(false, None).to_vec().unwrap();
        let orig_len = no_edns.len();
        pad_edns_response(&mut no_edns);
        assert_eq!(no_edns.len(), orig_len);

        // 2. Response with EDNS0 is padded to 468 bytes and decodes cleanly.
        let mut wire = make_resp(true, Some("node-a")).to_vec().unwrap();
        assert!(wire.len() < EDNS_PADDING_BLOCK);
        pad_edns_response(&mut wire);
        assert_eq!(wire.len(), EDNS_PADDING_BLOCK);
        let decoded = Message::from_vec(&wire).unwrap();
        let edns = decoded.edns.as_ref().unwrap();
        assert!(edns.options().get(EdnsCode::NSID).is_some());
        let EdnsOption::Unknown(12, pad_bytes) = edns.options().get(EdnsCode::Padding).unwrap()
        else {
            panic!("expected Padding option");
        };
        assert!(pad_bytes.iter().all(|&b| b == 0));

        // 3. Re-padding an already-padded response is a no-op.
        let before = wire.clone();
        pad_edns_response(&mut wire);
        assert_eq!(wire, before);

        // 4. Boundary lengths: 464 bytes -> 468 (0-byte pad data); 465 bytes -> 936.
        for target_base in [464usize, 465, 466] {
            let mut m = make_resp(true, None);
            let base_len = m.to_vec().unwrap().len();
            let filler = target_base - base_len - 4;
            m.edns
                .as_mut()
                .unwrap()
                .options_mut()
                .insert(EdnsOption::Unknown(65001, vec![0x55; filler]));
            let mut w = m.to_vec().unwrap();
            assert_eq!(w.len(), target_base);
            pad_edns_response(&mut w);
            assert_eq!(w.len() % EDNS_PADDING_BLOCK, 0);
            let expected = if target_base == 464 { 468 } else { 936 };
            assert_eq!(w.len(), expected);
            assert!(Message::from_vec(&w).is_ok());
        }
    }

    #[tokio::test]
    async fn dot_pipelining_returns_out_of_order() {
        use hickory_proto::op::{Edns, Message, Query};
        use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};

        // Slow UDP upstream (120 ms) for slow.test.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            if let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                let q = req.queries[0].clone();
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name,
                    60,
                    RData::A(A("203.0.113.55".parse().unwrap())),
                ));
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let cfg = crate::config::Config::from_jsonc(
            &format!(
                r#"{{
                  "acl": {{ "allow": ["127.0.0.0/8"] }},
                  "upstream": {{ "servers": ["udp://{up_addr}"], "timeout_ms": 2000 }},
                  "rewrites": [{{ "name": "fast.test", "answer": "192.0.2.1" }}],
                  "blocking": {{ "enabled": false }}
                }}"#
            ),
            "dot.jsonc",
        )
        .unwrap();
        let resolver = Resolver::new(&cfg).unwrap();
        let tls_cfg = Arc::new(TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            doh3_listen: vec![],
            pad_responses: true,
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec![],
            trusted_proxies: vec![],
            client_id: false,
            ddr: DdrConfig::default(),
        });

        let (mut client_io, server_io) = tokio::io::duplex(32 * 1024);
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv = tokio::spawn(dot_conn(
            server_io,
            "127.0.0.1".parse().unwrap(),
            resolver,
            tls_cfg,
            None,
            stop_rx,
        ));

        let make_q = |name: &str, id: u16| {
            let mut m = Message::query();
            m.metadata.id = id;
            m.metadata.recursion_desired = true;
            m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            let mut e = Edns::new();
            e.set_max_payload(1232);
            m.set_edns(e);
            m.to_vec().unwrap()
        };

        // Pipeline slow (id=1) then fast (id=2) back-to-back.
        write_frame(&mut client_io, &make_q("slow.test.", 1))
            .await
            .unwrap();
        write_frame(&mut client_io, &make_q("fast.test.", 2))
            .await
            .unwrap();
        client_io.flush().await.unwrap();

        let mut received = Vec::new();
        for _ in 0..2 {
            let len = tokio::time::timeout(Duration::from_secs(3), client_io.read_u16())
                .await
                .unwrap()
                .unwrap() as usize;
            assert_eq!(
                len % EDNS_PADDING_BLOCK,
                0,
                "DoT EDNS response must be padded"
            );
            let mut buf = vec![0u8; len];
            client_io.read_exact(&mut buf).await.unwrap();
            received.push(Message::from_vec(&buf).unwrap());
        }
        // Fast query (id=2) must arrive BEFORE slow query (id=1).
        assert_eq!(received[0].metadata.id, 2);
        assert_eq!(received[1].metadata.id, 1);

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn doh3_self_signed_round_trip() {
        use base64::Engine;
        use bytes::Buf;
        use hickory_proto::op::{Edns, Message, Query};
        use hickory_proto::rr::{Name, RecordType};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "warren-doh3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        let cp = dir.join("cert.pem");
        let kp = dir.join("key.pem");
        std::fs::write(&cp, ck.cert.pem()).unwrap();
        std::fs::write(&kp, ck.signing_key.serialize_pem()).unwrap();

        let cfg = crate::config::Config::from_jsonc(
            r#"{
              "acl": { "allow": ["127.0.0.0/8"] },
              "rewrites": [{ "name": "h3.test", "answer": "198.51.100.9", "ttl": 120 }],
              "blocking": { "enabled": false }
            }"#,
            "h3.jsonc",
        )
        .unwrap();
        let resolver = Resolver::new(&cfg).unwrap();
        let tls_cfg = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            doh3_listen: vec!["127.0.0.1:0".parse().unwrap()],
            pad_responses: true,
            cert_file: Some(cp),
            key_file: Some(kp),
            acme: None,
            acl: vec![],
            trusted_proxies: vec![],
            client_id: false,
            ddr: DdrConfig::default(),
        };

        let mut tasks = JoinSet::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (bound, _store) = start(&tls_cfg, resolver, &dir, &mut tasks, stop_rx)
            .await
            .unwrap();
        assert_eq!(bound.doh3.len(), 1);
        let addr = bound.doh3[0];

        // Build QUIC + HTTP/3 client trusting our self-signed cert.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qc = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
        let conn = ep.connect(addr, "dns.test").unwrap().await.unwrap();
        let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut q = Message::query();
        q.metadata.id = 77;
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(
            Name::from_ascii("h3.test.").unwrap(),
            RecordType::A,
        ));
        let mut e = Edns::new();
        e.set_max_payload(1232);
        q.set_edns(e);
        let q_wire = q.to_vec().unwrap();

        // 1. POST /dns-query
        let req = http::Request::post("https://dns.test/dns-query")
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .body(())
            .unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        stream
            .send_data(bytes::Bytes::from(q_wire.clone()))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("max-age=120")
        );
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let s = chunk.chunk();
                body.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        assert_eq!(
            body.len() % EDNS_PADDING_BLOCK,
            0,
            "DoH3 response must be padded"
        );
        let parsed = Message::from_vec(&body).unwrap();
        assert_eq!(
            parsed.answers[0].data.ip_addr(),
            Some("198.51.100.9".parse().unwrap())
        );

        // 2. GET /dns-query?dns=<base64url>
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q_wire);
        let req_get = http::Request::get(format!("https://dns.test/dns-query?dns={b64}"))
            .body(())
            .unwrap();
        let mut stream_get = send_req.send_request(req_get).await.unwrap();
        stream_get.finish().await.unwrap();
        let resp_get = stream_get.recv_response().await.unwrap();
        assert_eq!(resp_get.status(), http::StatusCode::OK);
        let mut body_get = Vec::new();
        while let Some(mut chunk) = stream_get.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let s = chunk.chunk();
                body_get.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        assert_eq!(body_get.len() % EDNS_PADDING_BLOCK, 0);
        let parsed_get = Message::from_vec(&body_get).unwrap();
        assert_eq!(
            parsed_get.answers[0].data.ip_addr(),
            Some("198.51.100.9".parse().unwrap())
        );

        drop(send_req);
        driver_task.abort();
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
