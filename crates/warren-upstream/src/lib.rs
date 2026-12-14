//! Upstream DNS transports (UDP, TCP, DoT, DoH) and parallel racing.

pub(crate) mod bootstrap;
mod diagnostics;
pub mod dnscrypt_catalog;
pub mod dnssec;
mod doh;
#[cfg(test)]
mod doh_tests;
pub mod failures;
mod quic_client;
pub mod recursor;
pub mod score;
pub mod stamp;

pub use diagnostics::{FailureReason, diagnostics};
pub use stamp::{DnscryptProbeResult, DnscryptUpstreamStatus, StampInfo};

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use hickory_proto::op::Message;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Human-friendly metadata and live protocol status for a configured upstream spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamDescriptor {
    pub display_name: String,
    pub protocol: String,
    pub stamp_info: Option<StampInfo>,
    pub dnscrypt: Option<DnscryptUpstreamStatus>,
}

/// Describe any configured upstream spec (`udp`, `tcp`, `tls`, `https`, `h3`, `quic`, or
/// `sdns://...`), including decoded stamp metadata and live DNSCrypt status when applicable.
pub fn describe_upstream(
    spec: &str,
    bootstrap: &[String],
    dnscrypt_cfg: &warren_config::DnscryptConfig,
    timeout_ms: u64,
) -> UpstreamDescriptor {
    if spec.starts_with("sdns://") {
        if let Ok(info) = stamp::decode_stamp(spec) {
            let dnscrypt = if info.protocol == "dnscrypt" {
                stamp::dnscrypt_status_for(spec, bootstrap, dnscrypt_cfg, timeout_ms)
            } else {
                None
            };
            return UpstreamDescriptor {
                display_name: info.display_name.clone(),
                protocol: info.protocol.clone(),
                stamp_info: Some(info),
                dnscrypt,
            };
        }
        return UpstreamDescriptor {
            display_name: spec.to_owned(),
            protocol: "stamp".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        };
    }

    match Upstream::parse(spec) {
        Ok(Upstream::Udp(a)) => UpstreamDescriptor {
            display_name: a.addr.to_string(),
            protocol: "udp".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Ok(Upstream::Tcp(a)) => UpstreamDescriptor {
            display_name: a.addr.to_string(),
            protocol: "tcp".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Ok(Upstream::Tls { addr, sni, .. }) => UpstreamDescriptor {
            display_name: if sni == addr.ip().to_string() {
                addr.to_string()
            } else {
                sni
            },
            protocol: "dot".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Ok(Upstream::Https { addr, sni, .. }) => UpstreamDescriptor {
            display_name: if sni == addr.ip().to_string() {
                addr.to_string()
            } else {
                sni
            },
            protocol: "doh".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Ok(Upstream::Quic {
            addr, sni, path, ..
        }) => UpstreamDescriptor {
            display_name: if sni == addr.ip().to_string() {
                addr.to_string()
            } else {
                sni
            },
            protocol: if path.is_some() { "doh3" } else { "doq" }.to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Ok(Upstream::Named {
            host, transport, ..
        }) => {
            let protocol = match transport {
                Transport::Udp => "udp",
                Transport::Tcp => "tcp",
                Transport::Tls => "dot",
                Transport::Https(_) => "doh",
                Transport::Quic => "doq",
                Transport::H3(_) => "doh3",
                Transport::Stamp(_) => "stamp",
            };
            UpstreamDescriptor {
                display_name: host,
                protocol: protocol.to_owned(),
                stamp_info: None,
                dnscrypt: None,
            }
        }
        Ok(Upstream::Stamp { stamp, .. }) => UpstreamDescriptor {
            display_name: stamp.to_string(),
            protocol: "stamp".to_owned(),
            stamp_info: None,
            dnscrypt: None,
        },
        Err(_) => {
            let protocol = match spec.split_once("://").map(|(s, _)| s) {
                Some("udp") => "udp",
                Some("tcp") => "tcp",
                Some("tls") => "dot",
                Some("https") => "doh",
                Some("h3") => "doh3",
                Some("quic") => "doq",
                _ => "udp",
            };
            UpstreamDescriptor {
                display_name: spec.to_owned(),
                protocol: protocol.to_owned(),
                stamp_info: None,
                dnscrypt: None,
            }
        }
    }
}

/// Literal socket address paired with its precomputed upstream label (`udp://...` or `tcp://...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabeledAddr {
    addr: SocketAddr,
    label: Arc<str>,
}

impl LabeledAddr {
    fn new(scheme: &str, addr: SocketAddr) -> Self {
        Self {
            addr,
            label: Arc::from(format!("{scheme}://{addr}")),
        }
    }
}

impl std::ops::Deref for LabeledAddr {
    type Target = SocketAddr;

    fn deref(&self) -> &SocketAddr {
        &self.addr
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Named {
        host: String,
        port: u16,
        transport: Transport,
        bootstrap: bootstrap::Bootstrap,
        label: Arc<str>,
    },
    Quic {
        addr: SocketAddr,
        sni: String,
        path: Option<String>,
        label: Arc<str>,
    },
    Stamp {
        stamp: Arc<str>,
        bootstrap: Arc<[String]>,
        dnscrypt: Arc<warren_config::DnscryptConfig>,
        timeout_ms: u64,
    },
    Udp(LabeledAddr),
    Tcp(LabeledAddr),
    Tls {
        addr: SocketAddr,
        sni: String,
        label: Arc<str>,
    },
    Https {
        addr: SocketAddr,
        sni: String,
        path: String,
        label: Arc<str>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Stamp(String),
    Udp,
    Tcp,
    Tls,
    Https(String),
    Quic,
    H3(String),
}

impl Transport {
    fn endpoint(&self, addr: SocketAddr, sni: String) -> Upstream {
        match self {
            Self::Stamp(_) => unreachable!("hostname stamps use their verified connector"),
            Self::Udp => Upstream::udp(addr),
            Self::Tcp => Upstream::tcp(addr),
            Self::Tls => Upstream::tls(addr, sni),
            Self::Https(path) => Upstream::https(addr, sni, path.clone()),
            Self::Quic => Upstream::quic(addr, sni, None),
            Self::H3(path) => Upstream::quic(addr, sni, Some(path.clone())),
        }
    }
}

pub(crate) use warren_config::upstream_spec::{parse_addr, valid_host};

impl Upstream {
    pub(crate) fn udp(addr: SocketAddr) -> Self {
        Self::Udp(LabeledAddr::new("udp", addr))
    }

    pub(crate) fn tcp(addr: SocketAddr) -> Self {
        Self::Tcp(LabeledAddr::new("tcp", addr))
    }

    pub(crate) fn tls(addr: SocketAddr, sni: String) -> Self {
        let label = if sni == addr.ip().to_string() {
            format!("tls://{addr}")
        } else {
            format!("tls://{addr}#{sni}")
        };
        Self::Tls {
            addr,
            sni,
            label: Arc::from(label),
        }
    }

    pub(crate) fn https(addr: SocketAddr, sni: String, path: String) -> Self {
        let label = Arc::from(doh::label(addr, &sni, &path));
        Self::Https {
            addr,
            sni,
            path,
            label,
        }
    }

    pub(crate) fn quic(addr: SocketAddr, sni: String, path: Option<String>) -> Self {
        let label = match &path {
            Some(path) => doh::label(addr, &sni, path).replacen("https://", "h3://", 1),
            None => {
                if sni == addr.ip().to_string() {
                    format!("quic://{addr}")
                } else {
                    format!("quic://{addr}#{sni}")
                }
            }
        };
        Self::Quic {
            addr,
            sni,
            path,
            label: Arc::from(label),
        }
    }

    fn named(
        host: String,
        port: u16,
        transport: Transport,
        bootstrap: bootstrap::Bootstrap,
    ) -> Self {
        let label: Arc<str> = match &transport {
            Transport::Stamp(s) => Arc::from(s.as_str()),
            Transport::Udp => Arc::from(format!("udp://{host}:{port}")),
            Transport::Tcp => Arc::from(format!("tcp://{host}:{port}")),
            Transport::Tls => Arc::from(format!("tls://{host}:{port}")),
            Transport::Quic => Arc::from(format!("quic://{host}:{port}")),
            Transport::H3(p) => Arc::from(format!("h3://{host}:{port}{p}")),
            Transport::Https(p) => Arc::from(format!("https://{host}:{port}{p}")),
        };
        Self::Named {
            host,
            port,
            transport,
            bootstrap,
            label,
        }
    }

    /// Parse a literal upstream endpoint. HTTPS uses `https://IP[:port]/path[#dns-name]`.
    pub fn parse(s: &str) -> Result<Self> {
        if s.starts_with("sdns://") {
            if let Some((host, port, bootstrap)) = stamp::bootstrap_host(s)? {
                return Ok(Self::named(
                    host,
                    port,
                    Transport::Stamp(s.into()),
                    bootstrap,
                ));
            }
            return Ok(Self::Stamp {
                stamp: Arc::from(s),
                bootstrap: Arc::from([]),
                dnscrypt: Arc::new(warren_config::DnscryptConfig::default()),
                timeout_ms: stamp::DEFAULT_STAMP_TIMEOUT_MS,
            });
        }
        let (scheme, rest) = s.split_once("://").unwrap_or(("udp", s));
        let (base, fragment) = rest
            .split_once('#')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (authority, path) = base.find('/').map_or((base, ""), |i| base.split_at(i));
        let (transport, default_port) = match scheme {
            "udp" => (Transport::Udp, 53),
            "tcp" => (Transport::Tcp, 53),
            "tls" => (Transport::Tls, 853),
            "quic" => (Transport::Quic, 853),
            "https" | "h3" => {
                // Reuse literal DoH validation for path, port and certificate overrides.
                if let Ok(Self::Https {
                    addr,
                    sni,
                    path,
                    label,
                }) = doh::parse(rest)
                {
                    return Ok(if scheme == "https" {
                        Self::Https {
                            addr,
                            sni,
                            path,
                            label,
                        }
                    } else {
                        Self::quic(addr, sni, Some(path))
                    });
                }
                doh::parse(&format!("127.0.0.1{path}"))?;
                (
                    if scheme == "https" {
                        Transport::Https(path.into())
                    } else {
                        Transport::H3(path.into())
                    },
                    443,
                )
            }
            _ => bail!("unsupported upstream scheme {scheme}"),
        };
        anyhow::ensure!(
            path.is_empty() || matches!(transport, Transport::Https(_) | Transport::H3(_)),
            "unexpected path"
        );
        if let Ok(addr) = parse_addr(authority, default_port) {
            anyhow::ensure!(
                !matches!(transport, Transport::Https(_) | Transport::H3(_)),
                "invalid HTTPS endpoint"
            );
            anyhow::ensure!(addr.port() != 0, "invalid port");
            if let Some(name) = fragment {
                anyhow::ensure!(
                    matches!(transport, Transport::Tls | Transport::Quic),
                    "unexpected fragment"
                );
                valid_host(name)?;
            }
            return Ok(transport.endpoint(
                addr,
                fragment
                    .map(str::to_owned)
                    .unwrap_or_else(|| addr.ip().to_string()),
            ));
        }
        anyhow::ensure!(
            fragment.is_none(),
            "#sni is only valid for literal endpoints"
        );
        let (host, port) = match authority.split_once(':') {
            Some((host, p)) => (host, p.parse()?),
            None => (authority, default_port),
        };
        anyhow::ensure!(port != 0, "invalid port");
        valid_host(host)?;
        Ok(Self::named(
            host.trim_end_matches('.').to_ascii_lowercase(),
            port,
            transport,
            Default::default(),
        ))
    }

    pub fn parse_with_bootstrap(s: &str, servers: &[String]) -> Result<Self> {
        let mut u = Self::parse(s)?;
        match &mut u {
            Self::Named { bootstrap, .. } if !servers.is_empty() || bootstrap.is_empty() => {
                *bootstrap = bootstrap::Bootstrap::new(servers)?;
            }
            Self::Stamp { bootstrap, .. } => {
                *bootstrap = Arc::from(servers.to_vec());
            }
            _ => {}
        }
        Ok(u)
    }

    /// Parse an upstream endpoint with explicit bootstrap servers, DNSCrypt relay/timeout
    /// settings, and upstream query timeout.
    pub fn parse_with_dnscrypt(
        s: &str,
        bootstrap: &[String],
        dnscrypt_cfg: &warren_config::DnscryptConfig,
        timeout_ms: u64,
    ) -> Result<Self> {
        if s.starts_with("sdns://") {
            if let Some((host, port, mut stamp_bootstrap)) =
                stamp::bootstrap_host_with_config(s, bootstrap, dnscrypt_cfg, timeout_ms)?
            {
                if !bootstrap.is_empty() || stamp_bootstrap.is_empty() {
                    stamp_bootstrap = bootstrap::Bootstrap::new(bootstrap)?;
                }
                return Ok(Self::named(
                    host,
                    port,
                    Transport::Stamp(s.into()),
                    stamp_bootstrap,
                ));
            }
            return Ok(Self::Stamp {
                stamp: Arc::from(s),
                bootstrap: Arc::from(bootstrap.to_vec()),
                dnscrypt: Arc::new(dnscrypt_cfg.clone()),
                timeout_ms,
            });
        }
        Self::parse_with_bootstrap(s, bootstrap)
    }

    pub fn literal_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Udp(a) | Self::Tcp(a) => Some(a.addr),
            Self::Tls { addr: a, .. }
            | Self::Https { addr: a, .. }
            | Self::Quic { addr: a, .. } => Some(*a),
            _ => None,
        }
    }

    /// Borrow the precomputed canonical label with zero allocations.
    #[inline]
    pub fn label_str(&self) -> &str {
        match self {
            Self::Stamp { stamp, .. } => stamp,
            Self::Udp(a) | Self::Tcp(a) => &a.label,
            Self::Named { label, .. }
            | Self::Quic { label, .. }
            | Self::Tls { label, .. }
            | Self::Https { label, .. } => label,
        }
    }

    /// Share the precomputed canonical label via cheap `Arc` refcount clone.
    #[inline]
    pub fn label_arc(&self) -> Arc<str> {
        match self {
            Self::Stamp { stamp, .. } => Arc::clone(stamp),
            Self::Udp(a) | Self::Tcp(a) => Arc::clone(&a.label),
            Self::Named { label, .. }
            | Self::Quic { label, .. }
            | Self::Tls { label, .. }
            | Self::Https { label, .. } => Arc::clone(label),
        }
    }

    pub fn label(&self) -> String {
        self.label_str().to_owned()
    }

    pub async fn query(&self, req: &Message) -> Result<Message> {
        self.query_with_timeout(req, DEFAULT_UDP_EXCHANGE_TIMEOUT)
            .await
    }

    async fn query_with_timeout(&self, req: &Message, timeout: Duration) -> Result<Message> {
        if let Self::Named {
            host,
            port,
            transport,
            bootstrap,
            ..
        } = self
        {
            let addrs = bootstrap.resolve(host, *port).await?;
            let mut last = anyhow!("no address for {host}");
            for (i, addr) in addrs.iter().enumerate() {
                let attempt = async {
                    if let Transport::Stamp(s) = transport {
                        return stamp::query_at(s, *addr, req).await;
                    }
                    transport
                        .endpoint(*addr, host.clone())
                        .literal_query_with_timeout(req, timeout)
                        .await
                };
                let result = if i + 1 < addrs.len() {
                    tokio::time::timeout(Duration::from_millis(500), attempt)
                        .await
                        .map_err(anyhow::Error::from)
                        .and_then(|r| r)
                } else {
                    attempt.await
                };
                match result {
                    Ok(msg) => return Ok(msg),
                    Err(e) => last = e,
                }
            }
            return Err(last);
        }
        self.literal_query_with_timeout(req, timeout).await
    }

    async fn literal_query(&self, req: &Message) -> Result<Message> {
        self.literal_query_with_timeout(req, DEFAULT_UDP_EXCHANGE_TIMEOUT)
            .await
    }

    async fn literal_query_with_timeout(
        &self,
        req: &Message,
        timeout: Duration,
    ) -> Result<Message> {
        if let Self::Stamp {
            stamp,
            bootstrap,
            dnscrypt,
            timeout_ms,
        } = self
        {
            return stamp::exchange(stamp, bootstrap, dnscrypt, *timeout_ms, req).await;
        }
        if let Self::Quic {
            addr, sni, path, ..
        } = self
        {
            return quic_client::query(*addr, sni, path.as_deref(), req).await;
        }
        if let Self::Https {
            addr, sni, path, ..
        } = self
        {
            return doh::query(*addr, sni, path, req, tls_connector()).await;
        }
        let mut bytes = req.to_vec()?;
        anyhow::ensure!(bytes.len() >= 12, "DNS request shorter than header");
        // Randomize 16-bit TXID on the wire for UDP/TCP/DoT (RFC 5452 §9.2); DoH/DoQ
        // keep TXID = 0 per RFC 8484/9250.
        let txid = random_txid()?;
        bytes[..2].copy_from_slice(&txid.to_be_bytes());
        let (resp, expected_id) = match self {
            Self::Udp(a) => {
                let msg = udp_exchange(a.addr, req, txid, &bytes, timeout).await?;
                if msg.metadata.truncation {
                    let tcp_txid = random_txid()?;
                    bytes[..2].copy_from_slice(&tcp_txid.to_be_bytes());
                    let mut s = TcpStream::connect(a.addr).await?;
                    (stream_exchange(&mut s, &bytes).await?, tcp_txid)
                } else {
                    return Ok(msg);
                }
            }
            Self::Https { .. } | Self::Named { .. } | Self::Stamp { .. } | Self::Quic { .. } => {
                unreachable!("non-stream transports handled above")
            }
            Self::Tcp(_) | Self::Tls { .. } => (self.pooled_exchange(&bytes).await?, txid),
        };
        check_with_id(req, expected_id, Message::from_vec(&resp)?)
    }
}

impl Upstream {
    async fn connect(&self) -> Result<Box<dyn Conn>> {
        let conn: Box<dyn Conn> = match self {
            Self::Https { .. } | Self::Named { .. } | Self::Stamp { .. } | Self::Quic { .. } => {
                bail!("endpoint does not use the DNS stream pool")
            }
            Self::Udp(a) | Self::Tcp(a) => Box::new(TcpStream::connect(a.addr).await?),
            Self::Tls { addr, sni, .. } => {
                let tcp = TcpStream::connect(addr).await?;
                let name = rustls::pki_types::ServerName::try_from(sni.clone())?;
                Box::new(tls_connector().connect(name, tcp).await?)
            }
        };
        warren_observability::metrics::global().upstream_conn_opened(self.label_str());
        Ok(conn)
    }

    /// Send over a pooled connection when one is idle; if it turns out dead (EOF, reset,
    /// write error) retry once on a fresh connection. Healthy connections go back to the pool.
    async fn pooled_exchange(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let label = self.label_str();
        if let Some(mut conn) = pool_take(label) {
            match stream_exchange(&mut conn, bytes).await {
                Ok(resp) => {
                    warren_observability::metrics::global().upstream_conn_reused(label);
                    pool_put(label, conn);
                    return Ok(resp);
                }
                Err(e) => {
                    tracing::debug!(upstream = %label, "pooled connection dead, reconnecting: {e:#}")
                }
            }
        }
        let mut conn = self.connect().await?;
        let resp = stream_exchange(&mut conn, bytes).await?;
        pool_put(label, conn);
        Ok(resp)
    }
}

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

/// Max idle connections kept per upstream.
const POOL_MAX_IDLE: usize = 4;
static IDLE_TIMEOUT_MS: AtomicU64 = AtomicU64::new(30_000);

type Pool = Mutex<HashMap<String, Vec<(Box<dyn Conn>, Instant)>>>;

fn pool() -> &'static Pool {
    static P: OnceLock<Pool> = OnceLock::new();
    P.get_or_init(Default::default)
}

/// Idle timeout for pooled TCP/TLS upstream connections; zero disables reuse.
pub fn set_idle_timeout(d: Duration) {
    IDLE_TIMEOUT_MS.store(d.as_millis() as u64, Ordering::Relaxed);
}

fn idle_timeout() -> Duration {
    Duration::from_millis(IDLE_TIMEOUT_MS.load(Ordering::Relaxed))
}

/// Most recently used idle connection that has not exceeded the idle timeout.
fn pool_take(label: &str) -> Option<Box<dyn Conn>> {
    let ttl = idle_timeout();
    let mut p = pool().lock().unwrap();
    let v = p.get_mut(label)?;
    v.retain(|(_, t)| t.elapsed() < ttl);
    v.pop().map(|(c, _)| c)
}

fn pool_put(label: &str, conn: Box<dyn Conn>) {
    let ttl = idle_timeout();
    if ttl.is_zero() {
        return;
    }
    let mut p = pool().lock().unwrap();
    let v = match p.get_mut(label) {
        Some(v) => v,
        None => p.entry(label.to_string()).or_default(),
    };
    v.retain(|(_, t)| t.elapsed() < ttl);
    if v.len() < POOL_MAX_IDLE {
        v.push((conn, Instant::now()));
    }
}

#[derive(Debug)]
pub struct InvalidResponse(&'static str);

impl std::fmt::Display for InvalidResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "upstream response {} mismatch", self.0)
    }
}
impl std::error::Error for InvalidResponse {}

fn random_txid() -> Result<u16> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|e| anyhow!("txid rng: {e}"))?;
    Ok(u16::from_be_bytes(b))
}

fn check_with_id(req: &Message, expected_id: u16, mut resp: Message) -> Result<Message> {
    if resp.metadata.id != expected_id {
        return Err(InvalidResponse("id").into());
    }
    resp.metadata.id = req.metadata.id;
    check(req, resp)
}

fn check(req: &Message, resp: Message) -> Result<Message> {
    use hickory_proto::op::{MessageType, ResponseCode};
    if resp.metadata.id != req.metadata.id {
        return Err(InvalidResponse("id").into());
    }
    if resp.metadata.message_type != MessageType::Response
        || resp.metadata.op_code != req.metadata.op_code
    {
        return Err(InvalidResponse("header").into());
    }
    let questionless_error = resp.queries.is_empty()
        && matches!(
            resp.metadata.response_code,
            ResponseCode::FormErr
                | ResponseCode::ServFail
                | ResponseCode::NotImp
                | ResponseCode::Refused
        );
    if !questionless_error && resp.queries != req.queries {
        return Err(InvalidResponse("question").into());
    }
    Ok(resp)
}

#[cfg(test)]
static TEST_CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();

fn tls_connector() -> tokio_rustls::TlsConnector {
    #[cfg(test)]
    if let Some(c) = TEST_CONNECTOR.get() {
        return c.clone();
    }
    static C: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    C.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    })
    .clone()
}

const BIND_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
const BIND_V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
const DEFAULT_UDP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
const INVALID_RESPONSE_GRACE: Duration = Duration::from_millis(250);

async fn udp_exchange(
    addr: SocketAddr,
    req: &Message,
    expected_id: u16,
    bytes: &[u8],
    timeout: Duration,
) -> Result<Message> {
    let bind = if addr.is_ipv4() { BIND_V4 } else { BIND_V6 };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(bytes).await?;
    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut last_invalid: Option<anyhow::Error> = None;
    let mut buf = [0u8; 4096];
    loop {
        let n = match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
            Ok(res) => res?,
            Err(elapsed) => {
                if let Some(err) = last_invalid {
                    return Err(err);
                }
                return Err(anyhow::Error::new(elapsed).context(format!(
                    "UDP upstream {addr} timed out waiting for matching response"
                )));
            }
        };
        let raw_msg = match Message::from_vec(&buf[..n]) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!(upstream = %addr, error = %e, "ignoring malformed UDP datagram");
                if last_invalid.is_none() {
                    deadline = deadline.min(tokio::time::Instant::now() + INVALID_RESPONSE_GRACE);
                }
                last_invalid = Some(e.into());
                continue;
            }
        };
        match check_with_id(req, expected_id, raw_msg) {
            Ok(msg) => return Ok(msg),
            Err(e) => {
                tracing::debug!(
                    upstream = %addr,
                    expected_id,
                    error = %e,
                    "ignoring mismatched UDP datagram"
                );
                if last_invalid.is_none() {
                    deadline = deadline.min(tokio::time::Instant::now() + INVALID_RESPONSE_GRACE);
                }
                last_invalid = Some(e);
                continue;
            }
        }
    }
}

async fn write_framed<S: AsyncWrite + Unpin + ?Sized>(
    s: &mut S,
    hdr: &[u8; 2],
    body: &[u8],
) -> std::io::Result<()> {
    use std::io::IoSlice;
    let mut written = 0usize;
    let total = hdr.len() + body.len();
    while written < total {
        let n = if written < hdr.len() {
            let bufs = [IoSlice::new(&hdr[written..]), IoSlice::new(body)];
            s.write_vectored(&bufs).await?
        } else {
            s.write(&body[written - hdr.len()..]).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write framed DNS request",
            ));
        }
        written += n;
    }
    Ok(())
}

async fn stream_exchange<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    s: &mut S,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let len = u16::try_from(bytes.len()).context("DNS stream request exceeds 65535 bytes")?;
    let hdr = len.to_be_bytes();
    write_framed(s, &hdr, bytes).await?;
    s.flush().await?;
    let resp_len = s.read_u16().await? as usize;
    anyhow::ensure!(resp_len >= 12, "DNS stream response shorter than header");
    let mut buf = vec![0u8; resp_len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnswerClass {
    Clean,
    ServFail,
    RefusedOrError,
}

fn classify_response(resp: &Message) -> AnswerClass {
    use hickory_proto::op::ResponseCode;
    match resp.metadata.response_code {
        ResponseCode::ServFail => AnswerClass::ServFail,
        ResponseCode::Refused | ResponseCode::FormErr | ResponseCode::NotImp => {
            AnswerClass::RefusedOrError
        }
        _ => AnswerClass::Clean,
    }
}

enum RacerOutcome {
    Clean(Message, Duration),
    ServFail(Message),
    Err(anyhow::Error),
}

/// Race the upstreams chosen by [`score::select`] (all for `race_all`, the best N for
/// `fastest_n`, sequential in config order for `strict_order`; ejected ones skipped). First clean
/// answer wins and remaining racers are aborted (unless `consistency_sample` is active for this
/// query, in which case remaining racers stay bounded by `timeout` to compare answers). Error
/// rcodes (`SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`) do not short-circuit in-flight racers.
/// Returns (response, upstream label).
pub async fn race(
    upstreams: &[Upstream],
    req: &Message,
    timeout: Duration,
) -> Result<(Message, String)> {
    race_with(upstreams, req, timeout, score::config_arc()).await
}

/// Like [`race`], overriding the upstream routing strategy (for per-group pools).
pub async fn race_with_strategy(
    upstreams: &[Upstream],
    req: &Message,
    timeout: Duration,
    strategy_override: Option<warren_config::UpstreamStrategy>,
) -> Result<(Message, String)> {
    let cfg = score::config_arc();
    let cfg = match strategy_override {
        Some(s) if s != cfg.strategy => {
            let mut overridden = (*cfg).clone();
            overridden.strategy = s;
            Arc::new(overridden)
        }
        _ => cfg,
    };
    race_with(upstreams, req, timeout, cfg).await
}

async fn query_one(
    u: &Upstream,
    label: &Arc<str>,
    req: &Message,
    timeout: Duration,
    cfg: &warren_config::UpstreamConfig,
    probe_guard: &mut Option<score::ProbeGuard>,
) -> RacerOutcome {
    let t0 = Instant::now();
    let r = tokio::time::timeout(timeout, u.query_with_timeout(req, timeout)).await;
    let elapsed = t0.elapsed();
    let m = warren_observability::metrics::global();
    match r {
        Ok(Ok(resp)) => {
            if let Some(kind) = failures::answer_failure(&resp) {
                let rc = u16::from(resp.metadata.response_code);
                failures::log().record(
                    label,
                    req,
                    kind,
                    format!("upstream answered {}", resp.metadata.response_code),
                    Some(rc),
                    elapsed,
                );
            }
            match classify_response(&resp) {
                AnswerClass::Clean => {
                    m.upstream_ok(label, elapsed);
                    score::board().record_ok(label, elapsed);
                    if let Some(g) = probe_guard.as_mut() {
                        g.disarm();
                    }
                    RacerOutcome::Clean(resp, elapsed)
                }
                AnswerClass::ServFail => {
                    // Do not reward SERVFAIL as a fast healthy answer; probe_guard
                    // drops cleanly to release any half-open probe slot.
                    RacerOutcome::ServFail(resp)
                }
                AnswerClass::RefusedOrError => {
                    let rc = resp.metadata.response_code;
                    m.upstream_err(label);
                    score::board().record_err(label, false, cfg);
                    if let Some(g) = probe_guard.as_mut() {
                        g.disarm();
                    }
                    let reason = if rc == hickory_proto::op::ResponseCode::Refused {
                        FailureReason::Refused
                    } else {
                        FailureReason::Protocol
                    };
                    RacerOutcome::Err(reason.error(format!("{label}: upstream answered {rc}")))
                }
            }
        }
        Ok(Err(e)) if !e.is::<tokio::time::error::Elapsed>() => {
            failures::log().record(
                label,
                req,
                failures::FailureKind::Error,
                format!("{e:#}"),
                None,
                elapsed,
            );
            m.upstream_err(label);
            score::board().record_err(label, false, cfg);
            if let Some(g) = probe_guard.as_mut() {
                g.disarm();
            }
            warren_observability::events::emit(
                warren_observability::events::EventKind::UpstreamFailed,
                label.to_string(),
                e.to_string(),
            );
            let reason = if e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
            {
                FailureReason::Timeout
            } else {
                FailureReason::Transport
            };
            RacerOutcome::Err(reason.error(format!("{label}: {e}")))
        }
        Err(_) | Ok(Err(_)) => {
            failures::log().record(
                label,
                req,
                failures::FailureKind::Timeout,
                format!("no answer within {} ms", timeout.as_millis()),
                None,
                elapsed,
            );
            m.upstream_err(label);
            score::board().record_err(label, true, cfg);
            if let Some(g) = probe_guard.as_mut() {
                g.disarm();
            }
            warren_observability::events::emit(
                warren_observability::events::EventKind::UpstreamFailed,
                label.to_string(),
                "timeout",
            );
            RacerOutcome::Err(FailureReason::Timeout.error(format!("{label}: timeout")))
        }
    }
}

fn format_upstream_set(upstreams: &[Upstream]) -> String {
    let cap = upstreams.iter().map(|u| u.label_str().len()).sum::<usize>()
        + upstreams.len().saturating_sub(1);
    let mut out = String::with_capacity(cap);
    for (i, u) in upstreams.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(u.label_str());
    }
    out
}

fn resolve_upstreams_alert(upstreams: &[Upstream]) {
    if warren_observability::alerts::any_active() {
        let set = format_upstream_set(upstreams);
        warren_observability::alerts::resolved(&format!("upstreams:{set}"));
    }
}

fn select_upstreams_with_probes(
    upstreams: &[Upstream],
    cfg: &warren_config::UpstreamConfig,
    strategy: warren_config::UpstreamStrategy,
) -> Vec<(usize, Option<score::ProbeGuard>)> {
    if upstreams.len() <= 8 {
        let mut stack = [""; 8];
        for (slot, u) in stack.iter_mut().zip(upstreams) {
            *slot = u.label_str();
        }
        score::select_with_probes_strategy(&stack[..upstreams.len()], cfg, strategy)
    } else {
        let labels: Vec<&str> = upstreams.iter().map(Upstream::label_str).collect();
        score::select_with_probes_strategy(&labels, cfg, strategy)
    }
}

async fn race_with(
    upstreams: &[Upstream],
    req: &Message,
    timeout: Duration,
    cfg: Arc<warren_config::UpstreamConfig>,
) -> Result<(Message, String)> {
    if upstreams.is_empty() {
        bail!("no upstreams configured");
    }
    if cfg.strategy == warren_config::UpstreamStrategy::StrictOrder {
        let chosen = select_upstreams_with_probes(upstreams, &cfg, cfg.strategy);
        let mut servfail_resp: Option<(Message, Arc<str>)> = None;
        let mut last_err = None;
        for (i, mut probe_guard) in chosen {
            let label = upstreams[i].label_arc();
            let cost = diagnostics::attempt(&label);
            match query_one(&upstreams[i], &label, req, timeout, &cfg, &mut probe_guard).await {
                RacerOutcome::Clean(msg, elapsed) => {
                    cost.win(elapsed);
                    resolve_upstreams_alert(upstreams);
                    return Ok((msg, label.to_string()));
                }
                RacerOutcome::ServFail(msg) => {
                    servfail_resp = Some((msg, label));
                }
                RacerOutcome::Err(e) => last_err = Some(e),
            }
        }
        if let Some((msg, label)) = servfail_resp {
            resolve_upstreams_alert(upstreams);
            return Ok((msg, label.to_string()));
        }
        let e = last_err.unwrap_or_else(|| anyhow!("no upstream answered"));
        let set = format_upstream_set(upstreams);
        warren_observability::alerts::fire(
            format!("upstreams:{set}"),
            "All upstreams failing",
            format!("every upstream in [{set}] failed; last error: {e:#}"),
            warren_observability::alerts::Priority::Urgent,
        );
        return Err(e);
    }
    let sample = upstreams.len() > 1
        && cfg.consistency_sample > 0.0
        && score::rand_f64() < cfg.consistency_sample;
    let select_strategy = if sample {
        warren_config::UpstreamStrategy::RaceAll
    } else {
        cfg.strategy
    };
    let chosen = select_upstreams_with_probes(upstreams, &cfg, select_strategy);
    if chosen.len() == 1 && !sample {
        let (i, mut probe_guard) = chosen.into_iter().next().unwrap();
        let label = upstreams[i].label_arc();
        let cost = diagnostics::attempt(&label);
        let err = match query_one(&upstreams[i], &label, req, timeout, &cfg, &mut probe_guard).await
        {
            RacerOutcome::Clean(msg, elapsed) => {
                cost.win(elapsed);
                resolve_upstreams_alert(upstreams);
                return Ok((msg, label.to_string()));
            }
            RacerOutcome::ServFail(msg) => {
                resolve_upstreams_alert(upstreams);
                return Ok((msg, label.to_string()));
            }
            RacerOutcome::Err(e) => e,
        };
        let set = format_upstream_set(upstreams);
        warren_observability::alerts::fire(
            format!("upstreams:{set}"),
            "All upstreams failing",
            format!("every upstream in [{set}] failed; last error: {err:#}"),
            warren_observability::alerts::Priority::Urgent,
        );
        return Err(err);
    }
    let req_arc = Arc::new(req.clone());
    let mut tasks = tokio::task::JoinSet::new();
    for (i, mut probe_guard) in chosen {
        let u = upstreams[i].clone();
        let label = u.label_arc();
        let cost = diagnostics::attempt(&label);
        let req = Arc::clone(&req_arc);
        let cfg = Arc::clone(&cfg);
        tasks.spawn(async move {
            let outcome = query_one(&u, &label, &req, timeout, &cfg, &mut probe_guard).await;
            (label, cost, outcome)
        });
    }
    let mut sigs: Vec<(String, score::Signature)> = vec![];
    let mut servfail_resp: Option<(Message, Arc<str>)> = None;
    let mut last_err = None;
    while let Some(joined) = tasks.join_next().await {
        let Ok((label, cost, outcome)) = joined else {
            continue;
        };
        match outcome {
            RacerOutcome::Clean(msg, elapsed) => {
                cost.win(elapsed);
                resolve_upstreams_alert(upstreams);
                if sample {
                    sigs.push((label.to_string(), score::Signature::of(&msg)));
                    let qname = req
                        .queries
                        .first()
                        .map(|q| q.name.to_ascii())
                        .unwrap_or_default();
                    tokio::spawn(async move {
                        while let Some(res) = tasks.join_next().await {
                            if let Ok((l, _, RacerOutcome::Clean(m, _))) = res {
                                sigs.push((l.to_string(), score::Signature::of(&m)));
                            }
                        }
                        score::apply_sample(&qname, &sigs);
                    });
                } else {
                    tasks.abort_all();
                }
                return Ok((msg, label.to_string()));
            }
            RacerOutcome::ServFail(msg) => {
                if servfail_resp.is_none() {
                    servfail_resp = Some((msg, label));
                }
            }
            RacerOutcome::Err(e) => last_err = Some(e),
        }
    }
    if let Some((msg, label)) = servfail_resp {
        resolve_upstreams_alert(upstreams);
        return Ok((msg, label.to_string()));
    }
    let e = last_err.unwrap_or_else(|| anyhow!("no upstream answered"));
    let set = format_upstream_set(upstreams);
    warren_observability::alerts::fire(
        format!("upstreams:{set}"),
        "All upstreams failing",
        format!("every upstream in [{set}] failed; last error: {e:#}"),
        warren_observability::alerts::Priority::Urgent,
    );
    Err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstreams() {
        assert_eq!(
            Upstream::parse("192.168.0.1").unwrap(),
            Upstream::udp("192.168.0.1:53".parse().unwrap())
        );
        assert_eq!(
            Upstream::parse("tcp://1.1.1.1").unwrap(),
            Upstream::tcp("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            Upstream::parse("tls://1.1.1.1#one.one.one.one").unwrap(),
            Upstream::tls("1.1.1.1:853".parse().unwrap(), "one.one.one.one".into())
        );
        assert_eq!(
            Upstream::parse("tls://1.1.1.1").unwrap().label(),
            "tls://1.1.1.1:853"
        );
        for (endpoint, label) in [
            ("tcp://DNS.test:5353", "tcp://dns.test:5353"),
            ("udp://DNS.test", "udp://dns.test:53"),
            (
                "https://DNS.test/dns-query",
                "https://dns.test:443/dns-query",
            ),
            ("h3://DNS.test/dns-query", "h3://dns.test:443/dns-query"),
            ("quic://DNS.test", "quic://dns.test:853"),
            ("tls://DNS.test", "tls://dns.test:853"),
        ] {
            assert!(Upstream::parse_with_bootstrap(endpoint, &[]).is_err());
            assert_eq!(
                Upstream::parse_with_bootstrap(endpoint, &["127.0.0.1:5353".into()])
                    .unwrap()
                    .label(),
                label
            );
        }
        assert_eq!(
            Upstream::parse("quic://[::1]#resolver.test")
                .unwrap()
                .label(),
            "quic://[::1]:853#resolver.test"
        );
        assert_eq!(
            Upstream::parse("h3://[::1]/dns-query#resolver.test")
                .unwrap()
                .label(),
            "h3://[::1]:443/dns-query#resolver.test"
        );
        assert!(Upstream::parse("https://x").is_err());
    }

    /// Local DoT server: answers each query with an empty response echoing the ID.
    /// Counts accepted connections; closes each connection after `max_per_conn` answers.
    async fn tls_server(max_per_conn: usize) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let ck = rcgen::generate_simple_self_signed(vec!["dot.test".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let cli = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Trust this server's self-signed cert (only one test server per process).
        let _ = TEST_CONNECTOR.set(tokio_rustls::TlsConnector::from(Arc::new(cli)));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let acc = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                acc.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut s = acceptor.accept(tcp).await.unwrap();
                    for _ in 0..max_per_conn {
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
        (addr, accepted)
    }

    /// Fake UDP upstream: `mode` 0 = answer 1.2.3.4 (A), 1 = NXDOMAIN, 2 = never answer,
    /// 3 = SERVFAIL, 4 = REFUSED.
    async fn udp_upstream(mode: u8, delay_ms: u64) -> Upstream {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let req = Message::from_vec(&buf[..n]).unwrap();
                if mode == 2 {
                    continue;
                }
                let mut resp = Message::response(req.metadata.id, hickory_proto::op::OpCode::Query);
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                match mode {
                    1 => resp.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain,
                    3 => resp.metadata.response_code = hickory_proto::op::ResponseCode::ServFail,
                    4 => resp.metadata.response_code = hickory_proto::op::ResponseCode::Refused,
                    _ => {
                        resp.answers.push(hickory_proto::rr::Record::from_rdata(
                            hickory_proto::rr::Name::from_ascii("x.test.").unwrap(),
                            60,
                            hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                                [1, 2, 3, 4].into(),
                            )),
                        ));
                    }
                }
                let (sock, bytes) = (sock.clone(), resp.to_vec().unwrap());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let _ = sock.send_to(&bytes, peer).await;
                });
            }
        });
        Upstream::udp(addr)
    }

    fn qreq(id: u16) -> Message {
        let mut m = req(id);
        m.add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("x.test.").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        m
    }

    #[tokio::test]
    async fn sampling_flags_nxdomain_upstream() {
        let good1 = udp_upstream(0, 0).await;
        let good2 = udp_upstream(0, 5).await;
        let bad = udp_upstream(1, 20).await;
        let ups = vec![good1, good2, bad.clone()];
        let cfg = Arc::new(warren_config::UpstreamConfig {
            consistency_sample: 1.0,
            ..Default::default()
        });
        let before = score::board().rows(&[bad.label()])[0].divergences;
        let (m, _) = race_with(&ups, &qreq(7), Duration::from_secs(2), cfg)
            .await
            .unwrap();
        assert_eq!(m.answers.len(), 1);
        for _ in 0..100 {
            if score::board().rows(&[bad.label()])[0].divergences > before {
                assert_eq!(
                    ups.iter()
                        .map(|u| efficiency(u)["wins"].as_u64().unwrap())
                        .sum::<u64>(),
                    1
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("divergence not recorded");
    }

    fn efficiency(u: &Upstream) -> serde_json::Value {
        diagnostics()["efficiency"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["upstream"] == u.label_str())
            .cloned()
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn breaker_ejects_dead_upstream_and_fastest_n_skips_it() {
        let good = udp_upstream(0, 0).await;
        let dead = udp_upstream(2, 0).await;
        let ups = vec![dead.clone(), good.clone()];
        let cfg = warren_config::UpstreamConfig {
            eject_after: 2,
            eject_secs: 60,
            ..Default::default()
        };
        let cfg_arc = Arc::new(cfg.clone());
        // Racing [dead, good] aborts the losing dead task when good wins fast.
        race_with(
            &ups,
            &qreq(100),
            Duration::from_millis(100),
            cfg_arc.clone(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            score::board().rows(&[dead.label()])[0].failures,
            0,
            "aborted losing racer must not linger and record a timeout"
        );

        // Two direct timeouts eject the dead upstream.
        let loser = efficiency(&dead);
        assert_eq!(loser["attempts"], 1);
        assert_eq!(loser["wins"], 0);
        assert_eq!(loser["win_ms"], 0.0);
        for id in 0..2 {
            assert!(
                race_with(
                    std::slice::from_ref(&dead),
                    &qreq(id),
                    Duration::from_millis(50),
                    cfg_arc.clone(),
                )
                .await
                .is_err()
            );
        }
        assert_eq!(
            score::board().state(&dead.label()),
            score::BreakerState::Open
        );
        // Ejected: only the good upstream is queried now (no new failures on dead).
        let failures = score::board().rows(&[dead.label()])[0].failures;
        let fast = Arc::new(warren_config::UpstreamConfig {
            strategy: warren_config::UpstreamStrategy::FastestN,
            fastest_n: 1,
            explore: 0.0,
            ..cfg
        });
        let (_, label) = race_with(&ups, &qreq(9), Duration::from_millis(100), fast)
            .await
            .unwrap();
        assert_eq!(label, good.label());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(score::board().rows(&[dead.label()])[0].failures, failures);
        assert_eq!(efficiency(&dead)["attempts"], 3);
        assert_eq!(efficiency(&good)["wins"], 2);
    }

    #[tokio::test]
    async fn race_waits_for_clean_over_servfail_and_refused() {
        use hickory_proto::op::ResponseCode;
        let servfail = udp_upstream(3, 0).await;
        let refused = udp_upstream(4, 0).await;
        let good = udp_upstream(0, 25).await;
        let cfg = Arc::new(warren_config::UpstreamConfig::default());

        // Fast SERVFAIL + slower NOERROR -> NOERROR wins; SERVFAIL is not rewarded with record_ok.
        let (msg, winner) = race_with(
            &[servfail.clone(), good.clone()],
            &qreq(1),
            Duration::from_secs(1),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(winner, good.label());
        assert_eq!(score::board().rows(&[servfail.label()])[0].queries, 0);

        // Fast REFUSED + slower NOERROR -> NOERROR wins; REFUSED counts as an upstream error.
        let (msg, winner) = race_with(
            &[refused.clone(), good.clone()],
            &qreq(2),
            Duration::from_secs(1),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(winner, good.label());
        assert!(score::board().rows(&[refused.label()])[0].failures >= 1);

        // All primaries SERVFAIL -> preserves SERVFAIL (e.g. genuine DNSSEC failure).
        let servfail2 = udp_upstream(3, 5).await;
        let (msg, _) = race_with(
            &[servfail.clone(), servfail2],
            &qreq(3),
            Duration::from_secs(1),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);

        // All primaries REFUSED -> returns Err so fallback_upstreams can trigger.
        let refused2 = udp_upstream(4, 5).await;
        assert!(
            race_with(&[refused, refused2], &qreq(4), Duration::from_secs(1), cfg)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn udp_randomizes_wire_txid_and_rejects_mismatch() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<u16>::new()));
        let corrupt = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen_srv, corrupt_srv) = (seen.clone(), corrupt.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let req = Message::from_vec(&buf[..n]).unwrap();
                seen_srv.lock().unwrap().push(req.metadata.id);
                let id = if corrupt_srv.load(Ordering::Relaxed) {
                    req.metadata.id ^ 1
                } else {
                    req.metadata.id
                };
                let mut resp = Message::response(id, req.metadata.op_code);
                resp.queries = req.queries;
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });
        let up = Upstream::udp(addr);
        let q = qreq(0);
        for _ in 0..8 {
            let resp = up.query(&q).await.unwrap();
            assert_eq!(resp.metadata.id, 0, "caller ID restored");
        }
        let ids = seen.lock().unwrap().clone();
        assert_eq!(ids.len(), 8);
        assert!(
            ids.iter().any(|&id| id != 0) && ids.windows(2).any(|w| w[0] != w[1]),
            "wire TXIDs should be randomized: {ids:?}"
        );

        corrupt.store(true, Ordering::Relaxed);
        let err = up
            .query_with_timeout(&q, Duration::from_millis(80))
            .await
            .unwrap_err();
        assert!(
            err.is::<InvalidResponse>(),
            "mismatched-ID datagram should surface InvalidResponse after deadline: {err:#}"
        );
    }

    #[tokio::test]
    async fn udp_exchange_discards_spoofed_datagrams_and_returns_valid_answer() {
        use hickory_proto::op::{Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let sock_srv = sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let Ok((n, peer)) = sock_srv.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();

            // 1. Malformed datagram (fails to parse).
            let _ = sock_srv.send_to(b"\x00\x01bad", peer).await;

            // 2. Spoofed datagram with wrong TXID.
            let mut wrong_id = Message::response(req.metadata.id ^ 0x1234, req.metadata.op_code);
            wrong_id.queries = req.queries.clone();
            wrong_id.answers.push(Record::from_rdata(
                Name::from_ascii("x.test.").unwrap(),
                60,
                RData::A(A([198, 51, 100, 1].into())),
            ));
            let _ = sock_srv.send_to(&wrong_id.to_vec().unwrap(), peer).await;

            // 3. Spoofed datagram with matching TXID but wrong question.
            let mut wrong_q = Message::response(req.metadata.id, req.metadata.op_code);
            wrong_q.add_query(Query::query(
                Name::from_ascii("spoofed.test.").unwrap(),
                RecordType::A,
            ));
            wrong_q.answers.push(Record::from_rdata(
                Name::from_ascii("spoofed.test.").unwrap(),
                60,
                RData::A(A([198, 51, 100, 2].into())),
            ));
            let _ = sock_srv.send_to(&wrong_q.to_vec().unwrap(), peer).await;

            // 4. Genuine matching response immediately after.
            let mut good = Message::response(req.metadata.id, req.metadata.op_code);
            good.queries = req.queries;
            good.answers.push(Record::from_rdata(
                Name::from_ascii("x.test.").unwrap(),
                60,
                RData::A(A([1, 2, 3, 4].into())),
            ));
            let _ = sock_srv.send_to(&good.to_vec().unwrap(), peer).await;
        });

        let up = Upstream::udp(addr);
        let resp = up
            .query_with_timeout(&qreq(42), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 42);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].data, RData::A(A([1, 2, 3, 4].into())));

        // Verify a valid questionless FORMERR reply with matching ID is NOT discarded.
        let formerr_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let formerr_addr = formerr_sock.local_addr().unwrap();
        let formerr_srv = formerr_sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let Ok((n, peer)) = formerr_srv.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata.response_code = ResponseCode::FormErr;
            let _ = formerr_srv.send_to(&resp.to_vec().unwrap(), peer).await;
        });

        let formerr_resp = Upstream::udp(formerr_addr)
            .query_with_timeout(&qreq(99), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(formerr_resp.metadata.id, 99);
        assert_eq!(formerr_resp.metadata.response_code, ResponseCode::FormErr);
    }

    fn req(id: u16) -> Message {
        let mut m = Message::query();
        m.metadata.id = id;
        m
    }

    #[tokio::test]
    async fn dot_reuses_connection_and_reconnects_after_close() {
        // One test so the shared TEST_CONNECTOR trusts exactly this server's cert.
        let (addr, accepted) = tls_server(3).await;
        let up = Upstream::tls(addr, "dot.test".into());
        for id in 1..=3 {
            assert_eq!(up.query(&req(id)).await.unwrap().metadata.id, id);
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "three queries should share one connection"
        );
        // Server closed the connection after 3 answers: pooled conn is dead, must retry fresh.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(up.query(&req(4)).await.unwrap().metadata.id, 4);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(up.query(&req(5)).await.unwrap().metadata.id, 5);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let text = warren_observability::metrics::global().render_basic(&[], "", 0);
        let label = up.label();
        assert!(
            text.contains(&format!(
                "warren_upstream_connections_opened_total{{upstream=\"{label}\"}} 2"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "warren_upstream_connections_reused_total{{upstream=\"{label}\"}} 3"
            )),
            "{text}"
        );
    }

    #[tokio::test]
    async fn strict_order_tries_servers_sequentially() {
        use hickory_proto::op::ResponseCode;
        let good1 = udp_upstream(0, 15).await;
        let good2 = udp_upstream(0, 0).await;
        let servfail = udp_upstream(3, 0).await;
        let refused = udp_upstream(4, 0).await;
        let dead = udp_upstream(2, 0).await;
        let cfg = Arc::new(warren_config::UpstreamConfig {
            strategy: warren_config::UpstreamStrategy::StrictOrder,
            ..Default::default()
        });

        // 1. Slower first server still wins over faster second server; second is never queried.
        let before2 = score::board().rows(&[good2.label()])[0].queries;
        let (msg, winner) = race_with(
            &[good1.clone(), good2.clone()],
            &qreq(10),
            Duration::from_secs(1),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(winner, good1.label());
        assert!(efficiency(&good1)["win_ms"].as_f64().unwrap() >= 15.0);
        assert!(efficiency(&good2).is_null());
        assert_eq!(
            score::board().rows(&[good2.label()])[0].queries,
            before2,
            "second server must not be queried when first succeeds"
        );

        // 2. Falls through REFUSED, SERVFAIL, timeout to next clean server.
        let (msg, winner) = race_with(
            &[refused.clone(), servfail.clone(), dead, good2.clone()],
            &qreq(11),
            Duration::from_millis(60),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(winner, good2.label());

        // 3. Returns last SERVFAIL if no server returns clean.
        let servfail2 = udp_upstream(3, 0).await;
        let (msg, winner) = race_with(
            &[servfail, servfail2.clone()],
            &qreq(12),
            Duration::from_secs(1),
            cfg,
        )
        .await
        .unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(winner, servfail2.label());
        assert_eq!(efficiency(&servfail2)["wins"], 0);
    }

    #[test]
    fn describe_upstream_covers_all_schemes_and_stamps() {
        let cfg = warren_config::DnscryptConfig::default();

        let d = describe_upstream("1.1.1.1", &[], &cfg, 2_000);
        assert_eq!(d.protocol, "udp");
        assert_eq!(d.display_name, "1.1.1.1:53");
        assert!(d.stamp_info.is_none());

        let d = describe_upstream("tcp://9.9.9.9:53", &[], &cfg, 2_000);
        assert_eq!(d.protocol, "tcp");
        assert_eq!(d.display_name, "9.9.9.9:53");

        let d = describe_upstream("tls://1.1.1.1#one.one.one.one", &[], &cfg, 2_000);
        assert_eq!(d.protocol, "dot");
        assert_eq!(d.display_name, "one.one.one.one");

        let d = describe_upstream(
            "https://1.1.1.1/dns-query#cloudflare-dns.com",
            &[],
            &cfg,
            2_000,
        );
        assert_eq!(d.protocol, "doh");
        assert_eq!(d.display_name, "cloudflare-dns.com");

        let d = describe_upstream("quic://dns.adguard-dns.com", &[], &cfg, 2_000);
        assert_eq!(d.protocol, "doq");
        assert_eq!(d.display_name, "dns.adguard-dns.com");

        let d = describe_upstream("h3://dns.google/dns-query", &[], &cfg, 2_000);
        assert_eq!(d.protocol, "doh3");
        assert_eq!(d.display_name, "dns.google");

        let dc_stamp = stamp::encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [0x33; 32],
            true,
            true,
            false,
        );
        let d = describe_upstream(&dc_stamp, &[], &cfg, 2_000);
        assert_eq!(d.protocol, "dnscrypt");
        assert_eq!(d.display_name, "2.dnscrypt-cert.quad9.net");
        assert!(d.stamp_info.is_some());
        assert!(d.dnscrypt.is_some());

        let relay_stamp = stamp::encode_dnscrypt_relay_stamp("137.74.223.234:443".parse().unwrap());
        let mut cfg_with_relay = cfg;
        cfg_with_relay.relays.push(relay_stamp);
        cfg_with_relay.require_anonymized = true;
        let up = Upstream::parse_with_dnscrypt(&dc_stamp, &[], &cfg_with_relay, 3_000).unwrap();
        assert_eq!(up.label_str(), dc_stamp);
        assert!(matches!(
            up,
            Upstream::Stamp { timeout_ms: 3_000, ref dnscrypt, .. } if dnscrypt.require_anonymized
        ));
    }
}
