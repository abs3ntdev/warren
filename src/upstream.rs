//! Upstream DNS transports (UDP, TCP, DoT) and parallel racing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use hickory_proto::op::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls { addr: SocketAddr, sni: String },
}

fn parse_addr(s: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    let ip: std::net::IpAddr = s.trim_matches(['[', ']']).parse().with_context(|| format!("bad address {s}"))?;
    Ok(SocketAddr::new(ip, default_port))
}

impl Upstream {
    /// Parse `udp://ip[:port]`, `tcp://ip[:port]`, `tls://ip[:port]#sni`, or bare `ip[:port]` (UDP).
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(rest) = s.strip_prefix("udp://") {
            Ok(Self::Udp(parse_addr(rest, 53)?))
        } else if let Some(rest) = s.strip_prefix("tcp://") {
            Ok(Self::Tcp(parse_addr(rest, 53)?))
        } else if let Some(rest) = s.strip_prefix("tls://") {
            let (addr, sni) = rest.split_once('#').ok_or_else(|| anyhow!("tls upstream needs `#sni`"))?;
            Ok(Self::Tls { addr: parse_addr(addr, 853)?, sni: sni.to_string() })
        } else if s.contains("://") {
            bail!("unsupported upstream scheme in {s}")
        } else {
            Ok(Self::Udp(parse_addr(s, 53)?))
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Udp(a) => format!("udp://{a}"),
            Self::Tcp(a) => format!("tcp://{a}"),
            Self::Tls { addr, sni } => format!("tls://{addr}#{sni}"),
        }
    }

    pub async fn query(&self, req: &Message) -> Result<Message> {
        let bytes = req.to_vec()?;
        let resp = match self {
            Self::Udp(a) => {
                let resp = udp_exchange(*a, &bytes).await?;
                let msg = Message::from_vec(&resp)?;
                if msg.metadata.truncation {
                    let mut s = TcpStream::connect(a).await?;
                    stream_exchange(&mut s, &bytes).await?
                } else {
                    return check(req, msg);
                }
            }
            Self::Tcp(_) | Self::Tls { .. } => self.pooled_exchange(&bytes).await?,
        };
        check(req, Message::from_vec(&resp)?)
    }
}

impl Upstream {
    async fn connect(&self) -> Result<Box<dyn Conn>> {
        let conn: Box<dyn Conn> = match self {
            Self::Udp(a) | Self::Tcp(a) => Box::new(TcpStream::connect(a).await?),
            Self::Tls { addr, sni } => {
                let tcp = TcpStream::connect(addr).await?;
                let name = rustls::pki_types::ServerName::try_from(sni.clone())?;
                Box::new(tls_connector().connect(name, tcp).await?)
            }
        };
        crate::metrics::global().upstream_conn_opened(&self.label());
        Ok(conn)
    }

    /// Send over a pooled connection when one is idle; if it turns out dead (EOF, reset,
    /// write error) retry once on a fresh connection. Healthy connections go back to the pool.
    async fn pooled_exchange(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let label = self.label();
        if let Some(mut conn) = pool_take(&label) {
            match stream_exchange(&mut conn, bytes).await {
                Ok(resp) => {
                    crate::metrics::global().upstream_conn_reused(&label);
                    pool_put(&label, conn);
                    return Ok(resp);
                }
                Err(e) => tracing::debug!(upstream = %label, "pooled connection dead, reconnecting: {e:#}"),
            }
        }
        let mut conn = self.connect().await?;
        let resp = stream_exchange(&mut conn, bytes).await?;
        pool_put(&label, conn);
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
    let v = p.entry(label.to_string()).or_default();
    v.retain(|(_, t)| t.elapsed() < ttl);
    if v.len() < POOL_MAX_IDLE {
        v.push((conn, Instant::now()));
    }
}

fn check(req: &Message, resp: Message) -> Result<Message> {
    if resp.metadata.id != req.metadata.id {
        bail!("upstream response id mismatch");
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
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    })
    .clone()
}

async fn udp_exchange(addr: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>> {
    let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?;
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(bytes).await?;
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

async fn stream_exchange<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(s: &mut S, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    s.write_all(&out).await?;
    s.flush().await?;
    let len = s.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Race all upstreams; first successful answer wins. Returns (response, upstream label).
pub async fn race(upstreams: &[Upstream], req: &Message, timeout: Duration) -> Result<(Message, String)> {
    if upstreams.is_empty() {
        bail!("no upstreams configured");
    }
    let futs = upstreams.iter().map(|u| {
        Box::pin(async move {
            let t0 = std::time::Instant::now();
            let r = tokio::time::timeout(timeout, u.query(req)).await;
            let m = crate::metrics::global();
            match r {
                Ok(Ok(resp)) => {
                    m.upstream_ok(&u.label(), t0.elapsed());
                    Ok((resp, u.label()))
                }
                Ok(Err(e)) => {
                    m.upstream_err(&u.label());
                    crate::plugins::bg::emit(crate::plugins::hot::ex::events::EventKind::UpstreamFailed, u.label(), e.to_string());
                    Err(anyhow!("{}: {e}", u.label()))
                }
                Err(_) => {
                    m.upstream_err(&u.label());
                    crate::plugins::bg::emit(crate::plugins::hot::ex::events::EventKind::UpstreamFailed, u.label(), "timeout");
                    Err(anyhow!("{}: timeout", u.label()))
                }
            }
        })
    });
    let set = upstreams.iter().map(|u| u.label()).collect::<Vec<_>>().join(",");
    match futures::future::select_ok(futs).await {
        Ok((v, _)) => {
            crate::alerts::resolved(&format!("upstreams:{set}"));
            Ok(v)
        }
        Err(e) => {
            crate::alerts::fire(
                format!("upstreams:{set}"),
                "All upstreams failing",
                format!("every upstream in [{set}] failed; last error: {e:#}"),
                crate::alerts::Priority::Urgent,
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstreams() {
        assert_eq!(Upstream::parse("192.168.0.1").unwrap(), Upstream::Udp("192.168.0.1:53".parse().unwrap()));
        assert_eq!(Upstream::parse("tcp://1.1.1.1").unwrap(), Upstream::Tcp("1.1.1.1:53".parse().unwrap()));
        assert_eq!(
            Upstream::parse("tls://1.1.1.1#one.one.one.one").unwrap(),
            Upstream::Tls { addr: "1.1.1.1:853".parse().unwrap(), sni: "one.one.one.one".into() }
        );
        assert!(Upstream::parse("tls://1.1.1.1").is_err());
        assert!(Upstream::parse("https://x").is_err());
    }

    /// Local DoT server: answers each query with an empty response echoing the ID.
    /// Counts accepted connections; closes each connection after `max_per_conn` answers.
    async fn tls_server(max_per_conn: usize) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let ck = rcgen::generate_simple_self_signed(vec!["dot.test".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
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
                        let resp = Message::response(req.metadata.id, hickory_proto::op::OpCode::Query).to_vec().unwrap();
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

    fn req(id: u16) -> Message {
        let mut m = Message::query();
        m.metadata.id = id;
        m
    }

    #[tokio::test]
    async fn dot_reuses_connection_and_reconnects_after_close() {
        // One test so the shared TEST_CONNECTOR trusts exactly this server's cert.
        let (addr, accepted) = tls_server(3).await;
        let up = Upstream::Tls { addr, sni: "dot.test".into() };
        for id in 1..=3 {
            assert_eq!(up.query(&req(id)).await.unwrap().metadata.id, id);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "three queries should share one connection");
        // Server closed the connection after 3 answers: pooled conn is dead, must retry fresh.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(up.query(&req(4)).await.unwrap().metadata.id, 4);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(up.query(&req(5)).await.unwrap().metadata.id, 5);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let text = crate::metrics::global().render(None, &[], "", 0);
        let label = up.label();
        assert!(text.contains(&format!("warren_upstream_connections_opened_total{{upstream=\"{label}\"}} 2")), "{text}");
        assert!(text.contains(&format!("warren_upstream_connections_reused_total{{upstream=\"{label}\"}} 3")), "{text}");
    }
}
