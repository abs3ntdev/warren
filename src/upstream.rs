//! Upstream DNS transports (UDP, TCP, DoT) and parallel racing.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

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
                    let s = TcpStream::connect(a).await?;
                    stream_exchange(s, &bytes).await?
                } else {
                    return check(req, msg);
                }
            }
            Self::Tcp(a) => stream_exchange(TcpStream::connect(a).await?, &bytes).await?,
            Self::Tls { addr, sni } => {
                let tcp = TcpStream::connect(addr).await?;
                let name = rustls::pki_types::ServerName::try_from(sni.clone())?;
                let tls = tls_connector().connect(name, tcp).await?;
                stream_exchange(tls, &bytes).await?
            }
        };
        check(req, Message::from_vec(&resp)?)
    }
}

fn check(req: &Message, resp: Message) -> Result<Message> {
    if resp.metadata.id != req.metadata.id {
        bail!("upstream response id mismatch");
    }
    Ok(resp)
}

fn tls_connector() -> tokio_rustls::TlsConnector {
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

async fn stream_exchange<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, bytes: &[u8]) -> Result<Vec<u8>> {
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
}
