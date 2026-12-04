//! Direct TLS to a literal socket. The certificate identity also supplies HTTP Host,
//! but is never resolved. Hyper's per-connection API has no proxy or redirect logic.
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioExecutor;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use hickory_proto::op::Message;
use http::{Request, header, uri::PathAndQuery};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{DnsName, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::Upstream;

const MEDIA: &str = "application/dns-message";
const MAX: usize = u16::MAX as usize;

pub(super) fn parse(rest: &str) -> Result<Upstream> {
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
    Ok(Upstream::Https {
        addr,
        sni,
        path: path.to_owned(),
    })
}

pub(super) fn label(addr: SocketAddr, sni: &str, path: &str) -> String {
    if sni == addr.ip().to_string() {
        format!("https://{addr}{path}")
    } else {
        format!("https://{addr}{path}#{sni}")
    }
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}
struct Connection {
    sender: Sender,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
struct Idle {
    endpoint: String,
    config: Arc<rustls::ClientConfig>,
    since: Instant,
    connection: Connection,
}
static IDLE: Mutex<Vec<Idle>> = Mutex::new(Vec::new());

async fn connect(addr: SocketAddr, sni: &str, connector: &TlsConnector) -> Result<Connection> {
    let tcp = TcpStream::connect(addr).await?;
    let tls = connector
        .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .connect(ServerName::try_from(sni.to_owned())?, tcp)
        .await
        .context("DoH TLS handshake")?;
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        Ok(Connection {
            sender: Sender::H2(sender),
            driver: tokio::spawn(conn),
        })
    } else {
        let (sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        Ok(Connection {
            sender: Sender::H1(sender),
            driver: tokio::spawn(conn),
        })
    }
}

pub(super) async fn query(
    addr: SocketAddr,
    sni: &str,
    path: &str,
    req: &Message,
    connector: TlsConnector,
) -> Result<Message> {
    let wire = req.to_vec()?;
    ensure!((12..=MAX).contains(&wire.len()), "invalid DoH request size");
    let mut host = if sni.parse::<Ipv6Addr>().is_ok() {
        format!("[{sni}]")
    } else {
        sni.to_owned()
    };
    if addr.port() != 443 {
        host = format!("{host}:{}", addr.port());
    }
    let endpoint = label(addr, sni, path);
    let matches = |i: &Idle| i.endpoint == endpoint && Arc::ptr_eq(&i.config, connector.config());
    let cached = {
        let mut idle = IDLE.lock().unwrap();
        idle.retain(|i| i.since.elapsed() < super::idle_timeout());
        idle.iter()
            .rposition(matches)
            .map(|n| idle.swap_remove(n).connection)
    };
    let mut reused = cached.is_some();
    let mut connection = match cached {
        Some(s) => s,
        None => connect(addr, sni, &connector).await?,
    };
    let wire = Bytes::from(wire);
    let response = loop {
        if !reused {
            crate::metrics::global().upstream_conn_opened(&endpoint);
        }
        let builder = match connection.sender {
            Sender::H1(_) => Request::post(path).header(header::HOST, &host),
            Sender::H2(_) => {
                Request::post(format!("https://{host}{path}")).version(http::Version::HTTP_2)
            }
        };
        let request = builder
            .header(header::CONTENT_TYPE, MEDIA)
            .header(header::ACCEPT, MEDIA)
            .body(Full::new(wire.clone()))?;
        let result = match &mut connection.sender {
            Sender::H1(s) => match s.ready().await {
                Ok(()) => s.send_request(request).await,
                Err(e) => Err(e),
            },
            Sender::H2(s) => match s.ready().await {
                Ok(()) => s.send_request(request).await,
                Err(e) => Err(e),
            },
        };
        match result {
            Ok(response) => break response,
            Err(_) if reused && req.metadata.op_code == hickory_proto::op::OpCode::Query => {
                reused = false;
                connection = connect(addr, sni, &connector).await?;
            }
            Err(e) => return Err(e.into()),
        }
    };
    ensure!(
        response.status().is_success(),
        "DoH HTTP status {}",
        response.status()
    );
    let ty = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    ensure!(
        ty.eq_ignore_ascii_case(MEDIA),
        "unexpected DoH content type"
    );
    if let Some(n) = response.body().size_hint().exact() {
        ensure!((12..=MAX as u64).contains(&n), "invalid DoH response size");
    }
    let wire = Limited::new(response.into_body(), MAX)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("DoH body: {e}"))?
        .to_bytes();
    ensure!(wire.len() >= 12, "short DoH response");
    let msg = super::check(req, Message::from_vec(&wire)?)?;
    if reused {
        crate::metrics::global().upstream_conn_reused(&endpoint);
    }
    let mut idle = IDLE.lock().unwrap();
    if !super::idle_timeout().is_zero()
        && idle.iter().filter(|i| i.endpoint == endpoint).count() < super::POOL_MAX_IDLE
    {
        idle.push(Idle {
            endpoint,
            config: connector.config().clone(),
            since: Instant::now(),
            connection,
        });
    }
    Ok(msg)
}

#[cfg(test)]
#[tokio::test]
async fn reuses_verified_h2_connection() -> Result<()> {
    use hyper::{Response, service::service_fn};
    let ck = rcgen::generate_simple_self_signed(vec!["resolver.test".into()])?;
    let cert = ck.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            ck.signing_key.serialize_der().try_into().unwrap(),
        )?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        drop(listener); // Subsequent queries must use this connection.
        let tls = acceptor.accept(tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let service = service_fn(move |req: Request<hyper::body::Incoming>| async move {
            assert_eq!(
                req.uri().authority().unwrap().as_str(),
                format!("resolver.test:{}", addr.port())
            );
            assert_eq!(req.uri().path(), "/dns-query");
            let q = Message::from_vec(&req.into_body().collect().await?.to_bytes())?;
            let answer = Message::response(q.metadata.id, q.metadata.op_code);
            Ok::<_, anyhow::Error>(
                Response::builder()
                    .header(header::CONTENT_TYPE, MEDIA)
                    .body(Full::new(Bytes::from(answer.to_vec()?)))?,
            )
        });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .unwrap();
    });
    for id in [123, 456] {
        let mut q = Message::query();
        q.metadata.id = id;
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            query(addr, "resolver.test", "/dns-query", &q, connector.clone()),
        )
        .await??;
        assert_eq!(answer.metadata.id, id);
    }
    server.abort();
    Ok(())
}
