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

enum Connected {
    H1(H1Connection),
    H2(H2Client),
}

struct H1Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}
impl Drop for H1Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct H2Driver {
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}
impl Drop for H2Driver {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[derive(Clone)]
struct H2Client {
    sender: http2::SendRequest<Full<Bytes>>,
    driver: Arc<H2Driver>,
}

impl H2Client {
    fn is_alive(&self) -> bool {
        !self.sender.is_closed() && !self.driver.driver.is_finished()
    }
}

struct IdleH1 {
    endpoint: String,
    config: Arc<rustls::ClientConfig>,
    runtime_id: tokio::runtime::Id,
    since: Instant,
    connection: H1Connection,
}

struct ActiveH2 {
    endpoint: String,
    config: Arc<rustls::ClientConfig>,
    runtime_id: tokio::runtime::Id,
    last_used: Instant,
    client: H2Client,
}

static IDLE_H1: Mutex<Vec<IdleH1>> = Mutex::new(Vec::new());
static H2_ACTIVE: Mutex<Vec<ActiveH2>> = Mutex::new(Vec::new());
const MAX_ACTIVE_H2: usize = 64;

fn h2_get(
    endpoint: &str,
    config: &Arc<rustls::ClientConfig>,
    rt_id: tokio::runtime::Id,
) -> Option<H2Client> {
    let ttl = super::idle_timeout();
    if ttl.is_zero() {
        return None;
    }
    let mut active = H2_ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    active.retain(|e| e.last_used.elapsed() < ttl && e.client.is_alive());
    let entry = active.iter_mut().find(|e| {
        e.runtime_id == rt_id && e.endpoint == endpoint && Arc::ptr_eq(&e.config, config)
    })?;
    entry.last_used = Instant::now();
    Some(entry.client.clone())
}

fn h2_put(
    endpoint: &str,
    config: &Arc<rustls::ClientConfig>,
    rt_id: tokio::runtime::Id,
    client: H2Client,
) {
    let ttl = super::idle_timeout();
    if ttl.is_zero() || !client.is_alive() {
        return;
    }
    let mut active = H2_ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    active.retain(|e| {
        e.last_used.elapsed() < ttl
            && e.client.is_alive()
            && !(e.runtime_id == rt_id && e.endpoint == endpoint && Arc::ptr_eq(&e.config, config))
    });
    if active.len() >= MAX_ACTIVE_H2
        && let Some((oldest, _)) = active.iter().enumerate().min_by_key(|(_, e)| e.last_used)
    {
        active.swap_remove(oldest);
    }
    active.push(ActiveH2 {
        endpoint: endpoint.to_owned(),
        config: config.clone(),
        runtime_id: rt_id,
        last_used: Instant::now(),
        client,
    });
}

fn h2_evict(client: &H2Client) {
    let mut active = H2_ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    active.retain(|e| !Arc::ptr_eq(&e.client.driver, &client.driver));
}

async fn connect(addr: SocketAddr, sni: &str, connector: &TlsConnector) -> Result<Connected> {
    let tcp = TcpStream::connect(addr).await?;
    let tls = connector
        .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .connect(ServerName::try_from(sni.to_owned())?, tcp)
        .await
        .context("DoH TLS handshake")?;
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        Ok(Connected::H2(H2Client {
            sender,
            driver: Arc::new(H2Driver {
                driver: tokio::spawn(conn),
            }),
        }))
    } else {
        let (sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        Ok(Connected::H1(H1Connection {
            sender,
            driver: tokio::spawn(conn),
        }))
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
    let rt_id = tokio::runtime::Handle::current().id();
    let cached = if let Some(h2) = h2_get(&endpoint, connector.config(), rt_id) {
        Some(Connected::H2(h2))
    } else if !super::idle_timeout().is_zero() {
        let mut idle = IDLE_H1.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|i| i.since.elapsed() < super::idle_timeout());
        idle.iter()
            .rposition(|i| {
                i.runtime_id == rt_id
                    && i.endpoint == endpoint
                    && Arc::ptr_eq(&i.config, connector.config())
            })
            .map(|n| Connected::H1(idle.swap_remove(n).connection))
    } else {
        None
    };
    let mut reused = cached.is_some();
    let mut connection = match cached {
        Some(s) => s,
        None => {
            let conn = connect(addr, sni, &connector).await?;
            crate::metrics::global().upstream_conn_opened(&endpoint);
            if let Connected::H2(ref client) = conn {
                h2_put(&endpoint, connector.config(), rt_id, client.clone());
            }
            conn
        }
    };
    let wire = Bytes::from(wire);
    let response = loop {
        let builder = match connection {
            Connected::H1(_) => Request::post(path).header(header::HOST, &host),
            Connected::H2(_) => {
                Request::post(format!("https://{host}{path}")).version(http::Version::HTTP_2)
            }
        };
        let request = builder
            .header(header::CONTENT_TYPE, MEDIA)
            .header(header::ACCEPT, MEDIA)
            .body(Full::new(wire.clone()))?;
        let result = match &mut connection {
            Connected::H1(c) => match c.sender.ready().await {
                Ok(()) => c.sender.send_request(request).await,
                Err(e) => Err(e),
            },
            Connected::H2(c) => match c.sender.ready().await {
                Ok(()) => c.sender.send_request(request).await,
                Err(e) => Err(e),
            },
        };
        match result {
            Ok(response) => break response,
            Err(_) if reused && req.metadata.op_code == hickory_proto::op::OpCode::Query => {
                if let Connected::H2(ref dead) = connection {
                    h2_evict(dead);
                }
                reused = false;
                connection = connect(addr, sni, &connector).await?;
                crate::metrics::global().upstream_conn_opened(&endpoint);
                if let Connected::H2(ref client) = connection {
                    h2_put(&endpoint, connector.config(), rt_id, client.clone());
                }
            }
            Err(e) => {
                if let Connected::H2(ref dead) = connection
                    && !dead.is_alive()
                {
                    h2_evict(dead);
                }
                return Err(e.into());
            }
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
    if let Connected::H1(conn) = connection {
        let mut idle = IDLE_H1.lock().unwrap_or_else(|e| e.into_inner());
        if !super::idle_timeout().is_zero()
            && idle.iter().filter(|i| i.endpoint == endpoint).count() < super::POOL_MAX_IDLE
        {
            idle.push(IdleH1 {
                endpoint,
                config: connector.config().clone(),
                runtime_id: rt_id,
                since: Instant::now(),
                connection: conn,
            });
        }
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

#[cfg(test)]
#[tokio::test]
async fn multiplexes_concurrent_h2_requests_over_single_connection() -> Result<()> {
    use hyper::{Response, service::service_fn};
    let ck = rcgen::generate_simple_self_signed(vec!["mux.test".into()])?;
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
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let server = tokio::spawn({
        let barrier = barrier.clone();
        async move {
            let (tcp, _) = listener.accept().await.unwrap();
            drop(listener); // Only one TCP/H2 connection is accepted.
            let tls = acceptor.accept(tcp).await.unwrap();
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let barrier = barrier.clone();
                async move {
                    let q = Message::from_vec(&req.into_body().collect().await?.to_bytes())?;
                    // Hold the first request until the second arrives concurrently on the same H2 conn.
                    if q.metadata.id != 1 {
                        barrier.wait().await;
                    }
                    let answer = Message::response(q.metadata.id, q.metadata.op_code);
                    Ok::<_, anyhow::Error>(
                        Response::builder()
                            .header(header::CONTENT_TYPE, MEDIA)
                            .body(Full::new(Bytes::from(answer.to_vec()?)))?,
                    )
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        }
    });

    // Warm the shared H2 connection with one request.
    let mut warm = Message::query();
    warm.metadata.id = 1;
    let ans = query(addr, "mux.test", "/dns-query", &warm, connector.clone()).await?;
    assert_eq!(ans.metadata.id, 1);

    // Fire two concurrent requests; both must multiplex on the single H2 connection to pass the barrier.
    let (mut q2, mut q3) = (Message::query(), Message::query());
    q2.metadata.id = 2;
    q3.metadata.id = 3;
    let (r2, r3) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            query(addr, "mux.test", "/dns-query", &q2, connector.clone()),
            query(addr, "mux.test", "/dns-query", &q3, connector.clone()),
        )
    })
    .await?;
    assert_eq!(r2?.metadata.id, 2);
    assert_eq!(r3?.metadata.id, 3);
    server.abort();
    Ok(())
}
