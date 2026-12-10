//! Native QUIC upstreams. Neither path uses system DNS, proxies, or TCP fallback.
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use hickory_proto::op::Message;
use http::{Request, header};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::Instant,
};

const MEDIA: &str = "application/dns-message";
const MAX: usize = u16::MAX as usize;
const MAX_POOL: usize = 64;

pub(super) async fn query(
    addr: SocketAddr,
    sni: &str,
    path: Option<&str>,
    req: &Message,
) -> Result<Message> {
    let tls = super::tls_connector();
    if super::idle_timeout().is_zero() {
        return exchange(addr, sni, path, req, tls.config()).await;
    }
    if let Some(path) = path {
        static H3_POOL: LazyLock<Mutex<Vec<ActiveH3>>> = LazyLock::new(Default::default);
        return pooled_h3(addr, sni, path, req, tls.config(), &H3_POOL).await;
    }
    static DOQ_POOL: LazyLock<Mutex<Vec<ActiveDoq>>> = LazyLock::new(Default::default);
    pooled_doq(addr, sni, req, tls.config(), &DOQ_POOL).await
}

struct SharedEndpoint {
    runtime_id: tokio::runtime::Id,
    endpoint: Endpoint,
}

/// Process-wide IPv4 / IPv6 QUIC client endpoints (scoped by tokio runtime ID so tests
/// running on separate runtimes never reuse an endpoint whose driver was shut down).
fn shared_endpoint(ipv4: bool) -> Result<Endpoint> {
    static V4: Mutex<Vec<SharedEndpoint>> = Mutex::new(Vec::new());
    static V6: Mutex<Vec<SharedEndpoint>> = Mutex::new(Vec::new());
    let slot = if ipv4 { &V4 } else { &V6 };
    let rt_id = tokio::runtime::Handle::current().id();
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = guard.iter().find(|e| e.runtime_id == rt_id) {
        return Ok(entry.endpoint.clone());
    }
    let bind: SocketAddr = if ipv4 { "0.0.0.0:0" } else { "[::]:0" }.parse()?;
    let endpoint = Endpoint::client(bind)?;
    if guard.len() >= 16 {
        guard.remove(0);
    }
    guard.push(SharedEndpoint {
        runtime_id: rt_id,
        endpoint: endpoint.clone(),
    });
    Ok(endpoint)
}

struct ActiveDoq {
    addr: SocketAddr,
    name: String,
    runtime_id: tokio::runtime::Id,
    last: Instant,
    conn: Connection,
}

fn doq_pool_get(
    pool: &Mutex<Vec<ActiveDoq>>,
    addr: SocketAddr,
    sni: &str,
    rt_id: tokio::runtime::Id,
) -> Option<Connection> {
    let ttl = super::idle_timeout();
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| e.last.elapsed() < ttl && e.conn.close_reason().is_none());
    let entry = entries
        .iter_mut()
        .find(|e| e.runtime_id == rt_id && e.addr == addr && e.name == sni)?;
    entry.last = Instant::now();
    Some(entry.conn.clone())
}

fn doq_pool_put(
    pool: &Mutex<Vec<ActiveDoq>>,
    addr: SocketAddr,
    sni: &str,
    rt_id: tokio::runtime::Id,
    conn: Connection,
) {
    let ttl = super::idle_timeout();
    if ttl.is_zero() || conn.close_reason().is_some() {
        return;
    }
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| {
        e.last.elapsed() < ttl
            && e.conn.close_reason().is_none()
            && !(e.runtime_id == rt_id && e.addr == addr && e.name == sni)
    });
    if entries.len() >= MAX_POOL
        && let Some((oldest, _)) = entries.iter().enumerate().min_by_key(|(_, e)| e.last)
    {
        entries.swap_remove(oldest);
    }
    entries.push(ActiveDoq {
        addr,
        name: sni.to_owned(),
        runtime_id: rt_id,
        last: Instant::now(),
        conn,
    });
}

fn doq_pool_evict(pool: &Mutex<Vec<ActiveDoq>>, conn: &Connection) {
    let id = conn.stable_id();
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| e.conn.stable_id() != id);
}

enum TransportOrFrame {
    Transport(anyhow::Error),
    Response(anyhow::Error),
}

// Only the common WebPKI trust policy uses this pool. Pin-constrained stamp
// transports never share authentication state with it or with other stamps.
async fn pooled_doq(
    addr: SocketAddr,
    sni: &str,
    req: &Message,
    tls: &rustls::ClientConfig,
    pool: &Mutex<Vec<ActiveDoq>>,
) -> Result<Message> {
    let wire = prepare_wire(req)?;
    let rt_id = tokio::runtime::Handle::current().id();
    let cached = doq_pool_get(pool, addr, sni, rt_id);
    let reused = cached.is_some();
    let conn = match cached {
        Some(conn) => conn,
        None => {
            let conn = connect(addr, sni, b"doq", tls).await?;
            doq_pool_put(pool, addr, sni, rt_id, conn.clone());
            conn
        }
    };
    let response = match doq_exchange(&conn, &wire).await {
        Ok(resp) => resp,
        Err(TransportOrFrame::Transport(_))
            if reused && req.metadata.op_code == hickory_proto::op::OpCode::Query =>
        {
            doq_pool_evict(pool, &conn);
            let fresh = connect(addr, sni, b"doq", tls).await?;
            doq_pool_put(pool, addr, sni, rt_id, fresh.clone());
            match doq_exchange(&fresh, &wire).await {
                Ok(resp) => resp,
                Err(TransportOrFrame::Transport(e) | TransportOrFrame::Response(e)) => {
                    if fresh.close_reason().is_some() {
                        doq_pool_evict(pool, &fresh);
                    }
                    return Err(e);
                }
            }
        }
        Err(TransportOrFrame::Transport(e)) => {
            if conn.close_reason().is_some() {
                doq_pool_evict(pool, &conn);
            }
            return Err(e);
        }
        Err(TransportOrFrame::Response(e)) => return Err(e),
    };
    decode_and_check(req, &response)
}

struct H3Driver {
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for H3Driver {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[derive(Clone)]
struct H3Client {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: Arc<H3Driver>,
    conn: Connection,
}

impl H3Client {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none() && !self.driver.driver.is_finished()
    }
}

struct ActiveH3 {
    addr: SocketAddr,
    name: String,
    runtime_id: tokio::runtime::Id,
    last: Instant,
    client: H3Client,
}

fn h3_pool_get(
    pool: &Mutex<Vec<ActiveH3>>,
    addr: SocketAddr,
    sni: &str,
    rt_id: tokio::runtime::Id,
) -> Option<H3Client> {
    let ttl = super::idle_timeout();
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| e.last.elapsed() < ttl && e.client.is_alive());
    let entry = entries
        .iter_mut()
        .find(|e| e.runtime_id == rt_id && e.addr == addr && e.name == sni)?;
    entry.last = Instant::now();
    Some(entry.client.clone())
}

fn h3_pool_put(
    pool: &Mutex<Vec<ActiveH3>>,
    addr: SocketAddr,
    sni: &str,
    rt_id: tokio::runtime::Id,
    client: H3Client,
) {
    let ttl = super::idle_timeout();
    if ttl.is_zero() || !client.is_alive() {
        return;
    }
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| {
        e.last.elapsed() < ttl
            && e.client.is_alive()
            && !(e.runtime_id == rt_id && e.addr == addr && e.name == sni)
    });
    if entries.len() >= MAX_POOL
        && let Some((oldest, _)) = entries.iter().enumerate().min_by_key(|(_, e)| e.last)
    {
        entries.swap_remove(oldest);
    }
    entries.push(ActiveH3 {
        addr,
        name: sni.to_owned(),
        runtime_id: rt_id,
        last: Instant::now(),
        client,
    });
}

fn h3_pool_evict(pool: &Mutex<Vec<ActiveH3>>, client: &H3Client) {
    let id = client.conn.stable_id();
    let mut entries = pool.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain(|e| e.client.conn.stable_id() != id);
}

async fn connect_h3(addr: SocketAddr, sni: &str, tls: &rustls::ClientConfig) -> Result<H3Client> {
    let conn = connect(addr, sni, b"h3", tls).await?;
    let (mut driver, sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let handle = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    Ok(H3Client {
        sender,
        driver: Arc::new(H3Driver { driver: handle }),
        conn,
    })
}

async fn pooled_h3(
    addr: SocketAddr,
    sni: &str,
    path: &str,
    req: &Message,
    tls: &rustls::ClientConfig,
    pool: &Mutex<Vec<ActiveH3>>,
) -> Result<Message> {
    let wire = prepare_wire(req)?;
    let uri = build_h3_uri(addr, sni, path)?;
    let rt_id = tokio::runtime::Handle::current().id();
    let cached = h3_pool_get(pool, addr, sni, rt_id);
    let reused = cached.is_some();
    let mut client = match cached {
        Some(c) => c,
        None => {
            let c = connect_h3(addr, sni, tls).await?;
            h3_pool_put(pool, addr, sni, rt_id, c.clone());
            c
        }
    };
    let response = match h3_post_with(&mut client.sender, uri.clone(), wire.clone()).await {
        Ok(resp) => resp,
        Err(TransportOrFrame::Transport(_))
            if reused && req.metadata.op_code == hickory_proto::op::OpCode::Query =>
        {
            h3_pool_evict(pool, &client);
            let mut fresh = connect_h3(addr, sni, tls).await?;
            h3_pool_put(pool, addr, sni, rt_id, fresh.clone());
            match h3_post_with(&mut fresh.sender, uri, wire).await {
                Ok(resp) => resp,
                Err(TransportOrFrame::Transport(e) | TransportOrFrame::Response(e)) => {
                    if !fresh.is_alive() {
                        h3_pool_evict(pool, &fresh);
                    }
                    return Err(e);
                }
            }
        }
        Err(TransportOrFrame::Transport(e)) => {
            if !client.is_alive() {
                h3_pool_evict(pool, &client);
            }
            return Err(e);
        }
        Err(TransportOrFrame::Response(e)) => return Err(e),
    };
    decode_and_check(req, &response)
}

pub(super) async fn exchange(
    addr: SocketAddr,
    sni: &str,
    path: Option<&str>,
    req: &Message,
    tls: &rustls::ClientConfig,
) -> Result<Message> {
    let protocol: &[u8] = if path.is_some() { b"h3" } else { b"doq" };
    let conn = connect(addr, sni, protocol, tls).await?;
    request(conn, addr, sni, path, req).await
}

async fn connect(
    addr: SocketAddr,
    sni: &str,
    protocol: &[u8],
    tls: &rustls::ClientConfig,
) -> Result<Connection> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![protocol.to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let endpoint = shared_endpoint(addr.is_ipv4())?;
    let conn = endpoint
        .connect_with(config, addr, sni)?
        .await
        .context("QUIC TLS handshake")?;
    let handshake = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    ensure!(
        handshake.as_ref().and_then(|d| d.protocol.as_deref()) == Some(protocol),
        "wrong QUIC ALPN"
    );
    Ok(conn)
}

fn prepare_wire(req: &Message) -> Result<Vec<u8>> {
    let mut wire = req.to_vec()?;
    ensure!((12..=MAX).contains(&wire.len()), "invalid DNS request size");
    wire[..2].fill(0);
    Ok(wire)
}

fn build_h3_uri(addr: SocketAddr, sni: &str, path: &str) -> Result<http::Uri> {
    let mut host = if sni.parse::<Ipv6Addr>().is_ok() {
        format!("[{sni}]")
    } else {
        sni.to_owned()
    };
    if addr.port() != 443 {
        host = format!("{host}:{}", addr.port());
    }
    Ok(http::Uri::builder()
        .scheme("https")
        .authority(host)
        .path_and_query(path)
        .build()?)
}

fn decode_and_check(req: &Message, response: &[u8]) -> Result<Message> {
    let mut message = Message::from_vec(response)?;
    if message.metadata.id != 0 {
        return Err(super::InvalidResponse("id").into());
    }
    message.metadata.id = req.metadata.id;
    super::check(req, message)
}

async fn doq_exchange(
    conn: &Connection,
    wire: &[u8],
) -> std::result::Result<Vec<u8>, TransportOrFrame> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    send.write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    send.write_all(wire)
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    send.finish()
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    let frame = recv
        .read_to_end(MAX + 2)
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    if frame.len() < 2 || usize::from(u16::from_be_bytes([frame[0], frame[1]])) != frame.len() - 2 {
        return Err(TransportOrFrame::Response(anyhow::anyhow!(
            "invalid DoQ frame length"
        )));
    }
    Ok(frame[2..].to_vec())
}

async fn request(
    conn: Connection,
    addr: SocketAddr,
    sni: &str,
    path: Option<&str>,
    req: &Message,
) -> Result<Message> {
    let wire = prepare_wire(req)?;
    let response = if let Some(path) = path {
        let uri = build_h3_uri(addr, sni, path)?;
        h3_post(conn, uri, wire).await?
    } else {
        match doq_exchange(&conn, &wire).await {
            Ok(resp) => resp,
            Err(TransportOrFrame::Transport(e) | TransportOrFrame::Response(e)) => return Err(e),
        }
    };
    decode_and_check(req, &response)
}

async fn h3_post_with(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: http::Uri,
    wire: Vec<u8>,
) -> std::result::Result<Vec<u8>, TransportOrFrame> {
    let request = Request::post(uri)
        .header(header::CONTENT_TYPE, MEDIA)
        .header(header::ACCEPT, MEDIA)
        .body(())
        .map_err(|e| TransportOrFrame::Response(e.into()))?;
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    stream
        .send_data(Bytes::from(wire))
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    stream
        .finish()
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?;
    if !response.status().is_success() {
        return Err(TransportOrFrame::Response(anyhow::anyhow!(
            "DoH HTTP status {}",
            response.status()
        )));
    }
    let media = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next());
    if !media.is_some_and(|v| v.trim().eq_ignore_ascii_case(MEDIA)) {
        return Err(TransportOrFrame::Response(anyhow::anyhow!(
            "unexpected DoH content type"
        )));
    }
    let mut out = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| TransportOrFrame::Transport(e.into()))?
    {
        let n = chunk.remaining();
        if n > MAX - out.len() {
            return Err(TransportOrFrame::Response(anyhow::anyhow!(
                "oversized DoH response"
            )));
        }
        out.extend_from_slice(&chunk.copy_to_bytes(n));
    }
    Ok(out)
}

async fn h3_post(conn: Connection, uri: http::Uri, wire: Vec<u8>) -> Result<Vec<u8>> {
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(conn))
        .await?;
    let exchange = async {
        match h3_post_with(&mut sender, uri, wire).await {
            Ok(out) => Ok(out),
            Err(TransportOrFrame::Transport(e) | TransportOrFrame::Response(e)) => Err(e),
        }
    };
    tokio::select! { result = exchange => result, err = driver.wait_idle() => Err(err.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
    use std::time::Duration;

    fn fixture(alpn: &[u8]) -> (Endpoint, rustls::ClientConfig) {
        let cert = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        (
            Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap(),
            client,
        )
    }

    #[tokio::test]
    async fn loopback_dns_wire_contracts() {
        for (path, bad_id, bad_media) in [
            (None, false, false),
            (None, true, false),
            (Some("/custom"), false, false),
            (Some("/custom"), true, false),
            (Some("/custom"), false, true),
        ] {
            let (server, tls) = fixture(if path.is_some() { b"h3" } else { b"doq" });
            let addr = server.local_addr().unwrap();
            let peer = async {
                let conn = server.accept().await.unwrap().await.unwrap();
                let response =
                    Message::response(u16::from(bad_id), hickory_proto::op::OpCode::Query)
                        .to_vec()
                        .unwrap();
                if let Some(path) = path {
                    let mut h3 =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                            .await
                            .unwrap();
                    let (request, mut stream) = h3
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    assert_eq!(request.method(), http::Method::POST);
                    assert_eq!(request.uri().path(), path);
                    assert_eq!(request.uri().host(), Some("dns.test"));
                    assert_eq!(request.uri().port_u16(), Some(addr.port()));
                    assert_eq!(request.headers()[header::CONTENT_TYPE], MEDIA);
                    let mut wire = Vec::new();
                    while let Some(mut data) = stream.recv_data().await.unwrap() {
                        let n = data.remaining();
                        wire.extend_from_slice(&data.copy_to_bytes(n));
                    }
                    assert_eq!(Message::from_vec(&wire).unwrap().metadata.id, 0);
                    let resp = http::Response::builder()
                        .header(
                            header::CONTENT_TYPE,
                            if bad_media { "text/plain" } else { MEDIA },
                        )
                        .body(())
                        .unwrap();
                    stream.send_response(resp).await.unwrap();
                    stream.send_data(Bytes::from(response)).await.unwrap();
                    stream.finish().await.unwrap();
                    conn.closed().await;
                } else {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let wire = recv.read_to_end(MAX + 2).await.unwrap();
                    assert_eq!(
                        u16::from_be_bytes(wire[..2].try_into().unwrap()) as usize,
                        wire.len() - 2
                    );
                    assert_eq!(Message::from_vec(&wire[2..]).unwrap().metadata.id, 0);
                    send.write_all(&(response.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&response).await.unwrap();
                    send.finish().unwrap();
                    conn.closed().await;
                }
            };
            let mut req = Message::query();
            req.metadata.id = 0x1234;
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(peer, exchange(addr, "dns.test", path, &req, &tls)).1
            })
            .await
            .unwrap();
            if bad_id {
                assert!(result.unwrap_err().to_string().contains("id mismatch"));
            } else if bad_media {
                assert!(result.unwrap_err().to_string().contains("content type"));
            } else {
                assert_eq!(result.unwrap().metadata.id, 0x1234);
            }
        }
    }

    #[tokio::test]
    async fn doq_reuses_verified_connection_across_ids() {
        let (endpoint, tls) = fixture(b"doq");
        let addr = endpoint.local_addr().unwrap();
        let peer = async {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            for _ in 0..2 {
                let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
                let mut frame = rx.read_to_end(MAX + 2).await.unwrap();
                assert_eq!(&frame[2..4], &[0, 0]);
                frame[4] |= 0x80; // DNS QR bit
                tx.write_all(&frame).await.unwrap();
                tx.finish().unwrap();
            }
            conn.closed().await;
        };
        let client = async {
            let pool = Mutex::default();
            for id in [123, 456] {
                let mut req = Message::query();
                req.metadata.id = id;
                assert_eq!(
                    pooled_doq(addr, "dns.test", &req, &tls, &pool)
                        .await
                        .unwrap()
                        .metadata
                        .id,
                    id
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reject_wrong_identity_and_protocol() {
        for (alpn, path, name) in [
            (&b"doq"[..], None, "other.test"),
            (&b"h3"[..], Some("/dns-query"), "other.test"),
            (&b"h2"[..], Some("/dns-query"), "dns.test"),
            (&b"h3"[..], None, "dns.test"),
        ] {
            let (server, tls) = fixture(alpn);
            let addr = server.local_addr().unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let req = Message::query();
                let (peer, client) = tokio::join!(
                    async { server.accept().await.unwrap().await },
                    exchange(addr, name, path, &req, &tls)
                );
                assert!(peer.is_err());
                assert!(client.unwrap_err().to_string().contains("TLS handshake"));
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn doq_multiplexes_concurrent_streams_and_retries_closed_connection() {
        let (endpoint, tls) = fixture(b"doq");
        let addr = endpoint.local_addr().unwrap();
        let peer = async {
            // First connection: warm stream, then 2 concurrent streams synchronized via a
            // barrier (proving both queries multiplexed on one connection), then close it.
            let conn1 = endpoint.accept().await.unwrap().await.unwrap();
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for i in 0..3 {
                let (mut tx, mut rx) = conn1.accept_bi().await.unwrap();
                let barrier = barrier.clone();
                handles.push(tokio::spawn(async move {
                    let mut frame = rx.read_to_end(MAX + 2).await.unwrap();
                    if i > 0 {
                        barrier.wait().await;
                    }
                    frame[4] |= 0x80;
                    tx.write_all(&frame).await.unwrap();
                    tx.finish().unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
            conn1.close(0u32.into(), b"closing");
            // Second connection after retry.
            let conn2 = endpoint.accept().await.unwrap().await.unwrap();
            let (mut tx, mut rx) = conn2.accept_bi().await.unwrap();
            let mut frame = rx.read_to_end(MAX + 2).await.unwrap();
            frame[4] |= 0x80;
            tx.write_all(&frame).await.unwrap();
            tx.finish().unwrap();
            conn2.closed().await;
        };
        let client = async {
            let pool = Mutex::default();
            let (mut warm, mut q1, mut q2, mut q3) = (
                Message::query(),
                Message::query(),
                Message::query(),
                Message::query(),
            );
            warm.metadata.id = 1;
            q1.metadata.id = 11;
            q2.metadata.id = 22;
            q3.metadata.id = 33;
            assert_eq!(
                pooled_doq(addr, "dns.test", &warm, &tls, &pool)
                    .await
                    .unwrap()
                    .metadata
                    .id,
                1
            );
            let (r1, r2) = tokio::join!(
                pooled_doq(addr, "dns.test", &q1, &tls, &pool),
                pooled_doq(addr, "dns.test", &q2, &tls, &pool),
            );
            assert_eq!(r1.unwrap().metadata.id, 11);
            assert_eq!(r2.unwrap().metadata.id, 22);
            // Wait briefly for server close frame to arrive, then retry on a fresh connection.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let r3 = pooled_doq(addr, "dns.test", &q3, &tls, &pool)
                .await
                .unwrap();
            assert_eq!(r3.metadata.id, 33);
        };
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn h3_multiplexes_concurrent_requests_and_retries_closed_connection() {
        let (endpoint, tls) = fixture(b"h3");
        let addr = endpoint.local_addr().unwrap();
        let peer = async {
            let conn1 = endpoint.accept().await.unwrap().await.unwrap();
            let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(conn1.clone()))
                .await
                .unwrap();
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for i in 0..3 {
                let resolver = h3.accept().await.unwrap().unwrap();
                let barrier = barrier.clone();
                handles.push(tokio::spawn(async move {
                    let (_req, mut stream) = resolver.resolve_request().await.unwrap();
                    let mut wire = Vec::new();
                    while let Some(mut data) = stream.recv_data().await.unwrap() {
                        let n = data.remaining();
                        wire.extend_from_slice(&data.copy_to_bytes(n));
                    }
                    if i > 0 {
                        barrier.wait().await;
                    }
                    let resp_wire = Message::response(0, hickory_proto::op::OpCode::Query)
                        .to_vec()
                        .unwrap();
                    let resp = http::Response::builder()
                        .header(header::CONTENT_TYPE, MEDIA)
                        .body(())
                        .unwrap();
                    stream.send_response(resp).await.unwrap();
                    stream.send_data(Bytes::from(resp_wire)).await.unwrap();
                    stream.finish().await.unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
            conn1.close(0u32.into(), b"closing");

            // Second H3 connection after retry.
            let conn2 = endpoint.accept().await.unwrap().await.unwrap();
            let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2.clone()))
                .await
                .unwrap();
            let (_req, mut stream) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            while stream.recv_data().await.unwrap().is_some() {}
            let resp_wire = Message::response(0, hickory_proto::op::OpCode::Query)
                .to_vec()
                .unwrap();
            let resp = http::Response::builder()
                .header(header::CONTENT_TYPE, MEDIA)
                .body(())
                .unwrap();
            stream.send_response(resp).await.unwrap();
            stream.send_data(Bytes::from(resp_wire)).await.unwrap();
            stream.finish().await.unwrap();
            conn2.closed().await;
        };
        let client = async {
            let pool = Mutex::default();
            let (mut warm, mut q1, mut q2, mut q3) = (
                Message::query(),
                Message::query(),
                Message::query(),
                Message::query(),
            );
            warm.metadata.id = 1;
            q1.metadata.id = 2;
            q2.metadata.id = 3;
            q3.metadata.id = 4;
            assert_eq!(
                pooled_h3(addr, "dns.test", "/dns-query", &warm, &tls, &pool)
                    .await
                    .unwrap()
                    .metadata
                    .id,
                1
            );
            let (r1, r2) = tokio::join!(
                pooled_h3(addr, "dns.test", "/dns-query", &q1, &tls, &pool),
                pooled_h3(addr, "dns.test", "/dns-query", &q2, &tls, &pool),
            );
            assert_eq!(r1.unwrap().metadata.id, 2);
            assert_eq!(r2.unwrap().metadata.id, 3);
            tokio::time::sleep(Duration::from_millis(30)).await;
            let r3 = pooled_h3(addr, "dns.test", "/dns-query", &q3, &tls, &pool)
                .await
                .unwrap();
            assert_eq!(r3.metadata.id, 4);
        };
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    }
}
