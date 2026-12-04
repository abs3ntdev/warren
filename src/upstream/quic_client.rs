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

pub(super) async fn query(
    addr: SocketAddr,
    sni: &str,
    path: Option<&str>,
    req: &Message,
) -> Result<Message> {
    let tls = super::tls_connector();
    if path.is_some() || super::idle_timeout().is_zero() {
        return exchange(addr, sni, path, req, tls.config()).await;
    }
    static POOL: LazyLock<Mutex<Vec<Idle>>> = LazyLock::new(Default::default);
    pooled_doq(addr, sni, req, tls.config(), &POOL).await
}

struct Idle {
    addr: SocketAddr,
    name: String,
    last: Instant,
    conn: Connection,
}

// Only the common WebPKI trust policy uses this pool. Pin-constrained stamp
// transports never share authentication state with it or with other stamps.
async fn pooled_doq(
    addr: SocketAddr,
    sni: &str,
    req: &Message,
    tls: &rustls::ClientConfig,
    pool: &Mutex<Vec<Idle>>,
) -> Result<Message> {
    let cached = {
        let mut entries = pool.lock().unwrap();
        entries.retain(|e| {
            e.last.elapsed() < super::idle_timeout() && e.conn.close_reason().is_none()
        });
        entries
            .iter()
            .position(|e| e.addr == addr && e.name == sni)
            .map(|i| entries.swap_remove(i).conn)
    };
    let conn = match cached {
        Some(conn) => conn,
        None => connect(addr, sni, b"doq", tls).await?,
    };
    let msg = request(conn.clone(), addr, sni, None, req).await?;
    let mut entries = pool.lock().unwrap();
    if entries.len() < 64
        && entries
            .iter()
            .filter(|e| e.addr == addr && e.name == sni)
            .count()
            < super::POOL_MAX_IDLE
    {
        entries.push(Idle {
            addr,
            name: sni.to_owned(),
            last: Instant::now(),
            conn,
        });
    }
    Ok(msg)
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
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = Endpoint::client(bind.parse()?)?;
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

async fn request(
    conn: Connection,
    addr: SocketAddr,
    sni: &str,
    path: Option<&str>,
    req: &Message,
) -> Result<Message> {
    let mut wire = req.to_vec()?;
    ensure!((12..=MAX).contains(&wire.len()), "invalid DNS request size");
    wire[..2].fill(0);
    let response = if let Some(path) = path {
        let mut host = if sni.parse::<Ipv6Addr>().is_ok() {
            format!("[{sni}]")
        } else {
            sni.to_owned()
        };
        if addr.port() != 443 {
            host = format!("{host}:{}", addr.port());
        }
        let uri = http::Uri::builder()
            .scheme("https")
            .authority(host)
            .path_and_query(path)
            .build()?;
        h3_post(conn, uri, wire).await?
    } else {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&(wire.len() as u16).to_be_bytes()).await?;
        send.write_all(&wire).await?;
        send.finish()?;
        let frame = recv.read_to_end(MAX + 2).await?;
        ensure!(
            frame.len() >= 2
                && usize::from(u16::from_be_bytes([frame[0], frame[1]])) == frame.len() - 2,
            "invalid DoQ frame length"
        );
        frame[2..].to_vec()
    };
    let mut message = Message::from_vec(&response)?;
    if message.metadata.id != 0 {
        return Err(super::InvalidResponse("id").into());
    }
    message.metadata.id = req.metadata.id;
    super::check(req, message)
}

async fn h3_post(conn: Connection, uri: http::Uri, wire: Vec<u8>) -> Result<Vec<u8>> {
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(conn))
        .await?;
    let exchange = async {
        let request = Request::post(uri)
            .header(header::CONTENT_TYPE, MEDIA)
            .header(header::ACCEPT, MEDIA)
            .body(())?;
        let mut stream = sender.send_request(request).await?;
        stream.send_data(Bytes::from(wire)).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        ensure!(
            response.status().is_success(),
            "DoH HTTP status {}",
            response.status()
        );
        let media = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next());
        ensure!(
            media.is_some_and(|v| v.trim().eq_ignore_ascii_case(MEDIA)),
            "unexpected DoH content type"
        );
        let mut out = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            let n = chunk.remaining();
            ensure!(n <= MAX - out.len(), "oversized DoH response");
            out.extend_from_slice(&chunk.copy_to_bytes(n));
        }
        Ok(out)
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
}
