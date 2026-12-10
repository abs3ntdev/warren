//! Encrypted client listeners end to end: DoT, DoH (HTTP/2 POST + HTTP/1.1 GET) and DoQ against a
//! self-signed certificate, plus per-listener ACL and protocol metrics.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use warren::config::Config;
use warren::server::Server;

struct Tls {
    server: Arc<Server>,
    roots: rustls::RootCertStore,
    dir: std::path::PathBuf,
}

async fn start(tls_acl: &str) -> Tls {
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let up = common::fake_upstream().await;
    let dir = common::tmpdir("tls");
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
    let text = format!(
        r#"{{
  "server": {{
    "listen": ["127.0.0.1:0"], "http_listen": null,
    "control_socket": "{d}/control.sock", "state_dir": "{d}",
    "tls": {{
      "dot_listen": ["127.0.0.1:0"], "doh_listen": ["127.0.0.1:0"], "doq_listen": ["127.0.0.1:0"],
      "cert_file": "{d}/cert.pem", "key_file": "{d}/key.pem", "acl": {tls_acl},
    }},
  }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 1000 }},
  "blocking": {{ "groups": [{{ "name": "lan", "clients": ["127.0.0.0/8"], "block": ["blocked.test"] }}] }},
}}"#,
        d = dir.display()
    );
    std::fs::write(dir.join("config.jsonc"), text).unwrap();
    let cfg = Config::load(&dir.join("config.jsonc")).unwrap();
    let server = warren::server::start(cfg, None).await.unwrap();
    Tls { server, roots, dir }
}

fn client_cfg(roots: &rustls::RootCertStore, alpn: &[&[u8]]) -> rustls::ClientConfig {
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    c
}

fn query(name: &str) -> Message {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m
}

fn a_records(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .filter_map(|r| {
            if let RData::A(a) = &r.data {
                Some(a.0.to_string())
            } else {
                None
            }
        })
        .collect()
}

async fn dot(roots: &rustls::RootCertStore, addr: SocketAddr, names: &[&str]) -> Vec<Message> {
    let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg(roots, &[b"dot"])));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut s = conn
        .connect("dns.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut out = vec![];
    // Several queries pipelined on one connection.
    for n in names {
        let q = query(n).to_vec().unwrap();
        s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        s.write_all(&q).await.unwrap();
    }
    for _ in names {
        let len = tokio::time::timeout(Duration::from_secs(3), s.read_u16())
            .await
            .unwrap()
            .unwrap();
        let mut b = vec![0u8; len as usize];
        s.read_exact(&mut b).await.unwrap();
        out.push(Message::from_vec(&b).unwrap());
    }
    out
}

async fn doh_h2_post(
    roots: &rustls::RootCertStore,
    addr: SocketAddr,
    name: &str,
) -> (http::StatusCode, Option<String>, Message) {
    let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg(roots, &[b"h2"])));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = conn
        .connect("dns.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send, c) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(c);
    let req = hyper::Request::post("https://dns.test/dns-query")
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(Full::new(Bytes::from(query(name).to_vec().unwrap())))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let status = resp.status();
    let cc = resp
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_string());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, cc, Message::from_vec(&body).unwrap())
}

async fn doh_h1_get(
    roots: &rustls::RootCertStore,
    addr: SocketAddr,
    path_query: &str,
) -> (http::StatusCode, Bytes) {
    let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg(roots, &[b"http/1.1"])));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = conn
        .connect("dns.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut send, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(c);
    let req = hyper::Request::get(path_query)
        .header("host", "dns.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes())
}

async fn doq(roots: &rustls::RootCertStore, addr: SocketAddr, names: &[&str]) -> Vec<Message> {
    let mut tls = client_cfg(roots, &[b"doq"]);
    tls.enable_early_data = false;
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
    let conn = ep.connect(addr, "dns.test").unwrap().await.unwrap();
    let mut out = vec![];
    for n in names {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        // RFC 9250 4.2.1: message ID MUST be 0.
        let mut q = query(n);
        q.metadata.id = 0;
        let q = q.to_vec().unwrap();
        send.write_all(&(q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&q).await.unwrap();
        send.finish().unwrap();
        let b = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(65537))
            .await
            .unwrap()
            .unwrap();
        let len = u16::from_be_bytes([b[0], b[1]]) as usize;
        assert_eq!(len, b.len() - 2);
        out.push(Message::from_vec(&b[2..]).unwrap());
    }
    conn.close(0u32.into(), b"done");
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_doh_doq_round_trips() {
    let t = start("[]").await;
    let b = t.server.tls_addrs.clone();

    let r = dot(&t.roots, b.dot[0], &["a.example.", "blocked.test."]).await;
    // RFC 7858 §3.3 allows out-of-order pipelined responses; match by question name.
    let by_name = |want: &str| {
        r.iter()
            .find(|m| m.queries[0].name.to_ascii() == want)
            .unwrap_or_else(|| panic!("missing DoT response for {want}"))
    };
    assert_eq!(a_records(by_name("a.example.")), vec!["203.0.113.7"]);
    // Blocking group chosen by the real peer IP (127.0.0.1 -> lan).
    let blocked = by_name("blocked.test.");
    assert!(
        a_records(blocked).iter().all(|ip| ip == "0.0.0.0")
            || blocked.metadata.response_code == ResponseCode::NXDomain
    );

    let (status, cc, m) = doh_h2_post(&t.roots, b.doh[0], "b.example.").await;
    assert_eq!(status, http::StatusCode::OK);
    assert!(cc.unwrap().starts_with("private, max-age="));
    assert_eq!(a_records(&m), vec!["203.0.113.7"]);

    let q = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(query("c.example.").to_vec().unwrap());
    let (status, body) = doh_h1_get(&t.roots, b.doh[0], &format!("/dns-query?dns={q}")).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(
        a_records(&Message::from_vec(&body).unwrap()),
        vec!["203.0.113.7"]
    );
    let (status, _) = doh_h1_get(&t.roots, b.doh[0], "/dns-query").await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    let (status, _) = doh_h1_get(&t.roots, b.doh[0], "/nope").await;
    assert_eq!(status, http::StatusCode::NOT_FOUND);

    let r = doq(&t.roots, b.doq[0], &["d.example.", "e.example."]).await;
    assert_eq!(a_records(&r[0]), vec!["203.0.113.7"]);
    assert_eq!(r[1].metadata.id, 0);

    let m = t.server.render_metrics();
    for p in ["dot", "doh", "doq"] {
        let line = m
            .lines()
            .find(|l| l.starts_with(&format!("warren_client_requests_total{{protocol=\"{p}\"}}")))
            .unwrap();
        let n: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(n >= 2, "{line}");
    }
    t.server.shutdown().await;
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_listener_acl_drops_outsiders() {
    let t = start(r#"["10.0.0.0/8"]"#).await;
    let b = t.server.tls_addrs.clone();
    let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg(&t.roots, &[b"dot"])));
    let tcp = tokio::net::TcpStream::connect(b.dot[0]).await.unwrap();
    assert!(
        conn.connect("dns.test".try_into().unwrap(), tcp)
            .await
            .is_err()
    );
    t.server.shutdown().await;
    let _ = std::fs::remove_dir_all(&t.dir);
}
