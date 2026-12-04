//! Shared test helpers: mock Pangolin API, fake upstream, DNS query, polling.
#![allow(dead_code)]

pub mod wasm;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub fn tmpdir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "warren-prov-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub async fn read_request<S: AsyncReadExt + Unpin>(s: &mut S) -> String {
    let mut buf = vec![0u8; 8192];
    let mut got = 0;
    loop {
        let n = s.read(&mut buf[got..]).await.unwrap_or(0);
        got += n;
        if n == 0 || buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf[..got]).to_string()
}

pub fn http_resp(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Mock Pangolin: two pages of resources; `fail` toggles HTTP 503. Checks bearer auth.
pub async fn mock_pangolin(fail: Arc<AtomicBool>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let fail = fail.clone();
            tokio::spawn(async move {
                let req = read_request(&mut s).await;
                let line = req.lines().next().unwrap_or_default().to_string();
                let resp = if !req
                    .to_lowercase()
                    .contains("authorization: bearer test-key")
                {
                    http_resp("401 Unauthorized", r#"{"message":"bad key"}"#)
                } else if fail.load(Ordering::SeqCst) {
                    http_resp("503 Service Unavailable", r#"{"message":"boom"}"#)
                } else if !line.contains("/v1/org/default/resources") {
                    http_resp("404 Not Found", "{}")
                } else {
                    let page2 = line.contains("page=2");
                    let resources = if page2 {
                        // Second page: one remote resource.
                        json!([{ "fullDomain": "remote.asdf.cafe", "enabled": true,
                                 "sites": [{"siteName": "VPS"}], "targets": [] }])
                    } else {
                        let mut v: Vec<_> = (0..99)
                            .map(|i| json!({ "fullDomain": format!("filler{i}.example.org"), "enabled": true, "sites": [{"siteName": "VPS"}] }))
                            .collect();
                        v.push(json!({ "fullDomain": "app.asdf.cafe", "enabled": true,
                                       "sites": [{"siteName": "Home"}], "targets": [{"siteName": "Home"}] }));
                        json!(v)
                    };
                    let body = json!({ "data": { "resources": resources, "pagination": { "total": 101, "pageSize": 100, "page": if page2 {2} else {1} } },
                                       "success": true, "error": false, "message": "ok", "status": 200 });
                    http_resp("200 OK", &body.to_string())
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

pub async fn fake_upstream() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            let q = req.queries[0].clone();
            resp.add_query(q.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                q.name.clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A("203.0.113.7".parse().unwrap())),
            ));
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

pub async fn query_a(server: SocketAddr, name: &str) -> Vec<String> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    sock.send_to(&req.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buf[..n])
        .unwrap()
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0.to_string()),
            _ => None,
        })
        .collect()
}

pub async fn wait_for(mut f: impl FnMut() -> bool) {
    // 30 s cap: generous for slow 2-core CI runners; returns as soon as the condition holds.
    for _ in 0..600 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached");
}

/// Mock Pangolin that only ever returns 503.
pub async fn mock_pangolin_down() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                read_request(&mut s).await;
                let _ = s
                    .write_all(
                        http_resp("503 Service Unavailable", r#"{"message":"down"}"#).as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

/// Full response for `name`/`qtype` (None = no reply within 3 s, i.e. dropped).
pub async fn query(server: SocketAddr, name: &str, qtype: RecordType) -> Option<Message> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    sock.send_to(&req.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(Message::from_vec(&buf[..n]).unwrap())
}

/// `(rcode, [(ip, ttl)])` of an A query.
pub async fn query_rcode(server: SocketAddr, name: &str) -> Option<(String, Vec<(String, u32)>)> {
    let m = query(server, name, RecordType::A).await?;
    let ans = m
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some((a.0.to_string(), r.ttl)),
            _ => None,
        })
        .collect();
    Some((m.metadata.response_code.to_string(), ans))
}

/// Fake upstream answering every A query with the given IPs (TTL 60).
pub async fn fake_upstream_ips(ips: &'static [&'static str]) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            let q = req.queries[0].clone();
            resp.add_query(q.clone());
            if q.query_type == RecordType::A {
                for ip in ips {
                    resp.add_answer(hickory_proto::rr::Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::A(hickory_proto::rr::rdata::A(ip.parse().unwrap())),
                    ));
                }
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

/// Serve a fake OCI registry (anonymous bearer flow) for `repo:tag` with `blob` as the layer.
#[allow(dead_code)]
pub async fn fake_registry(blob: Vec<u8>) -> std::net::SocketAddr {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&blob)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let manifest = serde_json::json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", "size": 2},
        "layers": [{"mediaType": "application/wasm", "digest": digest, "size": blob.len()}],
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (manifest, blob, digest) = (manifest.clone(), blob.clone(), digest.clone());
            tokio::spawn(async move {
                let req = read_request(&mut s).await;
                let line = req.lines().next().unwrap_or("").to_string();
                let authed = req
                    .to_ascii_lowercase()
                    .contains("authorization: bearer tok");
                let resp: Vec<u8> = if line.starts_with("GET /token") {
                    http_resp("200 OK", r#"{"token":"tok"}"#).into_bytes()
                } else if !authed {
                    format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"reg\",scope=\"repository:o/p:pull\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes()
                } else if line.starts_with("GET /v2/o/p/manifests/1.0") {
                    http_resp("200 OK", &manifest).into_bytes()
                } else if line.starts_with(&format!("GET /v2/o/p/blobs/{digest}")) {
                    let mut v = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        blob.len()
                    )
                    .into_bytes();
                    v.extend_from_slice(&blob);
                    v
                } else {
                    http_resp("404 Not Found", "").into_bytes()
                };
                let _ = s.write_all(&resp).await;
            });
        }
    });
    addr
}
