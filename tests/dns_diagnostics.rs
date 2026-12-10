//! Public API boundary tests. All DNS endpoints are fake localhost servers on random ports.
//! Owns authorization-before-I/O, target restrictions, honest replies and global admission.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, NS};
use hickory_proto::rr::{Name, RData, Record};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use warren::api::{ApiRequest, AppState, handle};
use warren::config::Config;

fn reply(bytes: &[u8]) -> Vec<u8> {
    let req = Message::from_vec(bytes).unwrap();
    let q = req.queries[0].clone();
    let mut response = Message::response(req.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(q.clone());
    match q.name.to_string().as_str() {
        "." => {
            response.add_answer(Record::from_rdata(
                q.name.clone(),
                86400,
                RData::NS(NS(Name::from_ascii("a.root-servers.net.").unwrap())),
            ));
        }
        "negative.test." => response.metadata.response_code = ResponseCode::NXDomain,
        "mismatch.test." => response.queries.clear(),
        "large.test." => {
            for _ in 0..513 {
                response.add_answer(Record::from_rdata(
                    q.name.clone(),
                    37,
                    RData::A(A("192.0.2.8".parse().unwrap())),
                ));
            }
        }
        _ => {
            response.add_answer(Record::from_rdata(
                q.name.clone(),
                37,
                RData::A(A("192.0.2.8".parse().unwrap())),
            ));
            response.add_authority(Record::from_rdata(
                Name::from_ascii("test.").unwrap(),
                600,
                RData::NS(NS(Name::from_ascii("ns.test.").unwrap())),
            ));
            response.add_additional(Record::from_rdata(
                Name::from_ascii("ns.test.").unwrap(),
                99,
                RData::A(A("192.0.2.53".parse().unwrap())),
            ));
        }
    }
    response.to_vec().unwrap()
}

async fn call(
    state: &AppState,
    method: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> warren::api::ApiResponse {
    let mut req = ApiRequest::new(method, "/api/v1/diagnostics/dns");
    if let Some(token) = token {
        req = req.bearer(token);
    }
    if let Some(body) = body {
        req = req.json(body);
    }
    handle(state, req).await
}
fn probe(target: &str, name: &str) -> Value {
    json!({"name":name,"record_type":"A","target":target,"timeout_ms":1000})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn diagnostic_api_security_transports_failures_and_admission() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = format!("udp://{}", udp.local_addr().unwrap());
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_target = format!("tcp://{}", tcp.local_addr().unwrap());
    let tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // A configured literal may verify the IP SAN; custom DoT still requires a DNS name.
    let tls_target = format!("tls://{}", tls.local_addr().unwrap());
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh.local_addr().unwrap();
    let doh_target = format!("https://{doh_addr}/dns-query#dns.test");
    let cert = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let tls_task = tokio::spawn(async move {
        let (stream, _) = tls.accept().await.unwrap();
        // A self-signed peer must be refused, not silently trusted by diagnostics.
        let _ = acceptor.accept(stream).await;
    });
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_target = format!("udp://{}", silent.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0; 65535];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            h.fetch_add(1, Ordering::SeqCst);
            udp.send_to(&reply(&buf[..n]), peer).await.unwrap();
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                while let Ok(n) = stream.read_u16().await {
                    let mut bytes = vec![0; n as usize];
                    if stream.read_exact(&mut bytes).await.is_err() {
                        break;
                    }
                    let response = reply(&bytes);
                    if stream.write_u16(response.len() as u16).await.is_err() {
                        break;
                    }
                    if stream.write_all(&response).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let dir = std::env::temp_dir().join(format!(
        "warren-dns-diagnostics-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "diagnostic-admin").unwrap();
    std::fs::write(dir.join("reader.token"), "diagnostic-reader").unwrap();
    let path = dir.join("warren.jsonc");
    std::fs::write(&path, json!({
        "server":{"listen":["127.0.0.1:0"],"http_listen":null,"control_socket":dir.join("c.sock"),"state_dir":dir.join("state")},
        "upstream":{"servers":[udp_target,tcp_target,silent_target,tls_target,doh_target],"dnssec_check":{"enabled":false}},
        "rewrites":[{"name":"answer.test","answer":"10.0.0.77"}],
        "api":{"tokens":[{"name":"admin","role":"admin","secret":{"file":"admin.token"}},{"name":"reader","role":"read","secret":{"file":"reader.token"}}]}
    }).to_string()).unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let state = AppState::new(server.clone());
    assert_eq!(call(&state, "GET", None, None).await.status, 401);
    let meta = call(&state, "GET", Some("diagnostic-reader"), None).await;
    assert_eq!(meta.status, 200);
    assert!(
        meta.body.unwrap()["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["target"] == udp_target)
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "metadata must not perform DNS I/O"
    );
    assert_eq!(
        call(
            &state,
            "POST",
            Some("diagnostic-reader"),
            Some(probe(&udp_target, "answer.test"))
        )
        .await
        .status,
        403
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "read denial must happen before a probe"
    );
    for bad in [
        "udp://localhost:53",
        "udp://0.0.0.0:53",
        "udp://224.0.0.1:53",
        "udp://255.255.255.255:53",
        "udp://[::ffff:255.255.255.255]:53",
        "tcp://127.0.0.1:22",
        "udp://127.0.0.1:0",
        "tls://127.0.0.1:853",
        "tls://127.0.0.1:853#127.0.0.1",
        "https://127.0.0.1:53",
        "https://127.0.0.1:53/dns-query#dns.test",
        "https://127.0.0.1:443/dns-query#dns.test",
        "tcp://unlisted.example.test:53",
        "https://unlisted.example.test/dns-query",
        "quic://127.0.0.1:853#dns.test",
        "h3://127.0.0.1:443/dns-query#dns.test",
        &format!("https://{doh_addr}/other#dns.test"),
        &format!("https://{doh_addr}/dns-query#other.test"),
        &format!("https://{doh_addr}/dns-query"),
    ] {
        assert_eq!(
            call(
                &state,
                "POST",
                Some("diagnostic-admin"),
                Some(probe(bad, "answer.test"))
            )
            .await
            .status,
            400,
            "{bad}"
        );
    }
    // Rejected HTTPS targets must not even open a connection to the configured socket.
    let mut accepted = Box::pin(doh.accept());
    assert!(futures::poll!(&mut accepted).is_pending());
    let exact = call(
        &state,
        "POST",
        Some("diagnostic-admin"),
        Some(probe(&doh_target, "answer.test")),
    );
    let (response, _) = tokio::join!(exact, async {
        drop(
            tokio::time::timeout(Duration::from_secs(2), accepted)
                .await
                .unwrap()
                .unwrap(),
        );
    });
    assert_eq!(response.status, 200);
    assert_eq!(response.body.unwrap()["error"]["code"], "query_failed");
    for bad in [
        json!({"name":""}),
        json!({"name":".."}),
        json!({"name":"https://example.com"}),
        json!({"name":"a..test"}),
        json!({"name":"a".repeat(64)}),
        json!({"record_type":"ANY"}),
        json!({"record_type":"AXFR"}),
        json!({"timeout_ms":0}),
        json!({"timeout_ms":10001}),
        json!({"extra":true}),
    ] {
        let mut request = probe(&udp_target, "answer.test");
        request
            .as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        assert_eq!(
            call(&state, "POST", Some("diagnostic-admin"), Some(request))
                .await
                .status,
            400
        );
    }
    let mut huge = ApiRequest::new("POST", "/api/v1/diagnostics/dns").bearer("diagnostic-admin");
    huge.body = vec![b' '; 4097];
    assert_eq!(handle(&state, huge).await.status, 413);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "invalid inputs must not contact targets"
    );
    for target in [&udp_target, &tcp_target] {
        let response = call(
            &state,
            "POST",
            Some("diagnostic-admin"),
            Some(probe(target, "answer.test")),
        )
        .await;
        assert_eq!(response.status, 200);
        let result = response.body.unwrap();
        assert_eq!(result["ok"], true);
        assert_eq!(result["rcode"], "NOERROR");
        assert_eq!(
            result["answer"][0]["data"], "192.0.2.8",
            "must bypass configured rewrite and cache"
        );
        assert_eq!(result["answer"][0]["ttl"], 37);
        assert_eq!(result["authority"][0]["data"], "ns.test.");
        assert_eq!(result["additional"][0]["ttl"], 99);
        assert!(
            result["transport_note"]
                .as_str()
                .unwrap()
                .contains("routing, blocking and cache bypassed")
        );
        assert_eq!(result["flags"]["ra"], true);
        assert!(result["elapsed_ms"].as_f64().unwrap() >= 0.0);
    }
    let local_target = format!("udp://{}", server.dns_addrs[0]);
    let local = call(
        &state,
        "POST",
        Some("diagnostic-admin"),
        Some(probe(&local_target, "answer.test")),
    )
    .await
    .body
    .unwrap();
    assert_eq!(
        local["answer"][0]["data"], "10.0.0.77",
        "this-node endpoint must query the real bound listener"
    );
    assert!(
        local["transport_note"]
            .as_str()
            .unwrap()
            .contains("routing, blocking and cache apply")
    );
    let mut root_probe = probe(&udp_target, ".");
    root_probe["record_type"] = json!("NS");
    let root = call(&state, "POST", Some("diagnostic-admin"), Some(root_probe))
        .await
        .body
        .unwrap();
    assert_eq!(root["ok"], true);
    assert_eq!(root["name"], ".");
    assert_eq!(root["answer"][0]["record_type"], "NS");
    assert_eq!(root["answer"][0]["data"], "a.root-servers.net.");
    let tls_result = call(
        &state,
        "POST",
        Some("diagnostic-admin"),
        Some(probe(&tls_target, "answer.test")),
    )
    .await
    .body
    .unwrap();
    assert_eq!(tls_result["ok"], false);
    assert_eq!(tls_result["error"]["code"], "query_failed");
    assert!(
        tls_result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("certificate"),
        "untrusted TLS certificate must not be accepted: {tls_result}"
    );
    let negative = call(
        &state,
        "POST",
        Some("diagnostic-admin"),
        Some(probe(&udp_target, "negative.test")),
    )
    .await
    .body
    .unwrap();
    assert_eq!(negative["ok"], true);
    assert_eq!(negative["rcode"], "NXDOMAIN");
    for (name, code) in [
        ("mismatch.test", "invalid_response"),
        ("large.test", "response_too_large"),
    ] {
        let result = call(
            &state,
            "POST",
            Some("diagnostic-admin"),
            Some(probe(
                if name == "large.test" {
                    &tcp_target
                } else {
                    &udp_target
                },
                name,
            )),
        )
        .await
        .body
        .unwrap();
        assert_eq!(result["ok"], false);
        assert_eq!(result["error"]["code"], code);
        assert_eq!(result["answer"], json!([]));
    }
    let mut request = probe(&silent_target, "answer.test");
    request["timeout_ms"] = json!(10);
    let timed = call(&state, "POST", Some("diagnostic-admin"), Some(request))
        .await
        .body
        .unwrap();
    assert_eq!(timed["error"]["code"], "timeout");
    // Drain the timeout packet, then observe all eight admitted requests before testing the ninth.
    let mut packet = [0; 4096];
    silent.recv_from(&mut packet).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let state = state.clone();
        let target = silent_target.clone();
        tasks.push(tokio::spawn(async move {
            let mut req = probe(&target, "hold.test");
            req["timeout_ms"] = json!(10000);
            call(&state, "POST", Some("diagnostic-admin"), Some(req)).await
        }));
    }
    for _ in 0..8 {
        tokio::time::timeout(Duration::from_secs(3), silent.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
    }
    let busy = call(
        &state,
        "POST",
        Some("diagnostic-admin"),
        Some(probe(&udp_target, "answer.test")),
    )
    .await;
    assert_eq!(busy.status, 429);
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert_eq!(
        call(
            &state,
            "POST",
            Some("diagnostic-admin"),
            Some(probe(&udp_target, "answer.test"))
        )
        .await
        .body
        .unwrap()["ok"],
        true,
        "cancelled probes must release admission slots"
    );
    server.shutdown().await;
    tls_task.abort();
    udp_task.abort();
    tcp_task.abort();
    std::fs::remove_dir_all(dir).unwrap();
}
