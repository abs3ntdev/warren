//! Provider tests: mock Pangolin HTTP API and mock Docker unix socket, real DNS queries.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use serde_json::json;
use splitdns::config::Config;
use splitdns::server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixListener};

fn tmpdir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("splitdns-prov-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn read_request<S: AsyncReadExt + Unpin>(s: &mut S) -> String {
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

fn http_resp(status: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

/// Mock Pangolin: two pages of resources; `fail` toggles HTTP 503. Checks bearer auth.
async fn mock_pangolin(fail: Arc<AtomicBool>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let fail = fail.clone();
            tokio::spawn(async move {
                let req = read_request(&mut s).await;
                let line = req.lines().next().unwrap_or_default().to_string();
                let resp = if !req.to_lowercase().contains("authorization: bearer test-key") {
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

/// Mock Docker Engine API on a unix socket (chunked response like the real daemon).
async fn mock_docker(path: &Path) {
    let l = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let req = read_request(&mut s).await;
                assert!(req.starts_with("GET /containers/json?filters="), "{req}");
                assert!(req.contains("shipyard"), "{req}");
                let body = json!([
                    { "Names": ["/Jellyfin"], "Labels": {} },
                    { "Names": ["/grafana-1"], "Labels": { "splitdns.host": "grafana" } },
                    { "Names": ["/app"], "Labels": {} },
                    { "Names": ["/remote"], "Labels": {} }
                ])
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
}

async fn fake_upstream() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            let q = req.queries[0].clone();
            resp.add_query(q.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(q.name.clone(), 60, RData::A(hickory_proto::rr::rdata::A("203.0.113.7".parse().unwrap()))));
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

async fn query_a(server: SocketAddr, name: &str) -> Vec<String> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    sock.send_to(&req.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await.unwrap().unwrap();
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

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn providers_end_to_end() {
    let dir = tmpdir("e2e");
    let fail = Arc::new(AtomicBool::new(false));
    let pangolin = mock_pangolin(fail.clone()).await;
    let docker_sock = dir.join("docker.sock");
    mock_docker(&docker_sock).await;
    let up = fake_upstream().await;
    std::fs::write(dir.join("pangolin.key"), "test-key\n").unwrap();
    let text = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://{up}"] }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "rewrites": [
    {{ "name": "*.asdf.cafe", "answer": "192.168.0.1" }},
    {{ "name": "grafana.asdf.cafe", "answer": "10.9.9.9" }},
  ],
  "providers": {{
    "pangolin": {{
      "endpoint": "http://{pangolin}",
      "api_key_file": "{d}/pangolin.key",
      "refresh_secs": 1,
      "local_answer": ["192.168.0.229"],
    }},
    "docker": {{
      "socket": "{d}/docker.sock",
      "answer": ["192.168.0.230"],
      "refresh_secs": 1,
      "caddy_map_out": "{d}/caddy/local_services.caddy",
    }},
  }},
}}"#,
        d = dir.display()
    );
    let cfg = Config::from_jsonc(&text, "test").unwrap();
    let server = Server::start(cfg, None).await.unwrap();
    let dns = server.dns_addrs[0];
    let st = server.providers.clone();
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "ok") && st.get("docker").is_some_and(|s| s.state == "ok")).await;
    assert_eq!(st.get("pangolin").unwrap().rules, 101, "pagination fetched both pages");

    // Pangolin local site -> Caddy; beats docker's `app` container (pangolin > docker).
    assert_eq!(query_a(dns, "app.asdf.cafe").await, ["192.168.0.229"]);
    // Pangolin remote site -> upstream; beats docker and the static wildcard.
    assert_eq!(query_a(dns, "remote.asdf.cafe").await, ["203.0.113.7"]);
    // Docker container name lowercased.
    assert_eq!(query_a(dns, "jellyfin.asdf.cafe").await, ["192.168.0.230"]);
    // Static exact beats docker label.
    assert_eq!(query_a(dns, "grafana.asdf.cafe").await, ["10.9.9.9"]);
    // Unknown -> static wildcard.
    assert_eq!(query_a(dns, "nothing.asdf.cafe").await, ["192.168.0.1"]);

    // Trace names the provider.
    let trace = server.resolver.explain("jellyfin.asdf.cafe", RecordType::A, "127.0.0.1".parse().unwrap()).await.unwrap();
    let t = serde_json::to_string(&trace).unwrap();
    assert!(t.contains("docker:jellyfin.asdf.cafe"), "{t}");
    let trace = server.resolver.explain("app.asdf.cafe", RecordType::A, "127.0.0.1".parse().unwrap()).await.unwrap();
    assert!(serde_json::to_string(&trace).unwrap().contains("pangolin:app.asdf.cafe"));

    // Caddy map snippet.
    let map = std::fs::read_to_string(dir.join("caddy/local_services.caddy")).unwrap();
    assert!(map.contains("map {host} {local_services}"), "{map}");
    assert!(map.contains("\tjellyfin.asdf.cafe Jellyfin\n"), "{map}");
    assert!(map.contains("\tgrafana.asdf.cafe grafana-1\n"), "{map}");

    // API failure: keep last-good snapshot, status stale.
    fail.store(true, Ordering::SeqCst);
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "stale")).await;
    assert!(st.get("pangolin").unwrap().last_error.unwrap().contains("503"));
    assert_eq!(query_a(dns, "app.asdf.cafe").await, ["192.168.0.229"]);

    // /health exposes provider status.
    let mut s = tokio::net::TcpStream::connect(server.http_addr.unwrap()).await.unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut body = String::new();
    s.read_to_string(&mut body).await.unwrap();
    assert!(body.contains("\"pangolin\"") && body.contains("\"stale\""), "{body}");

    server.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pangolin_missing_key_reports_error() {
    let dir = tmpdir("nokey");
    let text = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "providers": {{ "pangolin": {{ "endpoint": "http://127.0.0.1:9", "api_key_env": "SPLITDNS_TEST_UNSET_PANGOLIN_KEY" }} }},
}}"#,
        d = dir.display()
    );
    let server = Server::start(Config::from_jsonc(&text, "test").unwrap(), None).await.unwrap();
    let st = server.providers.clone();
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "error")).await;
    assert!(st.get("pangolin").unwrap().last_error.unwrap().contains("SPLITDNS_TEST_UNSET_PANGOLIN_KEY"));
    server.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}

fn pangolin_cfg(d: &Path, pangolin: SocketAddr, org: &str) -> Config {
    let text = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 300 }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "providers": {{ "pangolin": {{ "endpoint": "http://{pangolin}", "org_id": "{org}", "api_key_file": "{d}/pangolin.key", "refresh_secs": 1, "timeout_ms": 500, "local_answer": ["192.168.0.229"] }} }},
}}"#,
        d = d.display()
    );
    Config::from_jsonc(&text, "test").unwrap()
}

/// Mock Pangolin that only ever returns 503.
async fn mock_pangolin_down() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                read_request(&mut s).await;
                let _ = s.write_all(http_resp("503 Service Unavailable", r#"{"message":"down"}"#).as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn pangolin_disk_cache_survives_restart_during_outage() {
    let dir = tmpdir("cache");
    std::fs::write(dir.join("pangolin.key"), "test-key\n").unwrap();
    let cache_file = dir.join("providers/pangolin.json");

    // Run 1: live success writes the cache.
    let fail = Arc::new(AtomicBool::new(false));
    let live = mock_pangolin(fail.clone()).await;
    let server = Server::start(pangolin_cfg(&dir, live, "default"), None).await.unwrap();
    let st = server.providers.clone();
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "ok")).await;
    wait_for(|| cache_file.exists()).await;
    let f: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&cache_file).unwrap()).unwrap();
    assert_eq!(f["version"], 1);
    assert!(f["fetched_at"].as_u64().unwrap() > 0);
    assert_eq!(f["rules"].as_array().unwrap().len(), 101);
    // Unchanged snapshot: no rewrite of the file.
    let mtime = std::fs::metadata(&cache_file).unwrap().modified().unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(std::fs::metadata(&cache_file).unwrap().modified().unwrap(), mtime);
    server.shutdown().await;

    // Run 2: restart while the same Pangolin (same endpoint+org hash) returns 503.
    fail.store(true, Ordering::SeqCst);
    let server = Server::start(pangolin_cfg(&dir, live, "default"), None).await.unwrap();
    let st = server.providers.clone();
    let s0 = st.get("pangolin").unwrap();
    assert!(s0.state == "cached" || s0.state == "stale", "{s0:?}");
    assert!(s0.cached_at_unix.is_some());
    // Served from cache before and after the failed fetch.
    assert_eq!(query_a(server.dns_addrs[0], "app.asdf.cafe").await, ["192.168.0.229"]);
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "stale")).await;
    assert_eq!(query_a(server.dns_addrs[0], "app.asdf.cafe").await, ["192.168.0.229"]);
    let metrics = server.render_metrics();
    assert!(metrics.contains("splitdns_provider_cache_loaded{provider=\"pangolin\"} 1"), "{metrics}");
    assert!(metrics.contains("splitdns_provider_cache_age_seconds{provider=\"pangolin\"}"), "{metrics}");
    server.shutdown().await;

    // Run 3: 503 endpoint on another address -> hash mismatch -> cache ignored, nothing served.
    let down = mock_pangolin_down().await;
    let server = Server::start(pangolin_cfg(&dir, down, "default"), None).await.unwrap();
    let st = server.providers.clone();
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "error")).await;
    assert!(st.get("pangolin").unwrap().cached_at_unix.is_none());
    assert!(st.get("pangolin").unwrap().last_error.unwrap().contains("503"));
    assert!(server.resolver.rewrites().lookup("app.asdf.cafe").is_none());
    server.shutdown().await;

    // Run 4: corrupt file is ignored.
    std::fs::write(&cache_file, "{ corrupt").unwrap();
    let server = Server::start(pangolin_cfg(&dir, live, "default"), None).await.unwrap();
    let st = server.providers.clone();
    wait_for(|| st.get("pangolin").is_some_and(|s| s.state == "error")).await;
    assert!(server.resolver.rewrites().lookup("app.asdf.cafe").is_none());
    server.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}
