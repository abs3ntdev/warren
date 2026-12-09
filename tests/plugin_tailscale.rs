//! Tailscale WASM plugin (plugins/tailscale) against a mock Tailscale API: API key and
//! OAuth client credentials, tag filters, A/AAAA rules, stale-on-failure, secrets never in errors.
//! Needs the `wasm32-wasip2` rustup target (or `WARREN_TEST_PLUGINS_DIR` with `tailscale.wasm`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hickory_proto::rr::{RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

const DEVICES: &str = r#"{"devices":[
    {"hostname":"nas","name":"nas.tail1234.ts.net","addresses":["100.64.0.1","fd7a:115c:a1e0::1"],"tags":["tag:server"]},
    {"hostname":"Bob's Phone","name":"","addresses":["100.64.0.2"],"tags":[]},
    {"hostname":"ci","name":"ci.tail1234.ts.net","addresses":["100.64.0.3"],"tags":["tag:Server","tag:ephemeral"]}
]}"#;

struct Mock {
    addr: SocketAddr,
    fail: Arc<AtomicBool>,
    reqs: Arc<Mutex<Vec<String>>>,
}

/// Mock Tailscale API. Accepts `Bearer good` (API key) or the OAuth token `tok` minted for
/// client `cid` / secret `s&cret`.
async fn mock_tailscale() -> Mock {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let fail = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(Mutex::new(vec![]));
    let (f, r) = (fail.clone(), reqs.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let (fail, reqs) = (f.clone(), r.clone());
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    let t = String::from_utf8_lossy(&req).to_string();
                    if let Some(i) = t.find("\r\n\r\n") {
                        let cl = t[..i]
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if req.len() >= i + 4 + cl {
                            break;
                        }
                    }
                }
                let t = String::from_utf8_lossy(&req).to_string();
                let lower = t.to_lowercase();
                let resp = if t.starts_with("POST /api/v2/oauth/token ") {
                    if t.contains(
                        "grant_type=client_credentials&client_id=cid&client_secret=s%26cret",
                    ) {
                        http_resp("200 OK", r#"{"access_token":"tok","token_type":"Bearer"}"#)
                    } else {
                        http_resp("401 Unauthorized", r#"{"message":"bad client"}"#)
                    }
                } else if !(lower.contains("authorization: bearer good")
                    || lower.contains("authorization: bearer tok"))
                {
                    http_resp("401 Unauthorized", r#"{"message":"bad key"}"#)
                } else if fail.load(Ordering::SeqCst) {
                    http_resp("503 Service Unavailable", r#"{"message":"boom"}"#)
                } else if t.starts_with("GET /api/v2/tailnet/-/devices ") {
                    http_resp("200 OK", DEVICES)
                } else {
                    http_resp("404 Not Found", "{}")
                };
                reqs.lock().unwrap().push(t);
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    Mock { addr, fail, reqs }
}

fn cfg(d: &Path, wasm: &Path, api: SocketAddr, secrets: &str, config: &str) -> std::path::PathBuf {
    let body = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 500 }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "plugins": [{{
    "name": "tailscale",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 1 }} }},
    "capabilities": {{ "allow_http": ["127.0.0.1"] }},
    "secrets": {{ {secrets} }},
    "limits": {{ "memory_mb": 32, "bg_timeout_ms": 5000 }},
    "config": {{ "api_base": "http://{api}", "suffix": "ts.asdf.cafe"{config} }}
  }}]
}}"#,
        d = d.display(),
        wasm = wasm.display()
    );
    let p = d.join("config.jsonc");
    std::fs::write(&p, body).unwrap();
    p
}

async fn start(path: &Path) -> Arc<Server> {
    warren::server::start(Config::load(path).unwrap(), Some(path.to_path_buf()))
        .await
        .unwrap()
}

async fn query_aaaa(dns: SocketAddr, name: &str) -> Vec<String> {
    query(dns, name, RecordType::AAAA)
        .await
        .unwrap()
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::AAAA(a) => Some(a.0.to_string()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn tailscale_plugin_api_key_rules_and_stale_on_failure() {
    let wasm = build_plugin("tailscale");
    let d = tmpdir("plugin-ts-key");
    std::fs::write(d.join("ts.key"), "good\n").unwrap();
    let m = mock_tailscale().await;
    let path = cfg(&d, &wasm, m.addr, r#""api_key": { "file": "ts.key" }"#, "");
    let server = start(&path).await;
    let (dns, st) = (server.dns_addrs[0], server.providers.clone());
    wait_for(|| st.get("plugin:tailscale").is_some_and(|s| s.state == "ok")).await;
    assert_eq!(st.get("plugin:tailscale").unwrap().rules, 3);

    assert_eq!(query_a(dns, "nas.ts.asdf.cafe").await, ["100.64.0.1"]);
    assert_eq!(
        query_aaaa(dns, "nas.ts.asdf.cafe").await,
        ["fd7a:115c:a1e0::1"]
    );
    assert_eq!(
        query_a(dns, "bob-s-phone.ts.asdf.cafe").await,
        ["100.64.0.2"]
    );
    assert_eq!(query_a(dns, "ci.ts.asdf.cafe").await, ["100.64.0.3"]);
    assert!(
        m.reqs
            .lock()
            .unwrap()
            .iter()
            .all(|r| !r.starts_with("POST")),
        "API key must skip OAuth"
    );
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.info",
        serde_json::json!({"name": "tailscale"}),
    )
    .await
    .unwrap();
    assert_eq!(v["config_schema"]["required"][0], "suffix");
    assert!(
        server
            .render_metrics()
            .contains(r#"warren_plugin_devices{plugin="tailscale"} 3"#)
    );

    m.fail.store(true, Ordering::SeqCst);
    wait_for(|| {
        st.get("plugin:tailscale")
            .is_some_and(|s| s.state == "stale")
    })
    .await;
    let err = st.get("plugin:tailscale").unwrap().last_error.unwrap();
    assert!(err.contains("503") && !err.contains("good"), "{err}");
    assert_eq!(query_a(dns, "nas.ts.asdf.cafe").await, ["100.64.0.1"]);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn tailscale_plugin_oauth_and_tag_filters() {
    let wasm = build_plugin("tailscale");
    let d = tmpdir("plugin-ts-oauth");
    std::fs::write(d.join("id"), "cid").unwrap();
    std::fs::write(d.join("sec"), "s&cret").unwrap();
    let m = mock_tailscale().await;
    let path = cfg(
        &d,
        &wasm,
        m.addr,
        r#""oauth_client_id": { "file": "id" }, "oauth_client_secret": { "file": "sec" }"#,
        r#", "include_tags": ["tag:server"], "exclude_tags": ["tag:EPHEMERAL"], "aaaa": false, "ttl": 42"#,
    );
    let server = start(&path).await;
    let (dns, st) = (server.dns_addrs[0], server.providers.clone());
    wait_for(|| st.get("plugin:tailscale").is_some_and(|s| s.state == "ok")).await;
    assert_eq!(st.get("plugin:tailscale").unwrap().rules, 1);
    let (rcode, ans) = query_rcode(dns, "nas.ts.asdf.cafe").await.unwrap();
    assert_eq!(
        (rcode.as_str(), ans),
        ("No Error", vec![("100.64.0.1".to_string(), 42)])
    );
    assert!(query_aaaa(dns, "nas.ts.asdf.cafe").await.is_empty());
    assert!(
        server
            .resolver
            .rewrites()
            .lookup("ci.ts.asdf.cafe")
            .is_none()
    );
    let reqs = m.reqs.lock().unwrap().clone();
    assert!(reqs[0].starts_with("POST /api/v2/oauth/token"), "{reqs:?}");
    assert!(
        reqs[1].to_lowercase().contains("authorization: bearer tok"),
        "{reqs:?}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn tailscale_plugin_without_credentials_reports_error() {
    let wasm = build_plugin("tailscale");
    let d = tmpdir("plugin-ts-nocreds");
    let m = mock_tailscale().await;
    let path = cfg(&d, &wasm, m.addr, "", "");
    let server = start(&path).await;
    let st = server.providers.clone();
    wait_for(|| {
        st.get("plugin:tailscale")
            .is_some_and(|s| s.state == "error")
    })
    .await;
    assert!(
        st.get("plugin:tailscale")
            .unwrap()
            .last_error
            .unwrap()
            .contains("no credentials")
    );
    assert!(m.reqs.lock().unwrap().is_empty());
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
