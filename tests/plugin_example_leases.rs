//! Vendor-neutral integration contracts exercised without UniFi: `plugins/example-leases`
//! reads a leases JSON and a generic flows JSON from a local mock HTTP server and feeds names
//! (+ PTR via `hooks.rules.ptr`), dynamic groups (`hooks.rules.groups`) and bypass traffic
//! flows (`hooks.flows`). Never touches the network.

use std::net::SocketAddr;
use std::time::Duration;

use hickory_proto::rr::RecordType;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn mock_router() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let head = read_request(&mut s).await;
                if head.is_empty() {
                    return;
                }
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let t = now_ms() - 60_000;
                let body = match path.as_str() {
                    "/leases.json" => json!({"leases": [
                        {"ip": "127.0.0.7", "mac": "aa:bb:cc:00:00:07", "hostname": "Smart TV", "network": "iot"},
                        {"ip": "127.0.0.8", "hostname": "nas.localdomain", "network": "lan"}
                    ]}),
                    "/flows.json" => json!({
                        "flows": [
                            {"client": "127.0.0.7", "dst_ip": "1.1.1.1", "dst_port": 853, "proto": "tcp", "bytes": 4000, "ts": t, "mac": "aa:bb:cc:00:00:07"},
                            {"client": "127.0.0.7", "dst_ip": "203.0.113.9", "dst_port": 443, "proto": "tcp", "bytes": 90000, "ts": t, "sni": "hardcoded.example", "mac": "aa:bb:cc:00:00:07"},
                            {"client": "127.0.0.8", "dst_ip": "192.0.2.10", "dst_port": 443, "proto": "tcp", "bytes": 500, "ts": t},
                            {"client": "10.0.0.9", "dst_ip": "9.9.9.9", "dst_port": 853, "proto": "tcp", "bytes": 10, "ts": t},
                            {"client": "127.0.0.7", "dst_ip": "198.51.100.1", "dst_port": 443, "proto": "tcp", "bytes": 1, "ts": 1}
                        ],
                        "exclude": [{"addr": "10.0.0.9", "reason": "router itself"}]
                    }),
                    _ => Value::Null,
                };
                let code = if body.is_null() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let _ = s
                    .write_all(http_resp(code, &body.to_string()).as_bytes())
                    .await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
                // Wait briefly for the client to read the response and close its end so
                // dropping the socket cannot emit a loopback TCP RST ("connection reset").
                let _ = tokio::time::timeout(Duration::from_millis(500), async {
                    let mut drain = [0u8; 64];
                    while matches!(s.read(&mut drain).await, Ok(n) if n > 0) {}
                })
                .await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn example_leases_names_groups_and_flows() {
    use warren::api::{ApiRequest, AppState, handle};
    let wasm = build_plugin("example-leases");
    let router = mock_router().await;
    let up = fake_upstream_ips(&["192.0.2.10"]).await;
    let d = tmpdir("example-leases");
    std::fs::write(d.join("admin.token"), "ex-admin-token\n").unwrap();
    let path = d.join("config.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 500 }},
  "rebinding": {{ "enabled": false }},
  "api": {{ "tokens": [{{ "name": "root", "role": "admin", "secret": {{ "file": "admin.token" }} }}] }},
  "blocking": {{ "groups": [ {{ "name": "lo", "clients": ["127.0.0.0/8"] }}, {{ "name": "iot", "clients": [] }} ] }},
  "bypass": {{ "traffic": {{ "cache_secs": 0 }} }},
  "plugins": [{{
    "name": "router",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 1, "provider": "dhcp", "ptr": true, "groups": true }}, "flows": true }},
    "capabilities": {{ "allow_http": ["127.0.0.1"] }},
    "config": {{
      "leases_url": "http://{router}/leases.json", "flows_url": "http://{router}/flows.json",
      "suffix": "home", "ttl": 60, "networks": {{ "iot": "iot" }}
    }}
  }}]
}}"#,
            d = d.display(),
            wasm = wasm.display(),
        ),
    )
    .unwrap();
    let server = Server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let dns = server.dns_addrs[0];
    let st = AppState::new(server.clone());
    let api = |path: &str| {
        let st = st.clone();
        let r = ApiRequest::new("GET", &format!("/api/v1{path}")).bearer("ex-admin-token");
        async move { handle(&st, r).await.body.unwrap_or(Value::Null) }
    };

    // 1. Names + PTR.
    let mut ok = false;
    for _ in 0..100 {
        let m = query(dns, "7.0.0.127.in-addr.arpa", RecordType::PTR).await;
        if m.is_some_and(|m| {
            m.answers
                .iter()
                .any(|r| r.data.to_string() == "smart-tv.home.")
        }) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "PTR 127.0.0.7 -> smart-tv.home");
    assert_eq!(
        query_a(dns, "nas.home").await,
        vec!["127.0.0.8".to_string()]
    );
    let rw = api("/rewrites").await;
    assert!(
        rw.as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "smart-tv.home" && r["source"] == "dhcp"),
        "{rw}"
    );

    // 2. Groups: the plugin-defined source string is passed through untouched.
    let mut info = Value::Null;
    for _ in 0..100 {
        info = api("/clients/127.0.0.7").await;
        if info["group"] == "iot" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        (info["group"].as_str(), info["group_source"].as_str()),
        (Some("iot"), Some("leases:iot")),
        "{info}"
    );

    // 3. Flows: generic rows drive the bypass cross-check.
    assert_eq!(
        query_a(dns, "nas-dest.example").await,
        vec!["192.0.2.10".to_string()]
    );
    let v = api("/bypass?refresh=1").await;
    assert_eq!(v["traffic"]["error"], Value::Null, "{v:#}");
    assert_eq!(v["traffic"]["sources"], json!(["router"]));
    assert_eq!(
        v["traffic"]["flows"], 4,
        "out-of-window flow dropped by the plugin: {v:#}"
    );
    let sus = v["suspects"].as_array().unwrap();
    assert_eq!(sus.len(), 1, "{v:#}");
    assert_eq!(sus[0]["mac"], "aa:bb:cc:00:00:07");
    let ev = sus[0]["evidence"].as_array().unwrap();
    assert!(
        ev.iter()
            .any(|e| e.as_str().unwrap().contains("1.1.1.1:853")),
        "{ev:?}"
    );
    assert!(
        ev.iter()
            .any(|e| e.as_str().unwrap().contains("hardcoded.example")),
        "sni surfaces as a domain: {ev:?}"
    );
    let router_row = v["dismissed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["ip"] == "10.0.0.9")
        .cloned()
        .expect("plugin exclude applied");
    assert_eq!(router_row["excluded"], "router itself");

    // 4. Inventory.
    let list = warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "router", "method": "list", "params": {}}),
    )
    .await
    .unwrap();
    assert!(list.to_string().contains("Smart TV"), "{list}");
    let _ = std::fs::remove_dir_all(d);
}
