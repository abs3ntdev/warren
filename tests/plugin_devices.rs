//! Devices WASM plugin (plugins/devices): passive discovery via query-log, PTR names through
//! the server, DHCP lease sources (dnsmasq text with basic auth, JSON with field mapping,
//! OpenWrt luci-rpc), kv persistence across restart, new-device alerts after the learning
//! period, and the control methods `list` / `name` / `label` / `forget`.
//! Needs the `wasm32-wasip2` rustup target (or `WARREN_TEST_PLUGINS_DIR` with `devices.wasm`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

/// Upstream: PTR for 127.0.0.2 -> printer.lan., NXDOMAIN for other PTRs, A 192.0.2.1 otherwise.
async fn upstream() -> SocketAddr {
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
            match q.query_type {
                RecordType::PTR if q.name.to_ascii() == "2.0.0.127.in-addr.arpa." => {
                    resp.add_answer(Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::PTR(hickory_proto::rr::rdata::PTR(
                            Name::from_ascii("printer.lan.").unwrap(),
                        )),
                    ));
                }
                RecordType::PTR => {
                    resp.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain
                }
                RecordType::A => {
                    resp.add_answer(Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::A(hickory_proto::rr::rdata::A("192.0.2.1".parse().unwrap())),
                    ));
                }
                _ => {}
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

/// Read one HTTP request including its body.
async fn read_full(s: &mut tokio::net::TcpStream) -> String {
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
    String::from_utf8_lossy(&req).to_string()
}

/// Lease sources + ntfy on one mock server. Captures every request.
async fn mock_http(reqs: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let reqs = reqs.clone();
            tokio::spawn(async move {
                let t = read_full(&mut s).await;
                let lower = t.to_lowercase();
                let line = t.lines().next().unwrap_or_default().to_string();
                let resp = if line.starts_with("GET /dnsmasq ") {
                    // admin:pw
                    if lower.contains("authorization: basic ywrtaw46chc=") {
                        http_resp(
                            "200 OK",
                            "1700000000 AA-BB-CC-00-00-03 127.0.0.3 nas *\n1700000000 aa:bb:cc:00:00:09 192.168.9.9 * *\n",
                        )
                    } else {
                        http_resp("401 Unauthorized", "no")
                    }
                } else if line.starts_with("GET /json ") {
                    if lower.contains("authorization: bearer jtok") {
                        http_resp(
                            "200 OK",
                            r#"{"data":{"leases":[{"addr":"127.0.0.4","hw":"aa:bb:cc:00:00:04","meta":{"host":"tv"}}]}}"#,
                        )
                    } else {
                        http_resp("401 Unauthorized", "no")
                    }
                } else if line.starts_with("POST /ubus ") {
                    if t.contains("\"session\",\"login\"") {
                        if t.contains(r#""username":"root""#) && t.contains(r#""password":"pw""#) {
                            http_resp(
                                "200 OK",
                                r#"{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"sid123"}]}"#,
                            )
                        } else {
                            http_resp("200 OK", r#"{"jsonrpc":"2.0","id":1,"result":[6]}"#)
                        }
                    } else if t.contains("\"sid123\",\"luci-rpc\",\"getDHCPLeases\"") {
                        http_resp(
                            "200 OK",
                            r#"{"jsonrpc":"2.0","id":1,"result":[0,{"dhcp_leases":[{"hostname":"phone","ipaddr":"127.0.0.5","macaddr":"AA:BB:CC:00:00:05","expires":100}],"dhcp6_leases":[]}]}"#,
                        )
                    } else {
                        http_resp("200 OK", r#"{"jsonrpc":"2.0","id":1,"result":[6]}"#)
                    }
                } else if line.starts_with("POST /alerts ") {
                    http_resp("200 OK", "{}")
                } else {
                    http_resp("404 Not Found", "{}")
                };
                reqs.lock().unwrap().push(t);
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

fn write_cfg(
    d: &Path,
    wasm: &Path,
    up: SocketAddr,
    http: SocketAddr,
    config: &str,
) -> std::path::PathBuf {
    let body = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 500 }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "alerts": {{ "ntfy": {{ "url": "http://{http}", "topic": "alerts", "node": "t" }} }},
  "plugins": [{{
    "name": "devices",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 1 }}, "log": {{ "batch_size": 50, "flush_ms": 100, "queue": 1000 }} }},
    "capabilities": {{ "allow_http": ["127.0.0.1"], "kv": true, "dns_resolve": true }},
    "secrets": {{ "dm_user": {{ "file": "dm_user" }}, "dm_pass": {{ "file": "dm_pass" }}, "jtok": {{ "file": "jtok" }},
                 "ow_user": {{ "file": "ow_user" }}, "ow_pass": {{ "file": "ow_pass" }} }},
    "limits": {{ "memory_mb": 64, "bg_timeout_ms": 5000 }},
    "config": {config}
  }}]
}}"#,
        d = d.display(),
        wasm = wasm.display()
    );
    let p = d.join("config.jsonc");
    std::fs::write(&p, body).unwrap();
    p
}

fn leases_cfg(http: SocketAddr) -> String {
    format!(
        r#"[
      {{ "name": "dnsmasq", "url": "http://{http}/dnsmasq", "format": "dnsmasq", "username_secret": "dm_user", "password_secret": "dm_pass" }},
      {{ "name": "json", "url": "http://{http}/json", "format": "json", "bearer_secret": "jtok", "path": "data.leases",
         "fields": {{ "ip": "addr", "mac": "hw", "hostname": "meta.host" }} }},
      {{ "name": "router", "url": "http://{http}/ubus", "format": "openwrt", "username_secret": "ow_user", "password_secret": "ow_pass" }}
    ]"#
    )
}

/// One A query from a specific loopback source address.
async fn query_from(src: &str, dns: SocketAddr, name: &str) {
    let sock = UdpSocket::bind(format!("{src}:0")).await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(hickory_proto::op::Query::query(
        Name::from_ascii(name).unwrap(),
        RecordType::A,
    ));
    sock.send_to(&req.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 4096];
    tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
}

async fn call(d: &Path, method: &str, params: Value) -> Value {
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "devices", "method": method, "params": params}),
    )
    .await
    .unwrap();
    // plugins.call returns the plugin's JSON text, possibly wrapped.
    match v {
        Value::String(s) => serde_json::from_str(&s).unwrap(),
        v => v,
    }
}

async fn start(path: &Path) -> Arc<Server> {
    warren::server::start(Config::load(path).unwrap(), Some(path.to_path_buf()))
        .await
        .unwrap()
}

fn find<'a>(list: &'a Value, ip: &str) -> Option<&'a Value> {
    list.as_array().unwrap().iter().find(|d| d["ip"] == ip)
}

fn alerts(reqs: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    reqs.lock()
        .unwrap()
        .iter()
        .filter(|r| r.starts_with("POST /alerts "))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_plugin_discovery_names_leases_control_and_persistence() {
    let wasm = build_plugin("devices");
    let d = tmpdir("plugin-devices");
    for (f, v) in [
        ("dm_user", "admin"),
        ("dm_pass", "pw"),
        ("jtok", "jtok"),
        ("ow_user", "root"),
        ("ow_pass", "pw"),
    ] {
        std::fs::write(d.join(f), v).unwrap();
    }
    let reqs = Arc::new(Mutex::new(vec![]));
    let http = mock_http(reqs.clone()).await;
    let up = upstream().await;
    // Learning period: nothing alerts.
    let cfg = format!(
        r#"{{ "learning_secs": 3600, "persist_secs": 0, "leases": {} }}"#,
        leases_cfg(http)
    );
    let path = write_cfg(&d, &wasm, up, http, &cfg);
    let server = start(&path).await;
    let dns = server.dns_addrs[0];

    for _ in 0..3 {
        query_from("127.0.0.2", dns, "a.example.com").await;
    }
    query_from("127.0.0.3", dns, "b.example.com").await;
    query_from("127.0.0.6", dns, "c.example.com").await;

    // Discovery + PTR (127.0.0.2) + leases (dnsmasq 127.0.0.3, json 127.0.0.4, openwrt 127.0.0.5).
    let mut list = Value::Null;
    for _ in 0..200 {
        list = call(&d, "list", Value::Null).await;
        let ok = find(&list, "127.0.0.2")
            .is_some_and(|x| x["name"] == "printer.lan" && x["queries"] == 3)
            && find(&list, "127.0.0.3").is_some_and(|x| x["name"] == "nas")
            && find(&list, "127.0.0.5").is_some_and(|x| x["name"] == "phone");
        if ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let p = find(&list, "127.0.0.2").unwrap_or_else(|| panic!("{list}"));
    assert_eq!(
        (
            p["name"].as_str(),
            p["source"].as_str(),
            p["queries"].as_u64()
        ),
        (Some("printer.lan"), Some("ptr"), Some(3)),
        "{list}"
    );
    assert!(p["first_seen"].as_u64().unwrap() <= p["last_seen"].as_u64().unwrap());
    let n = find(&list, "127.0.0.3").unwrap();
    assert_eq!(
        (n["name"].as_str(), n["mac"].as_str(), n["source"].as_str()),
        (
            Some("nas"),
            Some("aa:bb:cc:00:00:03"),
            Some("lease:dnsmasq")
        ),
        "{list}"
    );
    let tv = find(&list, "127.0.0.4").unwrap_or_else(|| panic!("{list}"));
    assert_eq!(
        (
            tv["name"].as_str(),
            tv["mac"].as_str(),
            tv["queries"].as_u64()
        ),
        (Some("tv"), Some("aa:bb:cc:00:00:04"), Some(0)),
        "lease-only device: {list}"
    );
    assert!(tv["first_seen"].is_null());
    let ph = find(&list, "127.0.0.5").unwrap();
    assert_eq!(
        (ph["source"].as_str(), ph["mac"].as_str()),
        (Some("lease:router"), Some("aa:bb:cc:00:00:05"))
    );
    let anon = find(&list, "127.0.0.6").unwrap();
    assert!(anon["name"].is_null() && anon["queries"] == 1, "{list}");
    // dnsmasq `*` hostname -> no name but still listed with mac.
    assert_eq!(
        find(&list, "192.168.9.9").unwrap()["mac"],
        "aa:bb:cc:00:00:09"
    );

    // name / label / forget.
    assert_eq!(
        call(&d, "name", json!({"ip": "127.0.0.2"})).await["name"],
        "printer.lan"
    );
    assert!(call(&d, "name", json!({"ip": "10.9.9.9"})).await["name"].is_null());
    let l = call(
        &d,
        "label",
        json!({"ip": "127.0.0.2", "name": "Office Printer"}),
    )
    .await;
    assert_eq!(
        (l["name"].as_str(), l["source"].as_str()),
        (Some("Office Printer"), Some("label"))
    );
    assert_eq!(
        call(&d, "name", json!({"ip": "::ffff:127.0.0.2"})).await["name"],
        "Office Printer",
        "v4-mapped normalizes"
    );
    assert_eq!(
        call(&d, "forget", json!({"ip": "127.0.0.6"})).await["forgotten"],
        true
    );
    assert!(find(&call(&d, "list", Value::Null).await, "127.0.0.6").is_none());
    let e = warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "devices", "method": "name", "params": {}}),
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("ip"), "{e:#}");

    // Lease secrets never appear in requests' logs/errors; auth was actually used.
    let st = server.providers.clone();
    wait_for(|| st.get("plugin:devices").is_some_and(|s| s.state == "ok")).await;
    assert!(alerts(&reqs).is_empty(), "learning period must not alert");
    server.shutdown().await;
    drop(server);

    // Restart with alerts live (learning 0): state persisted in kv; known clients stay quiet,
    // a new one alerts once; ignored CIDRs are neither tracked nor alerted.
    let cfg = r#"{ "learning_secs": 0, "persist_secs": 0, "ptr": false, "ignore": ["127.0.0.9/32"], "alert_ignore": ["127.0.0.8/32"] }"#;
    let path = write_cfg(&d, &wasm, up, http, cfg);
    let server = start(&path).await;
    let dns = server.dns_addrs[0];
    let list = call(&d, "list", Value::Null).await;
    assert_eq!(
        find(&list, "127.0.0.2").unwrap()["name"],
        "Office Printer",
        "label persisted: {list}"
    );
    assert_eq!(
        find(&list, "127.0.0.2").unwrap()["queries"],
        3,
        "activity persisted: {list}"
    );
    query_from("127.0.0.2", dns, "a.example.com").await;
    query_from("127.0.0.7", dns, "x.example.com").await;
    query_from("127.0.0.7", dns, "y.example.com").await;
    query_from("127.0.0.8", dns, "x.example.com").await;
    query_from("127.0.0.9", dns, "x.example.com").await;
    wait_for(|| !alerts(&reqs).is_empty()).await;
    let mut list = Value::Null;
    for _ in 0..100 {
        list = call(&d, "list", Value::Null).await;
        if find(&list, "127.0.0.8").is_some()
            && find(&list, "127.0.0.7").is_some_and(|x| x["queries"] == 2)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        find(&list, "127.0.0.9").is_none(),
        "ignored CIDR not tracked: {list}"
    );
    assert_eq!(find(&list, "127.0.0.2").unwrap()["queries"], 4);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let a = alerts(&reqs);
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(
        a[0].contains("new device 127.0.0.7") && a[0].contains("[devices]"),
        "{}",
        a[0]
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_plugin_bad_lease_credentials_report_error_without_secrets() {
    let wasm = build_plugin("devices");
    let d = tmpdir("plugin-devices-err");
    for (f, v) in [
        ("dm_user", "admin"),
        ("dm_pass", "wrong-pass-xyz"),
        ("jtok", "j"),
        ("ow_user", "root"),
        ("ow_pass", "bad-ow-pass"),
    ] {
        std::fs::write(d.join(f), v).unwrap();
    }
    let reqs = Arc::new(Mutex::new(vec![]));
    let http = mock_http(reqs.clone()).await;
    let up = upstream().await;
    let cfg = format!(r#"{{ "ptr": false, "leases": {} }}"#, leases_cfg(http));
    let path = write_cfg(&d, &wasm, up, http, &cfg);
    let server = start(&path).await;
    let st = server.providers.clone();
    wait_for(|| st.get("plugin:devices").is_some_and(|s| s.state == "error")).await;
    let err = st.get("plugin:devices").unwrap().last_error.unwrap();
    assert!(
        err.contains("lease:dnsmasq") && err.contains("401") && err.contains("lease:router"),
        "{err}"
    );
    assert!(
        !err.contains("wrong-pass-xyz") && !err.contains("bad-ow-pass"),
        "{err}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_plugin_requires_kv() {
    let wasm = build_plugin("devices");
    let d = tmpdir("plugin-devices-nokv");
    let reqs = Arc::new(Mutex::new(vec![]));
    let http = mock_http(reqs).await;
    let up = upstream().await;
    let path = write_cfg(&d, &wasm, up, http, "{}");
    let body = std::fs::read_to_string(&path)
        .unwrap()
        .replace(r#""kv": true"#, r#""kv": false"#);
    std::fs::write(&path, body).unwrap();
    let server = start(&path).await;
    let st = server.providers.clone();
    wait_for(|| st.get("plugin:devices").is_some_and(|s| s.state == "error")).await;
    let msg = st.get("plugin:devices").unwrap().last_error.unwrap();
    assert!(msg.contains("capabilities.kv"), "{msg}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
