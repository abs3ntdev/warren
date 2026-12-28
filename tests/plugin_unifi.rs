//! Devices plugin UniFi source over HTTPS with a self-signed certificate (`capabilities.tls_pins`):
//! names/MAC/vendor/network into `list`, `<name>.lan` records, the bypass detector
//! (`no_queries`, `encrypted_dns`, `firefox_canary`) and the API key never leaking.
//! The mock answers in the real UniFi OS shapes (`{"meta":{"rc":"ok"},"data":[..]}`, fields as
//! returned by Network 9.x `stat/sta` / `rest/user`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use warren::config::Config;

mod common;
use common::wasm::build_plugin;
use common::*;

const KEY: &str = "unifi-test-key-7d1f0c";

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
            if q.query_type == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A("192.0.2.1".parse().unwrap())),
                ));
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

fn sta(now: u64) -> Value {
    json!({"meta": {"rc": "ok"}, "data": [
        // Queries through warren (127.0.0.2).
        {"_id": "1", "mac": "68:5e:1c:00:00:02", "hostname": "Lutron-04d04574", "oui": "Texas Instruments", "ip": "127.0.0.2",
         "last_ipv6": ["fe80::6a5e:1cff:fe00:2"], "network": "IoT", "network_id": "8f4f", "vlan": 40, "last_seen": now,
         "uptime": 176799, "is_wired": true, "wired-tx_bytes": 988318092u64, "wired-rx_bytes": 30772234u64, "use_fixedip": false},
        // Busy, never queries warren -> no_queries.
        {"_id": "2", "mac": "b4:23:a2:00:00:07", "name": "pioneer ecoasis", "hostname": "cam.local", "oui": "", "ip": "127.0.0.7", "network": "IoT", "vlan": 40,
         "_ipv6_addresses_by_uap": ["fe80::b623:a2ff:fe00:7", "fd44:1169:b238:eaca::7"], "last_seen": now, "is_wired": false,
         "tx_bytes": 2866837u64, "rx_bytes": 13471311u64},
        // Quiet device below min_bytes: not flagged.
        {"_id": "3", "mac": "aa:aa:aa:00:00:08", "hostname": "sensor", "ip": "127.0.0.8", "last_seen": now, "is_wired": false, "tx_bytes": 10, "rx_bytes": 10},
        // Busy but on an ignored network.
        {"_id": "4", "mac": "aa:aa:aa:00:00:09", "name": "cam", "hostname": "camera-9", "ip": "127.0.0.9", "network": "Cameras", "vlan": 30, "last_seen": now,
         "is_wired": true, "wired-tx_bytes": 99999999u64, "wired-rx_bytes": 1}
    ]})
}

fn user(now: u64) -> Value {
    json!({"meta": {"rc": "ok"}, "data": [
        {"_id": "1", "mac": "68:5e:1c:00:00:02", "name": "Hall Dimmer", "hostname": "Lutron-04d04574", "oui": "Texas Instruments", "last_ip": "127.0.0.2", "last_seen": now},
        {"_id": "5", "mac": "02:f8:90:00:00:03", "hostname": "iPhone", "oui": "", "last_ip": "127.0.0.3", "last_ipv6": ["fe80::c7:5856:8cef:d839"],
         "last_connection_network_name": "Default", "last_seen": now - 3600, "is_wired": false}
    ]})
}

/// HTTPS mock UniFi gateway with a fresh self-signed cert. Returns (addr, sha256 of cert DER).
async fn mock_unifi(reqs: Arc<Mutex<Vec<String>>>) -> (SocketAddr, String) {
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ck = rcgen::generate_simple_self_signed(vec!["unifi.test".into()]).unwrap();
    let der = ck.cert.der().clone();
    let pin = hex::encode(Sha256::digest(der.as_ref()));
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let (acceptor, reqs) = (acceptor.clone(), reqs.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(s).await else {
                    return;
                };
                let t = read_request(&mut s).await;
                let line = t.lines().next().unwrap_or_default().to_string();
                let authed = t.to_lowercase().contains(&format!("x-api-key: {KEY}"));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let resp = if !authed {
                    http_resp(
                        "401 Unauthorized",
                        r#"{"meta":{"rc":"error","msg":"api.err.Unauthorized"},"data":[]}"#,
                    )
                } else if line.starts_with("GET /proxy/network/api/s/default/stat/sta ") {
                    http_resp("200 OK", &sta(now).to_string())
                } else if line.starts_with("GET /proxy/network/api/s/default/rest/user ") {
                    http_resp("200 OK", &user(now).to_string())
                } else {
                    http_resp("404 Not Found", "{}")
                };
                reqs.lock().unwrap().push(line);
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, pin)
}

fn write_cfg(
    d: &Path,
    wasm: &Path,
    up: SocketAddr,
    unifi: SocketAddr,
    pin: &str,
) -> std::path::PathBuf {
    let body = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 500 }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "blocking": {{ "groups": [{{ "name": "lo", "clients": ["127.0.0.0/8"] }}] }},
  "plugins": [{{
    "name": "devices",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 1 }}, "log": {{ "batch_size": 50, "flush_ms": 100, "queue": 1000 }} }},
    "capabilities": {{ "allow_http": ["127.0.0.1"], "kv": true, "tls_pins": {{ "127.0.0.1:{port}": "{pin}" }} }},
    "secrets": {{ "unifi_key": {{ "file": "unifi.key" }} }},
    "limits": {{ "memory_mb": 64, "bg_timeout_ms": 5000 }},
    "config": {{
      "ptr": false, "alert": false,
      "unifi": {{ "url": "https://127.0.0.1:{port}", "api_key_secret": "unifi_key", "records": {{ "suffix": "lan", "ttl": 60 }} }},
      "bypass": {{ "window_hours": 6, "ignore": ["Cameras"] }}
    }}
  }}]
}}"#,
        d = d.display(),
        wasm = wasm.display(),
        port = unifi.port(),
    );
    let p = d.join("config.jsonc");
    std::fs::write(&p, body).unwrap();
    p
}

async fn query_from(src: &str, dns: SocketAddr, name: &str, qtype: RecordType) -> Message {
    let sock = UdpSocket::bind(format!("{src}:0")).await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(hickory_proto::op::Query::query(
        Name::from_ascii(name).unwrap(),
        qtype,
    ));
    sock.send_to(&req.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

async fn call(d: &Path, method: &str, params: Value) -> Value {
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "devices", "method": method, "params": params}),
    )
    .await
    .unwrap();
    match v {
        Value::String(s) => serde_json::from_str(&s).unwrap(),
        v => v,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_unifi_source_records_and_bypass() {
    let wasm = build_plugin("devices");
    let d = tmpdir("plugin-unifi");
    std::fs::write(d.join("unifi.key"), format!("{KEY}\n")).unwrap();
    let reqs = Arc::new(Mutex::new(vec![]));
    let (unifi, pin) = mock_unifi(reqs.clone()).await;
    let up = upstream().await;
    let path = write_cfg(&d, &wasm, up, unifi, &pin);
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let dns = server.dns_addrs[0];

    // Traffic: 127.0.0.2 normal, 127.0.0.3 asks a DoH provider and the Firefox canary.
    query_from("127.0.0.2", dns, "a.example.com", RecordType::A).await;
    query_from(
        "127.0.0.3",
        dns,
        "mozilla.cloudflare-dns.com",
        RecordType::A,
    )
    .await;
    let canary = query_from("127.0.0.3", dns, "use-application-dns.net", RecordType::A).await;
    assert_eq!(
        canary.metadata.response_code,
        ResponseCode::NXDomain,
        "firefox_canary default on"
    );

    let mut list = Value::Null;
    let expected_unifi_ips = [
        "127.0.0.2",
        "127.0.0.3",
        "127.0.0.7",
        "fd44:1169:b238:eaca::7",
    ];
    for _ in 0..100 {
        list = call(&d, "list", Value::Null).await;
        if list.as_array().is_some_and(|l| {
            expected_unifi_ips
                .iter()
                .all(|ip| l.iter().any(|x| x["ip"] == *ip && x["source"] == "unifi"))
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let find = |ip: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|x| x["ip"] == ip)
            .cloned()
            .unwrap_or_else(|| panic!("{ip}: {list}"))
    };
    let hall = find("127.0.0.2");
    assert_eq!(
        hall["name"], "Hall Dimmer",
        "rest/user alias beats the hostname: {hall}"
    );
    assert_eq!(
        (
            hall["mac"].as_str(),
            hall["vendor"].as_str(),
            hall["network"].as_str(),
            hall["vlan"].as_u64()
        ),
        (
            Some("68:5e:1c:00:00:02"),
            Some("Texas Instruments"),
            Some("IoT"),
            Some(40)
        )
    );
    assert_eq!(
        (hall["online"].as_bool(), hall["source"].as_str()),
        (Some(true), Some("unifi"))
    );
    let p = find("127.0.0.7");
    assert_eq!(p["ips"], json!(["127.0.0.7", "fd44:1169:b238:eaca::7"]));
    assert_eq!(
        find("fd44:1169:b238:eaca::7")["name"],
        "pioneer ecoasis",
        "IPv6 addresses are named too"
    );
    assert_eq!(
        (
            find("127.0.0.3")["online"].as_bool(),
            find("127.0.0.3")["name"].as_str()
        ),
        (Some(false), Some("iPhone")),
        "known, offline client"
    );

    // `<name>.lan` records from UniFi names (A + AAAA).
    let mut ok = false;
    for _ in 0..50 {
        let m = query_from("127.0.0.2", dns, "pioneer-ecoasis.lan", RecordType::AAAA).await;
        if m.answers
            .iter()
            .any(|r| r.data.to_string() == "fd44:1169:b238:eaca::7")
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "AAAA record for pioneer-ecoasis.lan");
    let a = query_from("127.0.0.2", dns, "hall-dimmer.lan", RecordType::A).await;
    assert!(
        a.answers.iter().any(|r| r.data.to_string() == "127.0.0.2"),
        "{a:?}"
    );

    // Bypass: no_queries for 127.0.0.7, encrypted_dns + firefox_canary for 127.0.0.3. Not the
    // querying device, not the quiet sensor, not the ignored camera network.
    // Query-log batches are asynchronous: poll until the expected state (bounded).
    let want = |b: &Value| {
        let s = b["suspects"].as_array().cloned().unwrap_or_default();
        let has = |mac: &str, n: usize| {
            s.iter()
                .any(|x| x["mac"] == mac && x["reasons"].as_array().is_some_and(|r| r.len() == n))
        };
        s.len() == 2 && has("b4:23:a2:00:00:07", 1) && has("02:f8:90:00:00:03", 2)
    };
    let mut b = Value::Null;
    for _ in 0..100 {
        b = call(&d, "bypass", json!({})).await;
        if want(&b) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sus = b["suspects"].as_array().unwrap_or_else(|| panic!("{b}"));
    assert_eq!(sus.len(), 2, "{b}");
    let kinds = |mac: &str| -> Vec<String> {
        sus.iter()
            .find(|s| s["mac"] == mac)
            .unwrap_or_else(|| panic!("{mac}: {b}"))["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(kinds("b4:23:a2:00:00:07"), vec!["no_queries"]);
    assert_eq!(
        kinds("02:f8:90:00:00:03"),
        vec!["encrypted_dns", "firefox_canary"]
    );
    assert!(
        b["source"]["error"].is_null()
            && b["source"]["clients"] == 5
            && b["source"]["name"] == "unifi",
        "{b}"
    );

    // API: same data through /api/v1/bypass shapes is covered in api::tests; here the key
    // only travels in the header and never reaches logs, errors or kv.
    let kv = std::fs::read_to_string(d.join("plugins/devices/kv.json")).unwrap();
    assert!(!kv.contains(KEY));
    assert!(reqs.lock().unwrap().iter().all(|l| !l.contains(KEY)));

    // Wrong pin: refresh fails with a TLS error, last good snapshot stays.
    std::fs::write(
        &path,
        std::fs::read_to_string(&path)
            .unwrap()
            .replace(&pin, &"0".repeat(64)),
    )
    .unwrap();
    server.reload_with_reason("test").await.unwrap();
    let mut err = Value::Null;
    for _ in 0..50 {
        err = call(&d, "unifi", Value::Null).await;
        if err["error"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let e = err["error"].as_str().unwrap_or_else(|| panic!("{err}"));
    assert!(!e.contains(KEY), "{e}");
    assert_eq!(
        err["clients"].as_array().unwrap().len(),
        5,
        "last good snapshot kept"
    );
}

/// Config for the name sync + network groups test: `hooks.rules.{provider, ptr, groups}`, a
/// config rewrite that claims `hall-dimmer.lan` (explicit config wins), an exact group entry
/// for 127.0.0.3 (wins over its UniFi network) and an `iot` group fed by UniFi.
fn write_ng_cfg(
    d: &Path,
    wasm: &Path,
    up: SocketAddr,
    unifi: SocketAddr,
    pin: &str,
) -> std::path::PathBuf {
    let body = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/control.sock", "state_dir": "{d}" }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 500 }},
  "cache": {{ "enabled": false }},
  "rebinding": {{ "enabled": false }},
  "api": {{ "tokens": [{{ "name": "root", "role": "admin", "secret": {{ "file": "admin.token" }} }}] }},
  "rewrites": [ {{ "name": "hall-dimmer.lan", "answer": "10.9.9.9" }} ],
  "blocking": {{ "groups": [
    {{ "name": "lo", "clients": ["127.0.0.0/8"] }},
    {{ "name": "iot", "clients": [], "block": ["iot-blocked.example"] }},
    {{ "name": "trusted", "clients": ["127.0.0.3/32"] }}
  ] }},
  "plugins": [{{
    "name": "devices",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 1, "provider": "unifi", "ptr": true, "groups": true }}, "log": {{ "batch_size": 50, "flush_ms": 100, "queue": 1000 }} }},
    "capabilities": {{ "allow_http": ["127.0.0.1"], "kv": true, "tls_pins": {{ "127.0.0.1:{port}": "{pin}" }} }},
    "secrets": {{ "unifi_key": {{ "file": "unifi.key" }} }},
    "limits": {{ "memory_mb": 64, "bg_timeout_ms": 5000 }},
    "config": {{
      "ptr": false, "alert": false,
      "unifi": {{ "url": "https://127.0.0.1:{port}", "api_key_secret": "unifi_key",
                 "records": {{ "suffix": "lan", "ttl": 60, "grace_secs": 7200,
                              "preferred_owners": {{ "Cam.LAN.": "B4:23:A2:00:00:07" }} }},
                 "groups": {{ "IoT": "iot", "Default": "iot", "Cameras": "nosuchgroup" }} }}
    }}
  }}]
}}"#,
        d = d.display(),
        wasm = wasm.display(),
        port = unifi.port(),
    );
    let p = d.join("config.jsonc");
    std::fs::write(&p, body).unwrap();
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_unifi_names_ptr_and_network_groups() {
    use warren::api::{ApiRequest, AppState, handle};
    let wasm = build_plugin("devices");
    let d = tmpdir("plugin-unifi-ng");
    std::fs::write(d.join("unifi.key"), format!("{KEY}\n")).unwrap();
    std::fs::write(d.join("admin.token"), "ng-admin-token\n").unwrap();
    let reqs = Arc::new(Mutex::new(vec![]));
    let (unifi, pin) = mock_unifi(reqs.clone()).await;
    let up = upstream().await;
    let path = write_ng_cfg(&d, &wasm, up, unifi, &pin);
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let dns = server.dns_addrs[0];
    let st = AppState::new(server.clone());
    let api = |path: &str| {
        let st = st.clone();
        let r = ApiRequest::new("GET", &format!("/api/v1{path}")).bearer("ng-admin-token");
        async move { handle(&st, r).await.body.unwrap_or(Value::Null) }
    };

    // A + AAAA from the alias, the hostname as an extra name, PTR (v4 + v6) to the primary name.
    let mut ok = false;
    for _ in 0..100 {
        let m = query_from("127.0.0.2", dns, "8.0.0.127.in-addr.arpa", RecordType::PTR).await;
        if m.answers
            .iter()
            .any(|r| r.data.to_string() == "sensor.lan.")
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "PTR for 127.0.0.8 -> sensor.lan");
    let a = query_from("127.0.0.2", dns, "pioneer-ecoasis.lan", RecordType::AAAA).await;
    assert!(
        a.answers
            .iter()
            .any(|r| r.data.to_string() == "fd44:1169:b238:eaca::7"),
        "{a:?}"
    );
    let v6 = "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.c.a.e.8.3.2.b.9.6.1.1.4.4.d.f.ip6.arpa";
    let p6 = query_from("127.0.0.2", dns, &format!("{v6}."), RecordType::PTR).await;
    assert!(
        p6.answers
            .iter()
            .any(|r| r.data.to_string() == "pioneer-ecoasis.lan."),
        "{p6:?}"
    );
    // The preferred extra hostname beats .9's alias without replacing either device's PTR.
    for (name, ty, answer) in [
        ("cam.lan", RecordType::A, "127.0.0.7"),
        ("cam.lan", RecordType::AAAA, "fd44:1169:b238:eaca::7"),
        ("9.0.0.127.in-addr.arpa", RecordType::PTR, "camera-9.lan."),
    ] {
        let m = query_from("127.0.0.2", dns, name, ty).await;
        assert_eq!(
            m.answers
                .iter()
                .map(|r| r.data.to_string())
                .collect::<Vec<_>>(),
            [answer],
            "{name} {ty}"
        );
    }
    let host = query_from("127.0.0.2", dns, "lutron-04d04574.lan", RecordType::A).await;
    assert!(
        host.answers
            .iter()
            .any(|r| r.data.to_string() == "127.0.0.2"),
        "hostname alias: {host:?}"
    );
    // Explicit config wins: the config rewrite answers, the unifi rule is reported as shadowed.
    let hall = query_from("127.0.0.2", dns, "hall-dimmer.lan", RecordType::A).await;
    assert_eq!(
        hall.answers
            .iter()
            .map(|r| r.data.to_string())
            .collect::<Vec<_>>(),
        vec!["10.9.9.9"]
    );
    let rw = api("/rewrites").await;
    let rows = rw.as_array().unwrap_or_else(|| panic!("{rw}"));
    let row = |n: &str| {
        rows.iter()
            .find(|r| r["name"] == n && r["source"] == "unifi")
            .cloned()
            .unwrap_or_else(|| panic!("{n}: {rw}"))
    };
    assert_eq!(
        row("hall-dimmer.lan")["shadowed_by"],
        "static:hall-dimmer.lan"
    );
    assert_eq!(
        (
            row("8.0.0.127.in-addr.arpa")["action"].as_str(),
            row("8.0.0.127.in-addr.arpa")["ptr"].as_str()
        ),
        (Some("ptr"), Some("sensor.lan"))
    );
    assert!(row("sensor.lan")["shadowed_by"].is_null());
    // The PTR of a client whose primary name is claimed by config falls to its next name.
    let p2 = query_from("127.0.0.2", dns, "2.0.0.127.in-addr.arpa", RecordType::PTR).await;
    assert_eq!(
        p2.answers
            .iter()
            .map(|r| r.data.to_string())
            .collect::<Vec<_>>(),
        vec!["lutron-04d04574.lan."]
    );
    assert!(
        rows.iter()
            .all(|r| !r["source"].as_str().unwrap().starts_with("plugin:")),
        "provider renamed to unifi: {rw}"
    );

    // Network groups: IoT clients (127.0.0.2, .7) join `iot`; 127.0.0.3 has an exact config
    // entry (wins); Cameras maps to an unknown group (ignored); quiet sensor has no network.
    let mut info = Value::Null;
    for _ in 0..100 {
        info = api("/clients/127.0.0.7").await;
        if info["group"] == "iot" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        (
            info["group"].as_str(),
            info["group_source"].as_str(),
            info["group_exact"].as_bool()
        ),
        (Some("iot"), Some("unifi:IoT"), Some(false)),
        "{info}"
    );
    let blocked = query_from("127.0.0.7", dns, "x.iot-blocked.example", RecordType::A).await;
    assert_eq!(
        blocked.metadata.response_code,
        ResponseCode::NXDomain,
        "iot group rules apply"
    );
    let other = query_from("127.0.0.8", dns, "x.iot-blocked.example", RecordType::A).await;
    assert_eq!(
        other.metadata.response_code,
        ResponseCode::NoError,
        "sensor stays in lo"
    );
    let t = api("/clients/127.0.0.3").await;
    assert_eq!(
        (t["group"].as_str(), t["group_source"].as_str()),
        (Some("trusted"), Some("config")),
        "{t}"
    );
    let lo = api("/clients/127.0.0.8").await;
    assert_eq!(
        (lo["group"].as_str(), lo["group_source"].as_str()),
        (Some("lo"), Some("config"))
    );
    let groups = api("/groups").await;
    let iot = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "iot")
        .unwrap()
        .clone();
    let dyn_ips: Vec<&str> = iot["dynamic_clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["ip"].as_str().unwrap())
        .collect();
    assert_eq!(
        dyn_ips,
        vec!["127.0.0.2", "127.0.0.7", "fd44:1169:b238:eaca::7"],
        "{iot}"
    );
    assert!(
        iot["clients"].as_array().unwrap().is_empty(),
        "dynamic members never touch config"
    );
    assert!(
        !std::fs::read_to_string(&path)
            .unwrap()
            .contains("127.0.0.7")
    );
    let names = call(&d, "names", Value::Null).await;
    assert_eq!(names["suffix"], "lan");
    assert_eq!(
        names["conflicts"],
        json!([{"name":"cam.lan", "owner":"b4:23:a2:00:00:07",
                "losers":[{"mac":"aa:aa:aa:00:00:09", "alternative":null}]}])
    );
    assert!(
        names["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "iphone.lan" && r["kind"] == "hostname"),
        "{names}"
    );

    // Disabling groups withdraws the dynamic membership.
    std::fs::write(
        &path,
        std::fs::read_to_string(&path)
            .unwrap()
            .replace(r#""groups": true"#, r#""groups": false"#),
    )
    .unwrap();
    server.reload_with_reason("test").await.unwrap();
    let back = api("/clients/127.0.0.7").await;
    assert_eq!(
        (back["group"].as_str(), back["group_source"].as_str()),
        (Some("lo"), Some("config")),
        "{back}"
    );
    let kv = std::fs::read_to_string(d.join("plugins/devices/kv.json")).unwrap();
    assert!(!kv.contains(KEY));
}
