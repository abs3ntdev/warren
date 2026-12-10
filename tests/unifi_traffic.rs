//! Bypass page traffic-vs-DNS cross-check with the devices plugin's UniFi source as the
//! `hooks.flows` traffic source, against a mock UniFi Network controller (HTTPS, pinned
//! self-signed cert, `capabilities.tls_pins`). Asserts the plugin only reads from the
//! controller. Never talks to a real controller.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

const KEY: &str = "mock-unifi-key-0123";
const IOT: &str = "net-iot";

#[derive(Default)]
struct Ctl {
    /// "METHOD path" of every request.
    log: Vec<String>,
    /// traffic-flows answers 500 (controller trouble).
    fail_flows: bool,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn flow(src: &str, mac: &str, name: &str, dst: &str, port: u16, bytes: u64) -> Value {
    json!({
        "direction": "outgoing", "time": now_ms() - 60_000, "protocol": "TCP", "service": "OTHER",
        "source": {"ip": src, "mac": mac, "client_name": name, "network_name": "IoT"},
        "destination": {"ip": dst, "port": port, "zone_name": "External", "domains": []},
        "traffic_data": {"bytes_total": bytes}
    })
}

fn flows() -> Value {
    json!({"has_next": false, "data": [
        // DoT to Cloudflare + hardcoded IP: strong suspect.
        flow("10.40.0.7", "b4:23:a2:00:00:07", "pioneer ecoasis", "1.1.1.1", 853, 4000),
        flow("10.40.0.7", "b4:23:a2:00:00:07", "pioneer ecoasis", "203.0.113.9", 443, 90000),
        // Talks only to an address warren answered (from the cache): clean.
        flow("10.40.0.8", "aa:aa:aa:00:00:08", "hue", "192.0.2.10", 443, 5000),
        // warren's own host doing DoT to its upstream: excluded.
        flow("10.0.0.100", "aa:aa:aa:00:01:00", "warren-node", "9.9.9.9", 853, 3000),
        // LAN traffic is ignored.
        {"direction": "local", "time": now_ms(), "source": {"ip": "10.40.0.9"}, "destination": {"ip": "10.0.0.5", "port": 80, "zone_name": "Internal"}}
    ]})
}

fn networks() -> Value {
    json!({"data": [
        {"_id": IOT, "name": "IoT", "purpose": "corporate", "vlan": 40, "ip_subnet": "10.40.0.1/24", "ipv6_interface_type": "static"},
        {"_id": "net-def", "name": "Default", "purpose": "corporate", "ip_subnet": "10.0.0.1/24", "ipv6_interface_type": "pd"},
        {"_id": "wan1", "name": "Internet 1", "purpose": "wan"}
    ]})
}

async fn read_http<S: AsyncReadExt + Unpin>(s: &mut S) -> (String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                })
                .unwrap_or(0);
            while buf.len() < i + 4 + len {
                let n = s.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            return (head, String::from_utf8_lossy(&buf[i + 4..]).to_string());
        }
    }
    (String::from_utf8_lossy(&buf).to_string(), String::new())
}

async fn mock_controller(ctl: Arc<Mutex<Ctl>>) -> (SocketAddr, String) {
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
            let (acceptor, ctl) = (acceptor.clone(), ctl.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(s).await else {
                    return;
                };
                let (head, _body) = read_http(&mut s).await;
                let line = head.lines().next().unwrap_or_default().to_string();
                let mut it = line.split(' ');
                let (m, path) = (
                    it.next().unwrap_or("").to_string(),
                    it.next().unwrap_or("").to_string(),
                );
                let authed = head
                    .to_lowercase()
                    .contains(&format!("x-api-key: {}", KEY.to_lowercase()));
                let p = path
                    .strip_prefix("/proxy/network")
                    .unwrap_or(&path)
                    .to_string();
                let (code, out) = {
                    let mut c = ctl.lock().unwrap();
                    c.log.push(format!("{m} {p}"));
                    if !authed {
                        ("401 Unauthorized", json!({"error": "unauthorized"}))
                    } else {
                        if c.fail_flows && p.contains("traffic-flows") {
                            ("500 Internal Server Error", json!({"error": "boom"}))
                        } else {
                            route(&m, &p)
                        }
                    }
                };
                let _ = s
                    .write_all(http_resp(code, &out.to_string()).as_bytes())
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, pin)
}

fn route(m: &str, p: &str) -> (&'static str, Value) {
    match (m, p) {
        ("POST", "/v2/api/site/default/traffic-flows") => ("200 OK", flows()),
        ("GET", "/api/s/default/rest/networkconf") => ("200 OK", networks()),
        ("GET", "/api/s/default/stat/sta" | "/api/s/default/rest/user") => {
            ("200 OK", json!({"meta": {"rc": "ok"}, "data": []}))
        }
        _ => ("404 Not Found", json!({})),
    }
}

async fn start(
    unifi: SocketAddr,
    pin: &str,
    up: SocketAddr,
    wasm: &std::path::Path,
) -> (std::path::PathBuf, Arc<Server>, String) {
    // SAFETY: test-only env var, set before the server starts.
    unsafe { std::env::set_var("WARREN_UNIFI_E2E_ADMIN", "unifi-e2e-admin") };
    let d = tmpdir("unifi-enforce");
    std::fs::write(d.join("unifi.key"), format!("{KEY}\n")).unwrap();
    std::fs::write(d.join("reader.tok"), "unifi-e2e-reader\n").unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 500 }},
  "rebinding": {{ "enabled": false }},
  "api": {{
    "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "env": "WARREN_UNIFI_E2E_ADMIN" }} }},
      {{ "name": "viewer", "secret": {{ "file": "reader.tok" }} }}
    ],
    "advertise_addresses": ["10.0.0.101", "fd00::101"]
  }},
  "bypass": {{ "exclude": ["10.0.0.100"], "traffic": {{ "cache_secs": 0 }} }},
  "plugins": [{{
    "name": "devices",
    "path": "{wasm}",
    "hooks": {{ "rules": {{ "interval_secs": 3600 }}, "flows": true }},
    "capabilities": {{ "allow_http": ["127.0.0.1"], "kv": true, "tls_pins": {{ "127.0.0.1:{port}": "{pin}" }} }},
    "secrets": {{ "unifi_key": {{ "file": "unifi.key" }} }},
    "limits": {{ "bg_timeout_ms": 5000 }},
    "config": {{ "ptr": false, "alert": false, "unifi": {{ "url": "https://127.0.0.1:{port}", "api_key_secret": "unifi_key" }} }}
  }}]
}}"#,
            d = d.display(),
            wasm = wasm.display(),
            port = unifi.port(),
        ),
    )
    .unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    (d, server, base)
}

async fn req(
    c: &reqwest::Client,
    m: reqwest::Method,
    url: &str,
    tok: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut r = c.request(m, url).bearer_auth(tok);
    if let Some(b) = body {
        r = r
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let r = r.send().await.unwrap();
    let st = r.status().as_u16();
    let t = r.text().await.unwrap();
    (st, serde_json::from_str(&t).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn bypass_traffic_cross_check_against_mock_unifi() {
    let wasm = build_plugin("devices");
    let ctl = Arc::new(Mutex::new(Ctl::default()));
    let (addr, pin) = mock_controller(ctl.clone()).await;
    let up = fake_upstream_ips(&["192.0.2.10"]).await;
    let (d, server, base) = start(addr, &pin, up, &wasm).await;
    let dns = server.dns_addrs[0];
    // Seed warren's answer cache: hue's destination 192.0.2.10 is "resolved".
    assert_eq!(
        query_a(dns, "hue.example").await,
        vec!["192.0.2.10".to_string()]
    );

    let c = reqwest::Client::new();
    let reader = "unifi-e2e-reader";
    use reqwest::Method as M;

    // 1. Traffic cross-check.
    let (st, v) = req(&c, M::GET, &format!("{base}/bypass"), reader, None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["traffic"]["error"], Value::Null, "{v}");
    assert_eq!(v["traffic"]["dns_source"], "cache");
    assert_eq!(v["traffic"]["flows"], 4);
    assert_eq!(v["traffic"]["sources"], json!(["devices"]));
    let sus = v["suspects"].as_array().unwrap();
    assert_eq!(sus.len(), 1, "{v:#}");
    let s = &sus[0];
    assert_eq!(s["mac"], "b4:23:a2:00:00:07");
    assert!(s["score"].as_u64().unwrap() >= 80, "{s:#}");
    let kinds: Vec<&str> = s["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert!(
        kinds.contains(&"dot") && kinds.contains(&"unresolved"),
        "{kinds:?}"
    );
    assert!(
        s["evidence"][0].as_str().unwrap().contains("1.1.1.1:853"),
        "{s:#}"
    );
    let dismissed = v["dismissed"].as_array().unwrap();
    let node = dismissed
        .iter()
        .find(|x| x["ip"] == "10.0.0.100")
        .expect("warren node dismissed");
    assert_eq!(node["excluded"], "bypass.exclude");
    assert!(
        !dismissed
            .iter()
            .chain(sus)
            .any(|x| x["ip"] == "10.40.0.8" && x["score"].as_u64().unwrap() > 0),
        "hue resolved via warren"
    );

    let flows = |c: &Ctl| c.log.iter().filter(|l| l.contains("traffic-flows")).count();
    let n = flows(&ctl.lock().unwrap());
    assert_eq!(
        req(
            &c,
            M::GET,
            &format!("{base}/bypass?refresh=1"),
            reader,
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(flows(&ctl.lock().unwrap()), n + 1, "refresh re-reads flows");
    // Controller trouble: the last good flows stay (scores unchanged) and the page says so.
    ctl.lock().unwrap().fail_flows = true;
    let (st, v) = req(
        &c,
        M::GET,
        &format!("{base}/bypass?refresh=1"),
        reader,
        None,
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["traffic"]["available"], true, "{v}");
    assert!(
        v["traffic"]["error"]
            .as_str()
            .unwrap()
            .contains("refresh failed"),
        "{v}"
    );
    assert!(v["traffic"]["flows_cached_at"].as_u64().is_some(), "{v}");
    assert_eq!(
        v["suspects"].as_array().unwrap().len(),
        1,
        "no score inflation: {v:#}"
    );
    ctl.lock().unwrap().fail_flows = false;
    let log = ctl.lock().unwrap().log.clone();
    // Read-only: only GETs and the traffic-flows query.
    assert!(
        log.iter()
            .all(|l| l.starts_with("GET ") || l == "POST /v2/api/site/default/traffic-flows"),
        "{log:?}"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// Offline replay of a captured snapshot (never contacts a controller): set
/// `WARREN_BYPASS_REPLAY=<dir>` with `flows.jsonl` (generic flow rows), `suspects.json`
/// (devices plugin `bypass`), `answers.json` (`{client: [answer ips]}`) and optional
/// `exclude.txt`, then run with `--ignored --nocapture` to print the scored list.
#[test]
#[ignore]
fn replay_bypass_snapshot() {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use warren::api::bypass::{Suspect, TrafficMode, merge, score};
    use warren::bypass::{DohSet, Excluded, Flow, FlowRow, analyze};
    let Ok(dir) = std::env::var("WARREN_BYPASS_REPLAY") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    // `flows.jsonl`: generic flow rows (devices plugin `flows` reply `.flows[]`, one per line).
    let flows: Vec<Flow> = std::fs::read_to_string(dir.join("flows.jsonl"))
        .unwrap()
        .lines()
        .filter_map(|l| Flow::from_row(&serde_json::from_str::<FlowRow>(l).ok()?))
        .collect();
    let sus: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("suspects.json")).unwrap()).unwrap();
    let suspects: Vec<Suspect> = serde_json::from_value(sus["suspects"].clone()).unwrap();
    let ans: HashMap<String, Vec<String>> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("answers.json")).unwrap()).unwrap();
    let per: HashMap<IpAddr, HashSet<IpAddr>> = ans
        .iter()
        .filter_map(|(k, v)| {
            Some((
                k.parse().ok()?,
                v.iter().filter_map(|x| x.parse().ok()).collect(),
            ))
        })
        .collect();
    let global: HashSet<IpAddr> = per.values().flatten().copied().collect();
    let mut ex = Excluded::default();
    for l in std::fs::read_to_string(dir.join("exclude.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let (x, why) = l.split_once(' ').unwrap_or((l, "excluded"));
        ex.add(x.trim(), why.trim());
    }
    let warren: HashSet<IpAddr> = ex.host_ips().into_iter().collect();
    let answers = |ips: &[IpAddr]| -> HashSet<IpAddr> {
        ips.iter()
            .filter_map(|i| per.get(i))
            .flatten()
            .copied()
            .collect()
    };
    let devices = analyze(&flows, &answers, &global, &warren, &DohSet::new(&[]));
    let mut all = merge(suspects, devices);
    for s in &mut all {
        score(s, TrafficMode::Ok, 60, &ex);
    }
    all.sort_by(|a, b| b.score.cmp(&a.score).then(a.ip.cmp(&b.ip)));
    println!("flows={} devices={}", flows.len(), all.len());
    for s in &all {
        println!(
            "{:>3} {:<40} {:<16} {:<8} excluded={:?}",
            s.score,
            s.ip,
            s.name.clone().unwrap_or_default(),
            s.network.clone().unwrap_or_default(),
            s.excluded
        );
        for e in &s.evidence {
            println!("      {e}");
        }
    }
}
