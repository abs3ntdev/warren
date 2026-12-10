//! insights plugin end to end: query-log events -> per-client stats via control.call,
//! `warren top` / `warren why` CLI, and the generic `GET /plugins/<name>/<method>` route.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

fn write_cfg(d: &Path, body: &Value) -> PathBuf {
    let p = d.join("config.json");
    std::fs::write(&p, serde_json::to_string_pretty(body).unwrap()).unwrap();
    p
}

const API_TOKEN: &str = "insights-test-token";

async fn start(d: &Path) -> Arc<Server> {
    let up = fake_upstream().await;
    std::fs::write(d.join("bl.txt"), "ads.test\n").unwrap();
    let token_path = d.join("api.token");
    std::fs::write(&token_path, format!("{API_TOKEN}\n")).unwrap();
    let cfg = json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                    "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{up}")], "timeout_ms": 500 },
        "blocking": { "lists": { "bl": { "path": d.join("bl.txt") } },
                      "groups": [{ "name": "lan", "clients": ["127.0.0.0/8"], "lists": ["bl"] }] },
        "api": { "tokens": [{ "name": "test", "role": "read", "secret": { "file": token_path } }] },
        "plugins": [
            { "name": "devices", "path": build_plugin("devices"), "capabilities": { "kv": true } },
            {
                "name": "insights",
                "path": build_plugin("insights"),
                "capabilities": { "kv": true, "call_plugins": { "devices": ["list"] } },
                "hooks": { "log": { "batch_size": 50, "flush_ms": 50 }, "rules": { "interval_secs": 1 } },
                "config": {},
            },
        ],
    });
    let path = write_cfg(d, &cfg);
    warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap()
}

async fn call(d: &Path, method: &str, params: Value) -> Value {
    warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "insights", "method": method, "params": params}),
    )
    .await
    .unwrap()
}

async fn http_get(addr: std::net::SocketAddr, path: &str, token: Option<&str>) -> (u16, Value) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: a\r\n{auth}Connection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap())
}

fn warren(d: &Path, args: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .arg("--socket")
        .arg(d.join("control.sock"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn insights_top_why_and_http_route() {
    let d = tmpdir("insights");
    let server = start(&d).await;
    let dns = server.dns_addrs[0];
    // Name the client in the devices plugin; insights picks it up on its next refresh.
    warren::control::call(&d.join("control.sock"), "plugins.call", json!({"name": "devices", "method": "label", "params": {"ip": "127.0.0.1", "name": "laptop"}})).await.unwrap();
    for _ in 0..5 {
        query_a(dns, "popular.test.").await;
    }
    query_a(dns, "other.test.").await;
    for _ in 0..3 {
        let _ = query_rcode(dns, "ads.test.").await;
    }
    // Wait until the batch reached the plugin.
    let mut v = Value::Null;
    for _ in 0..200 {
        v = call(&d, "top", json!({"since": "1h"})).await;
        if v["clients"][0]["queries"].as_u64() == Some(9) && v["clients"][0]["name"] == "laptop" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c = &v["clients"][0];
    assert_eq!(c["client"], "127.0.0.1", "{v}");
    assert_eq!(
        c["name"],
        "laptop",
        "device name from devices.list via call-plugin: {v} {}",
        call(&d, "stats", json!(null)).await
    );
    assert_eq!(c["queries"], 9);
    assert_eq!(c["blocked"], 3);
    assert_eq!(c["new_domains"], 3);
    assert_eq!(c["top_domains"][0], json!(["popular.test", 5]));
    assert_eq!(c["top_blocked"][0], json!(["ads.test", 3]));

    // CLI sugar over the plugin.
    let (ok, out) = warren(&d, &["top", "--blocked"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("laptop (127.0.0.1): 9 queries, 3 blocked") && out.contains("ads.test"),
        "{out}"
    );
    let (ok, out) = warren(&d, &["top", "--client", "127.0.0.1", "--json"]);
    assert!(ok && out.contains("\"popular.test\""), "{out}");

    // why: explain + suggestion.
    let (ok, out) = warren(&d, &["why", "ads.test", "--client", "127.0.0.1"]);
    assert!(ok, "{out}");
    assert!(out.starts_with("BLOCKED by"), "{out}");
    assert!(
        out.contains("warren allow ads.test --for 1h --group lan"),
        "{out}"
    );
    let (_, out) = warren(&d, &["why", "popular.test", "--json"]);
    let j: Value = serde_json::from_str(&out).unwrap();
    assert!(j.get("suggestion").is_none(), "{j}");

    // Generic HTTP route to plugin control (requires bearer auth when API auth is enabled).
    let http = server.http_addr.unwrap();
    let (st, j) = http_get(http, "/plugins/insights/summary?since=1h&limit=2", None).await;
    assert_eq!(st, 401, "{j}");
    let (st, j) = http_get(
        http,
        "/plugins/insights/summary?since=1h&limit=2",
        Some(API_TOKEN),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["queries"], 9);
    assert_eq!(j["top_domains"][0]["domain"], "popular.test");
    let (st, _) = http_get(
        http,
        "/plugins/insights/client?client=127.0.0.1",
        Some(API_TOKEN),
    )
    .await;
    assert_eq!(st, 200);
    let (st, j) = http_get(http, "/plugins/nope/top", Some(API_TOKEN)).await;
    assert_eq!(st, 404, "{j}");
    let (st, j) = http_get(http, "/plugins/insights/bogus", Some(API_TOKEN)).await;
    assert_eq!(st, 403, "{j}");

    assert_eq!(call(&d, "stats", Value::Null).await["events"], 9);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// Per-query overhead of query-log plugins on the query path: in-process `handle_bytes` on
/// cache hits (no sockets), 8 concurrent tasks, modes interleaved, median of 7.
/// `cargo test --release --test insights overhead -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn overhead() {
    async fn run(mode: u8) -> f64 {
        let d = tmpdir("insights-perf");
        let up = fake_upstream().await;
        let mut plugins = vec![];
        if mode >= 1 {
            plugins.push(json!({ "name": "insights", "path": build_plugin("insights"), "capabilities": { "kv": true },
                     "hooks": { "log": { "batch_size": 1000, "flush_ms": 200, "queue": 100000 } } }));
        }
        if mode >= 2 {
            // pg-querylog: real PostgreSQL when WARREN_BENCH_PG=<port> (password in WARREN_BENCH_PG_PASSWORD,
            // user `warren`, db `dns`), else a closed port (same query-path cost, failing batches).
            let (port, ok) = match std::env::var("WARREN_BENCH_PG")
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
            {
                Some(p) => (p, true),
                None => (9, false),
            };
            std::fs::write(
                d.join("pgpass"),
                std::env::var("WARREN_BENCH_PG_PASSWORD").unwrap_or_default(),
            )
            .unwrap();
            let user = if ok { "warren" } else { "x" };
            plugins.push(json!({ "name": "pg", "path": build_plugin("pg-querylog"), "capabilities": { "allow_net": [format!("127.0.0.1:{port}")] },
                     "secrets": { "password": { "file": d.join("pgpass") } },
                     "hooks": { "log": { "batch_size": 1000, "flush_ms": 200, "queue": 100000 } },
                     "limits": { "bg_timeout_ms": 10000 },
                     "config": { "host": "127.0.0.1", "port": port, "db": "dns", "user": user, "connect_timeout_ms": 1000 } }));
        }
        let cfg = json!({
            "server": { "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": d.join("control.sock"), "state_dir": d },
            "upstream": { "servers": [format!("udp://{up}")], "timeout_ms": 500 },
            "cache": { "min_ttl": 3600 },
            "plugins": plugins,
        });
        let path = write_cfg(&d, &cfg);
        let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
            .await
            .unwrap();
        let reqs: Arc<Vec<Vec<u8>>> = Arc::new(
            (0..64)
                .map(|i| {
                    let mut m = hickory_proto::op::Message::query();
                    m.metadata.recursion_desired = true;
                    m.add_query(hickory_proto::op::Query::query(
                        hickory_proto::rr::Name::from_ascii(format!("h{i}.perf.test.")).unwrap(),
                        hickory_proto::rr::RecordType::A,
                    ));
                    m.to_vec().unwrap()
                })
                .collect(),
        );
        let client: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        for r in reqs.iter() {
            server.resolver.handle_bytes(client, r).await.unwrap();
        }
        const PER: usize = 400_000;
        const TASKS: usize = 8;
        let t = std::time::Instant::now();
        let mut js = tokio::task::JoinSet::new();
        for w in 0..TASKS {
            let (res, reqs) = (server.resolver.clone(), reqs.clone());
            js.spawn(async move {
                for i in 0..PER / TASKS {
                    std::hint::black_box(res.handle_bytes(client, &reqs[(i + w) % 64]).await);
                }
            });
        }
        while js.join_next().await.is_some() {}
        let qps = PER as f64 / t.elapsed().as_secs_f64();
        if mode >= 2 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let v = warren::control::call(
                &d.join("control.sock"),
                "plugins.call",
                json!({"name": "pg", "method": "stats", "params": null}),
            )
            .await;
            println!(
                "  pg stats: {}",
                v.map(|v| v.to_string()).unwrap_or_else(|e| e.to_string())
            );
        }
        server.shutdown().await;
        std::fs::remove_dir_all(&d).ok();
        qps
    }
    let mut r: [Vec<f64>; 3] = Default::default();
    for _ in 0..7 {
        for m in 0..3u8 {
            r[m as usize].push(run(m).await);
        }
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    for (n, v) in ["off", "insights", "insights+pg"].iter().zip(r.iter()) {
        println!(
            "  {n:<12} {:?}",
            v.iter()
                .map(|x| (*x / 1000.0).round() as u64)
                .collect::<Vec<_>>()
        );
    }
    let (b, i, p) = (med(&mut r[0]), med(&mut r[1]), med(&mut r[2]));
    println!(
        "query-path qps (cache hits, median of 7): no log plugins {b:.0}, insights {i:.0} ({:+.1}%), insights+pg-querylog {p:.0} ({:+.1}%)",
        (i / b - 1.0) * 100.0,
        (p / b - 1.0) * 100.0
    );
}
