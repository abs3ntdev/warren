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

async fn start(d: &Path) -> Arc<Server> {
    let up = fake_upstream().await;
    std::fs::write(d.join("bl.txt"), "ads.test\n").unwrap();
    let cfg = json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                    "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{up}")], "timeout_ms": 500 },
        "blocking": { "lists": { "bl": { "path": d.join("bl.txt") } },
                      "groups": [{ "name": "lan", "clients": ["127.0.0.0/8"], "lists": ["bl"] }] },
        "plugins": [{
            "name": "insights",
            "path": build_plugin("insights"),
            "capabilities": { "kv": true },
            "hooks": { "log": { "batch_size": 50, "flush_ms": 50 }, "rules": { "interval_secs": 3600 } },
            "config": {},
        }],
    });
    let path = write_cfg(d, &cfg);
    Server::start(Config::load(&path).unwrap(), Some(path)).await.unwrap()
}

async fn call(d: &Path, method: &str, params: Value) -> Value {
    warren::control::call(&d.join("control.sock"), "plugins.call", json!({"name": "insights", "method": method, "params": params})).await.unwrap()
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, Value) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap())
}

fn warren(d: &Path, args: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_warren")).arg("--socket").arg(d.join("control.sock")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
}

#[tokio::test(flavor = "multi_thread")]
async fn insights_top_why_and_http_route() {
    let d = tmpdir("insights");
    let server = start(&d).await;
    let dns = server.dns_addrs[0];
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
        if v["clients"][0]["queries"].as_u64() == Some(9) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c = &v["clients"][0];
    assert_eq!(c["client"], "127.0.0.1", "{v}");
    assert_eq!(c["queries"], 9);
    assert_eq!(c["blocked"], 3);
    assert_eq!(c["new_domains"], 3);
    assert_eq!(c["top_domains"][0], json!(["popular.test", 5]));
    assert_eq!(c["top_blocked"][0], json!(["ads.test", 3]));

    // CLI sugar over the plugin.
    let (ok, out) = warren(&d, &["top", "--blocked"]);
    assert!(ok, "{out}");
    assert!(out.contains("127.0.0.1: 9 queries, 3 blocked") && out.contains("ads.test"), "{out}");
    let (ok, out) = warren(&d, &["top", "--client", "127.0.0.1", "--json"]);
    assert!(ok && out.contains("\"popular.test\""), "{out}");

    // why: explain + suggestion.
    let (ok, out) = warren(&d, &["why", "ads.test", "--client", "127.0.0.1"]);
    assert!(ok, "{out}");
    assert!(out.starts_with("BLOCKED by"), "{out}");
    assert!(out.contains("warren allow ads.test --for 1h --group lan"), "{out}");
    let (_, out) = warren(&d, &["why", "popular.test", "--json"]);
    let j: Value = serde_json::from_str(&out).unwrap();
    assert!(j.get("suggestion").is_none(), "{j}");

    // Generic HTTP route to plugin control.
    let http = server.http_addr.unwrap();
    let (st, j) = http_get(http, "/plugins/insights/summary?since=1h&limit=2").await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["queries"], 9);
    assert_eq!(j["top_domains"][0]["domain"], "popular.test");
    let (st, _) = http_get(http, "/plugins/insights/client?client=127.0.0.1").await;
    assert_eq!(st, 200);
    let (st, j) = http_get(http, "/plugins/nope/top").await;
    assert_eq!(st, 404, "{j}");
    let (st, j) = http_get(http, "/plugins/insights/bogus").await;
    assert_eq!(st, 400, "{j}");

    assert_eq!(call(&d, "stats", Value::Null).await["events"], 9);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// Per-query overhead of the insights plugin: cached-hit UDP throughput with and without it.
/// `cargo test --release --test insights overhead -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn overhead() {
    async fn run(with_plugin: bool) -> f64 {
        let d = tmpdir("insights-perf");
        let up = fake_upstream().await;
        let plugins = if with_plugin {
            json!([{ "name": "insights", "path": build_plugin("insights"), "capabilities": { "kv": true },
                     "hooks": { "log": { "batch_size": 500, "flush_ms": 200, "queue": 100000 } } }])
        } else {
            json!([])
        };
        let cfg = json!({
            "server": { "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": d.join("control.sock"), "state_dir": d },
            "upstream": { "servers": [format!("udp://{up}")], "timeout_ms": 500 },
            "cache": { "min_ttl": 3600 },
            "plugins": plugins,
        });
        let path = write_cfg(&d, &cfg);
        let server = Server::start(Config::load(&path).unwrap(), Some(path)).await.unwrap();
        let dns = server.dns_addrs[0];
        let names: Vec<String> = (0..64).map(|i| format!("h{i}.perf.test.")).collect();
        for n in &names {
            query_a(dns, n).await;
        }
        const PER: usize = 20_000;
        let t = std::time::Instant::now();
        let mut js = tokio::task::JoinSet::new();
        for w in 0..16 {
            let names = names.clone();
            js.spawn(async move {
                let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                s.connect(dns).await.unwrap();
                let mut buf = vec![0u8; 1500];
                for i in 0..PER / 16 {
                    let mut m = hickory_proto::op::Message::query();
                    m.metadata.recursion_desired = true;
                    m.add_query(hickory_proto::op::Query::query(hickory_proto::rr::Name::from_ascii(&names[(i + w) % 64]).unwrap(), hickory_proto::rr::RecordType::A));
                    s.send(&m.to_vec().unwrap()).await.unwrap();
                    let _ = tokio::time::timeout(Duration::from_secs(1), s.recv(&mut buf)).await;
                }
            });
        }
        while js.join_next().await.is_some() {}
        let qps = PER as f64 / t.elapsed().as_secs_f64();
        if with_plugin {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let s = warren::control::call(&d.join("control.sock"), "plugins.call", json!({"name": "insights", "method": "stats", "params": null})).await.unwrap();
            let dropped = server.render_metrics().lines().find(|l| l.starts_with("warren_plugin_log_dropped_total")).map(String::from);
            println!("insights stats: {s} dropped: {dropped:?}");
        }
        server.shutdown().await;
        std::fs::remove_dir_all(&d).ok();
        qps
    }
    let mut base = vec![];
    let mut with = vec![];
    for _ in 0..3 {
        base.push(run(false).await);
        with.push(run(true).await);
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let (b, w) = (med(&mut base), med(&mut with));
    println!("cached UDP qps (median of 3): without insights {b:.0}, with insights {w:.0} ({:+.1}%)", (w / b - 1.0) * 100.0);
}
