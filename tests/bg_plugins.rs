//! Phase 3 plugin hooks: query-log.batch (batching, bounded queue, failure counting),
//! events.on (config reload, vrrp, upstream failure, breaker), control.call (CLI and
//! control socket), `plugin verify`, config `source` validation, and pg-querylog against a
//! real PostgreSQL in docker (skipped with a message when docker is unavailable).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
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

fn base(d: &Path, upstream: std::net::SocketAddr, plugins: Value) -> Value {
    json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                    "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{upstream}")], "timeout_ms": 300 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "rewrites": [ { "name": "static.test", "answer": "10.0.0.1" } ],
        "plugins": plugins,
    })
}

async fn start(d: &Path, cfg: &Value) -> Arc<Server> {
    let path = write_cfg(d, cfg);
    Server::start(Config::load(&path).unwrap(), Some(path)).await.unwrap()
}

async fn call(d: &Path, name: &str, method: &str, params: Value) -> anyhow::Result<Value> {
    warren::control::call(&d.join("control.sock"), "plugins.call", json!({"name": name, "method": method, "params": params})).await
}

/// Poll `f` (async) until it returns Some, up to 10 s.
async fn eventually<T, F: std::future::Future<Output = Option<T>>>(mut f: impl FnMut() -> F) -> T {
    for _ in 0..200 {
        if let Some(v) = f().await {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not met within 10s");
}

fn metric(m: &str, prefix: &str) -> f64 {
    m.lines().find_map(|l| l.strip_prefix(prefix).map(|v| v.trim().parse::<f64>().unwrap())).unwrap_or(0.0)
}

fn probe(log: Value, config: Value) -> Value {
    json!({
        "name": "probe",
        "path": build_plugin("hotprobe"),
        "limits": { "memory_mb": 16, "hot_timeout_us": 20000, "instances": 2, "bg_timeout_ms": 5000 },
        "hooks": { "log": log },
        "config": config,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_batches_events_with_decisions() {
    let d = tmpdir("bg-log");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let server = start(&d, &base(&d, up, json!([probe(json!({"batch_size": 3, "flush_ms": 100, "queue": 100}), json!({}))]))).await;
    let dns = server.dns_addrs[0];
    for n in ["static.test", "up1.test", "up2.test", "up3.test", "up4.test"] {
        query_rcode(dns, n).await.unwrap();
    }
    let v = eventually(|| async {
        let v = call(&d, "probe", "log", Value::Null).await.unwrap();
        (v["lines"].as_array().unwrap().len() >= 5).then_some(v)
    })
    .await;
    let lines: Vec<&str> = v["lines"].as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
    assert!(lines.contains(&"static.test 1 0 rewrite:answer 10.0.0.1"), "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("up1.test 1 0 upstream:") && l.ends_with("203.0.113.7")), "{lines:?}");
    // 5 events with batch_size 3: no batch exceeds 3, at least two batches.
    let batches: Vec<u64> = v["batches"].as_array().unwrap().iter().map(|b| b.as_u64().unwrap()).collect();
    assert!(batches.iter().all(|b| *b <= 3) && batches.len() >= 2, "{batches:?}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_full_queue_drops_without_blocking_and_failures_count() {
    let d = tmpdir("bg-log-drop");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    // Slow consumer (500 ms per batch of 1) and a queue of 2: a burst must drop, not wait.
    let p = probe(json!({"batch_size": 1, "flush_ms": 10, "queue": 2}), json!({"log_sleep_ms": 500, "log_fail": true}));
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    let mut slowest = Duration::ZERO;
    for i in 0..20 {
        let t = std::time::Instant::now();
        query_rcode(dns, &format!("s{i}.test")).await.unwrap();
        slowest = slowest.max(t.elapsed());
    }
    let m = server.render_metrics();
    let dropped = metric(&m, r#"warren_plugin_log_dropped_total{plugin="probe",reason="queue_full"}"#);
    assert!(dropped >= 10.0, "expected drops, got {dropped}\n{m}");
    // No single query waited for the 500 ms consumer.
    assert!(slowest < Duration::from_millis(400), "query blocked on log consumer: {slowest:?}");
    let failed = eventually(|| async {
        let m = server.render_metrics();
        let f = metric(&m, r#"warren_plugin_log_dropped_total{plugin="probe",reason="batch_failed"}"#);
        (f >= 1.0).then_some(f)
    })
    .await;
    assert!(failed >= 1.0);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn events_fire_for_reload_vrrp_upstream_and_breaker() {
    let d = tmpdir("bg-events");
    // Upstream that never answers -> upstream-failed.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let up = dead.local_addr().unwrap();
    let p = json!({
        "name": "probe",
        "path": build_plugin("hotprobe"),
        "limits": { "memory_mb": 16, "hot_timeout_us": 20000, "instances": 1, "breaker_failures": 2, "breaker_secs": 60 },
        "config": { "spin": ["spin.test"] },
    });
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    let _ = query_rcode(dns, "nowhere.test").await;
    for _ in 0..2 {
        let _ = query_rcode(dns, "spin.test").await;
    }
    warren::control::call(&d.join("control.sock"), "vrrp.state", json!({"state": "master"})).await.unwrap();
    server.reload_with_reason("test").await.unwrap();
    let ev = eventually(|| async {
        let v = call(&d, "probe", "events", Value::Null).await.ok()?;
        let s: Vec<String> = v.as_array()?.iter().filter_map(|e| e.as_str().map(String::from)).collect();
        let want = ["upstream-failed:", "plugin-breaker-open:probe", "vrrp-state:MASTER", "config-reloaded:"];
        want.iter().all(|w| s.iter().any(|e| e.starts_with(w))).then_some(s)
    })
    .await;
    assert!(ev.iter().any(|e| e == &format!("upstream-failed:udp://{up}") || e.starts_with("upstream-failed:")), "{ev:?}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn control_call_round_trips_json_and_errors() {
    let d = tmpdir("bg-control");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let server = start(&d, &base(&d, up, json!([probe(json!({}), json!({}))]))).await;
    let v = call(&d, "probe", "echo", json!({"a": [1, 2], "b": "x"})).await.unwrap();
    assert_eq!(v, json!({"a": [1, 2], "b": "x"}));
    let e = call(&d, "probe", "fail", Value::Null).await.unwrap_err();
    assert!(format!("{e:#}").contains("asked to fail"), "{e:#}");
    let e = call(&d, "nope", "echo", Value::Null).await.unwrap_err();
    assert!(format!("{e:#}").contains("not running"), "{e:#}");

    // Same through the CLI binary.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .args(["--socket", d.join("control.sock").to_str().unwrap(), "plugin", "call", "probe", "echo", r#"{"k":1}"#])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v, json!({"k": 1}));
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn verify_reports_hooks_and_rejects_bad_files() {
    let d = tmpdir("bg-verify");
    let pg = build_plugin("pg-querylog");
    let v = warren::plugins::verify(&pg, Some(r#"{"host":"127.0.0.1","db":"x","user":"u"}"#), None).await.unwrap();
    assert_eq!(v["api"], "0.2.0");
    let mut ex: Vec<&str> = v["exports"].as_array().unwrap().iter().map(|e| e.as_str().unwrap()).collect();
    ex.sort();
    // SDK manifest: only declared hooks, not every interface of the `full` world.
    assert_eq!(ex, ["control.call", "log.batch", "rules.refresh"]);
    let e = warren::plugins::verify(&pg, Some(r#"{"host":"db.example","db":"x","user":"u"}"#), None).await.unwrap_err();
    assert!(format!("{e:#}").contains("IP literal"), "{e:#}");
    let e = warren::plugins::verify(&pg, None, Some(&"0".repeat(64))).await.unwrap_err();
    assert!(format!("{e:#}").contains("sha256 mismatch"), "{e:#}");
    let junk = d.join("junk.wasm");
    std::fs::write(&junk, b"not wasm").unwrap();
    assert!(warren::plugins::verify(&junk, None, None).await.is_err());
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn source_requires_sha256_and_excludes_path() {
    let p = |v: Value| serde_json::from_value::<warren::plugins::PluginConfig>(v).unwrap().validate();
    let e = p(json!({"name": "x", "source": "ghcr.io/a/b:1"})).unwrap_err();
    assert!(e.to_string().contains("sha256"), "{e}");
    let e = p(json!({"name": "x", "source": "ghcr.io/a/b:1", "path": "x.wasm", "sha256": "0".repeat(64)})).unwrap_err();
    assert!(e.to_string().contains("exactly one"), "{e}");
    assert!(p(json!({"name": "x"})).is_err());
    p(json!({"name": "x", "source": "ghcr.io/a/b:1", "sha256": "0".repeat(64)})).unwrap();
}

/// Serve a fake OCI registry (anonymous bearer flow) for `repo:tag` with `blob` as the layer.
async fn fake_registry(blob: Vec<u8>) -> std::net::SocketAddr {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&blob)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let manifest = json!({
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
                let authed = req.to_ascii_lowercase().contains("authorization: bearer tok");
                let resp: Vec<u8> = if line.starts_with("GET /token") {
                    http_resp("200 OK", r#"{"token":"tok"}"#).into_bytes()
                } else if !authed {
                    format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"reg\",scope=\"repository:o/p:pull\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes()
                } else if line.starts_with("GET /v2/o/p/manifests/1.0") {
                    http_resp("200 OK", &manifest).into_bytes()
                } else if line.starts_with(&format!("GET /v2/o/p/blobs/{digest}")) {
                    let mut v = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", blob.len()).into_bytes();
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

#[tokio::test(flavor = "multi_thread")]
async fn oci_pull_verifies_digest_and_pin_then_loads_from_store() {
    use sha2::Digest;
    let d = tmpdir("bg-oci");
    let wasm = std::fs::read(build_plugin("rebinding")).unwrap();
    let sha = hex::encode(sha2::Sha256::digest(&wasm));
    let reg = fake_registry(wasm.clone()).await;
    let reference = format!("localhost:{}/o/p:1.0", reg.port());

    let e = warren::plugins::oci::pull(&reference, Some(&"1".repeat(64)), &d).await.unwrap_err();
    assert!(format!("{e:#}").contains("pin mismatch"), "{e:#}");
    let (got, path) = warren::plugins::oci::pull(&reference, Some(&sha), &d).await.unwrap();
    assert_eq!(got, sha);
    assert_eq!(path, d.join("plugins/store").join(format!("{sha}.wasm")));
    assert_eq!(std::fs::read(&path).unwrap(), wasm);

    // A config `source` loads from the store (pulled on demand into a fresh state dir).
    let d2 = tmpdir("bg-oci-cfg");
    let up = fake_upstream_ips(&["10.1.1.1"]).await;
    let p = json!({"name": "rb", "source": reference, "sha256": sha, "config": {}});
    let server = start(&d2, &base(&d2, up, json!([p]))).await;
    assert_eq!(query_a(server.dns_addrs[0], "priv.test").await, Vec::<String>::new(), "rebinding plugin from OCI strips private answer");
    let v = warren::control::call(&d2.join("control.sock"), "plugins.info", json!({"name": "rb"})).await.unwrap();
    assert_eq!(v["sha256"], sha);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
    std::fs::remove_dir_all(&d2).ok();
}

// ---------------------------------------------------------------- pg-querylog (docker)

struct Pg {
    name: String,
    port: u16,
}

impl Drop for Pg {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["rm", "-f", &self.name]).output();
    }
}

fn docker_pg() -> Option<Pg> {
    let ok = std::process::Command::new("docker").args(["info", "--format", "{{.ServerVersion}}"]).output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("SKIPPED pg_querylog_writes_rows_and_prunes: docker is not available (install docker to run the PostgreSQL integration test)");
        return None;
    }
    let name = format!("warren-pgtest-{}", std::process::id());
    let out = std::process::Command::new("docker")
        .args(["run", "-d", "--rm", "--name", &name, "-e", "POSTGRES_PASSWORD=s3cret'pw", "-e", "POSTGRES_USER=warren", "-e", "POSTGRES_DB=dns", "-p", "127.0.0.1::5432", "postgres:17-alpine"])
        .output()
        .unwrap();
    assert!(out.status.success(), "docker run postgres: {}", String::from_utf8_lossy(&out.stderr));
    let mut pg = Pg { name: name.clone(), port: 0 };
    let port = std::process::Command::new("docker").args(["port", &name, "5432/tcp"]).output().unwrap();
    pg.port = String::from_utf8_lossy(&port.stdout).lines().next().and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("published port");
    Some(pg)
}

fn psql(pg: &Pg, sql: &str) -> String {
    let out = std::process::Command::new("docker").args(["exec", &pg.name, "psql", "-U", "warren", "-d", "dns", "-tAc", sql]).output().unwrap();
    assert!(out.status.success(), "psql {sql}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_querylog_writes_rows_and_prunes() {
    let Some(pg) = docker_pg() else { return };
    // Wait for the server to accept connections (pg_isready inside the container).
    for i in 0..120 {
        let r = std::process::Command::new("docker").args(["exec", &pg.name, "pg_isready", "-U", "warren", "-d", "dns", "-h", "127.0.0.1"]).output().unwrap();
        if r.status.success() {
            break;
        }
        assert!(i < 119, "postgres did not become ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let d = tmpdir("bg-pg");
    std::fs::write(d.join("pgpass"), "s3cret'pw\n").unwrap();
    let up = fake_upstream_ips(&["203.0.113.7", "203.0.113.8"]).await;
    let p = json!({
        "name": "pglog",
        "path": build_plugin("pg-querylog"),
        "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
        "secrets": { "password": { "file": d.join("pgpass") } },
        "hooks": { "log": { "batch_size": 50, "flush_ms": 200, "queue": 1000 }, "rules": { "interval_secs": 3600 } },
        "limits": { "bg_timeout_ms": 10000 },
        "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": "qlog", "retention_days": 7 },
    });
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    query_rcode(dns, "static.test").await.unwrap();
    for i in 0..20 {
        query_rcode(dns, &format!("q{i}.test")).await.unwrap();
    }
    let mut n = 0;
    for _ in 0..200 {
        n = psql(&pg, "SELECT count(*) FROM qlog").parse::<u64>().unwrap_or(0);
        if n >= 21 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(n >= 21, "rows {n}, plugin stats {:?}", call(&d, "pglog", "stats", Value::Null).await);
    let row = psql(&pg, "SELECT client, qname, qtype, rcode, array_to_string(answer, ','), decision, latency_us >= 0 FROM qlog WHERE qname = 'static.test'");
    assert_eq!(row, "127.0.0.1|static.test|1|0|10.0.0.1|rewrite:answer|t");
    let row = psql(&pg, "SELECT array_to_string(answer, ','), decision FROM qlog WHERE qname = 'q3.test'");
    assert!(row.starts_with("203.0.113.7,203.0.113.8|upstream:"), "{row}");

    // Retention: backdate 5 rows, prune via control.call.
    psql(&pg, "UPDATE qlog SET ts = now() - interval '30 days' WHERE qname IN ('q0.test','q1.test','q2.test','q3.test','q4.test')");
    let v = call(&d, "pglog", "prune", Value::Null).await.unwrap();
    assert_eq!(v["deleted"], 5, "{v}");
    let v = call(&d, "pglog", "stats", Value::Null).await.unwrap();
    assert!(v["inserted"].as_u64().unwrap() >= 21 && v["failed"] == 0, "{v}");
    assert_eq!(call(&d, "pglog", "count", Value::Null).await.unwrap()["rows"].as_u64().unwrap(), psql(&pg, "SELECT count(*) FROM qlog").parse::<u64>().unwrap());

    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// TinyGo SDK example (sdk/go/examples/blocklist). Needs a prebuilt component in
/// `WARREN_TEST_GO_PLUGIN` (CI builds it with TinyGo); skipped otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn go_sdk_blocklist_example_blocks_and_answers_control() {
    let Ok(path) = std::env::var("WARREN_TEST_GO_PLUGIN") else {
        eprintln!("SKIPPED go_sdk_blocklist_example: set WARREN_TEST_GO_PLUGIN to a TinyGo-built sdk/go/examples/blocklist .wasm");
        return;
    };
    let d = tmpdir("bg-go");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let p = json!({"name": "goblock", "path": path, "config": {"zones": ["ads.test"]}});
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    assert_eq!(query_rcode(dns, "x.ads.test").await.unwrap().0, "Non-Existent Domain");
    assert_eq!(query_rcode(dns, "fine.test").await.unwrap().0, "No Error");
    // control.call runs on the background instance: it sees config, not hot-instance state.
    let v = call(&d, "goblock", "stats", Value::Null).await.unwrap();
    assert_eq!(v["zones"], json!(["ads.test"]), "{v}");
    let m = server.render_metrics();
    assert!(m.contains(r#"warren_plugin_blocked_total{plugin="goblock"} 1"#), "{m}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
