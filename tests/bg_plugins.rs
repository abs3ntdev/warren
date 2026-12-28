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
    warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap()
}

async fn call(d: &Path, name: &str, method: &str, params: Value) -> anyhow::Result<Value> {
    warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": name, "method": method, "params": params}),
    )
    .await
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
    m.lines()
        .find_map(|l| {
            l.strip_prefix(prefix)
                .map(|v| v.trim().parse::<f64>().unwrap())
        })
        .unwrap_or(0.0)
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
    let server = start(
        &d,
        &base(
            &d,
            up,
            json!([probe(
                json!({"batch_size": 3, "flush_ms": 100, "queue": 100}),
                json!({})
            )]),
        ),
    )
    .await;
    let dns = server.dns_addrs[0];
    for n in [
        "static.test",
        "up1.test",
        "up2.test",
        "up3.test",
        "up4.test",
    ] {
        query_rcode(dns, n).await.unwrap();
    }
    let v = eventually(|| async {
        let v = call(&d, "probe", "log", Value::Null).await.unwrap();
        (v["lines"].as_array().unwrap().len() >= 5).then_some(v)
    })
    .await;
    let lines: Vec<&str> = v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert!(
        lines.contains(&"static.test 1 0 rewrite:answer 10.0.0.1"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("up1.test 1 0 upstream:") && l.ends_with("203.0.113.7")),
        "{lines:?}"
    );
    // 5 events with batch_size 3: no batch exceeds 3, at least two batches.
    let batches: Vec<u64> = v["batches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_u64().unwrap())
        .collect();
    assert!(
        batches.iter().all(|b| *b <= 3) && batches.len() >= 2,
        "{batches:?}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_drains_partial_log_batch_before_reopening_spool() {
    let d = tmpdir("bg-log-reload");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let mut buffered = probe(
        json!({"batch_size": 10, "flush_ms": 60000, "spool_max_mb": 1, "spool_retry_secs": 1}),
        json!({"log_fail": true}),
    );
    buffered["name"] = json!("buffered");
    let mut slow = probe(json!({"batch_size": 1}), json!({"log_sleep_ms": 10000}));
    slow["name"] = json!("slow");
    let mut witness = probe(json!({"batch_size": 1}), json!({}));
    witness["name"] = json!("witness");
    let server = start(&d, &base(&d, up, json!([buffered, slow, witness]))).await;
    query_rcode(server.dns_addrs[0], "static.test")
        .await
        .unwrap();
    // Last sink in dispatch order: the other two have received this event, not just the ring.
    eventually(|| async {
        let v = call(&d, "witness", "log", Value::Null).await.unwrap();
        (v["batches"] == json!([1])).then_some(())
    })
    .await;

    buffered["config"] = json!({});
    write_cfg(&d, &base(&d, up, json!([buffered, witness])));
    server.reload().await.unwrap();
    // The replacement must see the batch rejected by its predecessor, even with no new traffic.
    eventually(|| async {
        let v = call(&d, "buffered", "log", Value::Null).await.unwrap();
        (v["lines"] == json!(["static.test 1 0 rewrite:answer 10.0.0.1"])).then_some(())
    })
    .await;
    assert_eq!(
        metric(
            &server.render_metrics(),
            r#"warren_plugin_log_dropped_total{plugin="slow",reason="batch_failed"}"#
        ),
        1.0
    );
    server.shutdown().await;
    std::fs::remove_dir_all(d).unwrap();
}

// The last sink witnesses dispatch, so reload cannot overtake the first record in the ring.
async fn queue_before_reload(d: &Path, server: &Server) {
    query_rcode(server.dns_addrs[0], "static.test")
        .await
        .unwrap();
    eventually(|| async {
        let v = call(d, "probe", "log", Value::Null).await.unwrap();
        (v["batches"] == json!([1])).then_some(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_accounts_for_queries_during_log_drain() {
    let d = tmpdir("bg-log-handoff");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let mut p = probe(json!({"batch_size": 1}), json!({"log_sleep_ms": 10000}));
    p["name"] = json!("handoff");
    let witness = probe(json!({"batch_size": 1}), json!({}));
    let server = start(&d, &base(&d, up, json!([p, witness]))).await;
    let dns = server.dns_addrs[0];
    queue_before_reload(&d, &server).await;
    p["config"] = json!({});
    write_cfg(&d, &base(&d, up, json!([p, witness])));
    let reload = server.reload();
    tokio::pin!(reload);
    let mut sent = 1;
    loop {
        tokio::select! {
            result = &mut reload => { result.unwrap(); break; }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                query_rcode(dns, "static.test").await.unwrap();
                sent += 1;
            }
        }
    }
    assert!(sent > 1);
    // A final marker lets us count all earlier deliveries without a sleep.
    query_rcode(dns, "end.test").await.unwrap();
    let delivered = eventually(|| async {
        let v = call(&d, "handoff", "log", Value::Null).await.unwrap();
        let lines = v["lines"].as_array().unwrap();
        lines
            .last()?
            .as_str()?
            .starts_with("end.test ")
            .then_some(lines.len() - 1)
    })
    .await;
    let metrics = server.render_metrics();
    let failed = metric(
        &metrics,
        r#"warren_plugin_log_dropped_total{plugin="handoff",reason="batch_failed"}"#,
    );
    let full = metric(
        &metrics,
        r#"warren_plugin_log_dropped_total{plugin="handoff",reason="queue_full"}"#,
    );
    assert_eq!(delivered + (failed + full) as usize, sent);
    server.shutdown().await;
    std::fs::remove_dir_all(d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_keeps_device_discovered_by_final_log_batch() {
    let d = tmpdir("bg-devices-reload");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let mut devices = json!({
        "name": "devices", "path": build_plugin("devices"),
        "capabilities": {"kv": true}, "config": {"ptr": false},
        "hooks": {"log": {"batch_size": 10, "flush_ms": 60000}}
    });
    let witness = probe(json!({"batch_size": 1}), json!({}));
    let server = start(&d, &base(&d, up, json!([devices, witness]))).await;
    queue_before_reload(&d, &server).await;
    devices["hooks"]["log"]["batch_size"] = json!(1);
    write_cfg(&d, &base(&d, up, json!([devices, witness])));
    server.reload().await.unwrap();
    let path = d.join("plugins/devices/kv.json");
    let kv = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();
    assert!(kv()["dev:127.0.0.1"].is_string());
    call(
        &d,
        "devices",
        "label",
        json!({"ip":"127.0.0.1", "name":"local"}),
    )
    .await
    .unwrap();
    assert!(kv()["dev:127.0.0.1"].is_string());
    let list = call(&d, "devices", "list", json!({})).await.unwrap();
    assert_eq!(list[0]["queries"], 1);
    server.shutdown().await;
    std::fs::remove_dir_all(d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_full_queue_drops_without_blocking_and_failures_count() {
    let d = tmpdir("bg-log-drop");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    // Slow consumer (500 ms per batch of 1) and a queue of 2: a burst must drop, not wait.
    let p = probe(
        json!({"batch_size": 1, "flush_ms": 10, "queue": 2}),
        json!({"log_sleep_ms": 500, "log_fail": true}),
    );
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    let mut slowest = Duration::ZERO;
    // 40 queries: at most queue (2) + one in-flight batch per 500 ms get through, so >= 10 drop
    // with margin (20 was flaky: a slow first query let the consumer drain a few more).
    for i in 0..40 {
        let t = std::time::Instant::now();
        query_rcode(dns, &format!("s{i}.test")).await.unwrap();
        slowest = slowest.max(t.elapsed());
    }
    let m = server.render_metrics();
    let dropped = metric(
        &m,
        r#"warren_plugin_log_dropped_total{plugin="probe",reason="queue_full"}"#,
    );
    assert!(dropped >= 10.0, "expected drops, got {dropped}\n{m}");
    // No single query waited for the 500 ms consumer.
    assert!(
        slowest < Duration::from_millis(400),
        "query blocked on log consumer: {slowest:?}"
    );
    let failed = eventually(|| async {
        let m = server.render_metrics();
        let f = metric(
            &m,
            r#"warren_plugin_log_dropped_total{plugin="probe",reason="batch_failed"}"#,
        );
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
    warren::control::call(
        &d.join("control.sock"),
        "vrrp.state",
        json!({"state": "master"}),
    )
    .await
    .unwrap();
    server.reload_with_reason("test").await.unwrap();
    let ev = eventually(|| async {
        let v = call(&d, "probe", "events", Value::Null).await.ok()?;
        let s: Vec<String> = v
            .as_array()?
            .iter()
            .filter_map(|e| e.as_str().map(String::from))
            .collect();
        let want = [
            "upstream-failed:",
            "plugin-breaker-open:probe",
            "vrrp-state:MASTER",
            "config-reloaded:",
        ];
        want.iter()
            .all(|w| s.iter().any(|e| e.starts_with(w)))
            .then_some(s)
    })
    .await;
    assert!(
        ev.iter()
            .any(|e| e == &format!("upstream-failed:udp://{up}")
                || e.starts_with("upstream-failed:")),
        "{ev:?}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn control_call_round_trips_json_and_errors() {
    let d = tmpdir("bg-control");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let server = start(&d, &base(&d, up, json!([probe(json!({}), json!({}))]))).await;
    let v = call(&d, "probe", "echo", json!({"a": [1, 2], "b": "x"}))
        .await
        .unwrap();
    assert_eq!(v, json!({"a": [1, 2], "b": "x"}));
    let e = call(&d, "probe", "fail", Value::Null).await.unwrap_err();
    assert!(format!("{e:#}").contains("asked to fail"), "{e:#}");
    let e = call(&d, "nope", "echo", Value::Null).await.unwrap_err();
    assert!(format!("{e:#}").contains("not running"), "{e:#}");

    // Same through the CLI binary.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .args([
            "--socket",
            d.join("control.sock").to_str().unwrap(),
            "plugin",
            "call",
            "probe",
            "echo",
            r#"{"k":1}"#,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v, json!({"k": 1}));
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn verify_reports_hooks_and_rejects_bad_files() {
    let d = tmpdir("bg-verify");
    let pg = build_plugin("pg-querylog");
    let v = warren::plugins::verify(
        &pg,
        Some(r#"{"host":"127.0.0.1","db":"x","user":"u"}"#),
        None,
    )
    .await
    .unwrap();
    assert_eq!(v["api"], "0.2.0");
    let mut ex: Vec<&str> = v["exports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    ex.sort();
    // SDK manifest: only declared hooks, not every interface of the `full` world.
    assert_eq!(
        ex,
        ["control.call", "events.on", "log.batch", "rules.refresh"]
    );
    // Host names are accepted (resolved via net.resolve at connect); junk is not.
    warren::plugins::verify(
        &pg,
        Some(r#"{"host":"db.example","db":"x","user":"u"}"#),
        None,
    )
    .await
    .unwrap();
    let e = warren::plugins::verify(
        &pg,
        Some(r#"{"host":"db example","db":"x","user":"u"}"#),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        format!("{e:#}").contains("IP literal or a host name"),
        "{e:#}"
    );
    let e = warren::plugins::verify(&pg, None, Some(&"0".repeat(64)))
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("sha256 mismatch"), "{e:#}");
    let junk = d.join("junk.wasm");
    std::fs::write(&junk, b"not wasm").unwrap();
    assert!(warren::plugins::verify(&junk, None, None).await.is_err());
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn source_requires_sha256_and_excludes_path() {
    let p = |v: Value| {
        serde_json::from_value::<warren::plugins::PluginConfig>(v)
            .unwrap()
            .validate()
    };
    let e = p(json!({"name": "x", "source": "ghcr.io/a/b:1"})).unwrap_err();
    assert!(e.to_string().contains("sha256"), "{e}");
    let e = p(
        json!({"name": "x", "source": "ghcr.io/a/b:1", "path": "x.wasm", "sha256": "0".repeat(64)}),
    )
    .unwrap_err();
    assert!(e.to_string().contains("exactly one"), "{e}");
    assert!(p(json!({"name": "x"})).is_err());
    p(json!({"name": "x", "source": "ghcr.io/a/b:1", "sha256": "0".repeat(64)})).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn oci_pull_verifies_digest_and_pin_then_loads_from_store() {
    use sha2::Digest;
    let d = tmpdir("bg-oci");
    let wasm = std::fs::read(build_plugin("rebinding")).unwrap();
    let sha = hex::encode(sha2::Sha256::digest(&wasm));
    let reg = fake_registry(wasm.clone()).await;
    let reference = format!("localhost:{}/o/p:1.0", reg.port());

    let e = warren::plugins::oci::pull(&reference, Some(&"1".repeat(64)), &d)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("pin mismatch"), "{e:#}");
    let (got, path) = warren::plugins::oci::pull(&reference, Some(&sha), &d)
        .await
        .unwrap();
    assert_eq!(got, sha);
    assert_eq!(path, d.join("plugins/store").join(format!("{sha}.wasm")));
    assert_eq!(std::fs::read(&path).unwrap(), wasm);

    // A config `source` loads from the store (pulled on demand into a fresh state dir).
    let d2 = tmpdir("bg-oci-cfg");
    let up = fake_upstream_ips(&["10.1.1.1"]).await;
    let p = json!({"name": "rb", "source": reference, "sha256": sha, "config": {}});
    let server = start(&d2, &base(&d2, up, json!([p]))).await;
    assert_eq!(
        query_a(server.dns_addrs[0], "priv.test").await,
        Vec::<String>::new(),
        "rebinding plugin from OCI strips private answer"
    );
    let v = warren::control::call(
        &d2.join("control.sock"),
        "plugins.info",
        json!({"name": "rb"}),
    )
    .await
    .unwrap();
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
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

fn docker_pg() -> Option<Pg> {
    let ok = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!(
            "SKIPPED pg_querylog_writes_rows_and_prunes: docker is not available (install docker to run the PostgreSQL integration test)"
        );
        return None;
    }
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let name = format!(
        "warren-pgtest-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let out = std::process::Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "-e",
            "POSTGRES_PASSWORD=s3cret'pw",
            "-e",
            "POSTGRES_USER=warren",
            "-e",
            "POSTGRES_DB=dns",
            "-p",
            "127.0.0.1::5432",
            "postgres:17-alpine",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "docker run postgres: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut pg = Pg {
        name: name.clone(),
        port: 0,
    };
    let port = std::process::Command::new("docker")
        .args(["port", &name, "5432/tcp"])
        .output()
        .unwrap();
    pg.port = String::from_utf8_lossy(&port.stdout)
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("published port");
    Some(pg)
}

fn psql(pg: &Pg, sql: &str) -> String {
    let out = std::process::Command::new("docker")
        .args([
            "exec", &pg.name, "psql", "-U", "warren", "-d", "dns", "-tAc", sql,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "psql {sql}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_querylog_writes_rows_and_prunes() {
    let Some(pg) = docker_pg() else { return };
    // Wait for the server to accept connections (pg_isready inside the container).
    for i in 0..120 {
        let r = std::process::Command::new("docker")
            .args([
                "exec",
                &pg.name,
                "pg_isready",
                "-U",
                "warren",
                "-d",
                "dns",
                "-h",
                "127.0.0.1",
            ])
            .output()
            .unwrap();
        if r.status.success() {
            break;
        }
        assert!(i < 119, "postgres did not become ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // A v0.2-shaped table with one legacy row: the plugin must migrate it in place.
    psql(
        &pg,
        "CREATE TABLE qlog (ts timestamptz NOT NULL, client inet NOT NULL, qname text NOT NULL, qtype integer NOT NULL, rcode integer, answer text[] NOT NULL DEFAULT '{}', decision text NOT NULL, rule text, client_group text, latency_us integer NOT NULL)",
    );
    psql(
        &pg,
        "INSERT INTO qlog VALUES (now() - interval '1 hour', '10.9.9.9', 'legacy.ads.test', 1, 3, '{}', 'blocking:nxdomain', 'oisd', 'kids', 42)",
    );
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
    let mut cfg = base(&d, up, json!([p]));
    // `static.test` is health-check noise: tagged system (bit 1) on the drain thread.
    cfg["stats"] = json!({ "system": { "domains": ["static.test"] } });
    // Detection only (no local answer): leaked names still go upstream and are tagged bit 2.
    cfg["search_leaks"] = json!({ "suffixes": ["lan"] });
    let server = start(&d, &cfg).await;
    let dns = server.dns_addrs[0];
    query_rcode(dns, "static.test").await.unwrap();
    query_rcode(dns, "o1.ingest.sentry.io.lan").await.unwrap();
    query_rcode(dns, "o1.ingest.sentry.io.lan").await.unwrap();
    for i in 0..20 {
        query_rcode(dns, &format!("q{i}.test")).await.unwrap();
    }
    let mut n = 0;
    for _ in 0..200 {
        n = psql(&pg, "SELECT count(*) FROM qlog")
            .parse::<u64>()
            .unwrap_or(0);
        if n >= 24 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        n,
        24,
        "rows {n}, plugin stats {:?}",
        call(&d, "pglog", "stats", Value::Null).await
    );
    assert!(
        call(&d, "pglog", "system_minutes", Value::Null)
            .await
            .is_err()
    );
    assert_eq!(
        psql(&pg, "SELECT to_regclass('qlog_system_minutes') IS NULL"),
        "t"
    );
    let row = psql(
        &pg,
        "SELECT client, qname, qtype, rcode, array_to_string(answer, ','), decision, latency_us >= 0 FROM qlog WHERE qname = 'static.test'",
    );
    assert_eq!(row, "127.0.0.1|static.test|1|0|10.0.0.1|rewrite:answer|t");
    let row = psql(
        &pg,
        "SELECT array_to_string(answer, ','), decision FROM qlog WHERE qname = 'q3.test'",
    );
    assert!(
        row.starts_with("203.0.113.7,203.0.113.8|upstream:"),
        "{row}"
    );

    // Migration: legacy row backfilled; new columns populated for new rows.
    assert_eq!(
        psql(
            &pg,
            "SELECT stage, action, result, id IS NOT NULL FROM qlog WHERE qname = 'legacy.ads.test'"
        ),
        "blocking|nxdomain|blocked|t"
    );
    let row = psql(
        &pg,
        "SELECT stage, result, upstream IS NOT NULL FROM qlog WHERE qname = 'q3.test'",
    );
    assert_eq!(row, "upstream|allowed|t");
    assert_eq!(
        psql(&pg, "SELECT result FROM qlog WHERE qname = 'static.test'"),
        "rewrite"
    );
    assert_eq!(
        psql(&pg, "SELECT tags FROM qlog WHERE qname = 'static.test'"),
        "1",
        "system tag"
    );
    assert_eq!(
        psql(&pg, "SELECT count(*) FROM qlog WHERE tags = 1"),
        "1",
        "only the system name is tagged system"
    );
    assert_eq!(
        psql(
            &pg,
            "SELECT count(*) FROM qlog WHERE tags = 2 AND qname = 'o1.ingest.sentry.io.lan'"
        ),
        "2",
        "leak tag"
    );
    let v = call(&d, "pglog", "search_leaks", Value::Null)
        .await
        .unwrap();
    assert_eq!(
        (
            v["total"].as_i64(),
            v["names"][0]["name"].as_str(),
            v["names"][0]["count"].as_i64()
        ),
        (Some(2), Some("o1.ingest.sentry.io.lan"), Some(2)),
        "{v}"
    );
    assert_eq!(v["clients"][0]["client"], "127.0.0.1", "{v}");
    assert_eq!(v["clients"][0]["example"], "o1.ingest.sentry.io.lan", "{v}");
    psql(&pg, "DELETE FROM qlog WHERE tags = 2");
    let idx = psql(
        &pg,
        "SELECT string_agg(indexname, ',' ORDER BY indexname) FROM pg_indexes WHERE tablename = 'qlog'",
    );
    for i in [
        "qlog_ts_id",
        "qlog_client_ts",
        "qlog_qname_pat",
        "qlog_qname_trgm",
    ] {
        assert!(idx.contains(i), "{idx}");
    }
    // Synthetic rows across clients / groups / results (the test server runs without a cache).
    psql(
        &pg,
        "INSERT INTO qlog (ts, client, qname, qtype, rcode, decision, rule, client_group, latency_us, stage, action, result) VALUES
         (now() - interval '10 minutes', '10.0.0.5', 'tracker.ads.test', 1, 3, 'blocking:nxdomain', 'oisd', 'kids', 5, 'blocking', 'nxdomain', 'blocked'),
         (now() - interval '10 minutes', '10.0.0.5', 'x.tracker.ads.test', 28, 3, 'blocking:nxdomain', 'oisd', 'kids', 5, 'blocking', 'nxdomain', 'blocked'),
         (now() - interval '9 minutes', '10.0.0.5', 'notads.test', 1, 2, 'upstream:servfail', NULL, 'kids', 900, 'upstream', 'servfail', 'error'),
         (now() - interval '7 minutes', '127.0.0.1', 'q7.test', 1, 0, 'cache:hit', NULL, NULL, 3, 'cache', 'hit', 'cached'),
         (now() - interval '8 minutes', '10.0.0.6', 'it''s_100%.test', 1, 0, 'upstream:no error', 'u1', NULL, 7, 'upstream', 'no error', 'allowed')",
    );

    let search = |p: Value| {
        let d = d.clone();
        async move { call(&d, "pglog", "search", p).await.unwrap() }
    };
    let names = |v: &Value| {
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    // Result filter + suffix domain (excludes notads.test, includes the apex and subdomains).
    let v = search(json!({"result": "blocked", "domain": "*.ads.test"})).await;
    assert_eq!(
        names(&v),
        ["x.tracker.ads.test", "tracker.ads.test", "legacy.ads.test"],
        "{v}"
    );
    let r = &v["rows"][2];
    assert_eq!(
        (
            r["client"].as_str(),
            r["stage"].as_str(),
            r["action"].as_str(),
            r["group"].as_str(),
            r["duration_us"].as_i64()
        ),
        (
            Some("10.9.9.9"),
            Some("blocking"),
            Some("nxdomain"),
            Some("kids"),
            Some(42)
        ),
        "{r}"
    );
    assert!(v["next_cursor"].is_null());
    let v = search(json!({"domain": "ads.test", "domain_match": "suffix", "qtype": 28})).await;
    assert_eq!(names(&v), ["x.tracker.ads.test"]);
    // Substring with LIKE metacharacters and quotes is literal, not a pattern / injection.
    assert_eq!(
        names(&search(json!({"domain": "s_100%"})).await),
        ["it's_100%.test"]
    );
    assert_eq!(
        names(&search(json!({"domain": "%"})).await),
        ["it's_100%.test"]
    );
    assert!(names(&search(json!({"domain": "'; DROP TABLE qlog; --"})).await).is_empty());
    // Client, group, error, cached, time window.
    assert_eq!(
        names(&search(json!({"client": "10.0.0.6"})).await),
        ["it's_100%.test"]
    );
    assert_eq!(
        search(json!({"group": "kids"})).await["rows"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        names(&search(json!({"result": "error"})).await),
        ["notads.test"]
    );
    let v = search(json!({"result": "cached"})).await;
    assert_eq!(
        (
            v["rows"][0]["name"].as_str(),
            v["rows"][0]["stage"].as_str()
        ),
        (Some("q7.test"), Some("cache")),
        "{v}"
    );
    let v = search(json!({"result": "allowed", "domain": "q3.test"})).await;
    let r = &v["rows"][0];
    assert!(
        r["upstream"].is_string()
            && r["answer"] == json!(["203.0.113.7", "203.0.113.8"])
            && r["rcode"] == 0,
        "{r}"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert_eq!(
        names(&search(json!({"until": now - 30 * 60_000})).await),
        ["legacy.ads.test"]
    );
    assert_eq!(
        search(json!({"since": now - 30 * 60_000, "until": now - 5 * 60_000})).await["rows"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    // Keyset pagination: pages are disjoint, ordered and cover everything.
    let total: usize = psql(&pg, "SELECT count(*) FROM qlog").parse().unwrap();
    let (mut seen, mut cursor, mut pages) = (Vec::new(), Value::Null, 0);
    loop {
        let mut p = json!({"limit": 4});
        if !cursor.is_null() {
            p["cursor"] = cursor.clone();
        }
        let v = search(p).await;
        let rows = v["rows"].as_array().unwrap();
        assert!(rows.len() <= 4);
        seen.extend(rows.iter().map(|r| {
            (
                r["ts"].as_str().unwrap().to_string(),
                r["name"].as_str().unwrap().to_string(),
            )
        }));
        pages += 1;
        cursor = v["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(seen.len(), total, "pages {pages}");
    assert!(seen.windows(2).all(|w| w[0].0 >= w[1].0), "not descending");
    let mut uniq = seen.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), total, "duplicate rows across pages");
    // Validation errors.
    assert!(
        call(&d, "pglog", "search", json!({"result": "nope"}))
            .await
            .is_err()
    );
    assert!(
        call(&d, "pglog", "search", json!({"cursor": "garbage"}))
            .await
            .is_err()
    );
    assert!(
        call(&d, "pglog", "search", json!({"bogus": 1}))
            .await
            .is_err()
    );
    assert_eq!(
        search(json!({"limit": 5000})).await["rows"]
            .as_array()
            .unwrap()
            .len(),
        total.min(1000)
    );

    // system filter on search.
    assert_eq!(
        names(&search(json!({"system": "only"})).await),
        ["static.test"]
    );
    assert!(
        !names(&search(json!({"system": "exclude", "limit": 1000})).await)
            .contains(&"static.test".to_string())
    );
    assert_eq!(
        search(json!({"system": "only"})).await["rows"][0]["system"],
        true
    );
    assert!(
        call(&d, "pglog", "search", json!({"system": "maybe"}))
            .await
            .is_err()
    );

    // stats: buckets + top lists. System rows are excluded by default and counted in `system_hidden`.
    let v = call(
        &d,
        "pglog",
        "stats",
        json!({"since": now - 2 * 3_600_000, "bucket": "1m", "top": 3}),
    )
    .await
    .unwrap();
    assert_eq!(
        v["totals"]["total"].as_u64().unwrap() as usize,
        total - 1,
        "{v}"
    );
    assert_eq!(v["totals"]["system_hidden"], 1, "{v}");
    assert!(
        !v["top_domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["key"] == "static.test"),
        "{v}"
    );
    let v = call(
        &d,
        "pglog",
        "stats",
        json!({"since": now - 2 * 3_600_000, "bucket": "1m", "top": 3, "include_system": true}),
    )
    .await
    .unwrap();
    assert_eq!(
        v["totals"]["total"].as_u64().unwrap() as usize,
        total,
        "{v}"
    );
    assert_eq!(v["totals"]["system_hidden"], 0, "{v}");
    assert_eq!(v["totals"]["blocked"], 3, "{v}");
    assert_eq!(v["totals"]["error"], 1, "{v}");
    assert!(v["totals"]["cached"].as_u64().unwrap() >= 1, "{v}");
    let series = v["series"].as_array().unwrap();
    assert!(
        series.len() >= 3
            && series
                .iter()
                .all(|b| b["t"].as_i64().unwrap() % 60_000 == 0),
        "{v}"
    );
    assert_eq!(
        series
            .iter()
            .map(|b| b["total"].as_u64().unwrap())
            .sum::<u64>() as usize,
        total
    );
    assert_eq!(v["top_clients"][0]["key"], "127.0.0.1", "{v}");
    assert_eq!(v["top_blocked"].as_array().unwrap().len(), 3);
    assert_eq!(v["top_domains"].as_array().unwrap().len(), 3);
    assert_eq!(v["inserted"], 23, "status counters merged: {v}");
    assert_eq!(v["system_raw"], 1);
    assert_eq!(v["system_skipped"], 0);
    assert_eq!(v["system_aggregated"], 0);
    let v = call(&d, "pglog", "stats", json!({"bucket": "1h"}))
        .await
        .unwrap();
    assert_eq!(v["bucket_secs"], 3600);
    assert!(
        call(&d, "pglog", "stats", json!({"bucket": "7m"}))
            .await
            .is_err()
    );

    // client_summary.
    let v = call(
        &d,
        "pglog",
        "client_summary",
        json!({"client": "10.0.0.5", "since": now - 3_600_000}),
    )
    .await
    .unwrap();
    assert_eq!(
        (
            v["total"].as_i64(),
            v["blocked"].as_i64(),
            v["error"].as_i64(),
            v["distinct_domains"].as_i64()
        ),
        (Some(3), Some(2), Some(1), Some(3)),
        "{v}"
    );
    assert_eq!(v["groups"][0]["key"], "kids", "{v}");
    assert!(
        call(
            &d,
            "pglog",
            "client_summary",
            json!({"client": "not-an-ip"})
        )
        .await
        .is_err()
    );

    // Retention: backdate 5 rows, prune via control.call.
    psql(
        &pg,
        "UPDATE qlog SET ts = now() - interval '30 days' WHERE qname IN ('q0.test','q1.test','q2.test','q3.test','q4.test')",
    );
    let v = call(&d, "pglog", "prune", Value::Null).await.unwrap();
    assert_eq!(v["deleted"], 5, "{v}");
    let v = call(&d, "pglog", "status", Value::Null).await.unwrap();
    assert!(
        v["inserted"].as_u64().unwrap() >= 21 && v["failed"] == 0,
        "{v}"
    );
    assert_eq!(
        call(&d, "pglog", "count", Value::Null).await.unwrap()["rows"]
            .as_u64()
            .unwrap(),
        psql(&pg, "SELECT count(*) FROM qlog")
            .parse::<u64>()
            .unwrap()
    );

    server.shutdown().await;
    system_logging(&pg, &d).await;
    std::fs::remove_dir_all(&d).ok();
}

/// Feed the same events to each policy, comparing minute summaries against the default raw sink.
async fn system_logging(pg: &Pg, d: &Path) {
    use hickory_proto::op::Message;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = sock.local_addr().unwrap();
    tokio::spawn(async move {
        // Only slow.test goes upstream. Other queries are local rewrites / search leaks.
        let mut buf = [0; 4096];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let req = Message::from_vec(&buf[..n]).unwrap();
        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.add_query(req.queries[0].clone());
        tokio::time::sleep(Duration::from_millis(250)).await;
        sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
    });
    // Enable aggregation on the already migrated table, now in a non-default schema.
    psql(
        pg,
        "CREATE SCHEMA audit; TRUNCATE qlog; ALTER TABLE qlog SET SCHEMA audit; ALTER TABLE qlog_meta SET SCHEMA audit",
    );
    let mut plugins = vec![];
    for name in ["baseline", "sample", "errors", "off", "aggregate"] {
        let table = if name == "aggregate" {
            "audit.qlog".to_string()
        } else {
            format!("log_{name}")
        };
        let mut plugin = json!({
            "name": name, "path": build_plugin("pg-querylog"),
            "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
            "secrets": { "password": { "file": d.join("pgpass") } },
            "hooks": { "log": { "batch_size": 2, "flush_ms": 5000 } },
            "limits": { "bg_timeout_ms": 10000 },
            "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": table, "retention_days": 7 },
        });
        if name != "baseline" {
            plugin["config"]["system_logging"] =
                json!({"mode": name, "sample_percent": 0, "slow_ms": 150});
        }
        plugins.push(plugin);
    }
    let mut cfg = base(d, up, json!(plugins));
    cfg["upstream"]["timeout_ms"] = json!(1500);
    cfg["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "ordinary.test", "answer": "10.0.0.2"}));
    cfg["stats"] = json!({"system": {"domains": ["static.test", "slow.test", "sentry.io.lan"]}});
    cfg["search_leaks"] = json!({"suffixes": ["lan"], "answer": true});
    let server = start(d, &cfg).await;
    let dns = server.dns_addrs[0];
    // Mixed, aggregate-only and raw-only batches. The negative answer carries both tags.
    for name in [
        "ordinary.test",
        "static.test",
        "static.test",
        "static.test",
        "slow.test",
        "sentry.io.lan",
    ] {
        query_rcode(dns, name).await.unwrap();
    }
    for (name, table, raw, skipped, aggregated, names) in [
        (
            "baseline",
            "log_baseline",
            5,
            0,
            0,
            "ordinary.test,sentry.io.lan,slow.test,static.test,static.test,static.test",
        ),
        (
            "sample",
            "log_sample",
            2,
            3,
            0,
            "ordinary.test,sentry.io.lan,slow.test",
        ),
        (
            "errors",
            "log_errors",
            1,
            4,
            0,
            "ordinary.test,sentry.io.lan",
        ),
        ("off", "log_off", 0, 5, 0, "ordinary.test"),
        (
            "aggregate",
            "audit.qlog",
            2,
            0,
            3,
            "ordinary.test,sentry.io.lan,slow.test",
        ),
    ] {
        eventually(|| async {
            let v = call(d, name, "status", Value::Null).await.unwrap();
            assert_eq!(v["failed"], 0, "{name}: {v}");
            (v["inserted"].as_u64()?
                + v["system_skipped"].as_u64()?
                + v["system_aggregated"].as_u64()?
                == 6)
                .then_some(())
        })
        .await;
        let v = call(d, name, "stats", Value::Null).await.unwrap();
        assert_eq!(v["inserted"], raw + 1, "{name}: {v}");
        assert_eq!(v["system_raw"], raw);
        assert_eq!(v["system_skipped"], skipped);
        assert_eq!(v["system_aggregated"], aggregated);
        // All-skipped batches neither contact PG nor advance write counters.
        assert_eq!(
            v["committed_batches"],
            if name == "off" {
                1
            } else if name == "aggregate" || name == "baseline" {
                3
            } else {
                2
            },
            "{name}: {v}"
        );
        assert_eq!(v["totals"]["total"], 1);
        assert_eq!(v["totals"]["system_hidden"], raw);
        assert_eq!(
            psql(
                pg,
                &format!("SELECT string_agg(qname, ',' ORDER BY qname) FROM {table}")
            ),
            names,
            "{name}"
        );
    }
    assert_eq!(
        psql(
            pg,
            "SELECT rcode,tags FROM audit.qlog WHERE qname='sentry.io.lan'"
        ),
        "3|3"
    );
    assert_eq!(
        psql(
            pg,
            "SELECT rcode,latency_us >= 150000 FROM audit.qlog WHERE qname='slow.test'"
        ),
        "0|t"
    );
    assert_eq!(
        psql(
            pg,
            "SELECT schemaname,tablename FROM pg_tables WHERE tablename LIKE '%_system_minutes'"
        ),
        "audit|qlog_system_minutes"
    );
    let expected: Value = serde_json::from_str(&psql(pg,
        "SELECT json_agg(s ORDER BY t DESC) FROM (
           SELECT (extract(epoch FROM date_trunc('minute',ts))*1000)::bigint AS t, count(*) AS total,
                  sum(latency_us) AS latency_sum_us, max(latency_us) AS latency_max_us, round(avg(latency_us)) AS latency_avg_us
           FROM log_baseline WHERE qname = 'static.test' GROUP BY 1) s")).unwrap();
    let minutes = |p| call(d, "aggregate", "system_minutes", p);
    assert_eq!(minutes(Value::Null).await.unwrap()["rows"], expected);
    let t = expected[0]["t"].as_i64().unwrap();
    assert_eq!(
        minutes(json!({"since":t, "until":t+60000, "limit":1}))
            .await
            .unwrap()["rows"],
        json!([expected[0]])
    );
    assert!(minutes(json!({"bogus":true})).await.is_err());

    // Reject the summary half of a mixed batch after the raw insert. Neither may commit.
    let before = call(d, "aggregate", "status", Value::Null).await.unwrap();
    psql(
        pg,
        "ALTER TABLE audit.qlog_system_minutes ADD CONSTRAINT reject_summary CHECK (total < 0) NOT VALID",
    );
    for name in ["ordinary.test", "static.test"] {
        query_rcode(dns, name).await.unwrap();
    }
    let failed = eventually(|| async {
        let v = call(d, "aggregate", "status", Value::Null).await.unwrap();
        (v["failed"] == 2).then_some(v)
    })
    .await;
    assert!(
        failed["last_error"]
            .as_str()
            .unwrap()
            .contains("reject_summary"),
        "{failed}"
    );
    assert_eq!(failed["inserted"], 3);
    assert_eq!(failed["failed_batches"], 1);
    assert_eq!(failed["write_attempts"], 4);
    assert_eq!(failed["replay_risk_batches"], 0, "known SQL rejection");
    assert_eq!(failed["last_success_ms"], before["last_success_ms"]);
    assert_eq!(failed["system_aggregated"], 3);
    assert_eq!(psql(pg, "SELECT count(*) FROM audit.qlog"), "3");
    psql(
        pg,
        "ALTER TABLE audit.qlog_system_minutes DROP CONSTRAINT reject_summary;
              INSERT INTO audit.qlog_system_minutes VALUES (now() - interval '8 days', 1, 5, 5)",
    );
    assert_eq!(
        call(d, "aggregate", "prune", Value::Null).await.unwrap()["deleted"],
        1
    );
    assert_eq!(minutes(json!({"since":0})).await.unwrap()["rows"], expected);
    server.shutdown().await;
}

/// Serve `body` for every HTTP request (a candidate blocklist URL).
async fn serve_text(body: &'static str) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                read_request(&mut s).await;
                let r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes()).await;
            });
        }
    });
    addr
}

/// Blocklist impact simulator (`/blocklists/impact`) over real query history in PostgreSQL:
/// pg-querylog `pairs` pagination, candidate list from a URL, rule, list removal, exceptions,
/// heavy-hitter warnings with device names, cache and cancel.
#[tokio::test(flavor = "multi_thread")]
async fn pg_blocklist_impact_replays_history() {
    use warren::api::{ApiRequest, AppState, handle};
    let Some(pg) = docker_pg() else { return };
    for i in 0..120 {
        let r = std::process::Command::new("docker")
            .args([
                "exec",
                &pg.name,
                "pg_isready",
                "-U",
                "warren",
                "-d",
                "dns",
                "-h",
                "127.0.0.1",
            ])
            .output()
            .unwrap();
        if r.status.success() {
            break;
        }
        assert!(i < 119, "postgres did not become ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let d = tmpdir("bg-pg-impact");
    std::fs::write(d.join("pgpass"), "s3cret'pw\n").unwrap();
    std::fs::write(d.join("admin.token"), "impact-admin-token\n").unwrap();
    std::fs::write(d.join("ads.txt"), "tracker.ads.test\n").unwrap();
    let list = serve_text("# smart tv list\nyoutube.com\nads.smarttv.test\n").await;
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let mut cfg = base(
        &d,
        up,
        json!([{
            "name": "querylog",
            "path": build_plugin("pg-querylog"),
            "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
            "secrets": { "password": { "file": d.join("pgpass") } },
            "hooks": { "log": { "batch_size": 50, "flush_ms": 200, "queue": 1000 }, "rules": { "interval_secs": 3600 } },
            "limits": { "bg_timeout_ms": 10000 },
            "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": "iql" },
        }]),
    );
    cfg["blocking"] = json!({
        "lists": { "ads": { "path": d.join("ads.txt") } },
        "groups": [
            { "name": "lan", "clients": ["10.0.0.0/24"], "lists": ["ads"], "block": ["old.example"] },
            { "name": "kids", "clients": ["10.0.1.0/24"], "lists": ["ads"] }
        ]
    });
    cfg["api"] = json!({ "tokens": [{ "name": "root", "role": "admin", "secret": { "file": d.join("admin.token") } }] });
    let server = start(&d, &cfg).await;
    let st = AppState::new(server.clone());
    // The plugin creates the table on its first connect (any control call that touches the db).
    eventually(|| {
        let d = d.clone();
        async move { call(&d, "querylog", "count", Value::Null).await.ok() }
    })
    .await;
    // History: 3 clients over the last week, plus one row outside the window.
    let mut values = vec![];
    let mut add = |ago_h: u32, client: &str, name: &str, n: u32, result: &str| {
        for i in 0..n {
            values.push(format!("(now() - interval '{ago_h} hours' - interval '{i} seconds', '{client}', '{name}', 1, 0, 'x', 'lan', 1, 'upstream', 'x', '{result}')"));
        }
    };
    add(1, "10.0.0.5", "www.youtube.com", 600, "allowed");
    add(30, "10.0.0.5", "i.ytimg.youtube.com", 20, "allowed");
    add(2, "10.0.0.6", "youtube.com", 7, "allowed");
    add(3, "10.0.1.9", "youtube.com", 40, "allowed");
    add(3, "10.0.0.5", "a.old.example", 9, "blocked");
    add(3, "10.0.0.5", "tracker.ads.test", 5, "blocked");
    add(3, "10.0.0.5", "nas.youtube.com", 4, "rewrite");
    add(24 * 10, "10.0.0.5", "ads.smarttv.test", 99, "allowed");
    psql(
        &pg,
        &format!(
            "INSERT INTO iql (ts, client, qname, qtype, rcode, decision, client_group, latency_us, stage, action, result) VALUES {}",
            values.join(",")
        ),
    );

    // pairs: distinct (client, qname) in the window with counts, keyset pages.
    let p = call(&d, "querylog", "pairs", json!({"limit": 3}))
        .await
        .unwrap();
    assert_eq!(p["total"], 7, "{p}");
    let mut rows: Vec<Value> = p["rows"].as_array().unwrap().clone();
    let mut cur = p["next_cursor"].clone();
    while !cur.is_null() {
        let p = call(&d, "querylog", "pairs", json!({"limit": 3, "cursor": cur}))
            .await
            .unwrap();
        assert!(p["total"].is_null());
        rows.extend(p["rows"].as_array().unwrap().iter().cloned());
        cur = p["next_cursor"].clone();
    }
    assert_eq!(rows.len(), 7);
    assert!(
        rows.contains(&json!(["10.0.0.5", "www.youtube.com", 600, 0, 0])),
        "{rows:?}"
    );
    assert!(
        rows.contains(&json!(["10.0.0.5", "nas.youtube.com", 4, 0, 4])),
        "{rows:?}"
    );
    assert!(
        call(&d, "querylog", "pairs", json!({"cursor": "nope"}))
            .await
            .is_err()
    );

    let api = |method: &str, path: &str, body: Option<Value>| {
        let mut r = ApiRequest::new(method, &format!("/api/v1{path}")).bearer("impact-admin-token");
        if let Some(b) = body {
            r = r.json(b);
        }
        let st = st.clone();
        async move {
            let resp = handle(&st, r).await;
            (resp.status, resp.body.unwrap_or(Value::Null))
        }
    };
    let run = |body: Value| {
        let api = &api;
        async move {
            let (code, job) = api("POST", "/blocklists/impact", Some(body)).await;
            assert!(code == 202 || code == 200, "{code} {job}");
            let id = job["id"].as_str().unwrap().to_string();
            for _ in 0..400 {
                let (_, j) = api("GET", &format!("/blocklists/impact/{id}"), None).await;
                match j["state"].as_str().unwrap() {
                    "done" => return j,
                    "failed" | "cancelled" => panic!("{j}"),
                    _ => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
            panic!("impact job {id} did not finish");
        }
    };

    // Candidate list from a URL for group lan only, heavy threshold 500.
    let url = format!("http://{list}/smarttv.txt");
    let j = run(json!({"url": url, "groups": ["lan"], "heavy": 500})).await;
    let r = &j["result"];
    assert_eq!(
        (
            r["list_entries"].as_u64(),
            r["days"].as_u64(),
            r["truncated"].as_bool()
        ),
        (Some(2), Some(7), Some(false)),
        "{j}"
    );
    assert_eq!(j["progress"]["pairs_total"], 7, "{j}");
    assert_eq!(j["progress"]["pairs_done"], 7, "{j}");
    assert_eq!(r["pairs_scanned"], 6, "rewrite-only pair skipped: {r}");
    assert_eq!(
        r["newly_blocked"],
        json!({"queries": 627, "pairs": 3, "clients": 2, "domains": 1}),
        "{r}"
    );
    assert_eq!(r["newly_unblocked"]["queries"], 0);
    let yt = &r["by_domain"][0];
    assert_eq!(
        (
            yt["domain"].as_str(),
            yt["effect"].as_str(),
            yt["queries"].as_u64(),
            yt["clients"].as_u64()
        ),
        (Some("youtube.com"), Some("block"), Some(627), Some(2)),
        "{yt}"
    );
    assert_eq!(
        yt["names"],
        json!(["www.youtube.com", "i.ytimg.youtube.com", "youtube.com"])
    );
    assert_eq!(yt["groups"], json!(["lan"]));
    assert_eq!(yt["source"], "candidate:127.0.0.1", "{yt}");
    assert_eq!(r["by_client"][0]["client"], "10.0.0.5");
    assert_eq!(r["by_client"][0]["blocked_queries"], 620);
    assert_eq!(r["warnings"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(
        r["warnings"][0]["message"],
        "127.0.0.1 would block youtube.com on 10.0.0.5, 620 queries"
    );

    // Same request again: served from the cache. `fresh` reruns.
    let (code, again) = api(
        "POST",
        "/blocklists/impact",
        Some(json!({"url": url, "groups": ["lan"], "heavy": 500})),
    )
    .await;
    assert_eq!(
        (code, again["cached"].as_bool(), again["id"].as_str()),
        (200, Some(true), j["id"].as_str()),
        "{again}"
    );
    let (code, fresh) = api(
        "POST",
        "/blocklists/impact",
        Some(json!({"url": url, "groups": ["lan"], "heavy": 500, "fresh": true})),
    )
    .await;
    assert_eq!(code, 202);
    assert_ne!(fresh["id"], j["id"]);

    // Exception: allowing youtube.com in the candidate removes the impact.
    let j = run(json!({"url": url, "groups": ["lan"], "exceptions": ["youtube.com"]})).await;
    assert_eq!(j["result"]["newly_blocked"]["queries"], 0, "{j}");

    // A single rule for every group: kids is affected too.
    let j = run(json!({"rule": {"domain": "youtube.com", "action": "block"}})).await;
    assert_eq!(j["result"]["newly_blocked"]["queries"], 667, "{j}");
    assert_eq!(j["result"]["label"], "blocking youtube.com");

    // Removing the list unblocks tracker.ads.test; allowing old.example unblocks the group rule.
    let j = run(json!({"remove_list": "ads"})).await;
    let r = &j["result"];
    assert_eq!(r["newly_unblocked"]["queries"], 5, "{r}");
    assert_eq!(r["by_domain"][0]["source"], "list:ads", "{r}");
    let j = run(json!({"rule": {"domain": "old.example", "action": "allow"}, "days": 1})).await;
    assert_eq!(j["result"]["newly_unblocked"]["queries"], 9, "{j}");

    // Cancel: a fresh job is cancelled immediately and stays cancelled.
    let (_, job) = api(
        "POST",
        "/blocklists/impact",
        Some(json!({"remove_list": "ads", "days": 2, "fresh": true})),
    )
    .await;
    let id = job["id"].as_str().unwrap();
    let (code, c) = api("DELETE", &format!("/blocklists/impact/{id}"), None).await;
    assert_eq!((code, c["state"].as_str()), (200, Some("cancelled")), "{c}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        api("GET", &format!("/blocklists/impact/{id}"), None)
            .await
            .1["state"],
        "cancelled"
    );
    let (_, list) = api("GET", "/blocklists/impact", None).await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|j| j.get("result").is_none())
    );

    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// pg-querylog with a host name (`localhost`) instead of an IP literal: the name is listed in
/// `allow_net`, resolved by warren via `net.resolve` on connect and again after the backend
/// is killed (reconnect). A name not in `allow_net` is refused.
#[tokio::test(flavor = "multi_thread")]
async fn pg_querylog_connects_by_hostname_and_reconnects() {
    let Some(pg) = docker_pg() else { return };
    for i in 0..120 {
        let r = std::process::Command::new("docker")
            .args([
                "exec",
                &pg.name,
                "pg_isready",
                "-U",
                "warren",
                "-d",
                "dns",
                "-h",
                "127.0.0.1",
            ])
            .output()
            .unwrap();
        if r.status.success() {
            break;
        }
        assert!(i < 119, "postgres did not become ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let d = tmpdir("bg-pg-host");
    std::fs::write(d.join("pgpass"), "s3cret'pw\n").unwrap();
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let plugin = |name: &str, host: &str, allow: &str| {
        json!({
            "name": name,
            "path": build_plugin("pg-querylog"),
            "capabilities": { "allow_net": [allow] },
            "secrets": { "password": { "file": d.join("pgpass") } },
            "hooks": { "log": { "batch_size": 5, "flush_ms": 5000, "queue": 1000 } },
            "limits": { "bg_timeout_ms": 10000 },
            "config": { "host": host, "port": pg.port, "db": "dns", "user": "warren", "table": name },
        })
    };
    let ok = plugin("pghost", "localhost", &format!("localhost:{}", pg.port));
    // Host name not in allow_net (only the IP is): net.resolve refuses it.
    let denied = plugin("pgdenied", "localhost", &format!("127.0.0.1:{}", pg.port));
    let server = start(&d, &base(&d, up, json!([ok, denied]))).await;
    let dns = server.dns_addrs[0];
    let rows = |t: &str| {
        psql(&pg, &format!("SELECT count(*) FROM {t}"))
            .parse::<u64>()
            .unwrap_or(0)
    };
    let wait_rows = |want: u64| {
        let pg = &pg;
        async move {
            for _ in 0..200 {
                if psql(pg, "SELECT to_regclass('pghost') IS NOT NULL") == "t"
                    && rows("pghost") >= want
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("pghost rows < {want}");
        }
    };
    for i in 0..5 {
        query_rcode(dns, &format!("h{i}.test")).await.unwrap();
    }
    wait_rows(5).await;
    // Kill the plugin's backend: the next batch fails its write, reconnects (resolving again).
    psql(
        &pg,
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'dns' AND pid <> pg_backend_pid()",
    );
    for i in 5..10 {
        query_rcode(dns, &format!("h{i}.test")).await.unwrap();
    }
    wait_rows(10).await;
    for i in 10..15 {
        query_rcode(dns, &format!("h{i}.test")).await.unwrap();
    }
    wait_rows(15).await;
    let v = call(&d, "pghost", "status", Value::Null).await.unwrap();
    assert_eq!(v["inserted"], 15, "{v}");
    assert_eq!(v["write_attempts"], 4, "{v}");
    assert_eq!(v["failed_attempts"], 1);
    assert_eq!(v["failed_batches"], 0);
    assert_eq!(v["failed"], 0);
    assert_eq!(v["retry_committed_batches"], 1);
    assert_eq!(v["retry_committed_rows"], 5);
    assert!(v["last_success_ms"].as_u64().unwrap() > 0);
    let v = eventually(|| async {
        let v = call(&d, "pgdenied", "status", Value::Null).await.unwrap();
        (v["failed"] == 15).then_some(v)
    })
    .await;
    assert_eq!(v["inserted"], 0, "{v}");
    assert_eq!(v["failed_batches"], 3);
    assert_eq!(v["retry_attempts"], 0);
    assert_eq!(v["replay_risk_batches"], 0);
    assert_eq!(v["last_success_ms"], Value::Null);
    let m = server.render_metrics();
    assert_eq!(
        metric(
            &m,
            r#"warren_plugin_retry_committed_rows_total{plugin="pghost"}"#
        ),
        5.0
    );
    assert_eq!(
        metric(
            &m,
            r#"warren_plugin_log_dropped_total{plugin="pgdenied",reason="batch_failed"}"#
        ),
        15.0
    );
    assert!(
        v["last_error"]
            .as_str()
            .unwrap_or_default()
            .contains("not in capabilities.allow_net"),
        "{v}"
    );
    assert_eq!(psql(&pg, "SELECT to_regclass('pgdenied') IS NULL"), "t");
    server.shutdown().await;

    // Reuse the existing table without DDL. Lose the reply on both the original
    // write and its reconnect, then allow the host's idle replay through.
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let mut lost = plugin("ackloss", "127.0.0.1", &addr.to_string());
    lost["config"]["port"] = json!(addr.port());
    lost["config"]["table"] = json!("pghost");
    lost["config"]["create_table"] = json!(false);
    lost["hooks"]["allow"] = json!(["log.batch", "control.call"]);
    lost["hooks"]["log"]["spool_max_mb"] = json!(1);
    lost["hooks"]["log"]["spool_retry_secs"] = json!(1);
    let port = pg.port;
    let relay = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for attempt in 0..3 {
            let (mut client, _) = proxy.accept().await.unwrap();
            let mut db = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            if attempt == 2 {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut db).await;
                return;
            }
            let (mut rx, mut tx) = client.split();
            let (mut replies, mut requests) = db.split();
            let forward = tokio::io::copy(&mut rx, &mut requests);
            let lose_reply = async {
                // Pass through authentication up to ReadyForQuery. Wait for
                // the next ReadyForQuery but withhold the entire INSERT reply.
                let mut ready = false;
                loop {
                    let tag = replies.read_u8().await.unwrap();
                    let len = replies.read_u32().await.unwrap();
                    let mut body = vec![0; len as usize - 4];
                    replies.read_exact(&mut body).await.unwrap();
                    if !ready {
                        tx.write_u8(tag).await.unwrap();
                        tx.write_u32(len).await.unwrap();
                        tx.write_all(&body).await.unwrap();
                    }
                    if tag == b'Z' {
                        if ready {
                            return;
                        }
                        ready = true;
                    }
                }
            };
            tokio::select! {
                _ = lose_reply => (),
                r = forward => panic!("client closed before INSERT: {r:?}"),
            }
        }
    });
    let server = start(&d, &base(&d, up, json!([lost]))).await;
    for _ in 0..5 {
        query_rcode(server.dns_addrs[0], "ack.test").await.unwrap();
    }
    let spool = eventually(|| async {
        let st = warren::plugins::spool::statuses().remove("ackloss")?;
        (st.replayed == 5).then_some(st)
    })
    .await;
    assert_eq!(
        (spool.spooled, spool.replay_attempts, spool.dropped),
        (5, 1, 0)
    );
    let v = call(&d, "ackloss", "status", Value::Null).await.unwrap();
    assert_eq!(v["write_attempts"], 3, "{v}");
    assert_eq!(v["failed_attempts"], 2);
    assert_eq!(v["failed_batches"], 1);
    assert_eq!(v["failed"], 5);
    assert_eq!(v["replay_risk_batches"], 1);
    assert_eq!(v["replay_risk_events"], 5);
    assert_eq!(v["retry_committed_rows"], 0);
    assert_eq!(v["inserted"], 5, "only acknowledged rows");
    let m = server.render_metrics();
    for (counter, expected) in [
        ("log_spooled", 5.0),
        ("log_replayed", 5.0),
        ("log_replay_attempts", 1.0),
        ("replay_risk_events", 5.0),
        ("failed_batches", 1.0),
        ("rows_failed", 5.0),
    ] {
        let key = format!(r#"warren_plugin_{counter}_total{{plugin="ackloss"}}"#);
        assert_eq!(metric(&m, &key), expected, "{key}");
    }
    assert_eq!(
        metric(&m, r#"warren_plugin_last_success_ms{plugin="ackloss"}"#),
        v["last_success_ms"].as_f64().unwrap()
    );
    assert_eq!(
        psql(&pg, "SELECT count(*) FROM pghost WHERE qname='ack.test'"),
        "15"
    );
    server.shutdown().await;
    relay.abort();
    std::fs::remove_dir_all(&d).ok();
}

/// TinyGo SDK example (sdk/go/examples/blocklist). Needs a prebuilt component in
/// `WARREN_TEST_GO_PLUGIN` (CI builds it with TinyGo); skipped otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn go_sdk_blocklist_example_blocks_and_answers_control() {
    let Ok(path) = std::env::var("WARREN_TEST_GO_PLUGIN") else {
        eprintln!(
            "SKIPPED go_sdk_blocklist_example: set WARREN_TEST_GO_PLUGIN to a TinyGo-built sdk/go/examples/blocklist .wasm"
        );
        return;
    };
    let d = tmpdir("bg-go");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let p = json!({"name": "goblock", "path": path, "config": {"zones": ["ads.test"]}});
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    assert_eq!(
        query_rcode(dns, "x.ads.test").await.unwrap().0,
        "Non-Existent Domain"
    );
    assert_eq!(query_rcode(dns, "fine.test").await.unwrap().0, "No Error");
    // control.call runs on the background instance: it sees config, not hot-instance state.
    let v = call(&d, "goblock", "stats", Value::Null).await.unwrap();
    assert_eq!(v["zones"], json!(["ads.test"]), "{v}");
    let m = server.render_metrics();
    assert!(
        m.contains(r#"warren_plugin_blocked_total{plugin="goblock"} 1"#),
        "{m}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// `GET /rules/stale` end to end: real pg-querylog history -> `rule_hits` -> per-rule status.
#[tokio::test(flavor = "multi_thread")]
async fn stale_rules_from_pg_querylog() {
    let Some(pg) = docker_pg() else { return };
    for i in 0..120 {
        let r = std::process::Command::new("docker")
            .args([
                "exec",
                &pg.name,
                "pg_isready",
                "-U",
                "warren",
                "-d",
                "dns",
                "-h",
                "127.0.0.1",
            ])
            .output()
            .unwrap();
        if r.status.success() {
            break;
        }
        assert!(i < 119, "postgres did not become ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let d = tmpdir("bg-stale");
    std::fs::write(d.join("pgpass"), "s3cret'pw\n").unwrap();
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let p = json!({
        "name": "pglog",
        "path": build_plugin("pg-querylog"),
        "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
        "secrets": { "password": { "file": d.join("pgpass") } },
        "hooks": { "log": { "batch_size": 50, "flush_ms": 100, "queue": 1000 }, "rules": { "interval_secs": 3600 } },
        "limits": { "bg_timeout_ms": 10000 },
        "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": "qlog", "retention_days": 30 },
    });
    let mut cfg = base(&d, up, json!([p]));
    cfg["rewrites"] = json!([{ "name": "static.test", "answer": "10.0.0.1" }, { "name": "old.test", "answer": "10.0.0.2" }, { "name": "unused.test", "answer": "10.0.0.3" }]);
    cfg["forwarders"] = json!([{ "zone": "corp.test", "servers": [format!("udp://{up}")] }]);
    cfg["blocking"] = json!({ "groups": [ { "name": "lan", "clients": ["127.0.0.0/8"], "block": ["ads.test", "never.test"], "allow": ["ok.test"] } ] });
    cfg["api"] = json!({ "tokens": [ { "name": "root", "role": "admin", "secret": { "file": d.join("tok") } } ] });
    std::fs::write(d.join("tok"), "stale-admin-token\n").unwrap();
    let server = start(&d, &cfg).await;
    let dns = server.dns_addrs[0];
    for n in ["static.test", "x.ads.test", "host.corp.test", "a.ok.test"] {
        query_rcode(dns, n).await.unwrap();
    }
    // old.test matched 40 days ago: outside the 30-day window but (retention is 30d at the
    // next prune) still in the table for this test.
    let mut n = 0;
    for _ in 0..200 {
        n = psql(&pg, "SELECT count(*) FROM qlog")
            .parse::<u64>()
            .unwrap_or(0);
        if n >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(n >= 4, "rows {n}");
    psql(&pg, "INSERT INTO qlog (ts, client, qname, qtype, rcode, decision, rule, client_group, latency_us, stage, action, result) VALUES
         (now() - interval '40 days', '127.0.0.1', 'old.test', 1, 0, 'rewrite:answer', 'static:old.test', 'lan', 5, 'rewrite', 'answer', 'rewrite')");
    let state = warren::api::AppState::new(server.clone());
    let get = |q: &str| {
        let state = state.clone();
        let q = q.to_string();
        async move {
            let r = warren::api::handle(
                &state,
                warren::api::ApiRequest::new("GET", &format!("/api/v1/rules/stale{q}"))
                    .bearer("stale-admin-token"),
            )
            .await;
            assert_eq!(r.status, 200, "{:?}", r.body);
            r.body.unwrap()
        }
    };
    let v = get("?all=true").await;
    assert_eq!(v["checked"], 7, "{v}");
    assert_eq!(v["retention_days"], 30);
    assert_eq!(v["querylog_plugin"], "pglog");
    let by = |name: &str| {
        v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} missing: {v}"))
    };
    let st = |name: &str| by(name)["status"].as_str().unwrap().to_string();
    assert_eq!(st("static.test"), "active");
    assert_eq!(by("static.test")["hits"], 1);
    assert_eq!(by("static.test")["source"], "config");
    assert_eq!(by("static.test")["file"], "config.json");
    assert_eq!(st("ads.test"), "active", "{}", by("ads.test"));
    assert_eq!(st("corp.test"), "active", "{}", by("corp.test"));
    assert_eq!(st("ok.test"), "active", "{}", by("ok.test"));
    assert_eq!(st("old.test"), "stale");
    assert_eq!(
        (
            by("old.test")["hits"].as_u64(),
            by("old.test")["hits_in_window"].as_u64()
        ),
        (Some(1), Some(0))
    );
    assert_eq!(st("unused.test"), "never_matched_within_retention");
    assert!(by("unused.test")["last_hit_ms"].is_null());
    assert_eq!(st("never.test"), "never_matched_within_retention");
    // Default view: only unused rules, oldest first; a short window keeps everything active.
    let v = get("").await;
    let names: Vec<&str> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["unused.test", "never.test", "old.test"], "{v}");
    assert_eq!(get("?days=60").await["rules"].as_array().unwrap().len(), 2);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// `blocking.blocked_ttl` (alias of `nxdomain_ttl`), per-group `blocked_ttl` and `adaptive_ttl`
/// (retry storms counted on the log drain thread, then a longer TTL per client + name).
#[tokio::test(flavor = "multi_thread")]
async fn blocked_ttl_global_group_and_adaptive() {
    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    let d = tmpdir("bg-blocked-ttl");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let mut cfg = base(
        &d,
        up,
        json!([probe(
            json!({"batch_size": 50, "flush_ms": 20, "queue": 1000}),
            json!({})
        )]),
    );
    cfg["acl"] = json!({ "allow": ["127.0.0.0/8"] });
    cfg["blocking"] = json!({
        "blocked_ttl": 120,
        "adaptive_ttl": { "threshold_per_hour": 3, "ttl": 7200, "max_entries": 256 },
        "groups": [
            { "name": "lan", "clients": ["127.0.0.0/8"], "block": ["sentry.io", "slackb.com"] },
            { "name": "tv", "clients": ["127.0.0.70/32"], "block": ["sentry.io"], "blocked_ttl": 900 },
        ],
    });
    let server = start(&d, &cfg).await;
    assert_eq!(
        server.resolver.config().blocking.nxdomain_ttl,
        120,
        "blocked_ttl is an alias"
    );
    let dns = server.dns_addrs[0];
    let ask = |src: &'static str, name: &'static str| async move {
        let sock = tokio::net::UdpSocket::bind(format!("{src}:0"))
            .await
            .unwrap();
        let mut req = Message::query();
        req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        sock.send_to(&req.to_vec().unwrap(), dns).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let m = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        m.authorities[0].ttl
    };
    for _ in 0..4 {
        assert_eq!(ask("127.0.0.1", "o1.ingest.sentry.io.").await, 120);
    }
    // Counted in the background: the storm shows up once the drain thread has seen 4 hits.
    eventually(|| async { (ask("127.0.0.1", "o1.ingest.sentry.io.").await == 7200).then_some(()) })
        .await;
    assert_eq!(ask("127.0.0.1", "slackb.com.").await, 120, "other name");
    assert_eq!(
        ask("127.0.0.2", "o1.ingest.sentry.io.").await,
        120,
        "other client"
    );
    for _ in 0..4 {
        assert_eq!(ask("127.0.0.70", "sentry.io.").await, 900, "group override");
    }
    eventually(|| async { (ask("127.0.0.70", "sentry.io.").await == 7200).then_some(()) }).await;
    let m = server.render_metrics();
    assert!(
        metric(&m, "warren_blocked_ttl_extended_total") >= 2.0,
        "{m}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
