//! pg-querylog schema v3 analytics (rollups, `trends`, `upstreams`, `new_domains`, upstream
//! failure events) against a real `postgres:18-alpine` in docker. Prints SKIPPED and passes
//! when docker is unavailable.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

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
    docker_pg_with(false)
}

/// `restartable`: no `--rm` and a fixed host port, so `docker stop` / `docker start` keep both.
fn docker_pg_with(restartable: bool) -> Option<Pg> {
    let ok = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("SKIPPED pg_analytics: docker is not available");
        return None;
    }
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let name = format!(
        "warren-pgana-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let publish = if restartable {
        let p = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        format!("127.0.0.1:{p}:5432")
    } else {
        "127.0.0.1::5432".to_string()
    };
    let out = std::process::Command::new("docker")
        .args([
            "run",
            "-d",
            if restartable { "--restart=no" } else { "--rm" },
            "--name",
            &name,
            "-e",
            "POSTGRES_PASSWORD=pw",
            "-e",
            "POSTGRES_USER=warren",
            "-e",
            "POSTGRES_DB=dns",
            "-p",
            &publish,
            "postgres:18-alpine",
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

fn write_cfg(d: &Path, body: &Value) -> PathBuf {
    let p = d.join("config.json");
    std::fs::write(&p, serde_json::to_string_pretty(body).unwrap()).unwrap();
    p
}

async fn call(d: &Path, method: &str, params: Value) -> anyhow::Result<Value> {
    warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "pglog", "method": method, "params": params}),
    )
    .await
}

async fn start(d: &Path, cfg: &Value) -> Arc<Server> {
    let path = write_cfg(d, cfg);
    warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_querylog_rollups_trends_upstreams_new_domains() {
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
    let d = tmpdir("pg-analytics");
    std::fs::write(d.join("pgpass"), "pw\n").unwrap();
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    // A dead UDP upstream next to the live one: race_all keeps answering, the dead one emits
    // `upstream-failed` events that the plugin stores.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let cfg = json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{up}"), format!("udp://{dead}")], "timeout_ms": 300 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "plugins": [{
            "name": "pglog", "path": build_plugin("pg-querylog"),
            "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
            "secrets": { "password": { "file": d.join("pgpass") } },
            "hooks": { "log": { "batch_size": 50, "flush_ms": 200 }, "rules": { "interval_secs": 3600 } },
            "limits": { "bg_timeout_ms": 20000 },
            "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": "qlog", "retention_days": 7, "rollup_retention_days": 120 },
        }],
    });
    let server = start(&d, &cfg).await;
    let dns = server.dns_addrs[0];
    for i in 0..6 {
        query_rcode(dns, &format!("live{i}.test")).await.unwrap();
    }
    let mut n = 0;
    for _ in 0..200 {
        n = psql(&pg, "SELECT count(*) FROM qlog")
            .parse::<u64>()
            .unwrap_or(0);
        if n >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(n >= 6, "rows {n}");
    // Upstream failures are persisted from events.
    let mut fails = 0;
    for _ in 0..100 {
        fails = psql(
            &pg,
            "SELECT count(*) FROM qlog_events WHERE kind = 'upstream-failed'",
        )
        .parse::<u64>()
        .unwrap_or(0);
        if fails > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fails > 0,
        "no upstream-failed events stored: {:?} metrics {}",
        call(&d, "status", Value::Null).await,
        server
            .render_metrics()
            .lines()
            .filter(|l| l.contains("upstream") || l.contains("event"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        psql(
            &pg,
            "SELECT value FROM qlog_meta WHERE key = 'schema_version'"
        ),
        "3"
    );

    // Synthetic history: 40 days, 3 clients, two upstreams, a rising and a falling name.
    psql(
        &pg,
        "INSERT INTO qlog (ts, client, qname, qtype, rcode, decision, rule, latency_us, stage, action, result, upstream)
         SELECT now() - (d || ' days')::interval - interval '1 hour',
                ('10.0.0.' || (1 + d % 3))::inet,
                CASE WHEN d < 7 THEN 'rising.test' ELSE 'falling.test' END, 1, 0, 'upstream:no error', u, 10000 + d * 100,
                'upstream', 'no error', CASE WHEN d % 5 = 0 THEN 'blocked' WHEN d % 2 = 0 THEN 'cached' ELSE 'allowed' END, u
         FROM generate_series(1, 40) d, (VALUES ('udp://a'), ('udp://b'), ('udp://a')) v(u)",
    );
    // Brand-new names for one client within one minute (a burst) plus an old, known name.
    psql(
        &pg,
        "INSERT INTO qlog (ts, client, qname, qtype, rcode, decision, latency_us, stage, action, result)
         SELECT date_trunc('minute', now()) - interval '2 minutes' + (g || ' ms')::interval, '10.0.0.9', 'iot' || g || '.cloud.test', 1, 0, 'upstream:no error', 5, 'upstream', 'no error',
                CASE WHEN g = 1 THEN 'blocked' ELSE 'allowed' END
         FROM generate_series(1, 12) g",
    );
    psql(
        &pg,
        "INSERT INTO qlog (ts, client, qname, qtype, rcode, decision, latency_us, stage, action, result) VALUES (now() - interval '3 days', '10.0.0.9', 'old.test', 1, 0, 'cache:hit', 1, 'cache', 'hit', 'cached'), (now() - interval '1 minute', '10.0.0.9', 'old.test', 1, 0, 'cache:hit', 1, 'cache', 'hit', 'cached')",
    );
    // The first rollup ran on connect already; rewind the watermark like a fresh install so the
    // backfill covers the synthetic history.
    psql(&pg, "DELETE FROM qlog_meta WHERE key = 'rollup_from'");
    let r = call(&d, "rollup", Value::Null).await.unwrap();
    assert!(
        r["hourly"].as_u64().unwrap() > 0 && r["seen"].as_u64().unwrap() > 0,
        "{r}"
    );
    // Idempotent: rerunning changes nothing.
    let before = psql(&pg, "SELECT sum(total) FROM qlog_hourly");
    call(&d, "rollup", Value::Null).await.unwrap();
    assert_eq!(psql(&pg, "SELECT sum(total) FROM qlog_hourly"), before);
    assert_eq!(before, psql(&pg, "SELECT count(*) FROM qlog"));

    // trends 30d by day: per-day buckets, ratios, per-client lines, movers.
    let t = call(&d, "trends", json!({"range": "30d", "bucket": "day"}))
        .await
        .unwrap();
    let series = t["series"].as_array().unwrap();
    assert!(series.len() >= 28, "{t}");
    let day = series
        .iter()
        .find(|b| b["total"] == 3)
        .expect("a synthetic day");
    assert!(
        day["blocked_pct"].as_f64().is_some() && day["clients"] == 1 && day["domains"] == 1,
        "{day}"
    );
    assert!(t["totals"]["clients"].as_u64().unwrap() >= 4, "{t}");
    assert_eq!(
        t["clients"].as_array().unwrap().len(),
        5.min(t["top_clients"].as_array().unwrap().len())
    );
    assert!(
        t["rising"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "rising.test" && m["change_pct"].is_null()),
        "{t}"
    );
    let t7 = call(&d, "trends", json!({"range": "7d"})).await.unwrap();
    assert_eq!(t7["rising"][0]["name"], "rising.test", "{t7}");
    assert_eq!(t7["falling"][0]["name"], "falling.test", "{t7}");
    assert!(t7["falling"][0]["delta"].as_i64().unwrap() < 0);
    let tw = call(
        &d,
        "trends",
        json!({"range": "90d", "bucket": "week", "clients": "10.0.0.1,10.0.0.2"}),
    )
    .await
    .unwrap();
    assert_eq!(
        tw["clients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["client"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["10.0.0.1", "10.0.0.2"]
    );
    assert!(
        tw["series"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["t"].as_i64().unwrap() % 86_400_000 == 0)
    );
    assert!(call(&d, "trends", json!({"bucket": "hour"})).await.is_err());
    assert!(
        call(&d, "trends", json!({"range": "7d'; drop"}))
            .await
            .is_err()
    );

    // upstreams: wins (race winners) and percentiles from the histogram rollup.
    let u = call(&d, "upstreams", json!({"range": "30d"}))
        .await
        .unwrap();
    let ups = u["upstreams"].as_array().unwrap();
    let a = ups.iter().find(|x| x["upstream"] == "udp://a").unwrap();
    let b = ups.iter().find(|x| x["upstream"] == "udp://b").unwrap();
    assert!(
        a["wins"].as_i64().unwrap() == 2 * b["wins"].as_i64().unwrap(),
        "{u}"
    );
    assert!(a["win_share"].as_f64().unwrap() > b["win_share"].as_f64().unwrap());
    let p50 = a["p50_ms"].as_f64().unwrap();
    assert!((10.0..=15.0).contains(&p50), "{a}");
    assert!(a["p99_ms"].as_f64().unwrap() >= p50);
    assert_eq!(u["bucket"], "day");
    let u24 = call(&d, "upstreams", Value::Null).await.unwrap();
    let dead_label = format!("udp://{dead}");
    let dead_row = u24["upstreams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["upstream"] == dead_label.as_str())
        .unwrap_or_else(|| panic!("{u24}"));
    assert!(dead_row["failures"].as_i64().unwrap() >= 1, "{dead_row}");

    // new_domains: exact first-seen per client, burst flag, result of the first query.
    let nd = call(
        &d,
        "new_domains",
        json!({"client": "10.0.0.9", "since": now_ms() - 3_600_000, "burst": 10}),
    )
    .await
    .unwrap();
    let rows = nd["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 12, "{nd}");
    assert!(
        rows.iter()
            .all(|r| r["burst"] == true && r["client"] == "10.0.0.9")
    );
    assert!(
        !rows.iter().any(|r| r["name"] == "old.test"),
        "old.test is not new"
    );
    assert_eq!(
        rows.iter()
            .find(|r| r["name"] == "iot1.cloud.test")
            .unwrap()["result"],
        "blocked"
    );
    let nd = call(
        &d,
        "new_domains",
        json!({"result": "blocked", "domain": "cloud", "limit": 5}),
    )
    .await
    .unwrap();
    assert_eq!(nd["rows"].as_array().unwrap().len(), 1, "{nd}");
    assert!(
        call(&d, "new_domains", json!({"client": "x"}))
            .await
            .is_err()
    );

    // Rollup retention is longer than raw retention: 30-day-old rollups survive a raw prune.
    call(&d, "prune", Value::Null).await.unwrap();
    assert!(
        psql(
            &pg,
            "SELECT count(*) FROM qlog_hourly WHERE hour < now() - interval '20 days'"
        )
        .parse::<u64>()
        .unwrap()
            > 0
    );
    psql(
        &pg,
        "UPDATE qlog_hourly SET hour = hour - interval '200 days' WHERE hour < now() - interval '35 days'",
    );
    let r = call(&d, "rollup", Value::Null).await.unwrap();
    assert!(r["pruned"].as_u64().unwrap() > 0, "{r}");

    // Migration is idempotent across restarts.
    server.shutdown().await;
    let server = start(&d, &cfg).await;
    call(&d, "rollup", Value::Null).await.unwrap();
    assert_eq!(
        psql(
            &pg,
            "SELECT value FROM qlog_meta WHERE key = 'schema_version'"
        ),
        "3"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// `hooks.log.spool_max_mb`: with the database unreachable mid-run, failed batches go to the
/// on-disk spool (shown in `/status` and metrics) and are replayed in order on reconnect.
#[tokio::test(flavor = "multi_thread")]
async fn pg_querylog_spools_while_db_down_and_replays() {
    let Some(pg) = docker_pg_with(true) else {
        return;
    };
    let ready = |pg: &Pg| {
        std::process::Command::new("docker")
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
            .is_ok_and(|r| r.status.success())
    };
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
    let d = tmpdir("pg-spool");
    std::fs::write(d.join("pgpass"), "pw\n").unwrap();
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let cfg = json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{up}")], "timeout_ms": 300 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "plugins": [{
            "name": "pglog", "path": build_plugin("pg-querylog"),
            "capabilities": { "allow_net": [format!("127.0.0.1:{}", pg.port)] },
            "secrets": { "password": { "file": d.join("pgpass") } },
            "hooks": { "log": { "batch_size": 20, "flush_ms": 100, "spool_max_mb": 1, "spool_retry_secs": 1 }, "rules": { "interval_secs": 3600 } },
            "limits": { "bg_timeout_ms": 5000 },
            "config": { "host": "127.0.0.1", "port": pg.port, "db": "dns", "user": "warren", "table": "qlog", "connect_timeout_ms": 500 },
        }],
    });
    let server = start(&d, &cfg).await;
    let dns = server.dns_addrs[0];
    // Tolerant: the table only exists after the first batch.
    let count = |pg: &Pg| {
        let o = std::process::Command::new("docker")
            .args([
                "exec",
                &pg.name,
                "psql",
                "-U",
                "warren",
                "-d",
                "dns",
                "-tAc",
                "SELECT count(*) FROM qlog WHERE qname LIKE 'spool%'",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
    };
    for i in 0..5 {
        query_rcode(dns, &format!("spool-before{i}.test"))
            .await
            .unwrap();
    }
    for _ in 0..200 {
        if count(&pg) >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(count(&pg), 5);

    // Database goes away mid-run (stopped: connects are refused).
    assert!(
        std::process::Command::new("docker")
            .args(["stop", "-t", "5", &pg.name])
            .status()
            .unwrap()
            .success()
    );
    for i in 0..30 {
        query_rcode(dns, &format!("spool-down{i}.test"))
            .await
            .unwrap();
    }
    let spool = d.join("plugins/pglog/log-spool.jsonl");
    let mut st = Value::Null;
    for _ in 0..200 {
        st =
            serde_json::to_value(warren::plugins::spool::statuses().get("pglog").cloned()).unwrap();
        if st["events"].as_u64().unwrap_or(0) >= 30 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(st["events"], 30, "{st}");
    assert!(st["last_error"].is_string(), "{st}");
    assert!(spool.exists());
    let m = warren::metrics::global().render_basic(&[], "h", 0);
    assert!(
        m.contains("warren_plugin_log_spool_events{plugin=\"pglog\"} 30"),
        "{m}"
    );

    // Back up: spool replays (oldest first), then new events follow.
    assert!(
        std::process::Command::new("docker")
            .args(["start", &pg.name])
            .status()
            .unwrap()
            .success()
    );
    for i in 0..120 {
        if ready(&pg) {
            break;
        }
        assert!(i < 119, "postgres did not come back");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    for i in 0..3 {
        query_rcode(dns, &format!("spool-after{i}.test"))
            .await
            .unwrap();
    }
    for _ in 0..300 {
        if count(&pg) >= 38 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(count(&pg), 38, "all rows, none lost or duplicated");
    let st = serde_json::to_value(warren::plugins::spool::statuses()["pglog"].clone()).unwrap();
    assert_eq!(st["events"], 0, "{st}");
    assert!(st["replayed"].as_u64().unwrap() >= 30, "{st}");
    assert!(!spool.exists());
    // Order preserved: every "down" row is older than every "after" row.
    let ok = psql(
        &pg,
        "SELECT (SELECT max(ts) FROM qlog WHERE qname LIKE 'spool-down%') <= (SELECT min(ts) FROM qlog WHERE qname LIKE 'spool-after%')",
    );
    assert_eq!(ok, "t");
    server.shutdown().await;
}
