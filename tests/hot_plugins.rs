//! v0.2 hot-hook plugin tests with real DNS queries: request.filter, request.resolve,
//! request.block, response.post, filters, failure policy, circuit breaker, dns.resolve
//! recursion guard, wasi:sockets allowlist, and a hot-call latency bench.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::rr::RecordType;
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
        "upstream": { "servers": [format!("udp://{upstream}")], "timeout_ms": 500 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "rewrites": [ { "name": "static.test", "answer": "10.0.0.1" } ],
        "blocking": {
            "lists": { "bl": { "path": d.join("bl.txt") } },
            "groups": [ { "name": "lan", "clients": ["127.0.0.0/8"], "lists": ["bl"] } ]
        },
        "plugins": plugins,
    })
}

fn probe(name: &str, config: Value, extra: Value) -> Value {
    let mut p = json!({
        "name": name,
        "path": build_plugin("hotprobe"),
        "limits": { "memory_mb": 16, "hot_timeout_us": 20000, "instances": 2 },
        "config": config,
    });
    if let (Some(o), Some(e)) = (p.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    p
}

async fn start(d: &Path, cfg: &Value) -> Arc<Server> {
    std::fs::write(d.join("bl.txt"), "listed.test\n").unwrap();
    let path = write_cfg(d, cfg);
    Server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap()
}

fn metric(m: &str, prefix: &str) -> f64 {
    m.lines()
        .find_map(|l| {
            l.strip_prefix(prefix)
                .map(|v| v.trim().parse::<f64>().unwrap())
        })
        .unwrap_or(0.0)
}

async fn explain(s: &Server, name: &str) -> String {
    let e = s
        .resolver
        .explain(name, RecordType::A, "127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    serde_json::to_string(&e).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_hook_changes_answers_and_shows_in_explain() {
    let d = tmpdir("hot-hooks");
    let up = fake_upstream_ips(&["203.0.113.7", "203.0.113.8"]).await;
    let cfg = probe(
        "probe",
        json!({
            "filter": { "dropme.test": "drop", "refuseme.test": "refuse", "nx.test": "rcode:3" },
            "resolve": { "plugin.test": "10.7.7.7", "static.test": "10.9.9.9" },
            "block": { "bad.test": "block", "listed.test": "allow" },
            "post_ttl": 7,
            "post_drop_ip": "203.0.113.8",
        }),
        json!({}),
    );
    let server = start(&d, &base(&d, up, json!([cfg]))).await;
    let dns = server.dns_addrs[0];

    // request.filter
    assert!(
        query_rcode(dns, "dropme.test").await.is_none(),
        "drop = no reply"
    );
    assert_eq!(
        query_rcode(dns, "refuseme.test").await.unwrap().0,
        "Query Refused"
    );
    assert_eq!(
        query_rcode(dns, "nx.test").await.unwrap().0,
        "Non-Existent Domain"
    );
    assert!(
        explain(&server, "refuseme.test")
            .await
            .contains("plugin:probe:request.filter")
    );

    // request.resolve (TTL 7 from response.post, which sees plugin answers too)
    assert_eq!(
        query_rcode(dns, "plugin.test").await.unwrap(),
        ("No Error".into(), vec![("10.7.7.7".into(), 7)])
    );
    let e = explain(&server, "plugin.test").await;
    assert!(
        e.contains("plugin:probe:request.resolve") && e.contains("10.7.7.7"),
        "{e}"
    );
    // Static rewrites run first (pipeline order): plugin never consulted for static.test.
    assert_eq!(
        query_rcode(dns, "static.test").await.unwrap().1[0].0,
        "10.0.0.1"
    );

    // request.block: block -> NXDOMAIN; allow overrides the built-in list.
    assert_eq!(
        query_rcode(dns, "bad.test").await.unwrap().0,
        "Non-Existent Domain"
    );
    assert!(
        explain(&server, "bad.test")
            .await
            .contains("plugin:probe:request.block")
    );
    assert_eq!(
        query_rcode(dns, "listed.test").await.unwrap().0,
        "No Error",
        "plugin allow beats blocklist"
    );

    // response.post on an upstream answer: ttl rewritten and one IP dropped.
    let (rc, ans) = query_rcode(dns, "upstream.test").await.unwrap();
    assert_eq!(rc, "No Error");
    assert_eq!(ans, vec![("203.0.113.7".to_string(), 7)]);
    let e = explain(&server, "upstream.test").await;
    assert!(
        e.contains("plugin:probe:response.post") && e.contains("2 -> 1 answers"),
        "{e}"
    );

    // plugin info exposes exports + filters.
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.info",
        json!({"name": "probe"}),
    )
    .await
    .unwrap();
    assert_eq!(v["api"], "0.2.0");
    assert!(v["exports"].as_array().unwrap().len() >= 5, "{v}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_prevent_wasm_calls() {
    let d = tmpdir("hot-filters");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let cfg = probe(
        "scoped",
        json!({ "filters": { "zones": ["inside.test"], "qtypes": [1], "clients": ["127.0.0.0/8"] },
                "resolve": { "a.inside.test": "10.1.1.1", "outside.test": "10.2.2.2" } }),
        json!({}),
    );
    let server = start(&d, &base(&d, up, json!([cfg]))).await;
    let dns = server.dns_addrs[0];
    assert_eq!(
        query_rcode(dns, "a.inside.test").await.unwrap().1[0].0,
        "10.1.1.1"
    );
    for _ in 0..5 {
        assert_eq!(
            query_rcode(dns, "outside.test").await.unwrap().1[0].0,
            "203.0.113.7",
            "filtered zone -> plugin not asked"
        );
    }
    // AAAA is filtered by qtype.
    let _ = query(dns, "b.inside.test", RecordType::AAAA).await;
    let m = server.render_metrics();
    let calls = metric(
        &m,
        r#"warren_plugin_calls_total{plugin="scoped",hook="request.resolve",result="ok"} "#,
    );
    let skipped = metric(
        &m,
        r#"warren_plugin_filtered_total{plugin="scoped",hook="request.resolve"} "#,
    );
    assert_eq!(calls, 1.0, "{m}");
    assert!(skipped >= 6.0, "5 zone misses + 1 qtype miss: {m}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn timeout_fail_open_vs_fail_closed_and_breaker() {
    let d = tmpdir("hot-policy");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let lim = json!({ "limits": { "memory_mb": 16, "hot_timeout_us": 2000, "instances": 1, "breaker_failures": 3, "breaker_secs": 60 } });
    let mut open = probe(
        "open",
        json!({ "filters": { "zones": ["open.test"] }, "spin": ["spin.open.test"] }),
        lim.clone(),
    );
    open["failure"] = json!("fail_open");
    let mut closed = probe(
        "closed",
        json!({ "filters": { "zones": ["closed.test"] }, "spin": ["spin.closed.test"] }),
        lim,
    );
    closed["failure"] = json!("fail_closed");
    let server = start(&d, &base(&d, up, json!([open, closed]))).await;
    let dns = server.dns_addrs[0];

    // fail_open: the spinning plugin is cut off at hot_timeout and the query continues upstream.
    let t = Instant::now();
    assert_eq!(
        query_rcode(dns, "spin.open.test").await.unwrap().1[0].0,
        "203.0.113.7"
    );
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "hot timeout must bound the call: {:?}",
        t.elapsed()
    );
    assert!(
        explain(&server, "spin.open.test")
            .await
            .contains("error_fail_open")
    );
    // fail_closed: SERVFAIL.
    assert_eq!(
        query_rcode(dns, "spin.closed.test").await.unwrap().0,
        "Server Failure"
    );
    assert!(
        explain(&server, "spin.closed.test")
            .await
            .contains("fail_closed")
    );

    // Breaker: the 3rd consecutive failure per plugin opens it (2 calls so far each).
    assert_eq!(
        query_rcode(dns, "spin.open.test").await.unwrap().1[0].0,
        "203.0.113.7"
    );
    assert_eq!(
        query_rcode(dns, "spin.closed.test").await.unwrap().0,
        "Server Failure"
    );
    let m = server.render_metrics();
    let timeouts = |p: &str, m: &str| {
        metric(
            m,
            &format!(
                r#"warren_plugin_calls_total{{plugin="{p}",hook="request.resolve",result="timeout"}} "#
            ),
        )
    };
    assert_eq!(timeouts("open", &m), 3.0, "{m}");
    assert_eq!(timeouts("closed", &m), 3.0, "{m}");
    assert_eq!(
        metric(&m, r#"warren_plugin_breaker_trips_total{plugin="closed"} "#),
        1.0,
        "{m}"
    );
    assert_eq!(
        metric(&m, r#"warren_plugin_breaker_trips_total{plugin="open"} "#),
        1.0,
        "{m}"
    );
    let t = Instant::now();
    assert_eq!(
        query_rcode(dns, "x.closed.test").await.unwrap().0,
        "Server Failure",
        "breaker open + fail_closed"
    );
    assert_eq!(
        query_rcode(dns, "x.open.test").await.unwrap().1[0].0,
        "203.0.113.7",
        "breaker open + fail_open"
    );
    assert!(t.elapsed() < Duration::from_secs(1));
    let m = server.render_metrics();
    assert_eq!(timeouts("closed", &m), 3.0, "breaker skips WASM");
    // With the breaker open every hook of the plugin is skipped; fail_closed already
    // answers at the first one (request.filter).
    assert!(
        m.lines().any(
            |l| l.starts_with(r#"warren_plugin_calls_total{plugin="closed""#)
                && l.contains(r#"result="breaker_open""#)
        ),
        "{m}"
    );
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.info",
        json!({"name": "closed"}),
    )
    .await
    .unwrap();
    assert_eq!(v["breaker"]["open"], true, "{v}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_resolve_goes_through_pipeline_without_reentering_plugins() {
    let d = tmpdir("hot-dns");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    // alias.test -> dns.resolve("static.test") -> static rewrite 10.0.0.1.
    // loop.test -> dns.resolve("loop.test"): with the guard, the inner lookup skips plugins
    // and goes upstream instead of recursing forever.
    let cfg = probe(
        "dnsy",
        json!({ "resolve_via_dns": { "alias.test": "static.test", "loop.test": "loop.test", "nocap.test": "static.test" } }),
        json!({ "capabilities": { "dns_resolve": true } }),
    );
    let mut nocap = probe(
        "nocap",
        json!({ "filters": { "zones": ["nocap.test"] }, "resolve_via_dns": { "nocap.test": "static.test" } }),
        json!({}),
    );
    nocap["limits"]["hot_timeout_us"] = json!(20000);
    let server = start(&d, &base(&d, up, json!([nocap, cfg]))).await;
    let dns = server.dns_addrs[0];
    assert_eq!(
        query_rcode(dns, "alias.test").await.unwrap().1,
        vec![("10.0.0.1".to_string(), 300)]
    );
    assert_eq!(
        query_rcode(dns, "loop.test").await.unwrap().1[0].0,
        "203.0.113.7"
    );
    // Without the capability the import returns an error (TXT dns-error record, no A).
    let m = query(dns, "nocap.test", RecordType::A).await.unwrap();
    assert!(
        m.answers.iter().any(|r| r
            .data
            .to_string()
            .contains("dns_resolve capability not enabled")),
        "{m:?}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn sockets_outside_allow_net_are_denied() {
    let d = tmpdir("hot-net");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok.local_addr().unwrap();
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other.local_addr().unwrap();
    let cap = json!({ "capabilities": { "allow_net": [ok_addr.to_string()] }, "hooks": { "rules": { "interval_secs": 1 } } });
    let allowed = probe(
        "allowed",
        json!({ "connect": ok_addr.to_string(), "filters": { "zones": ["none.invalid"] } }),
        cap.clone(),
    );
    let denied = probe(
        "denied",
        json!({ "connect": other_addr.to_string(), "filters": { "zones": ["none.invalid"] } }),
        cap,
    );
    let nonet = probe(
        "nonet",
        json!({ "connect": ok_addr.to_string(), "filters": { "zones": ["none.invalid"] } }),
        json!({ "hooks": { "rules": { "interval_secs": 1 } } }),
    );
    let server = start(&d, &base(&d, up, json!([allowed, denied, nonet]))).await;
    let st = server.providers.clone();
    wait_for(|| {
        ["allowed", "denied", "nonet"].iter().all(|n| {
            st.get(&format!("plugin:{n}"))
                .is_some_and(|s| s.last_attempt_unix.is_some())
        })
    })
    .await;
    assert_eq!(
        st.get("plugin:allowed").unwrap().state,
        "ok",
        "{:?}",
        st.get("plugin:allowed")
    );
    let e = st.get("plugin:denied").unwrap().last_error.unwrap();
    assert!(e.contains("connect"), "{e}");
    let e = st.get("plugin:nonet").unwrap().last_error.unwrap();
    assert!(e.contains("connect"), "{e}");
    // The allowed listener saw the connection.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), ok.accept())
            .await
            .is_ok()
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// Added latency of one hot hook call (trivial plugin, pooled instance), measured around
/// `HotPlugin::resolve` in-process. Prints p50/p99; asserts a generous bound so slow CI
/// runners pass while a per-call instantiation regression (~ms) would still fail.
#[tokio::test(flavor = "multi_thread")]
async fn hot_call_latency_bench() {
    let d = tmpdir("hot-bench");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let cfg = probe(
        "bench",
        json!({ "resolve": { "hit.test": "10.7.7.7" } }),
        json!({}),
    );
    let server = start(&d, &base(&d, up, json!([cfg]))).await;
    let set = server.resolver.plugin_hot_set().get();
    let p = set[0].hot().unwrap();
    let q = warren::plugins::hot::Query {
        name: "miss.test".into(),
        qtype: 1,
        client: "127.0.0.1".into(),
        group: None,
    };
    for _ in 0..200 {
        let _ = p.resolve(&q).await;
    }
    let mut samples = Vec::with_capacity(5000);
    for _ in 0..5000 {
        let t = Instant::now();
        let r = p.resolve(&q).await;
        samples.push(t.elapsed());
        assert!(matches!(r, warren::plugins::hot::Hot::Ok(_)));
    }
    samples.sort();
    let p50 = samples[samples.len() / 2];
    let p99 = samples[samples.len() * 99 / 100];
    println!(
        "hot request.resolve added latency: p50 {:?}, p99 {:?} (n={})",
        p50,
        p99,
        samples.len()
    );
    assert!(p50 < Duration::from_millis(1), "p50 {p50:?}");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn rebinding_plugin_strips_private_answers() {
    let d = tmpdir("ref-rebinding");
    let up = fake_upstream_ips(&["192.168.1.5", "203.0.113.7"]).await;
    let p = json!({
        "name": "rebinding",
        "path": build_plugin("rebinding"),
        "config": { "allowed_domains": ["home.arpa"] },
    });
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    assert_eq!(
        query_rcode(dns, "evil.example")
            .await
            .unwrap()
            .1
            .iter()
            .map(|x| x.0.clone())
            .collect::<Vec<_>>(),
        ["203.0.113.7"]
    );
    let e = explain(&server, "evil.example").await;
    assert!(e.contains("plugin:rebinding:response.post"), "{e}");
    // Allowed zone keeps private IPs.
    assert_eq!(query_rcode(dns, "nas.home.arpa").await.unwrap().1.len(), 2);
    // Filters: TXT never enters WASM.
    let _ = query(dns, "evil.example", RecordType::TXT).await;
    let m = server.render_metrics();
    assert!(
        metric(
            &m,
            r#"warren_plugin_filtered_total{plugin="rebinding",hook="response.post"} "#
        ) >= 1.0,
        "{m}"
    );
    assert!(
        metric(&m, r#"warren_plugin_stripped_total{plugin="rebinding"} "#) >= 1.0,
        "{m}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn failover_a_answers_only_healthy_ips() {
    let d = tmpdir("ref-failover");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    // One listening "backend" on 127.0.0.2 and one dead on 127.0.0.3, same port.
    let live = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = live.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = live.accept().await {
            drop(s);
        }
    });
    let p = json!({
        "name": "failover",
        "path": build_plugin("failover-a"),
        "hooks": { "rules": { "interval_secs": 1 } },
        "capabilities": { "kv": true, "allow_net": [format!("127.0.0.2:{port}"), format!("127.0.0.3:{port}")] },
        "config": { "names": { "svc.test": ["127.0.0.3", "127.0.0.2"] }, "check_port": port, "check_timeout_ms": 300, "ttl": 5 },
    });
    let server = start(&d, &base(&d, up, json!([p]))).await;
    let dns = server.dns_addrs[0];
    let st = server.providers.clone();
    wait_for(|| st.get("plugin:failover").is_some_and(|s| s.state == "ok")).await;
    assert_eq!(
        query_rcode(dns, "svc.test").await.unwrap().1,
        vec![("127.0.0.2".to_string(), 5)]
    );
    assert!(
        explain(&server, "svc.test")
            .await
            .contains("plugin:failover:request.resolve")
    );
    // Unconfigured names pass through (filters: not even entered).
    assert_eq!(
        query_rcode(dns, "other.test").await.unwrap().1[0].0,
        "203.0.113.7"
    );
    let kv = std::fs::read_to_string(d.join("plugins/failover/kv.json")).unwrap();
    assert!(
        kv.contains("\"health/127.0.0.3\":\"down\"") && kv.contains("\"health/127.0.0.2\":\"up\""),
        "{kv}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
