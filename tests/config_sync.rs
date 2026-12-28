//! Peer config sync e2e: two warren instances on localhost ports (`cluster.sync`).
//! Edit A -> B converges with its `local.jsonc` untouched; concurrent edits -> conflict, no
//! clobber; manual mode -> no automatic push; pull and forced push resolve.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;

const PEER: &str = "peer-secret-token";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("warren-sync-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("cfg")).unwrap();
    d
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

const SHARED: &str = r#"// shared config (comment must survive sync)
{
  "upstream": { "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 },
  "cache": { "enabled": false },
  "rewrites": [ { "name": "nas.lan", "answer": "10.0.0.5" } ],
  "api": { "tokens": [ { "name": "peer", "role": "admin", "secret": { "file": "peer.token" } } ] },
  "cluster": { "peer_token_file": "peer.token", "interval_secs": 3600, "sync": { "debounce_ms": 100 } }
}
"#;

/// Node with config dir `<d>/cfg` = `10-shared.jsonc` + `local.jsonc`.
fn write_node(d: &Path, name: &str, port: u16, peer_port: u16, mode: &str) {
    std::fs::write(d.join("cfg/peer.token"), format!("{PEER}\n")).unwrap();
    std::fs::write(d.join("cfg/10-shared.jsonc"), SHARED).unwrap();
    std::fs::write(
        d.join("cfg/local.jsonc"),
        format!(
            r#"// {name} only
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:{port}", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "cluster": {{ "node_name": "{name}", "peers": ["http://127.0.0.1:{peer_port}"], "sync": {{ "mode": "{mode}" }} }}
}}
"#,
            d = d.display()
        ),
    )
    .unwrap();
}

async fn start(d: &Path) -> Arc<Server> {
    let p = d.join("cfg");
    warren::server::start(Config::load(&p).unwrap(), Some(p))
        .await
        .unwrap()
}

struct Pair {
    a: Arc<Server>,
    b: Arc<Server>,
    da: PathBuf,
    db: PathBuf,
}

async fn pair(tag: &str, mode_a: &str, mode_b: &str) -> Pair {
    pair_with_config(tag, mode_a, mode_b, "").await
}

async fn pair_with_config(tag: &str, mode_a: &str, mode_b: &str, extra: &str) -> Pair {
    let (da, db) = (tmpdir(&format!("{tag}-a")), tmpdir(&format!("{tag}-b")));
    let (pa, pb) = (free_port(), free_port());
    write_node(&da, "alpha", pa, pb, mode_a);
    write_node(&db, "beta", pb, pa, mode_b);
    if !extra.is_empty() {
        for d in [&da, &db] {
            std::fs::write(d.join("cfg/20-extra.jsonc"), extra).unwrap();
        }
    }
    let a = start(&da).await;
    let b = start(&db).await;
    Pair { a, b, da, db }
}

async fn api(s: &Server, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let url = format!("http://{}/api/v1{path}", s.http_addr.unwrap());
    let c = reqwest::Client::new();
    let mut r = c.request(method.parse().unwrap(), &url).bearer_auth(PEER);
    if let Some(b) = body {
        r = r
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let resp = r.send().await.unwrap();
    let st = resp.status().as_u16();
    let t = resp.text().await.unwrap();
    (st, serde_json::from_str(&t).unwrap_or(Value::Null))
}

async fn add_rewrite(s: &Server, name: &str, ip: &str) -> u16 {
    let (status, mut document) = api(s, "GET", "/rewrites/config", None).await;
    assert_eq!(status, 200, "{document}");
    document["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": name, "answer": [ip]}));
    api(s, "PUT", "/rewrites", Some(document)).await.0
}

fn has(s: &Server, name: &str) -> bool {
    s.resolver.config().rewrites.iter().any(|r| r.name == name)
}

async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..60 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

fn local(d: &Path) -> String {
    std::fs::read_to_string(d.join("cfg/local.jsonc")).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticated_parity_warms_backup_from_master() {
    // VRRP state is per process. Run the MASTER in a separate process with its
    // own restored role and use only the loopback fake DNS server on both nodes.
    let upstream = common::fake_upstream().await;
    let (a, b) = (tmpdir("warm-a"), tmpdir("warm-b"));
    let (pa, pb) = (free_port(), free_port());
    for (dir, role, port, peer) in [(&a, "MASTER", pa, pb), (&b, "BACKUP", pb, pa)] {
        write_node(dir, role, port, peer, "off");
        std::fs::write(
            dir.join("vrrp_state.json"),
            json!({"state":role}).to_string(),
        )
        .unwrap();
        std::fs::write(dir.join("cfg/other.token"), "other-admin").unwrap();
        let shared = SHARED.replace("127.0.0.1:9", &upstream.to_string());
        std::fs::write(dir.join("cfg/10-shared.jsonc"), shared).unwrap();
        std::fs::write(dir.join("cfg/20-extra.jsonc"), r#"{
          "upstream":{"dnssec_check":{"enabled":false}},
          "api":{"tokens":[{"name":"other","role":"admin","secret":{"file":"other.token"}}]},
          "cache":{"enabled":true,"predictive":{"enabled":true,"share_popularity":true,"lead_secs":0}},
          "querylog":{"exclude_domains":["secret.example.com"]},
          "stats":{"system":{"domains":["health.example.com"]}}
        }"#).unwrap();
    }
    let mut master = tokio::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .env_remove("WARREN_CONFIG")
        .env_remove("WARREN_SOCKET")
        .arg("-c")
        .arg(a.join("cfg"))
        .arg("serve")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    assert!(eventually(|| std::net::TcpStream::connect(("127.0.0.1", pa)).is_ok()).await);
    let client = reqwest::Client::new();
    let status = client
        .get(format!("http://127.0.0.1:{pa}/api/v1/status"))
        .bearer_auth(PEER)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let status: Value = serde_json::from_str(&status).unwrap();
    let dns = status["dns_listen"][0].as_str().unwrap().parse().unwrap();
    for name in [
        "popular.example.com",
        "a.secret.example.com",
        "health.example.com",
    ] {
        for _ in 0..3 {
            assert_eq!(common::query_a(dns, name).await, ["203.0.113.7"]);
        }
    }
    let url = format!("http://127.0.0.1:{pa}/api/v1/cluster/parity");
    let request = |token| client.get(format!("{url}?warm=1")).bearer_auth(token);
    assert_eq!(request("other-admin").send().await.unwrap().status(), 403);
    let plain = client
        .get(&url)
        .bearer_auth(PEER)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!plain.contains("example.com"));
    let snapshot = request(PEER).send().await.unwrap().text().await.unwrap();
    let body: Value = serde_json::from_str(&snapshot).unwrap();
    assert_eq!(
        body["warm"],
        json!([{"name":"popular.example.com","qtype":"A"}]),
        "{snapshot}"
    );
    let backup = start(&b).await;
    assert!(
        eventually(|| backup.resolver.cache_diagnostics()["refresh_ok"] == 1).await,
        "{:?}",
        api(&backup, "GET", "/readiness", None).await
    );
    assert_eq!(
        common::query_a(backup.dns_addrs[0], "popular.example.com").await,
        ["203.0.113.7"]
    );
    let diag = backup.resolver.cache_diagnostics();
    assert_eq!(diag["predictive_hits"], 1, "{diag}");
    assert_eq!(diag["misses"], 0);
    // A fresh resolver has a full standby bucket. Even a credentialed peer
    // cannot supply routes, send local-policy exclusions or override rewrites.
    let mut cfg = backup.resolver.config();
    cfg.forwarders.push(warren::config::ForwarderConfig {
        zone: "split.example.com".into(),
        adguard: None,
        servers: vec![format!("udp://{upstream}")],
    });
    let mut group = warren::config::GroupConfig::new("local-policy");
    group.block.push("blocked.example.com".into());
    cfg.blocking.groups.push(group);
    let local = warren::pipeline::Resolver::new(&cfg).unwrap();
    assert!(local.wants_popularity());
    for name in [
        "bad|A.example.com",
        "host.lan",
        "split.example.com",
        "blocked.example.com",
        "health.example.com",
        "secret.example.com",
    ] {
        let hint = serde_json::from_value(json!({"name":name,"qtype":"A"})).unwrap();
        local.warm_from_peer(&[hint]);
    }
    assert!(
        serde_json::from_value::<warren::pipeline::WarmHint>(
            json!({"name":"valid.example.com","qtype":"A","route":"custom"})
        )
        .is_err()
    );
    assert_eq!(local.cache_diagnostics()["predictive_prefetch"], 0);
    local.warm_from_peer(&[serde_json::from_value(body["warm"][0].clone()).unwrap()]);
    assert_eq!(local.cache_diagnostics()["predictive_prefetch"], 1);
    assert!(
        !api(&backup, "GET", "/readiness", None)
            .await
            .1
            .to_string()
            .contains("popular.example.com")
    );
    backup.shutdown().await;
    master.kill().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn readiness_checks_live_rewrites_without_disclosing_names() {
    use warren::rewrite::{RewriteRule, RewriteTarget};

    let (a, b) = (tmpdir("ready-a"), tmpdir("ready-b"));
    let (pa, pb) = (free_port(), free_port());
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    for (dir, name, port, peer) in [(&a, "a", pa, pb), (&b, "b", pb, pa)] {
        write_node(dir, name, port, peer, "off");
        std::fs::write(dir.join("cfg/other.token"), "other-admin").unwrap();
        let shared = SHARED
            .replace("3600", "5")
            .replace("127.0.0.1:9", &upstream.local_addr().unwrap().to_string());
        std::fs::write(dir.join("cfg/10-shared.jsonc"), shared).unwrap();
        std::fs::write(
            dir.join("cfg/20-extra.jsonc"),
            r#"{
            "upstream":{"dnssec_check":{"enabled":false}},
            "api":{"tokens":[{"name":"other","role":"admin","secret":{"file":"other.token"}}]},
            "rewrites":[{"name":"*.private.test","answer":"10.1.1.1","ttl":60}]
        }"#,
        )
        .unwrap();
    }
    let a = start(&a).await;
    let b = start(&b).await;
    let client = reqwest::Client::new();
    let base = format!("http://{}", b.http_addr.unwrap());
    assert_eq!(
        client
            .get(format!("{base}/api/v1/readiness"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let other = |path| {
        client
            .get(format!("{base}/api/v1/{path}"))
            .bearer_auth("other-admin")
    };
    assert_eq!(other("cluster/parity").send().await.unwrap().status(), 403);
    assert_eq!(other("readiness").send().await.unwrap().status(), 200);
    let docker = a.resolver.rewrites().sink("docker");
    let publish = |ip: &str, ttl| {
        docker.publish(vec![RewriteRule {
            pattern: "docker.private.test".into(),
            target: RewriteTarget::Answer {
                ips: vec![ip.parse().unwrap()],
                ttl,
            },
            view: Default::default(),
        }])
    };
    let wait = async |expected: &str| {
        for _ in 0..140 {
            let (code, body) = api(&b, "GET", "/readiness", None).await;
            assert_eq!(code, 200);
            if body["parity"]["status"] == expected {
                assert!(!body.to_string().contains("private.test"));
                return body;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "no {expected}: {:?}",
            api(&b, "GET", "/readiness", None).await
        );
    };
    publish("10.1.1.2", 60);
    let mismatch = wait("mismatch").await;
    assert_eq!(mismatch["ready"], false);
    assert_eq!(mismatch["parity"]["wildcards"], 1);
    assert_eq!(mismatch["parity"]["peers"][0]["drift"], false);
    publish("10.1.1.1", 90);
    assert_eq!(wait("ttl_only").await["ready"], true);
    a.providers
        .failed("docker", &anyhow::anyhow!("private.test unreachable"));
    publish("10.1.1.1", 60);
    let report = wait("match").await;
    assert_eq!(report["current"]["peers_unhealthy"], 1);
    assert_eq!(report["ready"], false);
    assert!(
        report["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "rewrite_mismatch" && i["recovered_at_ms"].is_number())
    );
    assert!(
        !api(&a, "GET", "/cluster/parity", None)
            .await
            .1
            .to_string()
            .contains("private.test")
    );
    assert_eq!(
        upstream.recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_tracks_peer_health_after_agreement() {
    let p = pair("health", "manual", "manual").await;
    let client = reqwest::Client::new();
    let check = async |tracker: &mut warren::cluster::DriftTracker| {
        warren::cluster::check_once_with(&client, tracker, &p.b.resolver.config(), Some(&p.b.sync))
            .await;
        let (code, body) = api(&p.b, "GET", "/cluster/sync", None).await;
        assert_eq!(code, 200, "{body}");
        body["peers"][0].clone()
    };
    let mut tracker = Default::default();
    let agreed = check(&mut tracker).await;
    assert_eq!(agreed["status"], "in_sync");
    assert!(agreed["last_ok"].is_number());
    assert_eq!(add_rewrite(&p.a, "changed.lan", "10.0.0.8").await, 200);
    let drift = check(&mut tracker).await;
    assert_eq!(drift["status"], "drift", "{drift}");
    assert_eq!(drift["hash"], p.a.sync.hash());
    assert_eq!(drift["last_ok"], agreed["last_ok"]);
    assert!(drift["observed_at"].is_number());
    assert!(!has(&p.b, "changed.lan"));

    assert_eq!(add_rewrite(&p.b, "changed.lan", "10.0.0.8").await, 200);
    let (_, status) = api(&p.b, "GET", "/sync/status", None).await;
    assert_eq!(status["peers"][0]["status"], "unknown", "{status}");
    assert_eq!(check(&mut tracker).await["status"], "in_sync");
    p.a.shutdown().await;
    let failed = check(&mut tracker).await;
    assert_eq!(failed["status"], "error", "{failed}");
    assert!(failed["error"].is_string());
    assert!(failed["last_ok"].is_number());
    p.b.shutdown().await;
}

#[test]
fn lost_peers_survive_restart_but_standalone_is_quiet() {
    use warren::config_sync::ConfigSync;
    let d = tmpdir("lost");
    let path = d.join("cfg");
    std::fs::write(path.join("shared.jsonc"), SHARED).unwrap();
    std::fs::write(
        path.join("state.jsonc"),
        json!({"server":{"state_dir":d}}).to_string(),
    )
    .unwrap();
    let reload = |sync: &ConfigSync, reason| {
        let cfg = Config::load(&path).unwrap();
        sync.note_reload(&cfg, reason);
        serde_json::to_value(sync.status(&cfg)).unwrap()
    };
    let sync = ConfigSync::new(Some(path.clone()));
    let standalone = reload(&sync, "start");
    assert!(!sync.missing_peers());
    let overlay = path.join("local.jsonc");
    let peers = r#"{"cluster":{"peers":["http://127.0.0.1:9000"]}}"#;
    std::fs::write(&overlay, peers).unwrap();
    reload(&sync, "reload");
    sync.observe_peer("http://127.0.0.1:9000", &sync.hash());
    std::fs::remove_file(&overlay).unwrap();
    let lost = reload(&sync, "reload");
    assert_eq!(lost["missing_peers"], true, "{lost}");
    assert_eq!(standalone["missing_peers"], false);
    drop(sync);
    let restarted = ConfigSync::new(Some(path.clone()));
    assert_eq!(reload(&restarted, "start")["missing_peers"], true);
    assert!(restarted.missing_peers());
    std::fs::write(&overlay, peers).unwrap();
    let restored = reload(&restarted, "reload");
    assert_eq!(restored["missing_peers"], false);
    assert_eq!(restored["peers"][0]["status"], "unknown");
    assert!(!restarted.missing_peers());

    // Existing deployments have hash history but no peer marker. A prior local
    // snapshot is evidence of peering; hash history alone is not.
    let store = warren::snapshot::SnapshotStore::new(&d);
    store
        .record(&path, &Config::load(&path).unwrap(), "start")
        .unwrap();
    std::fs::write(d.join("config-sync.json"), r#"{"history":["old"]}"#).unwrap();
    std::fs::remove_file(&overlay).unwrap();
    let upgraded = ConfigSync::new(Some(path.clone()));
    reload(&upgraded, "start");
    assert!(upgraded.missing_peers());
    assert!(
        upgraded
            .export(&Config::load(&path).unwrap())
            .unwrap()
            .history
            .contains(&"old".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_apply_preserves_omitted_overlay() {
    let d = tmpdir("apply");
    write_node(&d, "alpha", free_port(), free_port(), "manual");
    let original = local(&d);
    let server = start(&d).await;
    let replacement = SHARED.replace("nas.lan", "changed.lan");
    let files = std::collections::BTreeMap::from([
        ("replacement.jsonc".to_owned(), replacement),
        (
            "state.jsonc".to_owned(),
            json!({"server":{"state_dir": d}}).to_string(),
        ),
    ]);
    let (code, body) = api(
        &server,
        "POST",
        "/config/apply",
        Some(json!({"files":files})),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert!(has(&server, "changed.lan"));
    assert_eq!(local(&d), original);
    assert!(!d.join("cfg/10-shared.jsonc").exists());

    // The control socket uses Server::apply_config, not the HTTP editor.
    let mut files = files;
    files.insert("replacement.jsonc".into(), SHARED.into());
    server.apply_config(true, files, "test").await.unwrap();
    assert!(has(&server, "nas.lan"));
    assert_eq!(local(&d), original);
    assert_eq!(
        server.resolver.config().cluster.node_name.as_deref(),
        Some("alpha")
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_push_converges_and_keeps_local_files() {
    let p = pair("auto", "auto", "auto").await;
    let (la, lb) = (local(&p.da), local(&p.db));
    assert_eq!(add_rewrite(&p.a, "new.lan", "10.0.0.9").await, 200);
    assert!(eventually(|| has(&p.b, "new.lan")).await, "B converges");
    assert_eq!(p.a.sync.hash(), p.b.sync.hash());
    // B kept its own node-local settings and file; comments made it across.
    assert_eq!(local(&p.db), lb);
    assert_eq!(local(&p.da), la);
    assert_eq!(
        p.b.resolver.config().cluster.node_name.as_deref(),
        Some("beta")
    );
    assert!(
        std::fs::read_to_string(p.db.join("cfg/10-shared.jsonc"))
            .unwrap()
            .contains("// shared config")
    );
    // No ping-pong: B received from A and did not push back.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, sb) = api(&p.b, "GET", "/cluster/sync", None).await;
    assert!(
        sb["last_push"].is_null(),
        "peer-originated change is not re-pushed: {sb}"
    );
    assert!(sb["last_receive"].as_u64().is_some());
    let (_, sa) = api(&p.a, "GET", "/cluster/sync", None).await;
    assert_eq!(sa["peers"][0]["status"], "in_sync", "{sa}");
    assert!(sa["conflicts"].as_array().unwrap().is_empty());

    // A file edit outside warren on B (watcher) is pushed back to A.
    let t = std::fs::read_to_string(p.db.join("cfg/10-shared.jsonc")).unwrap();
    std::fs::write(
        p.db.join("cfg/10-shared.jsonc"),
        t.replace("\"nas.lan\"", "\"nas2.lan\""),
    )
    .unwrap();
    assert!(
        eventually(|| has(&p.a, "nas2.lan")).await,
        "file change on B reaches A"
    );
    assert_eq!(local(&p.da), la);
    p.a.shutdown().await;
    p.b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_edits_conflict_without_clobbering() {
    // Manual on both so neither pushes before we have diverged.
    let p = pair("conflict", "manual", "manual").await;
    // Common base: A pushes once so both histories share it.
    let (st, v) = api(&p.a, "POST", "/cluster/sync", None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["results"][0]["result"], "in_sync", "{v}");
    assert_eq!(add_rewrite(&p.a, "a.lan", "10.0.0.1").await, 200);
    assert_eq!(add_rewrite(&p.b, "b.lan", "10.0.0.2").await, 200);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!has(&p.b, "a.lan"), "manual mode: no automatic push");

    let (st, v) = api(&p.a, "POST", "/cluster/sync", None).await;
    assert_eq!(st, 200);
    assert_eq!(v["results"][0]["result"], "conflict", "{v}");
    assert!(has(&p.b, "b.lan") && !has(&p.b, "a.lan"), "B not clobbered");
    let (_, sa) = api(&p.a, "GET", "/cluster/sync", None).await;
    assert_eq!(sa["conflicts"][0]["direction"], "push", "{sa}");
    let (_, sb) = api(&p.b, "GET", "/cluster/sync", None).await;
    assert_eq!(sb["conflicts"][0]["direction"], "receive", "{sb}");

    // Resolve by pulling A's version onto B.
    let (st, v) = api(&p.b, "POST", "/cluster/sync/pull", Some(json!({}))).await;
    assert_eq!(st, 200, "{v}");
    assert!(has(&p.b, "a.lan") && !has(&p.b, "b.lan"));
    let (_, sb) = api(&p.b, "GET", "/cluster/sync", None).await;
    assert!(sb["conflicts"].as_array().unwrap().is_empty(), "{sb}");
    // After the pull, a later edit on B fast-forwards A.
    assert_eq!(add_rewrite(&p.b, "c.lan", "10.0.0.3").await, 200);
    let (_, v) = api(&p.b, "POST", "/cluster/sync", None).await;
    assert_eq!(v["results"][0]["result"], "applied", "{v}");
    assert!(has(&p.a, "c.lan"));
    p.a.shutdown().await;
    p.b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn manual_mode_and_mode_toggle() {
    let p = pair("manual", "manual", "auto").await;
    assert_eq!(add_rewrite(&p.a, "m.lan", "10.0.0.7").await, 200);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!has(&p.b, "m.lan"), "manual: no push");
    let (_, s) = api(&p.a, "GET", "/cluster/sync", None).await;
    assert_eq!(
        (s["mode"].as_str(), s["pending"].as_bool()),
        (Some("manual"), Some(false))
    );
    // Explicit push works. B never diverged, but it is at a hash A also had (start).
    let (_, v) = api(&p.a, "POST", "/cluster/sync", None).await;
    assert_eq!(v["results"][0]["result"], "applied", "{v}");
    assert!(has(&p.b, "m.lan"));
    // Mode toggle writes local.jsonc only (shared hash unchanged) and does not push.
    let h = p.b.sync.hash();
    let (st, v) = api(
        &p.b,
        "PUT",
        "/cluster/sync/mode",
        Some(json!({"mode": "off"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["mode"], "off");
    assert!(local(&p.db).contains("\"off\"") && local(&p.db).contains("// beta only"));
    assert_eq!(p.b.sync.hash(), h);
    // Off refuses pushes.
    assert_eq!(add_rewrite(&p.a, "n.lan", "10.0.0.8").await, 200);
    let (_, v) = api(&p.a, "POST", "/cluster/sync", None).await;
    assert_eq!(v["results"][0]["result"], "error", "{v}");
    assert!(!has(&p.b, "n.lan"));
    p.a.shutdown().await;
    p.b.shutdown().await;
}

async fn signed_pair(tag: &str) -> Pair {
    pair_with_config(
        tag,
        "manual",
        "manual",
        r#"{
        "cluster":{"sync":{"sync_dnssec_keys":true}},
        "zones":[{"name":"ha.test", "kind":"primary", "dnssec":{"enabled":true},
        "soa":{"mname":"ns.ha.test.","rname":"hostmaster.ha.test.","serial":1,
               "refresh":3600,"retry":600,"expire":604800,"minimum":300},
        "records":[{"name":"@","rtype":"NS","value":"ns.ha.test."},
                   {"name":"ns","rtype":"A","value":"192.0.2.1"}]}]}
    "#,
    )
    .await
}

#[tokio::test]
async fn key_only_push_refreshes_live_signatures_and_retires_old_keys() {
    use hickory_proto::dnssec::{PublicKey, TBS, rdata::DNSSECRData};
    use hickory_proto::rr::{RData, RecordType};
    let p = signed_pair("signed").await;
    let records = |s: &Server| {
        s.resolver
            .zones()
            .get_zone("ha.test")
            .unwrap()
            .all_records_with_dnssec()
    };
    let keys = |s: &Server| {
        records(s)
            .into_iter()
            .filter_map(|r| match r.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let expected = keys(&p.a);
    assert_ne!(keys(&p.b), expected);
    let dir = p.db.join("dnssec/ha.test");
    let retired: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().unwrap() == "pkcs8")
        .collect();
    let backup = dir.join("operator.pkcs8");
    std::fs::write(&backup, b"local").unwrap();
    let (_, v) = api(&p.a, "POST", "/cluster/sync", Some(json!({"force":true}))).await;
    assert_eq!(v["results"][0]["result"], "applied", "{v}");
    assert_eq!(keys(&p.b), expected);
    let live = records(&p.b);
    let rrset: Vec<_> = live
        .iter()
        .filter(|r| r.record_type() == RecordType::A)
        .collect();
    let sig = live
        .iter()
        .find_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == RecordType::A => {
                Some(s)
            }
            _ => None,
        })
        .unwrap();
    let tbs = TBS::from_input(
        &rrset[0].name,
        rrset[0].dns_class,
        sig.input(),
        rrset.into_iter(),
    )
    .unwrap();
    assert!(
        expected
            .iter()
            .any(|k| k.public_key().verify(tbs.as_ref(), sig.sig()).is_ok())
    );
    assert_eq!(retired.len(), 2);
    assert!(retired.iter().all(|file| !file.exists()));
    assert_eq!(std::fs::read(backup).unwrap(), b"local");
    assert_eq!(p.a.sync.hash(), p.b.sync.hash());
    p.a.shutdown().await;
    p.b.shutdown().await;
}

#[tokio::test]
async fn invalid_private_key_rolls_back_peer_files_and_live_zone() {
    let p = signed_pair("invalid-key").await;
    let before = p.b.sync.hash();
    let live = || {
        p.b.resolver
            .zones()
            .get_zone("ha.test")
            .unwrap()
            .dnssec_records
            .clone()
    };
    let signed = live();
    // A files-only sender cannot authorize pruning, even on a forced push.
    let mut files_only = p.a.sync.export(&p.a.resolver.config()).unwrap();
    files_only.dnssec_keys.clear();
    files_only.hash = warren::config_sync::shared_hash(&files_only.files);
    files_only.force = true;
    let (status, _) = api(
        &p.b,
        "POST",
        "/cluster/sync/receive",
        Some(json!(files_only)),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(p.b.sync.hash(), before);
    let key = std::fs::read_dir(p.da.join("dnssec/ha.test"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().unwrap() == "pkcs8")
        .unwrap();
    std::fs::write(key, b"invalid").unwrap();
    assert_eq!(add_rewrite(&p.a, "bad.lan", "10.0.0.1").await, 200);
    let (_, v) = api(&p.a, "POST", "/cluster/sync", Some(json!({"force":true}))).await;
    assert_eq!(v["results"][0]["result"], "error", "{v}");
    assert_eq!(p.b.sync.hash(), before);
    assert!(!has(&p.b, "bad.lan"));
    assert_eq!(live(), signed);
    p.a.shutdown().await;
    p.b.shutdown().await;
}

#[tokio::test]
async fn concurrent_temp_adds_survive_exchange_and_remote_delete() {
    use warren::temp_rules::TempAction;
    let p = pair("concurrent-temp", "manual", "manual").await;
    let a = p.a.resolver.temp_rules();
    let b = p.b.resolver.temp_rules();
    // Both local mutations complete before either snapshot is delivered. Local ids collide.
    a.add(
        "alpha.test",
        TempAction::Allow,
        None,
        Duration::from_secs(300),
    );
    b.add(
        "beta.test",
        TempAction::Block,
        None,
        Duration::from_secs(300),
    );
    let (ac, bc) = (p.a.resolver.config(), p.b.resolver.config());
    let (left, right) = tokio::join!(
        p.a.sync.push_temp_rules_now(&ac, a),
        p.b.sync.push_temp_rules_now(&bc, b)
    );
    assert!(left[0].1.is_ok() && right[0].1.is_ok());
    for store in [a, b] {
        assert!(store.lookup("alpha.test", None).is_some());
        assert!(store.lookup("beta.test", None).is_some());
    }
    let id = b.lookup("alpha.test", None).unwrap().id;
    let (generation, rules, context) = a.sync_snapshot("alpha");
    assert_eq!(
        api(&p.b, "DELETE", &format!("/temp-rules/{id}"), None)
            .await
            .0,
        200
    );
    assert!(eventually(|| a.lookup("alpha.test", None).is_none()).await);
    assert_eq!(a.list().len(), 1);
    // Delayed snapshot from before the deletion, but newer than the last one
    // B received. Restart first to exercise persistence of the deletion.
    p.b.shutdown().await;
    let restarted = start(&p.db).await;
    let (status, body) = api(
        &restarted,
        "POST",
        "/cluster/sync/temp-rules",
        Some(json!({
            "node":"alpha", "rules":rules, "generation":generation,"context":context
        })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["count"], 1);
    assert!(
        restarted
            .resolver
            .temp_rules()
            .lookup("beta.test", None)
            .is_some()
    );
    p.a.shutdown().await;
    restarted.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn temp_rules_sync_ignores_stale_generation_and_preserves_newer() {
    let p = pair("temp-gen", "auto", "auto").await;
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 1800;

    // Deliver generation 11 first.
    let (st11, body11) = api(
        &p.b,
        "POST",
        "/cluster/sync/temp-rules",
        Some(json!({
            "node": "alpha",
            "generation": 11,
            "rules": [{
                "id": 11,
                "domain": "newer.example.com",
                "action": "allow",
                "expires_at": exp,
                "reason": "gen-11"
            }]
        })),
    )
    .await;
    assert_eq!(st11, 200, "{body11}");
    assert_eq!(body11["applied"], true);
    assert_eq!(body11["stale"], false);
    assert_eq!(body11["added"], 1);

    // Now deliver an older generation 10 out of order: must be ignored as stale.
    let (st10, body10) = api(
        &p.b,
        "POST",
        "/cluster/sync/temp-rules",
        Some(json!({
            "node": "alpha",
            "generation": 10,
            "rules": [{
                "id": 10,
                "domain": "older.example.com",
                "action": "block",
                "expires_at": exp,
                "reason": "gen-10"
            }]
        })),
    )
    .await;
    assert_eq!(st10, 200, "{body10}");
    assert_eq!(body10["applied"], false);
    assert_eq!(body10["stale"], true);
    assert_eq!(body10["added"], 0);
    assert_eq!(body10["removed"], 0);

    // Generation 11's rules must remain completely intact.
    let rules = p.b.resolver.temp_rules().list();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].domain, "newer.example.com");
    assert_eq!(rules[0].reason.as_deref(), Some("gen-11"));

    // A newer generation 12 must still be accepted.
    let (st12, body12) = api(
        &p.b,
        "POST",
        "/cluster/sync/temp-rules",
        Some(json!({
            "node": "alpha",
            "generation": 12,
            "rules": [{
                "id": 12,
                "domain": "newest.example.com",
                "action": "allow",
                "expires_at": exp,
                "reason": "gen-12"
            }]
        })),
    )
    .await;
    assert_eq!(st12, 200, "{body12}");
    assert_eq!(body12["applied"], true);
    assert_eq!(body12["stale"], false);
    let rules = p.b.resolver.temp_rules().list();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].domain, "newest.example.com");

    p.a.shutdown().await;
    p.b.shutdown().await;
}
