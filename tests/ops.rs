//! Ops features: Technitium import, temp-rule CLI/persistence, snapshots/rollback, diff.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use warren::config::Config;
use warren::server::Server;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_warren")
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/technitium")
}

fn tmpdir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "warren-ops-{tag}-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Fake upstream answering every A query with 93.184.216.34.
async fn fake_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            h.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            let q = req.queries[0].clone();
            resp.add_query(q.clone());
            if q.query_type == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    300,
                    RData::A(A("93.184.216.34".parse().unwrap())),
                ));
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    (addr, hits)
}

fn config_text(dir: &Path, up: SocketAddr, rewrite_ip: &str) -> String {
    format!(
        r#"// hand-written comment that rollback must preserve
{{
  "$schema": "./warren.schema.json",
  "server": {{
    "listen": ["127.0.0.1:0"],
    "http_listen": "127.0.0.1:0",
    "control_socket": "{dir}/control.sock",
    "state_dir": "{dir}/state",
  }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 1000 }},
  "cache": {{ "min_ttl": 0 }},
  "rewrites": [{{ "name": "app.test", "answer": "{rewrite_ip}" }}],
  "blocking": {{
    "groups": [
      {{ "name": "default-lan", "clients": ["127.0.0.0/8"] }},
      {{ "name": "iot", "clients": ["127.0.0.40/32"] }},
    ],
  }},
}}
"#,
        dir = dir.display()
    )
}

struct H {
    server: Arc<Server>,
    dir: PathBuf,
    cfg: PathBuf,
    socket: PathBuf,
    hits: Arc<AtomicUsize>,
    up: SocketAddr,
}

impl H {
    async fn start(tag: &str) -> Self {
        let (up, hits) = fake_upstream().await;
        let dir = tmpdir(tag);
        Self::start_in(dir, up, hits).await
    }

    async fn start_in(dir: PathBuf, up: SocketAddr, hits: Arc<AtomicUsize>) -> Self {
        let cfg = dir.join("config.jsonc");
        if !cfg.exists() {
            std::fs::write(&cfg, config_text(&dir, up, "10.0.0.1")).unwrap();
        }
        let server = warren::server::start(Config::load(&cfg).unwrap(), Some(cfg.clone()))
            .await
            .unwrap();
        Self {
            server,
            socket: dir.join("control.sock"),
            dir,
            cfg,
            hits,
            up,
        }
    }

    async fn query(&self, src: &str, name: &str) -> Message {
        let sock = UdpSocket::bind(format!("{src}:0")).await.unwrap();
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        sock.send_to(&req.to_vec().unwrap(), self.server.dns_addrs[0])
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        Message::from_vec(&buf[..n]).unwrap()
    }

    /// Run the real CLI binary against this server.
    async fn cli(&self, args: &[&str]) -> Value {
        let mut cmd = Command::new(bin());
        cmd.arg("--json")
            .arg("-c")
            .arg(&self.cfg)
            .arg("--socket")
            .arg(&self.socket)
            .args(args);
        let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "cli {args:?} failed: {stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("bad json from {args:?}: {e}: {stdout}"))
    }
}

fn ips(m: &Message) -> Vec<IpAddr> {
    m.answers.iter().filter_map(|r| r.data.ip_addr()).collect()
}

#[test]
fn import_technitium_fixtures_validate() {
    let dir = tmpdir("import");
    let out = dir.join("imported.jsonc");
    let o = Command::new(bin())
        .args(["--json", "import-technitium"])
        .arg(fixtures())
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let v = Command::new(bin())
        .arg("--json")
        .arg("-c")
        .arg(&out)
        .arg("validate")
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&v.stdout)
    );

    let cfg = Config::load(&out).unwrap();
    // Advanced Blocking: groups, networkGroupMap, lists, allowed, TTL, refresh.
    let names: Vec<_> = cfg
        .blocking
        .groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    assert_eq!(names, ["default-lan", "guests", "cameras", "iot"]);
    let g = |n: &str| cfg.blocking.groups.iter().find(|g| g.name == n).unwrap();
    assert!(g("default-lan").clients.contains(&"::/0".parse().unwrap()));
    assert!(
        g("default-lan")
            .clients
            .contains(&"0.0.0.0/0".parse().unwrap())
    );
    assert_eq!(g("iot").clients, vec!["192.168.40.0/24".parse().unwrap()]);
    assert_eq!(g("default-lan").allow, vec!["api.enso.finance"]);
    assert!(g("iot").allow.contains(&"googlevideo.com".to_string()));
    assert_eq!(g("default-lan").lists.len(), 4);
    assert_eq!(g("iot").lists, vec!["hagezi-pro-plus", "hagezi-tif"]);
    assert_eq!(cfg.blocking.lists.len(), 4);
    assert_eq!(cfg.blocking.nxdomain_ttl, 30);
    assert_eq!(cfg.blocking.refresh_secs, 86_400);
    // Rebinding.
    assert!(cfg.rebinding.enabled);
    assert_eq!(cfg.rebinding.private_domains, vec!["home.arpa", "lan"]);
    // Drop Requests -> ACL.
    assert_eq!(cfg.acl.allow.len(), 3);
    assert!(cfg.acl.allow.contains(&"127.0.0.1/32".parse().unwrap()));
    assert!(cfg.acl.drop_any);
    // Zones: forwarders for lan + reverse zone, A records for asdf.cafe.
    let fwd = |z: &str| {
        cfg.forwarders
            .iter()
            .find(|f| f.zone == z)
            .map(|f| f.servers.clone())
    };
    assert_eq!(fwd("lan"), Some(vec!["192.168.0.1".to_string()]));
    assert_eq!(
        fwd("0.168.192.in-addr.arpa"),
        Some(vec!["192.168.0.1".to_string()])
    );
    let rw = cfg
        .rewrites
        .iter()
        .find(|r| r.name == "*.asdf.cafe")
        .expect("wildcard rewrite");
    assert_eq!(
        rw.answer.as_ref().unwrap().to_vec(),
        vec!["192.168.0.229".parse::<IpAddr>().unwrap()]
    );
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("// TODO:"));
    assert!(text.starts_with("// Generated"));
    assert!(text.contains(r#""$schema": "./warren.schema.json""#));
    assert!(!text.to_lowercase().contains("postgres"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn schema_file_is_up_to_date() {
    let committed = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/warren.schema.json"),
    )
    .unwrap();
    assert_eq!(
        committed,
        warren::config::schema_json(),
        "run `warren schema -o examples/warren.schema.json`"
    );
    let v: Value = serde_json::from_str(&committed).unwrap();
    assert_eq!(v["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert!(
        v["properties"]["rewrites"]["description"]
            .as_str()
            .is_some_and(|d| !d.is_empty())
    );
}

#[test]
fn config_errors_name_file_line_and_column() {
    let dir = tmpdir("errs");
    std::fs::write(
        dir.join("10-ok.jsonc"),
        "// fine\n{ \"cache\": { \"min_ttl\": 0, }, }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("20-bad.json"),
        "{\n  \"server\": {\n    \"bogus\": 1\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("ignored.toml"), "not loaded").unwrap();
    std::fs::write(
        dir.join("warren.schema.json"),
        "{ \"title\": \"schema, not config\" }",
    )
    .unwrap();
    let e = format!("{:#}", Config::load(&dir).unwrap_err());
    // Unknown fields are reported at the enclosing object (`"server": {` on line 2).
    assert!(e.contains("20-bad.json:2:") && e.contains("bogus"), "{e}");
    std::fs::write(dir.join("20-bad.json"), "{ \"rewrites\": [ \n").unwrap();
    let e = format!("{:#}", Config::load(&dir).unwrap_err());
    assert!(e.contains("20-bad.json:2:"), "{e}");
    std::fs::remove_file(dir.join("20-bad.json")).unwrap();
    assert_eq!(Config::load(&dir).unwrap().cache.min_ttl, 0);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn import_never_reads_other_apps() {
    let dir = tmpdir("import-secret");
    let apps = dir.join("apps");
    std::fs::create_dir_all(apps.join("Query Logs (Postgres)")).unwrap();
    std::fs::write(
        apps.join("Query Logs (Postgres)/dnsApp.config"),
        r#"{"password":"hunter2"}"#,
    )
    .unwrap();
    let imp = warren::import::import(&dir).unwrap();
    let text = imp.to_jsonc().unwrap();
    assert!(!text.contains("hunter2"));
    assert!(text.contains("not imported"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temp_rules_cli_expiry_and_persistence() {
    let h = H::start("temp").await;
    assert_eq!(
        h.query("127.0.0.1", "yt.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );

    let r = h
        .cli(&[
            "block",
            "yt.example",
            "--for",
            "1h",
            "--group",
            "default-lan",
            "--reason",
            "focus",
        ])
        .await;
    let id = r["id"].as_u64().unwrap();
    assert_eq!(r["reason"], "focus");
    assert_eq!(
        h.query("127.0.0.1", "www.yt.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    // Other group unaffected.
    assert_eq!(
        h.query("127.0.0.40", "www.yt.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );

    // Expiry: a 1-second rule stops applying.
    h.cli(&["block", "short.example", "--for", "1s"]).await;
    assert_eq!(
        h.query("127.0.0.1", "short.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        h.query("127.0.0.1", "short.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );
    let list = h.cli(&["temp", "list"]).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Unknown group is rejected.
    let bad = Command::new(bin())
        .arg("--socket")
        .arg(&h.socket)
        .args(["allow", "x.example", "--group", "nope"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Restart: rule survives.
    let (dir, up, hits) = (h.dir.clone(), h.up, h.hits.clone());
    h.server.shutdown().await;
    let h = H::start_in(dir, up, hits).await;
    let list = h.cli(&["temp", "list"]).await;
    assert_eq!(list[0]["id"].as_u64(), Some(id));
    assert_eq!(
        h.query("127.0.0.1", "yt.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );

    h.cli(&["temp", "remove", &id.to_string()]).await;
    assert_eq!(
        h.query("127.0.0.1", "yt.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );
    assert!(
        h.cli(&["temp", "list"])
            .await
            .as_array()
            .unwrap()
            .is_empty()
    );
    h.server.shutdown().await;
    std::fs::remove_dir_all(&h.dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_rollback_restores_sibling_overlay_and_dns() {
    let h = H::start("rollback-local").await;
    let local = h.dir.join("local.jsonc");
    let overlay =
        "// node override\n{\"rewrites\":[{\"name\":\"app.test\",\"answer\":\"10.0.0.9\"}]}";
    std::fs::write(&local, overlay).unwrap();
    h.cli(&["reload"]).await;
    let snaps = h.cli(&["snapshots"]).await;
    assert_eq!(snaps.as_array().unwrap().len(), 2);
    for (index, ip) in [(1, "10.0.0.1"), (0, "10.0.0.9")] {
        let result = h
            .cli(&["rollback", snaps[index]["id"].as_str().unwrap()])
            .await;
        assert_eq!(result["config_hash"], snaps[index]["hash"]);
        assert_eq!(
            ips(&h.query("127.0.0.1", "app.test.").await),
            vec![ip.parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            std::fs::read_to_string(&local).ok().as_deref(),
            (index == 0).then_some(overlay)
        );
    }
    h.server.shutdown().await;
    std::fs::remove_dir_all(h.dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_rollback_roundtrip() {
    let h = H::start("rollback").await;
    let original = std::fs::read_to_string(&h.cfg).unwrap();
    assert_eq!(
        h.cli(&["snapshots"]).await.as_array().unwrap().len(),
        1,
        "start snapshot"
    );

    std::fs::write(&h.cfg, config_text(&h.dir, h.up, "10.0.0.2")).unwrap();
    h.cli(&["reload"]).await;
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.2".parse::<IpAddr>().unwrap()]
    );
    let snaps = h.cli(&["snapshots"]).await;
    let snaps = snaps.as_array().unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0]["reason"], "reload");
    assert_ne!(snaps[0]["hash"], snaps[1]["hash"]);
    let first = snaps[1]["id"].as_str().unwrap().to_string();

    let r = h.cli(&["rollback"]).await;
    assert_eq!(r["rolled_back_to"]["id"], first.as_str());
    assert_eq!(std::fs::read_to_string(&h.cfg).unwrap(), original);
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
    );
    // The rollback itself is snapshotted, and explicit ids work.
    let snaps = h.cli(&["snapshots"]).await;
    assert!(snaps[0]["reason"].as_str().unwrap().starts_with("rollback"));
    let second = snaps.as_array().unwrap()[1]["id"]
        .as_str()
        .unwrap()
        .to_string();
    h.cli(&["rollback", &second]).await;
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.2".parse::<IpAddr>().unwrap()]
    );
    h.server.shutdown().await;
    std::fs::remove_dir_all(&h.dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diff_reports_changed_answers_without_side_effects() {
    let h = H::start("diff").await;
    for _ in 0..3 {
        h.query("127.0.0.1", "app.test.").await;
    }
    h.query("127.0.0.1", "public.example.").await;
    h.query("127.0.0.1", "unchanged.example.").await;
    let hits_before = h.hits.load(Ordering::SeqCst);
    let cache_before = h.server.resolver.cache().stats();

    let cand = h.dir.join("candidate.jsonc");
    let text = config_text(&h.dir, h.up, "10.0.0.9").replace(
        r#""clients": ["127.0.0.0/8"] }"#,
        r#""clients": ["127.0.0.0/8"], "block": ["public.example"] }"#,
    );
    assert!(text.contains("public.example"));
    std::fs::write(&cand, text).unwrap();

    let d = h.cli(&["diff", cand.to_str().unwrap()]).await;
    assert_eq!(d["checked"], 3);
    assert_eq!(d["changed"], 2, "{d:#}");
    let diffs = d["differences"].as_array().unwrap();
    assert_eq!(diffs[0]["name"], "app.test");
    assert_eq!(diffs[0]["count"], 3);
    assert_eq!(diffs[0]["current"]["answers"][0], "A 10.0.0.1");
    assert_eq!(diffs[0]["candidate"]["answers"][0], "A 10.0.0.9");
    assert_eq!(diffs[1]["name"], "public.example");
    assert_eq!(diffs[1]["candidate"]["rcode"], "Non-Existent Domain");

    // Sandboxes use fresh isolated caches (so upstream config diffs are never masked by live
    // cache hits) without mutating live cache entries/counters or top-name counts.
    assert!(
        h.hits.load(Ordering::SeqCst) > hits_before,
        "isolated sandbox caches must query upstream rather than reusing live cache hits"
    );
    let cache_after = h.server.resolver.cache().stats();
    assert_eq!(cache_after.entries, cache_before.entries);
    assert_eq!(cache_after.hits, cache_before.hits);
    assert_eq!(cache_after.misses, cache_before.misses);
    let top = warren::control::call(&h.socket, "top", json!({"limit": 10}))
        .await
        .unwrap();
    assert_eq!(top[0]["count"], 3);
    // Live server still uses the current config.
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
    );
    h.server.shutdown().await;
    std::fs::remove_dir_all(&h.dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_config_rolls_back_disk_on_reload_failure() {
    let h = H::start("apply-rollback").await;
    let orig_bytes = std::fs::read(&h.cfg).unwrap();
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
    );

    // Syntactically valid JSONC config that fails runtime reload because the referenced primary
    // BIND zone file does not exist.
    let missing_zone = h.dir.join("does-not-exist.zone");
    let bad_cfg = format!(
        r#"{{
  "server": {{
    "listen": ["127.0.0.1:0"],
    "http_listen": "127.0.0.1:0",
    "control_socket": "{dir}/control.sock",
    "state_dir": "{dir}/state"
  }},
  "acl": {{ "allow": ["127.0.0.0/8"] }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 1000 }},
  "rewrites": [{{ "name": "app.test", "answer": "10.0.0.99" }}],
  "zones": [{{
    "name": "broken.test",
    "kind": "primary",
    "file": "{zone}"
  }}]
}}
"#,
        dir = h.dir.display(),
        up = h.up,
        zone = missing_zone.display()
    );
    let mut files = std::collections::BTreeMap::new();
    files.insert("config.jsonc".into(), bad_cfg);

    let err = h
        .server
        .apply_config(false, files, "test-broken-apply")
        .await
        .expect_err("apply_config must fail when runtime reload fails");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("reload failed"),
        "expected reload failure context, got: {msg}"
    );

    // On-disk file must be restored byte-for-byte to the original healthy config.
    assert_eq!(
        std::fs::read(&h.cfg).unwrap(),
        orig_bytes,
        "on-disk config must match original bytes after failed apply_config"
    );

    // Live server must still serve the original healthy config.
    assert_eq!(
        ips(&h.query("127.0.0.1", "app.test.").await),
        vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
    );
    h.server.shutdown().await;

    // A fresh cold start from the restored on-disk file must succeed cleanly.
    let reloaded_cfg = Config::load(&h.cfg).expect("restored config must load cleanly");
    let restarted = warren::server::start(reloaded_cfg, Some(h.cfg.clone()))
        .await
        .expect("fresh cold start after failed apply_config must succeed");
    restarted.shutdown().await;
    std::fs::remove_dir_all(&h.dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_wakes_blocklist_refresher_for_new_local_list() {
    let h = H::start("list-refresh-wake").await;
    // Sanity: default refresh_secs is 86_400s (24h).
    assert_eq!(h.server.resolver.config().blocking.refresh_secs, 86_400);

    // Before adding the list, domain resolves via upstream.
    let before = h.query("127.0.0.1", "ads.reload-wake.test.").await;
    assert_eq!(before.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        ips(&before),
        vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
    );

    // Write a new local blocklist and wire it into config WITHOUT calling lists.refresh.
    let list_file = h.dir.join("extra.list");
    std::fs::write(&list_file, "ads.reload-wake.test\n").unwrap();
    let updated = config_text(&h.dir, h.up, "10.0.0.1")
        .replace(
            r#""groups": ["#,
            &format!(
                r#""lists": {{ "extra": {{ "path": "{}" }} }},
    "groups": ["#,
                list_file.display()
            ),
        )
        .replace(
            r#"{ "name": "default-lan", "clients": ["127.0.0.0/8"] }"#,
            r#"{ "name": "default-lan", "clients": ["127.0.0.0/8"], "lists": ["extra"] }"#,
        );
    assert!(updated.contains("extra.list"));
    std::fs::write(&h.cfg, updated).unwrap();

    h.server.reload().await.unwrap();
    assert_eq!(h.server.resolver.config().blocking.refresh_secs, 86_400);

    // Poll briefly: list_refresher must wake immediately rather than waiting 86,400s.
    let mut blocked = false;
    for _ in 0..60 {
        let resp = h.query("127.0.0.1", "ads.reload-wake.test.").await;
        if resp.metadata.response_code == ResponseCode::NXDomain {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        blocked,
        "new local blocklist must take effect promptly after reload without lists.refresh"
    );

    h.server.shutdown().await;
    std::fs::remove_dir_all(&h.dir).ok();
}
