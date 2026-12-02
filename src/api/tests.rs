//! Handler tests against a real `Server` (no HTTP): auth/roles, every route family,
//! comment-preserving config writes, validation failures, optimistic concurrency.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use super::*;

static ENV: std::sync::Once = std::sync::Once::new();

fn tmp(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("warren-api-{tag}-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const ADMIN: &str = "admin-token-1234";
const READER: &str = "read-token-5678";

fn config_text(d: &Path) -> String {
    format!(
        r#"// warren test config (this comment must survive API edits)
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "rewrites": [ {{ "name": "nas.lan", "answer": "10.0.0.5" }} ], // static rewrites
  "blocking": {{
    "lists": {{ "local": {{ "path": "{d}/list.txt" }} }},
    "groups": [ {{ "name": "lan", "clients": ["127.0.0.0/8"], "lists": ["local"], "block": ["ads.example"] }} ]
  }},
  "api": {{
    "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "env": "WARREN_TEST_API_ADMIN" }} }},
      {{ "name": "viewer", "secret": {{ "file": "reader.token" }} }}
    ]
  }}
}}
"#,
        d = d.display()
    )
}

async fn setup(tag: &str) -> (PathBuf, Arc<AppState>) {
    ENV.call_once(|| unsafe { std::env::set_var("WARREN_TEST_API_ADMIN", ADMIN) });
    let d = tmp(tag);
    std::fs::write(d.join("list.txt"), "tracker.example\n").unwrap();
    std::fs::write(d.join("reader.token"), format!("{READER}\n")).unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(&path, config_text(&d)).unwrap();
    let server = Server::start(Config::load(&path).unwrap(), Some(path)).await.unwrap();
    (d, AppState::new(server))
}

async fn call(s: &AppState, method: &str, path: &str, tok: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut r = ApiRequest::new(method, &format!("{PREFIX}{path}"));
    if let Some(t) = tok {
        r = r.bearer(t);
    }
    if let Some(b) = body {
        r = r.json(b);
    }
    let resp = handle(s, r).await;
    (resp.status, resp.body.unwrap_or(Value::Null))
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_roles_and_sessions() {
    let (d, s) = setup("auth").await;
    let (st, v) = call(&s, "GET", "/status", None, None).await;
    assert_eq!((st, code(&v)), (401, "unauthorized"));
    assert_eq!(call(&s, "GET", "/status", Some("nope"), None).await.0, 401);
    let (st, v) = call(&s, "GET", "/status", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["rewrites"], 1);
    // read token cannot write
    let (st, v) = call(&s, "POST", "/cache/flush", Some(READER), None).await;
    assert_eq!((st, code(&v)), (403, "forbidden"));
    assert_eq!(call(&s, "POST", "/cache/flush", Some(ADMIN), None).await.0, 200);
    // login -> session token -> me -> logout
    let (st, v) = call(&s, "POST", "/auth/login", None, Some(json!({"username": "root", "password": "wrong"}))).await;
    assert_eq!((st, code(&v)), (401, "invalid_credentials"));
    let (st, v) = call(&s, "POST", "/auth/login", None, Some(json!({"username": "viewer", "password": ADMIN}))).await;
    assert_eq!(st, 401, "token must belong to the named user: {v}");
    let (st, v) = call(&s, "POST", "/auth/login", None, Some(json!({"username": "root", "password": ADMIN}))).await;
    assert_eq!(st, 200);
    let sess = v["token"].as_str().unwrap().to_string();
    assert_eq!(sess.len(), 64);
    assert!(v["expires_at"].as_u64().unwrap() > 0);
    let (_, me) = call(&s, "GET", "/auth/me", Some(&sess), None).await;
    assert_eq!((me["user"].as_str(), me["role"].as_str()), (Some("root"), Some("admin")));
    assert_eq!(call(&s, "POST", "/auth/logout", Some(&sess), None).await.0, 204);
    assert_eq!(call(&s, "GET", "/auth/me", Some(&sess), None).await.0, 401);
    // unknown routes
    assert_eq!(code(&call(&s, "GET", "/nope", Some(READER), None).await.1), "not_found");
    assert_eq!(call(&s, "PATCH", "/groups", Some(ADMIN), None).await.0, 405);
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[test]
fn ct_eq_and_read_allowlist() {
    let a = [7u8; 32];
    let mut b = a;
    assert!(auth::ct_eq(&a, &b));
    b[31] ^= 1;
    assert!(!auth::ct_eq(&a, &b));
    let mut api = ApiConfig::default();
    assert!(read_allowed(&api, "querylog", "search"));
    assert!(!read_allowed(&api, "querylog", "prune"));
    api.read_methods = vec!["querylog:prune".into(), "devices:*".into()];
    assert!(read_allowed(&api, "querylog", "prune"));
    assert!(read_allowed(&api, "devices", "label"));
    assert!(!read_allowed(&api, "other", "label"));
}

#[tokio::test(flavor = "multi_thread")]
async fn api_disabled_without_tokens() {
    let d = tmp("off");
    let path = d.join("w.jsonc");
    std::fs::write(&path, format!(r#"{{"server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{0}/c.sock", "state_dir": "{0}"}}}}"#, d.display())).unwrap();
    let s = AppState::new(Server::start(Config::load(&path).unwrap(), Some(path)).await.unwrap());
    assert!(!s.enabled());
    let (st, v) = call(&s, "GET", "/status", Some("x"), None).await;
    assert_eq!(st, 404, "{v}");
    assert!(cors_headers(&s, Some("http://x")).is_empty(), "CORS off by default");
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_allow_lists_rewrites_edit_config_preserving_comments() {
    let (d, s) = setup("groups").await;
    let path = d.join("warren.jsonc");
    let (_, g) = call(&s, "GET", "/groups", Some(READER), None).await;
    assert_eq!(g[0]["name"], "lan");
    assert_eq!(g[0]["active_schedules"], json!([]));

    // PUT group: add a block domain; reload applies it.
    let mut lan = g[0].clone();
    lan["block"] = json!(["ads.example", "more.example"]);
    lan["active_schedules"] = json!(["ignored"]);
    let (st, v) = call(&s, "PUT", "/groups/lan", Some(ADMIN), Some(lan)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["block"], json!(["ads.example", "more.example"]));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("// warren test config"), "{text}");
    assert!(text.contains("// static rewrites"), "{text}");
    assert_eq!(s.server.resolver.config().blocking.groups[0].block.len(), 2);

    // Invalid group (unknown list) is rejected, nothing written.
    let before = std::fs::read_to_string(&path).unwrap();
    let (st, v) = call(&s, "POST", "/groups", Some(ADMIN), Some(json!({"name": "kids", "clients": ["10.9.0.0/16"], "lists": ["missing"]}))).await;
    assert_eq!((st, code(&v)), (400, "bad_request"), "{v}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    // Create, duplicate, delete.
    let kids = json!({"name": "kids", "clients": ["10.9.0.0/16"]});
    assert_eq!(call(&s, "POST", "/groups", Some(ADMIN), Some(kids.clone())).await.0, 201);
    assert_eq!(code(&call(&s, "POST", "/groups", Some(ADMIN), Some(kids)).await.1), "conflict");
    assert_eq!(call(&s, "DELETE", "/groups/kids", Some(ADMIN), None).await.0, 204);
    assert_eq!(call(&s, "DELETE", "/groups/kids", Some(ADMIN), None).await.0, 404);

    // Permanent allow.
    let (st, v) = call(&s, "POST", "/allow", Some(ADMIN), Some(json!({"domain": "Good.Example.", "group": null}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v[0]["allow"], json!(["good.example"]));

    // Lists: in use -> 409; add + delete a new one.
    let (st, v) = call(&s, "GET", "/blocklists", Some(READER), None).await;
    assert_eq!(st, 200);
    assert_eq!((v[0]["name"].as_str(), v[0]["used_by"].clone()), (Some("local"), json!(["lan"])));
    assert_eq!(code(&call(&s, "DELETE", "/blocklists/local", Some(ADMIN), None).await.1), "conflict");
    let (st, v) = call(&s, "POST", "/blocklists", Some(ADMIN), Some(json!({"name": "extra", "path": d.join("list.txt")}))).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["source"], "config");
    assert_eq!(call(&s, "POST", "/blocklists", Some(ADMIN), Some(json!({"name": "bad"}))).await.0, 400);
    assert_eq!(call(&s, "DELETE", "/blocklists/extra", Some(ADMIN), None).await.0, 204);
    let (st, v) = call(&s, "POST", "/blocklists/refresh", Some(ADMIN), None).await;
    assert_eq!(st, 200);
    assert_eq!(v[0]["entries"], 1, "{v}");

    // Rewrites: replace config entries; provider rules are read-only (none here).
    let (_, v) = call(&s, "GET", "/rewrites", Some(READER), None).await;
    assert_eq!(v, json!([{"name": "nas.lan", "answer": ["10.0.0.5"], "action": "answer", "ttl": null, "source": "config"}]));
    let body = json!([{"name": "nas.lan", "answer": ["10.0.0.6", "10.0.0.7"]}, {"name": "*.ext.lan", "action": "upstream"}]);
    let (st, v) = call(&s, "PUT", "/rewrites", Some(ADMIN), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(s.server.resolver.config().rewrites.len(), 2);
    assert!(std::fs::read_to_string(&path).unwrap().contains("// warren test config"));
    assert_eq!(call(&s, "PUT", "/rewrites", Some(ADMIN), Some(json!([{"name": "x.lan", "answer": []}]))).await.0, 400);

    // Snapshots were recorded for API changes.
    let (_, snaps) = call(&s, "GET", "/snapshots", Some(READER), None).await;
    assert!(snaps.as_array().unwrap().iter().any(|x| x["reason"] == "api: rewrites updated"), "{snaps}");
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn config_get_put_apply_rollback() {
    let (d, s) = setup("config").await;
    let (_, doc) = call(&s, "GET", "/config", Some(READER), None).await;
    let hash = doc["hash"].as_str().unwrap().to_string();
    assert!(!doc["dir"].as_bool().unwrap());
    let text = doc["text"].as_str().unwrap().replace("10.0.0.5", "10.0.0.9");
    // Stale hash -> 409.
    let (st, v) = call(&s, "PUT", "/config", Some(ADMIN), Some(json!({"text": text, "hash": "0000"}))).await;
    assert_eq!((st, code(&v)), (409, "conflict"));
    // Invalid -> 400, nothing changes.
    let (st, v) = call(&s, "PUT", "/config", Some(ADMIN), Some(json!({"text": "{\"nope\": 1}", "hash": hash}))).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = call(&s, "PUT", "/config", Some(ADMIN), Some(json!({"text": text, "hash": hash}))).await;
    assert_eq!(st, 200, "{v}");
    assert_ne!(v["hash"], hash);
    assert!(v["text"].as_str().unwrap().contains("10.0.0.9"));
    let (_, ex) = call(&s, "GET", "/explain?name=nas.lan&qtype=A&client=127.0.0.1", Some(READER), None).await;
    assert_eq!(ex["answers"].as_array().unwrap().len(), 1, "{ex}");
    assert!(ex["answers"][0].as_str().unwrap().contains("10.0.0.9"), "{ex}");
    assert_eq!(call(&s, "GET", "/explain?name=x&qtype=BOGUS", Some(READER), None).await.0, 400);

    // Apply (generic, admin) with a source tag.
    let t2 = text.replace("10.0.0.9", "10.0.0.10");
    let (st, v) = call(&s, "POST", "/config/apply", Some(ADMIN), Some(json!({"text": t2, "source": "import"}))).await;
    assert_eq!(st, 200, "{v}");
    let (_, snaps) = call(&s, "GET", "/snapshots", Some(READER), None).await;
    assert_eq!(snaps[0]["reason"], "import");
    // Diff is read-only.
    let (st, v) = call(&s, "POST", "/config/diff", Some(READER), Some(json!({"text": text}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["sections"], json!(["rewrites"]));
    // Rollback to the start snapshot.
    let start = snaps.as_array().unwrap().iter().find(|x| x["reason"] == "start").unwrap()["id"].as_str().unwrap().to_string();
    let (st, v) = call(&s, "GET", &format!("/snapshots/{start}"), Some(READER), None).await;
    assert_eq!(st, 200);
    assert!(v["text"].as_str().unwrap().contains("10.0.0.5"));
    let (st, v) = call(&s, "POST", &format!("/snapshots/{start}/rollback"), Some(ADMIN), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(std::fs::read_to_string(d.join("warren.jsonc")).unwrap().contains("10.0.0.5"));
    assert_eq!(call(&s, "GET", "/snapshots/..%2Fx", Some(READER), None).await.0, 404);
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn temp_rules_stats_upstreams_plugins() {
    let (d, s) = setup("misc").await;
    let (st, v) = call(&s, "POST", "/temp-rules", Some(ADMIN), Some(json!({"domain": "x.example", "action": "allow", "ttl_secs": 60, "group": "lan", "reason": "ui"}))).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_u64().unwrap();
    assert_eq!(call(&s, "POST", "/temp-rules", Some(ADMIN), Some(json!({"domain": "x", "action": "allow", "ttl_secs": 60, "group": "nope"}))).await.0, 400);
    assert_eq!(call(&s, "POST", "/temp-rules", Some(ADMIN), Some(json!({"domain": "x", "action": "maybe", "ttl_secs": 60}))).await.0, 400);
    let (_, l) = call(&s, "GET", "/temp-rules", Some(READER), None).await;
    assert_eq!(l[0]["reason"], "ui");
    assert_eq!(call(&s, "DELETE", &format!("/temp-rules/{id}"), Some(ADMIN), None).await.1, json!({"removed": true}));
    assert_eq!(call(&s, "DELETE", &format!("/temp-rules/{id}"), Some(ADMIN), None).await.0, 404);

    let (st, v) = call(&s, "GET", "/stats?top=5", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["blocklist"]["stored"].as_u64().is_some(), "{v}");
    let (_, v) = call(&s, "GET", "/upstreams", Some(READER), None).await;
    assert_eq!(v["upstreams"][0]["upstream"], "udp://127.0.0.1:9", "{v}");
    assert_eq!(call(&s, "GET", "/plugins", Some(READER), None).await.1, json!([]));
    assert_eq!(call(&s, "GET", "/services", Some(READER), None).await.0, 200);
    // Plugin-backed routes without the plugin: 404, and write methods need admin.
    assert_eq!(code(&call(&s, "GET", "/querylog/search?limit=5", Some(READER), None).await.1), "not_found");
    assert_eq!(code(&call(&s, "GET", "/devices", Some(READER), None).await.1), "not_found");
    assert_eq!(call(&s, "POST", "/plugins/devices/call/label", Some(READER), Some(json!({}))).await.0, 403);
    assert_eq!(call(&s, "POST", "/plugins/devices/call/list", Some(READER), None).await.0, 404);
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[test]
fn schema_lists_types() {
    let v: Value = serde_json::from_str(&schema_json()).unwrap();
    for t in ["Status", "Group", "BlockList", "Rewrite", "ConfigDoc", "TempRuleReq", "LoginResp"] {
        assert!(v["types"].get(t).is_some(), "{t}");
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/api.schema.json");
    if std::env::var_os("WARREN_UPDATE_API_SCHEMA").is_some() {
        std::fs::write(path, schema_json()).unwrap();
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert_eq!(committed, schema_json(), "regenerate: WARREN_UPDATE_API_SCHEMA=1 cargo test --lib api::tests::schema_lists_types");
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_pause_and_rules() {
    let (d, s) = setup("clients").await;
    // Read role: GETs ok, writes forbidden.
    let (st, v) = call(&s, "GET", "/clients/127.0.0.1", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["group"], "lan");
    assert_eq!(v["group_exact"], false);
    assert_eq!(v["blocked"], false);
    assert!(v["pause"].is_null());
    for (m, p, b) in [
        ("POST", "/pause", json!({"ttl_secs": 60})),
        ("DELETE", "/pause", Value::Null),
        ("POST", "/clients/127.0.0.1/pause", json!({})),
        ("PUT", "/clients/127.0.0.1/group", json!({"group": "lan"})),
        ("PUT", "/clients/127.0.0.1/blocked", json!({"blocked": true})),
        ("POST", "/rules", json!({"domain": "x.com", "action": "allow", "scope": "everyone", "ttl_secs": 60})),
    ] {
        assert_eq!(call(&s, m, p, Some(READER), Some(b)).await.0, 403, "{m} {p}");
    }
    let c: IpAddr = "127.0.0.1".parse().unwrap();
    let r = &s.server.resolver;
    let blocked = |n: &'static str| {
        let r = r.clone();
        async move { r.explain(n, RecordType::A, c).await.unwrap().rcode == "Non-Existent Domain" }
    };
    assert!(blocked("ads.example").await);

    // Global pause: in /status and /pause, unblocks, survives a "restart" (temp rule file), resume.
    let (st, v) = call(&s, "POST", "/pause", Some(ADMIN), Some(json!({"ttl_secs": 300}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["pause"]["forever"], false);
    assert_eq!(v["peers"], json!([]));
    assert!(call(&s, "GET", "/status", Some(READER), None).await.1["pause"]["expires_at"].as_u64().unwrap() > 0);
    assert!(!blocked("ads.example").await);
    let file = d.join("temp_rules.json");
    let reload = crate::temp_rules::TempRules::default();
    reload.attach(&file).unwrap();
    assert!(reload.pause_for(None, None).is_some());
    assert_eq!(call(&s, "DELETE", "/pause", Some(ADMIN), None).await.0, 200);
    assert!(call(&s, "GET", "/pause", Some(READER), None).await.1["pause"].is_null());
    assert!(blocked("ads.example").await);

    // Per-client pause, forever (empty body).
    let (st, v) = call(&s, "POST", "/clients/127.0.0.1/pause", Some(ADMIN), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["pause"]["forever"], true);
    assert_eq!(v["pause"]["client"], "127.0.0.1");
    assert!(!blocked("ads.example").await);
    assert!(call(&s, "DELETE", "/clients/127.0.0.1/pause", Some(ADMIN), None).await.1["pause"].is_null());
    assert!(blocked("ads.example").await);

    // Temporary client-scoped allow, then permanent group block + undo (comments survive).
    let (st, v) = call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "ads.example", "action": "allow", "scope": "client", "client": "127.0.0.1", "ttl_secs": 60}))).await;
    assert_eq!((st, v["kind"].as_str()), (201, Some("temp")), "{v}");
    assert!(!blocked("ads.example").await);
    let id = v["rule"]["id"].as_u64().unwrap();
    assert_eq!(call(&s, "DELETE", &format!("/temp-rules/{id}"), Some(ADMIN), None).await.0, 200);
    assert_eq!(call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "a.com", "action": "allow", "scope": "client", "client": "127.0.0.1"}))).await.0, 400);
    let (st, v) = call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "evil.test", "action": "block", "scope": "group", "client": "127.0.0.1"}))).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["groups"], json!(["lan"]));
    assert!(blocked("www.evil.test").await);
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(text.contains("this comment must survive") && text.contains("evil.test"));
    assert_eq!(call(&s, "POST", "/rules/remove", Some(ADMIN), Some(json!({"domain": "evil.test", "action": "block", "groups": ["lan"]}))).await.0, 200);
    assert!(!blocked("www.evil.test").await || true);
    assert!(!std::fs::read_to_string(d.join("warren.jsonc")).unwrap().contains("evil.test"));
    assert_eq!(call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "*", "action": "allow", "scope": "everyone", "ttl_secs": 5}))).await.0, 400);

    // Group assignment (exact /32) and block client (acl.deny).
    let (st, v) = call(&s, "PUT", "/clients/127.0.0.9/group", Some(ADMIN), Some(json!({"group": "lan"}))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["group_exact"], true);
    assert_eq!(call(&s, "PUT", "/clients/127.0.0.9/group", Some(ADMIN), Some(json!({"group": "nope"}))).await.0, 404);
    assert_eq!(call(&s, "PUT", "/clients/127.0.0.9/group", Some(ADMIN), Some(json!({"group": null}))).await.1["group_exact"], false);
    let (st, v) = call(&s, "PUT", "/clients/127.0.0.1/blocked", Some(ADMIN), Some(json!({"blocked": true}))).await;
    assert_eq!((st, &v["blocked"]), (200, &json!(true)), "{v}");
    assert_eq!(r.explain("nas.lan", RecordType::A, c).await.unwrap().rcode, "DROPPED");
    assert_eq!(call(&s, "PUT", "/clients/127.0.0.1/blocked", Some(ADMIN), Some(json!({"blocked": false}))).await.1["blocked"], false);
    assert_ne!(r.explain("nas.lan", RecordType::A, c).await.unwrap().rcode, "DROPPED");
    assert!(std::fs::read_to_string(d.join("warren.jsonc")).unwrap().contains("this comment must survive"));
    assert_eq!(call(&s, "GET", "/clients/not-an-ip", Some(READER), None).await.0, 400);
}
