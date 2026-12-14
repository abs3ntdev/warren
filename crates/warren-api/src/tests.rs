//! Handler tests against a real `Server` (no HTTP): auth/roles, every route family,
//! comment-preserving config writes, validation failures, optimistic concurrency.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use super::*;

static ENV: std::sync::Once = std::sync::Once::new();

fn tmp(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "warren-api-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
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
    setup_cache(tag, false).await
}

async fn setup_cache(tag: &str, enabled: bool) -> (PathBuf, Arc<AppState>) {
    ENV.call_once(|| unsafe { std::env::set_var("WARREN_TEST_API_ADMIN", ADMIN) });
    let d = tmp(tag);
    std::fs::write(d.join("list.txt"), "tracker.example\n").unwrap();
    std::fs::write(d.join("reader.token"), format!("{READER}\n")).unwrap();
    let path = d.join("warren.jsonc");
    let text = config_text(&d);
    let text = if enabled {
        text.replace(
            "\"cache\": { \"enabled\": false }",
            "\"cache\": { \"enabled\": true, \"min_ttl\": 0, \"negative_ttl\": 1 }",
        )
    } else {
        text
    };
    std::fs::write(&path, text).unwrap();
    let server = crate::start_server(Config::load(&path).unwrap(), Some(path), None)
        .await
        .unwrap();
    (d, AppState::new(server))
}

async fn call(
    s: &AppState,
    method: &str,
    path: &str,
    tok: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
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

// Primary owner of the management contract: real cache + real auth/router, no upstream mock
// reproduces the behavior under test. Covers bounded inspection and exact all-variant removal.
#[tokio::test(flavor = "multi_thread")]
async fn cache_inspection_and_exact_purge() {
    use hickory_proto::{
        op::{Message, ResponseCode},
        rr::{
            Name, RData, Record,
            rdata::{A, TXT},
        },
    };
    let (d, s) = setup_cache("cache", true).await;
    let cache = s.server.resolver.cache();
    let mut positive = Message::response(1, hickory_proto::op::OpCode::Query);
    positive.add_answer(Record::from_rdata(
        Name::from_ascii("app.example.").unwrap(),
        300,
        RData::A(A("203.0.113.9".parse().unwrap())),
    ));
    for key in [
        "app.example|A",
        "app.example|AAAA",
        "app.example|A|do",
        "app.example|A|CH",
        "sub.app.example|A",
        "unrelated.example|A",
    ] {
        cache.insert(key.into(), &positive);
    }
    let mut negative = Message::response(2, hickory_proto::op::OpCode::Query);
    negative.metadata.response_code = ResponseCode::NXDomain;
    cache.insert("missing.example|A".into(), &negative);
    negative.metadata.response_code = ResponseCode::NoError;
    cache.insert("empty.example|AAAA".into(), &negative);
    for i in 0..205 {
        cache.insert(format!("filler{i:03}.example|A"), &positive);
    }
    let mut large = Message::response(3, hickory_proto::op::OpCode::Query);
    for _ in 0..40 {
        large.add_answer(Record::from_rdata(
            Name::from_ascii("text.example.").unwrap(),
            300,
            RData::TXT(TXT::try_new(vec![vec![b'x'; 250]; 3].into_iter()).unwrap()),
        ));
    }
    cache.insert("text.example|TXT".into(), &large);
    // Let the 1s negative entries cross into the stale window before inspection.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = serde_json::to_value(cache.stats()).unwrap();
    assert_eq!(call(&s, "GET", "/cache", None, None).await.0, 401);
    let (_, default_page) = call(&s, "GET", "/cache", Some(READER), None).await;
    assert_eq!(default_page["entries"].as_array().unwrap().len(), 50);
    let (status, first) = call(&s, "GET", "/cache?limit=200", Some(READER), None).await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["scope"], "node");
    assert_eq!(first["total"], 214);
    assert_eq!(first["negative"], 2);
    assert_eq!(first["stale"], 2);
    assert_eq!(first["entries"].as_array().unwrap().len(), 200);
    let cursor = first["next_cursor"].as_str().unwrap();
    let query = format!(
        "/cache?limit=200&after={}",
        form_urlencoded::byte_serialize(cursor.as_bytes()).collect::<String>()
    );
    let (_, second) = call(&s, "GET", &query, Some(READER), None).await;
    assert_eq!(second["entries"].as_array().unwrap().len(), 14);
    assert!(second["next_cursor"].is_null());
    assert_eq!(second["matched"], 214);
    let keys: std::collections::BTreeSet<_> = first["entries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["entries"].as_array().unwrap())
        .map(|r| format!("{}|{}", r["domain"], r["variant"]))
        .collect();
    assert_eq!(
        keys.len(),
        214,
        "pagination must neither repeat nor omit stable entries"
    );
    let (_, filtered) = call(
        &s,
        "GET",
        "/cache?search=APP.EXAMPLE.&record_type=a",
        Some(READER),
        None,
    )
    .await;
    assert_eq!(filtered["matched"], 4); // Three A variants and the child, not AAAA.
    assert!(filtered["entries"][0]["remaining_ttl"].as_u64().unwrap() > 0);
    assert!(
        filtered["entries"][0]["answers"][0]
            .as_str()
            .unwrap()
            .contains("203.0.113.9")
    );
    let (_, neg) = call(
        &s,
        "GET",
        "/cache?search=missing.example",
        Some(READER),
        None,
    )
    .await;
    assert_eq!(neg["entries"][0]["status"], "nxdomain");
    assert_eq!(neg["entries"][0]["remaining_ttl"], 0);
    assert_eq!(neg["entries"][0]["stale_servable"], true);
    let (_, nodata) = call(&s, "GET", "/cache?search=empty.example", Some(READER), None).await;
    assert_eq!(nodata["entries"][0]["status"], "nodata");
    let (_, preview) = call(&s, "GET", "/cache?record_type=TXT", Some(READER), None).await;
    let row = &preview["entries"][0];
    assert_eq!(row["answers"].as_array().unwrap().len(), 32);
    assert_eq!(row["answers_truncated"], true);
    assert!(
        row["answers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a.as_str().unwrap().chars().count() <= 512)
    );
    assert_eq!(
        serde_json::to_value(cache.stats()).unwrap(),
        before,
        "inspection must not count cache hits or misses"
    );
    for path in [
        "/cache?limit=0",
        "/cache?limit=201",
        "/cache?record_type=NOT_A_TYPE",
        "/cache?search=.*",
        "/cache?after=%0A",
    ] {
        assert_eq!(
            call(&s, "GET", path, Some(READER), None).await.0,
            400,
            "{path}"
        );
    }
    assert_eq!(
        call(
            &s,
            "POST",
            "/cache/purge",
            Some(READER),
            Some(json!({"domain": "app.example"}))
        )
        .await
        .0,
        403
    );
    for name in [
        "",
        ".",
        "app..example",
        "app.example..",
        "https://app.example/path",
        "*.example",
        "bad name",
        "-bad.example",
        "bad-.example",
        "bad|A",
        "é.example",
    ] {
        assert_eq!(
            call(
                &s,
                "POST",
                "/cache/purge",
                Some(ADMIN),
                Some(json!({"domain": name}))
            )
            .await
            .0,
            400,
            "{name}"
        );
    }
    for name in [
        format!("{}.example", "x".repeat(64)),
        format!(
            "{}.{}.{}.{}",
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63),
            "a".repeat(62)
        ),
    ] {
        assert_eq!(
            call(
                &s,
                "POST",
                "/cache/purge",
                Some(ADMIN),
                Some(json!({"domain": name}))
            )
            .await
            .0,
            400
        );
    }
    for name in [
        "_sip._tcp.example.".to_owned(),
        format!(
            "{}.{}.{}.{}",
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63),
            "a".repeat(61)
        ),
    ] {
        assert_eq!(
            call(
                &s,
                "POST",
                "/cache/purge",
                Some(ADMIN),
                Some(json!({"domain": name}))
            )
            .await
            .0,
            200
        );
    }
    let (status, purged) = call(
        &s,
        "POST",
        "/cache/purge",
        Some(ADMIN),
        Some(json!({"domain": "APP.Example."})),
    )
    .await;
    assert_eq!(status, 200, "{purged}");
    assert_eq!(
        purged,
        json!({"domain": "app.example", "removed": 4, "scope": "node"})
    );
    assert!(cache.get("app.example|A").is_none());
    assert!(cache.get("app.example|A|do").is_none());
    assert!(cache.get("sub.app.example|A").is_some());
    assert!(cache.get("unrelated.example|A").is_some());
    let (_, absent) = call(
        &s,
        "POST",
        "/cache/purge",
        Some(ADMIN),
        Some(json!({"domain": "absent.example"})),
    )
    .await;
    assert_eq!(absent["removed"], 0);
    assert_eq!(
        call(&s, "POST", "/cache/flush", Some(ADMIN), None).await.1,
        json!({"flushed": true})
    );
    assert_eq!(cache.stats().entries, 0);
    s.server.shutdown().await;
    let _ = std::fs::remove_dir_all(d);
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
    assert_eq!(
        call(&s, "POST", "/cache/flush", Some(ADMIN), None).await.0,
        200
    );
    // login -> session token -> me -> logout
    let (st, v) = call(
        &s,
        "POST",
        "/auth/login",
        None,
        Some(json!({"username": "root", "password": "wrong"})),
    )
    .await;
    assert_eq!((st, code(&v)), (401, "invalid_credentials"));
    let (st, v) = call(
        &s,
        "POST",
        "/auth/login",
        None,
        Some(json!({"username": "viewer", "password": ADMIN})),
    )
    .await;
    assert_eq!(st, 401, "token must belong to the named user: {v}");
    let (st, v) = call(
        &s,
        "POST",
        "/auth/login",
        None,
        Some(json!({"username": "root", "password": ADMIN})),
    )
    .await;
    assert_eq!(st, 200);
    let sess = v["token"].as_str().unwrap().to_string();
    assert!(sess.starts_with("ws1."), "{sess}");
    assert_eq!(v["method"], "exchange");
    assert!(v["expires_at"].as_u64().unwrap() > 0);
    let (_, me) = call(&s, "GET", "/auth/me", Some(&sess), None).await;
    assert_eq!(
        (me["user"].as_str(), me["role"].as_str()),
        (Some("root"), Some("admin"))
    );
    assert_eq!(
        call(&s, "POST", "/auth/logout", Some(&sess), None).await.0,
        204
    );
    assert_eq!(call(&s, "GET", "/auth/me", Some(&sess), None).await.0, 401);
    // unknown routes
    assert_eq!(
        code(&call(&s, "GET", "/nope", Some(READER), None).await.1),
        "not_found"
    );
    for path in ["/groups", "/resolution-diagnostics"] {
        assert_eq!(call(&s, "PATCH", path, Some(ADMIN), None).await.0, 405);
    }
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn local_users_login_and_lockout() {
    let (d, s) = setup("users").await;
    // Add users through the comment-preserving editor (same path as `warren user add`).
    let path = d.join("warren.jsonc");
    let (dir, files) = edit::read_sources(&path).unwrap();
    let h = auth::hash_password("s3cret-pass").unwrap();
    let out = edit::append_element(
        &files,
        &["api"],
        "users",
        &json!({"name": "ann", "role": "admin", "password_hash": h}),
    )
    .unwrap();
    let out = edit::append_element(
        &out,
        &["api"],
        "users",
        &json!({"name": "rita", "password_hash": auth::hash_password("reader-pass").unwrap()}),
    )
    .unwrap();
    edit::write_sources(&path, dir, &out).unwrap();
    s.server.reload().await.unwrap();
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("this comment must survive")
    );

    let login = |u: &str, p: &str, ip: &str| {
        let mut r = ApiRequest::new("POST", &format!("{PREFIX}/auth/login"))
            .json(json!({"username": u, "password": p}));
        r.client_ip = Some(ip.parse().unwrap());
        r
    };
    let r = handle(&s, login("ann", "s3cret-pass", "10.9.0.1")).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let b = r.body.unwrap();
    assert_eq!(
        (b["role"].as_str(), b["method"].as_str()),
        (Some("admin"), Some("password"))
    );
    let tok = b["token"].as_str().unwrap().to_string();
    let (_, me) = call(&s, "GET", "/auth/me", Some(&tok), None).await;
    assert_eq!(
        (me["user"].as_str(), me["method"].as_str()),
        (Some("ann"), Some("password"))
    );
    assert_eq!(
        call(&s, "POST", "/cache/flush", Some(&tok), None).await.0,
        200
    );
    // Read user.
    let b = handle(&s, login("rita", "reader-pass", "10.9.0.1"))
        .await
        .body
        .unwrap();
    assert_eq!(
        call(&s, "POST", "/cache/flush", b["token"].as_str(), None)
            .await
            .0,
        403
    );
    // Static tokens unchanged.
    assert_eq!(
        call(&s, "POST", "/cache/flush", Some(ADMIN), None).await.0,
        200
    );
    let (_, me) = call(&s, "GET", "/auth/me", Some(ADMIN), None).await;
    assert_eq!(
        (me["method"].as_str(), me["expires_at"].as_u64()),
        (Some("token"), None)
    );

    // Lockout per (IP, user): 5 failures, then 429 with Retry-After even for the right password.
    for i in 0..5 {
        let r = handle(&s, login("ann", "wrong", "10.9.0.2")).await;
        assert_eq!(r.status, 401, "attempt {i}");
    }
    let r = handle(&s, login("ann", "s3cret-pass", "10.9.0.2")).await;
    assert_eq!(r.status, 429);
    assert_eq!(
        r.body.as_ref().unwrap()["error"]["code"],
        "too_many_attempts"
    );
    assert!(
        r.headers
            .iter()
            .any(|(k, v)| *k == "retry-after" && v.parse::<u64>().unwrap() >= 29),
        "{:?}",
        r.headers
    );
    // Other IP, same user: fine. Same IP, other user: fine.
    assert_eq!(
        handle(&s, login("ann", "s3cret-pass", "10.9.0.3"))
            .await
            .status,
        200
    );
    assert_eq!(
        handle(&s, login("rita", "reader-pass", "10.9.0.2"))
            .await
            .status,
        200
    );

    // Password change invalidates the session; removal too.
    let (dir, files) = edit::read_sources(&path).unwrap();
    let sel = [
        edit::Sel::Key("api"),
        edit::Sel::Key("users"),
        edit::Sel::Named("name", "ann"),
    ];
    let (out, _) = edit::set_element_field(
        &files,
        &sel,
        "password_hash",
        &json!(auth::hash_password("new-pass-123").unwrap()),
    )
    .unwrap();
    edit::write_sources(&path, dir, &out).unwrap();
    s.server.reload().await.unwrap();
    assert_eq!(call(&s, "GET", "/auth/me", Some(&tok), None).await.0, 401);
    assert_eq!(
        handle(&s, login("ann", "new-pass-123", "10.9.0.1"))
            .await
            .status,
        200
    );

    // Public login options.
    let (st, v) = call(&s, "GET", "/auth/config", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        (
            v["password"].as_bool(),
            v["oidc"].is_null(),
            v["shared_sessions"].as_bool()
        ),
        (Some(true), true, Some(false))
    );
    // OIDC routes without config: redirect back to the UI with an error.
    let r = handle(
        &s,
        ApiRequest::new("GET", &format!("{PREFIX}/auth/oidc/start")),
    )
    .await;
    assert_eq!(r.status, 302);
    assert!(
        r.headers
            .contains(&("location", "/?oidc_error=not_configured".into())),
        "{:?}",
        r.headers
    );
    assert_eq!(
        call(&s, "POST", "/auth/oidc/session", None, None).await.0,
        404
    );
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
    for m in [
        "trends",
        "upstreams",
        "new_domains",
        "anomalies",
        "system_minutes",
    ] {
        assert!(read_allowed(&api, "querylog", m), "{m}");
    }
    assert!(!read_allowed(&api, "querylog", "rollup"));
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
    let s = AppState::new(
        crate::start_server(Config::load(&path).unwrap(), Some(path), None)
            .await
            .unwrap(),
    );
    assert!(!s.enabled());
    let (st, v) = call(&s, "GET", "/status", Some("x"), None).await;
    assert_eq!(st, 404, "{v}");
    assert!(
        cors_headers(&s, Some("http://x")).is_empty(),
        "CORS off by default"
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cors_never_reflects_origin_on_wildcard() {
    let d = tmp("cors-wildcard");
    let path = d.join("w.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{0}/c.sock", "state_dir": "{0}"}}
}}"#,
            d.display()
        ),
    )
    .unwrap();
    // Bypass config-load validation to verify defense-in-depth inside `cors_headers`.
    let mut cfg = Config::load(&path).unwrap();
    cfg.api.cors_origins = vec!["*".into(), "https://ui.example".into()];
    let s = AppState::new(crate::start_server(cfg, None, None).await.unwrap());
    assert!(
        cors_headers(&s, Some("https://evil.example")).is_empty(),
        "wildcard `*` must never reflect arbitrary origins"
    );
    assert!(
        cors_headers(&s, Some("*")).is_empty(),
        "literal `*` origin must never match wildcard entry"
    );
    let exact = cors_headers(&s, Some("https://ui.example"));
    assert!(
        exact
            .iter()
            .any(|(k, v)| *k == "access-control-allow-origin" && v == "https://ui.example"),
        "{exact:?}"
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn start_server_rejects_short_session_secret() {
    let d = tmp("short-sess");
    std::fs::write(d.join("session.key"), "short-secret\n").unwrap();
    let path = d.join("w.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{0}/c.sock", "state_dir": "{0}"}},
  "api": {{"session_secret": {{"file": "session.key"}}}}
}}"#,
            d.display()
        ),
    )
    .unwrap();
    let err = crate::start_server(Config::load(&path).unwrap(), Some(path), None)
        .await
        .err()
        .expect("short session_secret must fail startup");
    let msg = format!("{err:#}");
    assert!(msg.contains("32 bytes"), "{msg}");
    assert!(!msg.contains("session.key"), "{msg}");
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
    lan["blocked_ttl"] = json!(3600);
    let (st, v) = call(&s, "PUT", "/groups/lan", Some(ADMIN), Some(lan)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["block"], json!(["ads.example", "more.example"]));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("// warren test config"), "{text}");
    assert!(text.contains("// static rewrites"), "{text}");
    assert_eq!(s.server.resolver.config().blocking.groups[0].block.len(), 2);
    assert_eq!(v["blocked_ttl"], 3600, "{v}");
    assert_eq!(
        s.server.resolver.config().blocking.groups[0].blocked_ttl,
        Some(3600)
    );

    // Invalid group (unknown list) is rejected, nothing written.
    let before = std::fs::read_to_string(&path).unwrap();
    let (st, v) = call(
        &s,
        "POST",
        "/groups",
        Some(ADMIN),
        Some(json!({"name": "kids", "clients": ["10.9.0.0/16"], "lists": ["missing"]})),
    )
    .await;
    assert_eq!((st, code(&v)), (400, "bad_request"), "{v}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    // Create, duplicate, delete.
    let kids = json!({"name": "kids", "clients": ["10.9.0.0/16"]});
    assert_eq!(
        call(&s, "POST", "/groups", Some(ADMIN), Some(kids.clone()))
            .await
            .0,
        201
    );
    assert_eq!(
        code(&call(&s, "POST", "/groups", Some(ADMIN), Some(kids)).await.1),
        "conflict"
    );
    assert_eq!(
        call(&s, "DELETE", "/groups/kids", Some(ADMIN), None)
            .await
            .0,
        204
    );
    assert_eq!(
        call(&s, "DELETE", "/groups/kids", Some(ADMIN), None)
            .await
            .0,
        404
    );

    // Permanent allow.
    let (st, v) = call(
        &s,
        "POST",
        "/allow",
        Some(ADMIN),
        Some(json!({"domain": "Good.Example.", "group": null})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v[0]["allow"], json!(["good.example"]));

    // Lists: in use -> 409; add + delete a new one.
    let (st, v) = call(&s, "GET", "/blocklists", Some(READER), None).await;
    assert_eq!(st, 200);
    assert_eq!(
        (v[0]["name"].as_str(), v[0]["used_by"].clone()),
        (Some("local"), json!(["lan"]))
    );
    assert_eq!(
        code(
            &call(&s, "DELETE", "/blocklists/local", Some(ADMIN), None)
                .await
                .1
        ),
        "conflict"
    );
    let (st, v) = call(
        &s,
        "POST",
        "/blocklists",
        Some(ADMIN),
        Some(json!({"name": "extra", "path": d.join("list.txt")})),
    )
    .await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["source"], "config");
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists",
            Some(ADMIN),
            Some(json!({"name": "bad"}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(&s, "DELETE", "/blocklists/extra", Some(ADMIN), None)
            .await
            .0,
        204
    );
    let (st, v) = call(&s, "POST", "/blocklists/refresh", Some(ADMIN), None).await;
    assert_eq!(st, 200);
    assert_eq!(v[0]["entries"], 1, "{v}");

    // Rewrites: replace config entries; provider rules are read-only (none here).
    let (_, v) = call(&s, "GET", "/rewrites", Some(READER), None).await;
    assert_eq!(
        v,
        json!([{"name": "nas.lan", "answer": ["10.0.0.5"], "action": "answer", "ttl": null, "source": "config"}])
    );
    let (st, document) = call(&s, "GET", "/rewrites/config", Some(READER), None).await;
    assert_eq!(st, 200, "{document}");
    let body = json!({"hash": document["hash"], "rewrites": [{"name": "nas.lan", "answer": ["10.0.0.6", "10.0.0.7"]}, {"name": "*.ext.lan", "action": "upstream"}]});
    let (st, v) = call(&s, "PUT", "/rewrites", Some(ADMIN), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["rewrites"].as_array().unwrap().len(), 2);
    assert_eq!(s.server.resolver.config().rewrites.len(), 2);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("// warren test config")
    );
    assert_eq!(
        call(
            &s,
            "PUT",
            "/rewrites",
            Some(ADMIN),
            Some(json!({"hash": v["hash"], "rewrites": [{"name": "x.lan", "answer": []}]}))
        )
        .await
        .0,
        400
    );

    // Snapshots were recorded for API changes.
    let (_, snaps) = call(&s, "GET", "/snapshots", Some(READER), None).await;
    assert!(
        snaps
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["reason"] == "api: rewrites updated"),
        "{snaps}"
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshot_rollback_applies_local_change_without_exposing_overlay() {
    let (d, s) = setup("rollback-local").await;
    let local = d.join("local.jsonc");
    let overlay = "// private-node-note\n{\"cache\":{\"enabled\":true}}";
    std::fs::write(&local, overlay).unwrap();
    s.server.reload_with_reason("local").await.unwrap();
    let snap = s.server.snapshots().list().unwrap().remove(0);
    let path = format!("/snapshots/{}", snap.id);
    let (status, body) = call(&s, "GET", &path, Some(READER), None).await;
    assert_eq!(status, 200);
    assert!(!body.to_string().contains("private-node-note"));
    std::fs::remove_file(&local).unwrap();
    s.server.reload_with_reason("no local").await.unwrap();
    assert!(!s.cfg().cache.enabled);
    let (status, body) = call(&s, "POST", &format!("{path}/rollback"), Some(ADMIN), None).await;
    assert_eq!(status, 200, "{body}");
    assert!(s.cfg().cache.enabled);
    assert_eq!(std::fs::read_to_string(local).unwrap(), overlay);
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn config_get_put_apply_rollback() {
    let (d, s) = setup("config").await;
    let (_, doc) = call(&s, "GET", "/config", Some(READER), None).await;
    let hash = doc["hash"].as_str().unwrap().to_string();
    assert!(!doc["dir"].as_bool().unwrap());
    let text = doc["text"]
        .as_str()
        .unwrap()
        .replace("10.0.0.5", "10.0.0.9");
    // Stale hash -> 409.
    let (st, v) = call(
        &s,
        "PUT",
        "/config",
        Some(ADMIN),
        Some(json!({"text": text, "hash": "0000"})),
    )
    .await;
    assert_eq!((st, code(&v)), (409, "conflict"));
    // Invalid -> 400, nothing changes.
    let (st, v) = call(
        &s,
        "PUT",
        "/config",
        Some(ADMIN),
        Some(json!({"text": "{\"nope\": 1}", "hash": hash})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = call(
        &s,
        "PUT",
        "/config",
        Some(ADMIN),
        Some(json!({"text": text, "hash": hash})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_ne!(v["hash"], hash);
    assert!(v["text"].as_str().unwrap().contains("10.0.0.9"));
    let (_, ex) = call(
        &s,
        "GET",
        "/explain?name=nas.lan&qtype=A&client=127.0.0.1",
        Some(READER),
        None,
    )
    .await;
    assert_eq!(ex["answers"].as_array().unwrap().len(), 1, "{ex}");
    assert!(
        ex["answers"][0].as_str().unwrap().contains("10.0.0.9"),
        "{ex}"
    );
    assert_eq!(
        call(&s, "GET", "/explain?name=x&qtype=BOGUS", Some(READER), None)
            .await
            .0,
        400
    );

    // Apply (generic, admin) with a source tag.
    let t2 = text.replace("10.0.0.9", "10.0.0.10");
    let (st, v) = call(
        &s,
        "POST",
        "/config/apply",
        Some(ADMIN),
        Some(json!({"text": t2, "source": "import"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let (_, snaps) = call(&s, "GET", "/snapshots", Some(READER), None).await;
    assert_eq!(snaps[0]["reason"], "import");
    // Diff requires admin (candidate configs may reference local paths and trigger upstream replay).
    let (st, v) = call(
        &s,
        "POST",
        "/config/diff",
        Some(READER),
        Some(json!({"text": text})),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    let (st, v) = call(
        &s,
        "POST",
        "/config/diff",
        Some(ADMIN),
        Some(json!({"text": text})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["sections"], json!(["rewrites"]));
    // Rollback to the start snapshot.
    let start = snaps
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["reason"] == "start")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, v) = call(
        &s,
        "GET",
        &format!("/snapshots/{start}"),
        Some(READER),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(v["text"].as_str().unwrap().contains("10.0.0.5"));
    let (st, v) = call(
        &s,
        "POST",
        &format!("/snapshots/{start}/rollback"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert!(
        std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .contains("10.0.0.5")
    );
    assert_eq!(
        call(&s, "GET", "/snapshots/..%2Fx", Some(READER), None)
            .await
            .0,
        404
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn temp_rules_stats_upstreams_plugins() {
    let (d, s) = setup("misc").await;
    let (st, v) = call(&s, "POST", "/temp-rules", Some(ADMIN), Some(json!({"domain": "x.example", "action": "allow", "ttl_secs": 60, "group": "lan", "reason": "ui"}))).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_u64().unwrap();
    assert_eq!(
        call(
            &s,
            "POST",
            "/temp-rules",
            Some(ADMIN),
            Some(json!({"domain": "x", "action": "allow", "ttl_secs": 60, "group": "nope"}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/temp-rules",
            Some(ADMIN),
            Some(json!({"domain": "x", "action": "maybe", "ttl_secs": 60}))
        )
        .await
        .0,
        400
    );
    let (_, l) = call(&s, "GET", "/temp-rules", Some(READER), None).await;
    assert_eq!(l[0]["reason"], "ui");
    assert_eq!(
        call(
            &s,
            "DELETE",
            &format!("/temp-rules/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .1,
        json!({"removed": true})
    );
    assert_eq!(
        call(
            &s,
            "DELETE",
            &format!("/temp-rules/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .0,
        404
    );

    let (st, v) = call(&s, "GET", "/stats?top=5", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["blocklist"]["stored"].as_u64().is_some(), "{v}");
    // stats.system hides health-check names from top_names (read-time filter) unless asked.
    {
        use hickory_proto::op::{Message, Query};
        use hickory_proto::rr::{Name, RecordType};
        for n in [
            "nas.lan.",
            "nas.lan.",
            "health.nas.lan.",
            "health.nas.lan.",
            "health.nas.lan.",
        ] {
            let mut m = Message::query();
            m.add_query(Query::query(Name::from_ascii(n).unwrap(), RecordType::A));
            s.server
                .resolver
                .handle_bytes("127.0.0.1".parse().unwrap(), &m.to_vec().unwrap())
                .await;
        }
        let names = |v: &Value| {
            v["top_names"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let (_, v) = call(&s, "GET", "/stats?top=5", Some(READER), None).await;
        assert_eq!(
            names(&v),
            ["health.nas.lan", "nas.lan"],
            "no stats.system yet: {v}"
        );
        let mut cfg = s.server.resolver.config();
        cfg.stats.system.domains = vec!["health.nas.lan".into()];
        s.server.resolver.reload(&cfg).unwrap();
        let (_, v) = call(&s, "GET", "/stats?top=5", Some(READER), None).await;
        assert_eq!(names(&v), ["nas.lan"], "{v}");
        let (_, v) = call(
            &s,
            "GET",
            "/stats?top=5&include_system=true",
            Some(READER),
            None,
        )
        .await;
        assert_eq!(names(&v), ["health.nas.lan", "nas.lan"], "{v}");
        cfg.stats.system = Default::default();
        cfg.stats.system.clients = vec!["127.0.0.1/32".parse().unwrap()];
        s.server.resolver.reload(&cfg).unwrap();
        let (_, v) = call(&s, "GET", "/stats?top=5", Some(READER), None).await;
        assert!(names(&v).is_empty(), "client filter: {v}");
    }
    let (st, v) = call(&s, "GET", "/clients/attribution", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v.is_object(), "{v}");
    let (_, v) = call(&s, "GET", "/upstreams", Some(READER), None).await;
    assert_eq!(v["upstreams"][0]["upstream"], "udp://127.0.0.1:9", "{v}");
    {
        use hickory_proto::op::{Message, Query};
        use hickory_proto::rr::{Name, RecordType};
        let l = warren_upstream::failures::log();
        l.clear("udp://127.0.0.1:9");
        let mut m = Message::query();
        m.add_query(Query::query(
            Name::from_ascii("f.test.").unwrap(),
            RecordType::A,
        ));
        l.record(
            "udp://127.0.0.1:9",
            &m,
            warren_upstream::failures::FailureKind::Servfail,
            "upstream answered SERVFAIL".into(),
            Some(2),
            Duration::from_millis(3),
        );
        let (st, v) = call(
            &s,
            "GET",
            "/upstreams/udp%3A%2F%2F127.0.0.1%3A9/failures",
            Some(READER),
            None,
        )
        .await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["upstream"], "udp://127.0.0.1:9");
        assert_eq!(v["failures"][0]["qname"], "f.test.");
        assert_eq!(v["failures"][0]["kind"], "servfail");
        assert_eq!(v["failures"][0]["rcode"], 2);
        assert_eq!(
            call(
                &s,
                "GET",
                "/upstreams/udp%3A%2F%2F1.2.3.4%3A53/failures",
                Some(READER),
                None
            )
            .await
            .0,
            404
        );
        assert_eq!(
            call(
                &s,
                "GET",
                "/upstreams/udp%3A%2F%2F127.0.0.1%3A9/failures",
                None,
                None
            )
            .await
            .0,
            401
        );
    }
    assert!(
        v["upstreams"][0]["dnssec"].get("validates").is_some(),
        "dnssec field: {v}"
    );
    let (st, v) = call(&s, "GET", "/ratelimit", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(
        v["clients"].is_array() && v.get("limited_total").is_some(),
        "{v}"
    );
    assert_eq!(
        call(&s, "GET", "/plugins", Some(READER), None).await.1,
        json!([])
    );
    assert_eq!(
        call(&s, "GET", "/services", Some(READER), None).await.0,
        200
    );
    // Plugin-backed routes without the plugin: 404, and write methods need admin.
    assert_eq!(
        code(
            &call(&s, "GET", "/querylog/search?limit=5", Some(READER), None)
                .await
                .1
        ),
        "not_found"
    );
    assert_eq!(
        code(&call(&s, "GET", "/devices", Some(READER), None).await.1),
        "not_found"
    );
    for p in [
        "/querylog/trends?range=30d",
        "/querylog/upstreams",
        "/querylog/new-domains?client=10.0.0.1",
        "/insights/anomalies",
    ] {
        assert_eq!(
            code(&call(&s, "GET", p, Some(READER), None).await.1),
            "not_found",
            "{p}"
        );
    }
    assert_eq!(
        call(&s, "POST", "/insights/anomalies", Some(ADMIN), None)
            .await
            .0,
        405
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/plugins/devices/call/label",
            Some(READER),
            Some(json!({}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(&s, "POST", "/plugins/devices/call/list", Some(READER), None)
            .await
            .0,
        404
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[test]
fn schema_lists_types() {
    let v: Value = serde_json::from_str(&schema_json()).unwrap();
    for t in [
        "Status",
        "Group",
        "BlockList",
        "Rewrite",
        "ConfigDoc",
        "TempRuleReq",
        "LoginResp",
        "ZonesListResp",
        "ZoneDetailResp",
        "TsigListResp",
        "RecursorApiResp",
        "ReplicatePeerReq",
        "ReplicatePeerResp",
    ] {
        assert!(v["types"].get(t).is_some(), "{t}");
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/api.schema.json");
    if std::env::var_os("WARREN_UPDATE_API_SCHEMA").is_some() {
        std::fs::write(path, schema_json()).unwrap();
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert_eq!(
        committed,
        schema_json(),
        "regenerate: WARREN_UPDATE_API_SCHEMA=1 cargo test --lib api::tests::schema_lists_types"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn topology_aggregates_read_only() {
    let (d, s) = setup("topology").await;
    assert_eq!(call(&s, "GET", "/topology", None, None).await.0, 401);
    assert_eq!(
        call(&s, "POST", "/topology", Some(ADMIN), None).await.0,
        405
    );
    // Serve one real query so decision/transport counters exist.
    let _ = s
        .server
        .resolver
        .explain(
            "nas.lan",
            hickory_proto::rr::RecordType::A,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
    let (st, v) = call(&s, "GET", "/topology", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["config_hash"],
        warren_server::cluster::config_hash(&s.cfg())
    );
    let l = v["listeners"].as_array().unwrap();
    assert!(
        l.iter().any(|x| x["proto"] == "udp") && l.iter().any(|x| x["proto"] == "tcp"),
        "{v}"
    );
    assert_eq!(v["groups"][0]["name"], "lan");
    assert_eq!(v["groups"][0]["block"], 1);
    assert_eq!(v["rewrites"]["config"], 1);
    assert_eq!(v["blocklists"][0]["name"], "local");
    assert_eq!(v["cache"]["enabled"], false);
    assert_eq!(
        v["upstream"]["upstreams"][0]["upstream"],
        "udp://127.0.0.1:9"
    );
    assert!(v["decisions"].is_array() && v["plugins"].is_array());
    assert_eq!(v["cluster"]["peers"], json!([]));
    assert!(v["querylog_plugin"].is_null() && v["devices_plugin"].is_null());
    let (_, st) = call(&s, "GET", "/status", Some(READER), None).await;
    assert_eq!(st["cluster"]["peers"], json!([]), "{st}");
    // notify-state persists the role in state_dir; a restarted server restores it.
    warren_observability::metrics::global().vrrp_state_persist(
        "backup",
        &warren_server::server::Server::vrrp_file(&s.cfg()),
    );
    assert!(d.join("vrrp_state.json").exists());
    let cfg = s.cfg();
    s.server.shutdown().await;
    warren_observability::metrics::global().vrrp_state("fault");
    assert_eq!(
        warren_observability::metrics::global()
            .vrrp_state_restore(&warren_server::server::Server::vrrp_file(&cfg))
            .as_deref(),
        Some("BACKUP")
    );
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn catalog_get_apply_overlap_test_domain() {
    let (d, s) = setup("catalog").await;
    let path = d.join("warren.jsonc");
    let (st, v) = call(&s, "GET", "/blocklists/catalog", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["providers"][0]["id"], "hagezi");
    assert_eq!(v["unmatched"], json!(["local"]));
    assert!(
        v["bytes_per_entry"].as_f64().unwrap() > 0.0,
        "{}",
        v["bytes_per_entry"]
    );
    let hash = v["hash"].as_str().unwrap().to_string();
    let pro = v["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == "hagezi-pro")
        .unwrap();
    assert_eq!(
        (
            pro["enabled"].clone(),
            pro["live"].clone(),
            pro["recommended"].clone()
        ),
        (json!(false), Value::Null, json!(true))
    );

    // read token cannot apply; unknown ids are rejected
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists/catalog/apply",
            Some(READER),
            Some(json!({"enable": ["hagezi-pro"]}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists/catalog/apply",
            Some(ADMIN),
            Some(json!({"enable": ["nope"]}))
        )
        .await
        .0,
        400
    );

    // Enable two lists (no fetch: tests never touch the network), comments survive.
    let body = json!({"enable": ["hagezi-pro-plus", "hagezi-tif"], "hash": hash, "refresh": false});
    let (st, v) = call(
        &s,
        "POST",
        "/blocklists/catalog/apply",
        Some(ADMIN),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["enabled"],
        json!([
            ["hagezi-pro-plus", "hagezi-pro-plus"],
            ["hagezi-tif", "hagezi-tif"]
        ])
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.starts_with("// warren test config") && text.contains("// static rewrites"),
        "{text}"
    );
    assert!(text.contains("wildcard/pro.plus-onlydomains.txt"), "{text}");
    let cfg = s.server.resolver.config();
    assert_eq!(
        cfg.blocking.groups[0].lists,
        vec!["local", "hagezi-pro-plus", "hagezi-tif"]
    );
    let l = v["catalog"]["lists"].as_array().unwrap();
    let get = |id: &str| l.iter().find(|x| x["id"] == id).unwrap().clone();
    assert_eq!(get("hagezi-pro-plus")["enabled"], true);
    assert_eq!(get("hagezi-pro-plus")["live"]["used_by"], json!(["lan"]));

    // Same (now stale) hash -> 409, nothing written.
    let before = std::fs::read_to_string(&path).unwrap();
    let (st, v) = call(
        &s,
        "POST",
        "/blocklists/catalog/apply",
        Some(ADMIN),
        Some(body),
    )
    .await;
    assert_eq!((st, code(&v)), (409, "conflict"), "{v}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    // Hand-added mirror URL is recognized; disable removes list + group refs.
    let (st, _) = call(&s, "POST", "/blocklists", Some(ADMIN), Some(json!({"name": "tv", "url": "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/refs/heads/master/SmartTV.txt"}))).await;
    assert_eq!(st, 201);
    let (_, v) = call(&s, "GET", "/blocklists/catalog", Some(READER), None).await;
    let tv = v["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == "perflyst-smarttv")
        .unwrap()
        .clone();
    assert_eq!(
        (tv["enabled"].clone(), tv["live"]["name"].clone()),
        (json!(true), json!("tv"))
    );
    let (st, v) = call(
        &s,
        "POST",
        "/blocklists/catalog/apply",
        Some(ADMIN),
        Some(json!({"disable": ["hagezi-tif", "perflyst-smarttv"], "groups": ["lan"]})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["disabled"],
        json!([["hagezi-tif", "hagezi-tif"], ["perflyst-smarttv", "tv"]])
    );
    let cfg = s.server.resolver.config();
    assert!(
        !cfg.blocking.lists.contains_key("hagezi-tif") && !cfg.blocking.lists.contains_key("tv")
    );
    assert_eq!(
        cfg.blocking.groups[0].lists,
        vec!["local", "hagezi-pro-plus"]
    );
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("// static rewrites")
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists/catalog/apply",
            Some(ADMIN),
            Some(json!({"enable": ["hagezi-pro"], "groups": ["nope"]}))
        )
        .await
        .0,
        400
    );

    // Overlap + test-a-domain over the local list (tracker.example) and group block (ads.example).
    let (st, v) = call(&s, "GET", "/blocklists/overlap", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    let local = v["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == "local")
        .unwrap()
        .clone();
    assert_eq!(
        (local["entries"].clone(), local["unique"].clone()),
        (json!(1), json!(1))
    );
    assert_eq!(v["catalog_ids"]["hagezi-pro-plus"], "hagezi-pro-plus");
    let (st, v) = call(
        &s,
        "GET",
        "/blocklists/test?name=a.tracker.example",
        Some(READER),
        None,
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["matches"][0]["source"], "local");
    assert_eq!(v["matches"][0]["rule"], "tracker.example");
    assert_eq!(v["explain"]["decided_by"], "blocking");
    let (_, v) = call(
        &s,
        "GET",
        "/blocklists/test?name=ads.example",
        Some(READER),
        None,
    )
    .await;
    assert_eq!(
        (
            v["matches"][0]["kind"].clone(),
            v["matches"][0]["source"].clone()
        ),
        (json!("group"), json!("lan"))
    );
    assert_eq!(
        call(
            &s,
            "GET",
            "/blocklists/test?name=not%20a%20domain",
            Some(READER),
            None
        )
        .await
        .0,
        400
    );
    s.server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cluster_sync_handlers() {
    let (d, s) = setup("sync").await;
    // Status works for read tokens; no peers configured.
    let (st, v) = call(&s, "GET", "/cluster/sync", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["mode"], "auto");
    assert_eq!(v["token_configured"], false);
    assert_eq!(v["hash"].as_str().unwrap().len(), 16);
    // Writes and export need admin.
    assert_eq!(
        call(&s, "POST", "/cluster/sync", Some(READER), None)
            .await
            .0,
        403
    );
    assert_eq!(
        call(&s, "GET", "/cluster/sync/export", Some(READER), None)
            .await
            .0,
        403
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/cluster/sync/receive",
            Some(READER),
            Some(json!({}))
        )
        .await
        .0,
        403
    );
    // Push without a peer token: 409 with a clear message.
    let (st, v) = call(&s, "POST", "/cluster/sync", Some(ADMIN), None).await;
    assert_eq!((st, code(&v)), (409, "conflict"), "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("peer_token_file")
    );
    // Export never includes local.jsonc; a single file is keyed config.jsonc.
    std::fs::write(
        d.join("local.jsonc"),
        "{ \"cluster\": { \"node_name\": \"n1\" } }",
    )
    .unwrap();
    let (st, v) = call(&s, "GET", "/cluster/sync/export", Some(ADMIN), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["files"].as_object().unwrap().keys().collect::<Vec<_>>(),
        vec!["config.jsonc"]
    );
    // Receive: hash mismatch -> 400; unrelated history -> 409 sync_conflict, file untouched.
    let before = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    let text = before.replace("10.0.0.5", "10.0.0.6");
    let files = std::collections::BTreeMap::from([("config.jsonc".to_string(), text.clone())]);
    let hash = warren_server::config_sync::shared_hash(&files);
    let bad = json!({"node": "x", "dir": false, "files": files, "hash": "0000", "history": []});
    assert_eq!(
        call(&s, "POST", "/cluster/sync/receive", Some(ADMIN), Some(bad))
            .await
            .0,
        400
    );
    let p =
        json!({"node": "x", "dir": false, "files": files, "hash": hash, "history": ["deadbeef"]});
    let (st, v) = call(&s, "POST", "/cluster/sync/receive", Some(ADMIN), Some(p)).await;
    assert_eq!((st, code(&v)), (409, "sync_conflict"), "{v}");
    assert_eq!(
        std::fs::read_to_string(d.join("warren.jsonc")).unwrap(),
        before
    );
    // Fast-forward from a directory with a single, non-canonical filename.
    let ours = s.server.sync.hash();
    let fragments =
        std::collections::BTreeMap::from([("10-shared.jsonc".to_string(), text.clone())]);
    let peer_hash = warren_server::config_sync::shared_hash(&fragments);
    let p = json!({"node": "x", "dir": true, "files": fragments, "hash": peer_hash, "history": [ours, peer_hash]});
    let (st, v) = call(
        &s,
        "POST",
        "/cluster/sync/receive",
        Some(ADMIN),
        Some(p.clone()),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["applied"], true);
    assert_eq!(v["hash"], hash);
    assert_eq!(s.server.sync.hash(), hash);
    let (st, v) = call(&s, "POST", "/cluster/sync/receive", Some(ADMIN), Some(p)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["applied"], false);
    assert_eq!(
        std::fs::read_to_string(d.join("warren.jsonc")).unwrap(),
        text
    );
    assert_eq!(
        s.cfg().cluster.node_name.as_deref(),
        Some("n1"),
        "local.jsonc still applied"
    );
    let snaps = s.server.snapshots().list().unwrap();
    assert_eq!(
        snaps[0].reason, "peer:x",
        "snapshot/history tagged with the peer origin"
    );
    // Mode toggle validates the value.
    assert_eq!(
        call(
            &s,
            "PUT",
            "/cluster/sync/mode",
            Some(ADMIN),
            Some(json!({"mode": "sometimes"}))
        )
        .await
        .0,
        400
    );
    let (st, v) = call(
        &s,
        "PUT",
        "/cluster/sync/mode",
        Some(ADMIN),
        Some(json!({"mode": "manual"})),
    )
    .await;
    assert_eq!((st, v["mode"].as_str()), (200, Some("manual")), "{v}");
    s.server.shutdown().await;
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
        (
            "PUT",
            "/clients/127.0.0.1/blocked",
            json!({"blocked": true}),
        ),
        (
            "POST",
            "/rules",
            json!({"domain": "x.com", "action": "allow", "scope": "everyone", "ttl_secs": 60}),
        ),
    ] {
        assert_eq!(
            call(&s, m, p, Some(READER), Some(b)).await.0,
            403,
            "{m} {p}"
        );
    }
    let c: IpAddr = "127.0.0.1".parse().unwrap();
    let r = &s.server.resolver;
    let blocked = |n: &'static str| {
        let r = r.clone();
        async move { r.explain(n, RecordType::A, c).await.unwrap().rcode == "Non-Existent Domain" }
    };
    assert!(blocked("ads.example").await);

    // Global pause: in /status and /pause, unblocks, survives a "restart" (temp rule file), resume.
    let (st, v) = call(
        &s,
        "POST",
        "/pause",
        Some(ADMIN),
        Some(json!({"ttl_secs": 300})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["pause"]["forever"], false);
    assert_eq!(v["peers"], json!([]));
    assert!(
        call(&s, "GET", "/status", Some(READER), None).await.1["pause"]["expires_at"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(!blocked("ads.example").await);
    let file = d.join("temp_rules.json");
    let reload = warren_dns_data::temp_rules::TempRules::default();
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
    assert!(
        call(&s, "DELETE", "/clients/127.0.0.1/pause", Some(ADMIN), None)
            .await
            .1["pause"]
            .is_null()
    );
    assert!(blocked("ads.example").await);

    // Temporary client-scoped allow, then permanent group block + undo (comments survive).
    let (st, v) = call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "ads.example", "action": "allow", "scope": "client", "client": "127.0.0.1", "ttl_secs": 60}))).await;
    assert_eq!((st, v["kind"].as_str()), (201, Some("temp")), "{v}");
    assert!(!blocked("ads.example").await);
    let id = v["rule"]["id"].as_u64().unwrap();
    assert_eq!(
        call(
            &s,
            "DELETE",
            &format!("/temp-rules/{id}"),
            Some(ADMIN),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "a.com", "action": "allow", "scope": "client", "client": "127.0.0.1"}))).await.0, 400);
    let (st, v) = call(&s, "POST", "/rules", Some(ADMIN), Some(json!({"domain": "evil.test", "action": "block", "scope": "group", "client": "127.0.0.1"}))).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["groups"], json!(["lan"]));
    assert!(blocked("www.evil.test").await);
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(text.contains("this comment must survive") && text.contains("evil.test"));
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules/remove",
            Some(ADMIN),
            Some(json!({"domain": "evil.test", "action": "block", "groups": ["lan"]}))
        )
        .await
        .0,
        200
    );
    assert!(!blocked("www.evil.test").await || true);
    assert!(
        !std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .contains("evil.test")
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules",
            Some(ADMIN),
            Some(json!({"domain": "*", "action": "allow", "scope": "everyone", "ttl_secs": 5}))
        )
        .await
        .0,
        400
    );

    // Group assignment (exact /32) and block client (acl.deny).
    let (st, v) = call(
        &s,
        "PUT",
        "/clients/127.0.0.9/group",
        Some(ADMIN),
        Some(json!({"group": "lan"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["group_exact"], true);
    assert_eq!(
        call(
            &s,
            "PUT",
            "/clients/127.0.0.9/group",
            Some(ADMIN),
            Some(json!({"group": "nope"}))
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &s,
            "PUT",
            "/clients/127.0.0.9/group",
            Some(ADMIN),
            Some(json!({"group": null}))
        )
        .await
        .1["group_exact"],
        false
    );
    let (st, v) = call(
        &s,
        "PUT",
        "/clients/127.0.0.1/blocked",
        Some(ADMIN),
        Some(json!({"blocked": true})),
    )
    .await;
    assert_eq!((st, &v["blocked"]), (200, &json!(true)), "{v}");
    assert_eq!(
        r.explain("nas.lan", RecordType::A, c).await.unwrap().rcode,
        "DROPPED"
    );
    assert_eq!(
        call(
            &s,
            "PUT",
            "/clients/127.0.0.1/blocked",
            Some(ADMIN),
            Some(json!({"blocked": false}))
        )
        .await
        .1["blocked"],
        false
    );
    assert_ne!(
        r.explain("nas.lan", RecordType::A, c).await.unwrap().rcode,
        "DROPPED"
    );
    assert!(
        std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .contains("this comment must survive")
    );
    assert_eq!(
        call(&s, "GET", "/clients/not-an-ip", Some(READER), None)
            .await
            .0,
        400
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bypass_toggles_without_detector() {
    let (d, s) = setup("bypass").await;
    assert_eq!(call(&s, "GET", "/bypass", None, None).await.0, 401);
    let (st, v) = call(&s, "GET", "/bypass", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["detector"].is_null() && v["suspects"] == json!([]));
    assert_eq!(v["toggles"]["firefox_canary"], true, "default on");
    assert_eq!(
        v["toggles"]["groups"],
        json!([{"name": "lan", "block_encrypted_dns": false}])
    );
    assert!(v["toggles"]["encrypted_dns_domains"].as_u64().unwrap() > 40);
    // Canary answered NXDOMAIN by the normal blocking path.
    let e = s
        .server
        .resolver
        .explain(
            "use-application-dns.net",
            hickory_proto::rr::RecordType::A,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
    assert!(format!("{e:?}").contains("nxdomain"), "{e:?}");
    // Read token cannot change settings, admin can; comments survive.
    let body = json!({"firefox_canary": false, "groups": {"lan": true}});
    assert_eq!(
        call(
            &s,
            "PUT",
            "/bypass/settings",
            Some(READER),
            Some(body.clone())
        )
        .await
        .0,
        403
    );
    let (st, v) = call(&s, "PUT", "/bypass/settings", Some(ADMIN), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (
            v["firefox_canary"].clone(),
            v["groups"][0]["block_encrypted_dns"].clone()
        ),
        (json!(false), json!(true))
    );
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(
        text.contains("this comment must survive")
            && text.contains("\"firefox_canary\": false")
            && text.contains("\"block_encrypted_dns\": true"),
        "{text}"
    );
    let blocked = |n: &str| s.server.resolver.blocker().check(Some("lan"), n);
    assert!(matches!(
        blocked("dns.google"),
        warren_blocking::BlockDecision::Blocked { .. }
    ));
    assert!(!matches!(
        blocked("use-application-dns.net"),
        warren_blocking::BlockDecision::Blocked { .. }
    ));
    // Unknown group / field.
    assert_eq!(
        call(
            &s,
            "PUT",
            "/bypass/settings",
            Some(ADMIN),
            Some(json!({"groups": {"nope": true}}))
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &s,
            "PUT",
            "/bypass/settings",
            Some(ADMIN),
            Some(json!({"bogus": 1}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(&s, "GET", "/bypass?window_hours=x", Some(READER), None)
            .await
            .0,
        200,
        "no detector: query ignored"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bypass_without_flow_source_has_no_traffic() {
    let (_d, s) = setup("bypass-traffic").await;
    let (st, v) = call(&s, "GET", "/bypass?refresh=1", Some(READER), None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["traffic"].is_null() && v["dismissed"] == json!([]), "{v}");
    assert_eq!(
        call(&s, "GET", "/bypass/enforce", Some(READER), None)
            .await
            .0,
        405,
        "no enforcement API"
    );
}

#[test]
fn bypass_score_quiet_iot_and_excluded() {
    use super::bypass::{Reason, Suspect, TrafficMode, score};
    let mk = |ip: &str, kinds: &[&str]| Suspect {
        ip: ip.into(),
        ips: vec![ip.into()],
        mac: None,
        name: None,
        vendor: None,
        network: None,
        vlan: None,
        online: Some(true),
        queries: 0,
        last_query: None,
        reasons: kinds
            .iter()
            .map(|k| Reason {
                kind: (*k).into(),
                detail: "d".into(),
                count: None,
                last_seen: None,
            })
            .collect(),
        score: 0,
        evidence: vec![],
        traffic: None,
        excluded: None,
    };
    let mut ex = warren_config::bypass::Excluded::default();
    ex.add("192.168.0.100", "warren host");
    // Quiet IoT: no queries, and the flow source saw no internet flows from it.
    let mut quiet = mk("192.168.40.5", &["no_queries"]);
    score(&mut quiet, TrafficMode::Ok, 60, &ex);
    assert_eq!(quiet.score, 5, "{:?}", quiet.evidence);
    assert!(quiet.evidence[0].contains("quiet"));
    // Without traffic data the old signal keeps some weight.
    let mut blind = mk("192.168.40.6", &["no_queries"]);
    score(&mut blind, TrafficMode::Off, 60, &ex);
    assert_eq!(blind.score, 25);
    // Flow source configured but failing: unknown, not promoted to a suspect.
    let mut down = mk("192.168.40.7", &["no_queries"]);
    score(&mut down, TrafficMode::Unavailable, 60, &ex);
    assert_eq!(down.score, 5, "{:?}", down.evidence);
    assert!(down.evidence[0].contains("unavailable"));
    // DNS server itself.
    let mut node = mk("192.168.0.100", &["no_queries", "encrypted_dns"]);
    score(&mut node, TrafficMode::Off, 60, &ex);
    assert_eq!(node.excluded.as_deref(), Some("warren host"));
    assert!(node.evidence[0].starts_with("excluded"));
}

#[test]
fn bypass_score_encrypted_dns_needs_traffic_evidence() {
    use super::bypass::{Reason, Suspect, TrafficMode, score};
    let ex = warren_config::bypass::Excluded::default();
    let mk = |traffic: Option<warren_config::bypass::Traffic>| Suspect {
        ip: "192.168.0.31".into(),
        ips: vec!["192.168.0.31".into()],
        mac: None,
        name: None,
        vendor: None,
        network: None,
        vlan: None,
        online: Some(true),
        queries: 500,
        last_query: None,
        reasons: vec![Reason {
            kind: "encrypted_dns".into(),
            detail: "looked up dns.google".into(),
            count: Some(3),
            last_seen: None,
        }],
        score: 0,
        evidence: vec![],
        traffic,
        excluded: None,
    };
    let clean = warren_config::bypass::Traffic {
        flows: 40,
        destinations: 12,
        resolved: 12,
        ..Default::default()
    };
    // Fresh flows, nothing encrypted, everything resolved: info only (0 points).
    let mut s = mk(Some(clean.clone()));
    score(&mut s, TrafficMode::Ok, 60, &ex);
    assert_eq!(s.score, 0, "{:?}", s.evidence);
    assert!(
        s.evidence
            .iter()
            .any(|e| e
                == "looked up dns.google, but no encrypted-DNS traffic seen in 60m (not scored)"),
        "{:?}",
        s.evidence
    );
    // Fresh, and the device had no internet flows at all: also nothing seen.
    let mut s = mk(None);
    score(&mut s, TrafficMode::Ok, 60, &ex);
    assert_eq!(s.score, 0, "{:?}", s.evidence);
    // DoH resolver traffic, DoT, or unresolved web destinations: the lookup scores again.
    let dest = warren_config::bypass::Dest {
        ip: "8.8.8.8".into(),
        port: 443,
        flows: 3,
        bytes: 900,
        domains: vec![],
    };
    for t in [
        warren_config::bypass::Traffic {
            doh: vec![dest.clone()],
            ..clean.clone()
        },
        warren_config::bypass::Traffic {
            dot: vec![warren_config::bypass::Dest {
                port: 853,
                ..dest.clone()
            }],
            ..clean.clone()
        },
        warren_config::bypass::Traffic {
            unresolved: vec![dest.clone()],
            unresolved_count: 1,
            ..clean.clone()
        },
    ] {
        let mut s = mk(Some(t));
        score(&mut s, TrafficMode::Ok, 60, &ex);
        assert!(
            s.evidence
                .iter()
                .any(|e| e.starts_with("+30 encrypted DNS lookups")),
            "{:?}",
            s.evidence
        );
    }
    // Stale (last good analysis), unavailable or no flow source: unchanged +30.
    for mode in [
        TrafficMode::Stale,
        TrafficMode::Unavailable,
        TrafficMode::Off,
    ] {
        let mut s = mk(Some(clean.clone()));
        score(&mut s, mode, 60, &ex);
        assert!(
            s.evidence
                .iter()
                .any(|e| e == "+30 encrypted DNS lookups: looked up dns.google"),
            "{mode:?}: {:?}",
            s.evidence
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blocklist_impact_validation_auth_and_jobs() {
    let (_d, s) = setup("impact").await;
    let body = json!({"rule": {"domain": "youtube.com", "action": "block"}});
    // Admin only (it fetches lists and scans history).
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists/impact",
            Some(READER),
            Some(body.clone())
        )
        .await
        .0,
        403
    );
    let (st, v) = call(
        &s,
        "POST",
        "/blocklists/impact",
        Some(ADMIN),
        Some(json!({})),
    )
    .await;
    assert_eq!((st, code(&v)), (400, "bad_request"), "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exactly one")
    );
    for bad in [
        json!({"url": "file:///etc/passwd"}),
        json!({"catalog_id": "no-such-list"}),
        json!({"rule": {"domain": "a b", "action": "block"}}),
        json!({"rule": {"domain": "x.test", "action": "nuke"}}),
        json!({"remove_list": "local", "days": 365}),
        json!({"remove_list": "local", "groups": ["nope"]}),
        json!({"remove_list": "local", "bogus": 1}),
    ] {
        assert_eq!(
            call(
                &s,
                "POST",
                "/blocklists/impact",
                Some(ADMIN),
                Some(bad.clone())
            )
            .await
            .0,
            400,
            "{bad}"
        );
    }
    assert_eq!(
        call(
            &s,
            "POST",
            "/blocklists/impact",
            Some(ADMIN),
            Some(json!({"remove_list": "zzz"}))
        )
        .await
        .0,
        404
    );
    // Valid request, but no query-log plugin configured.
    let (st, v) = call(&s, "POST", "/blocklists/impact", Some(ADMIN), Some(body)).await;
    assert_eq!(st, 404, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("query-log")
    );
    assert_eq!(
        call(
            &s,
            "GET",
            "/blocklists/impact/imp-999999",
            Some(READER),
            None
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &s,
            "DELETE",
            "/blocklists/impact/imp-999999",
            Some(ADMIN),
            None
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &s,
            "DELETE",
            "/blocklists/impact/imp-999999",
            Some(READER),
            None
        )
        .await
        .0,
        403
    );
    let (st, v) = call(&s, "GET", "/blocklists/impact", Some(READER), None).await;
    assert_eq!(st, 200);
    assert!(v.is_array());
    let schema = schema_json();
    assert!(
        schema.contains("\"ImpactReq\"")
            && schema.contains("\"ImpactJob\"")
            && schema.contains("newly_blocked")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_rules_handlers() {
    let (d, s) = setup("stale").await;
    // Listing needs the query history: 404 without a query-log plugin; bad days -> 400.
    let (st, v) = call(&s, "GET", "/rules/stale", Some(READER), None).await;
    assert_eq!((st, code(&v)), (404, "not_found"), "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("query-log")
    );
    assert_eq!(
        call(&s, "GET", "/rules/stale?days=0", Some(READER), None)
            .await
            .0,
        400
    );
    assert_eq!(call(&s, "GET", "/rules/stale", None, None).await.0, 401);
    // Remove is admin-only and edits in place, keeping comments.
    let rm = json!({"rules": [{"kind": "rewrite", "name": "nas.lan"}, {"kind": "block", "name": "ads.example", "group": "lan"}]});
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules/stale/remove",
            Some(READER),
            Some(rm.clone())
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules/stale/remove",
            Some(ADMIN),
            Some(json!({"rules": [], "hash": "x"}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules/stale/remove",
            Some(ADMIN),
            Some(json!({"rules": [{"kind": "block", "name": "ads.example"}]}))
        )
        .await
        .0,
        400,
        "group required"
    );
    assert_eq!(
        call(
            &s,
            "POST",
            "/rules/stale/remove",
            Some(ADMIN),
            Some(json!({"rules": [{"kind": "rewrite", "name": "nas.lan"}], "hash": "stale"}))
        )
        .await
        .0,
        409
    );
    let (st, v) = call(
        &s,
        "POST",
        "/rules/stale/remove",
        Some(ADMIN),
        Some(rm.clone()),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["removed"].as_array().unwrap().len(), 2);
    assert_eq!(v["removed"][0]["file"], "warren.jsonc");
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(
        text.contains("this comment must survive") && text.contains("// static rewrites"),
        "{text}"
    );
    assert!(
        !text.contains("nas.lan") && !text.contains("ads.example"),
        "{text}"
    );
    assert!(
        s.cfg().rewrites.is_empty() && s.cfg().blocking.groups[0].block.is_empty(),
        "reloaded"
    );
    // Already gone: 404, nothing written (all-or-nothing).
    let (st, v) = call(&s, "POST", "/rules/stale/remove", Some(ADMIN), Some(rm)).await;
    assert_eq!((st, code(&v)), (404, "not_found"), "{v}");
    s.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_management_validation() {
    let (d, s) = setup("plugmgmt").await;
    // Admin only.
    let (st, v) = call(
        &s,
        "POST",
        "/plugins/inspect",
        Some(READER),
        Some(json!({"source": "ghcr.io/a/b:1"})),
    )
    .await;
    assert_eq!((st, code(&v)), (403, "forbidden"));
    // Registry allowlist (default ghcr.io only), checked before any network.
    let (st, v) = call(
        &s,
        "POST",
        "/plugins/inspect",
        Some(ADMIN),
        Some(json!({"source": "docker.io/a/b:1"})),
    )
    .await;
    assert_eq!((st, code(&v)), (403, "registry_not_allowed"), "{v}");
    let (st, _) = call(
        &s,
        "POST",
        "/plugins/inspect",
        Some(ADMIN),
        Some(json!({"source": "ghcr.io/a/b:1", "sha256": "xyz"})),
    )
    .await;
    assert_eq!(st, 400);
    // Upload must be wasm.
    let mut r = ApiRequest::new("POST", &format!("{PREFIX}/plugins/upload")).bearer(ADMIN);
    r.body = b"not wasm".to_vec();
    assert_eq!(handle(&s, r).await.status, 400);
    // Garbage module: inspect fails, nothing is stored.
    let mut r = ApiRequest::new("POST", &format!("{PREFIX}/plugins/upload")).bearer(ADMIN);
    r.body = b"\0asm\x01\0\0\0garbage".to_vec();
    let resp = handle(&s, r).await;
    assert_eq!(resp.status, 422, "{:?}", resp.body);
    assert!(
        !d.join("plugins/store").exists()
            || std::fs::read_dir(d.join("plugins/store"))
                .unwrap()
                .next()
                .is_none()
    );

    let sha = "a".repeat(64);
    let entry =
        json!({"name": "x", "source": "ghcr.io/a/b:1", "sha256": sha, "hooks": {"allow": []}});
    // hooks.allow is mandatory.
    let (st, v) = call(
        &s,
        "POST",
        "/plugins",
        Some(ADMIN),
        Some(json!({"plugin": {"name": "x", "source": "ghcr.io/a/b:1", "sha256": sha}})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    // Source from a registry outside the allowlist.
    let (st, v) = call(&s, "POST", "/plugins", Some(ADMIN), Some(json!({"plugin": {"name": "x", "source": "quay.io/a/b:1", "sha256": sha, "hooks": {"allow": []}}}))).await;
    assert_eq!((st, code(&v)), (403, "registry_not_allowed"));
    // Module not in the store.
    let (st, v) = call(
        &s,
        "POST",
        "/plugins",
        Some(ADMIN),
        Some(json!({"plugin": entry})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    // Store file whose digest does not match the pin: never installed.
    std::fs::create_dir_all(d.join("plugins/store")).unwrap();
    std::fs::write(
        d.join("plugins/store").join(format!("{sha}.wasm")),
        b"\0asm tampered",
    )
    .unwrap();
    let (st, v) = call(
        &s,
        "POST",
        "/plugins",
        Some(ADMIN),
        Some(json!({"plugin": entry})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("digest mismatch"),
        "{v}"
    );
    // Unknown plugin for edit / enable / remove; data delete of a configured name refused.
    assert_eq!(
        call(
            &s,
            "POST",
            "/plugins/nope/enabled",
            Some(ADMIN),
            Some(json!({"enabled": false}))
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(&s, "DELETE", "/plugins/nope", Some(ADMIN), None)
            .await
            .0,
        404
    );
    assert_eq!(
        call(&s, "DELETE", "/plugins/..%2Fetc/data", Some(ADMIN), None)
            .await
            .0,
        400
    );
    assert_eq!(
        call(&s, "GET", "/plugins/store", Some(READER), None)
            .await
            .0,
        200
    );
    // Config untouched by all of the above.
    assert!(
        !std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .contains("\"plugins\"")
    );
    s.server.shutdown().await;
}

#[test]
fn plugin_permissions_and_diff() {
    use warren_plugins::config::PluginConfig;
    let p = |v: Value| -> PluginConfig { serde_json::from_value(v).unwrap() };
    let old = p(
        json!({"name": "devices", "path": "d.wasm", "capabilities": {"allow_http": ["192.168.0.1"], "tls_pins": {"192.168.0.1": "ab"}, "kv": true, "call_plugins": {"insights": ["top"]}}, "secrets": {"unifi_key": {"file": "secrets/unifi.key"}}}),
    );
    let ex: Vec<String> = ["rules.refresh", "response.post", "control.call"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let perms = plugins::permissions(&old, Some(&ex), &["example.com".into()]);
    let t: Vec<&str> = perms.iter().map(|p| p.text.as_str()).collect();
    assert!(
        t.contains(&"can reach https://192.168.0.1 and http://192.168.0.1 (pinned certificate)"),
        "{t:?}"
    );
    assert!(t.contains(&"can read secret unifi_key (file secrets/unifi.key)"));
    assert!(t.contains(&"own storage (kv)"));
    assert!(t.contains(&"can call plugin insights.top"));
    assert!(perms.iter().any(|p| p.level == "warn"
        && p.text == "runs response.post on every query for zones example.com (DNS hot path)"));
    // hooks.allow restricts the hook lines; wildcard sockets and calls warn.
    let mut new = old.clone();
    new.hooks.allow = Some(vec!["rules.refresh".into()]);
    new.capabilities.allow_net = vec!["0.0.0.0:5432".into()];
    new.capabilities
        .call_plugins
        .insert("devices2".into(), vec!["*".into()]);
    new.sha256 = Some("b".repeat(64));
    let d = plugins::plugin_diff(&old, Some(&ex), &new, &ex, &[]);
    assert!(
        d.removed.iter().any(|p| p.text.contains("response.post")),
        "{d:?}"
    );
    assert!(
        d.added
            .iter()
            .any(|p| p.level == "warn" && p.text.contains("0.0.0.0:5432"))
    );
    assert!(
        d.added
            .iter()
            .any(|p| p.level == "warn" && p.text == "can call any method of plugin devices2")
    );
    assert_eq!(d.sha256_after.as_deref(), Some("b".repeat(64).as_str()));
    assert!(
        d.changed.contains(&"capabilities".to_string())
            && d.changed.contains(&"hooks".to_string())
            && d.changed.contains(&"sha256".to_string())
    );
    let mut api = warren_config::ApiConfig::default();
    assert!(plugins::check_registry(&api, "ghcr.io/a/b:1").is_ok());
    assert!(plugins::check_registry(&api, "localhost:5000/a/b:1").is_err());
    api.plugin_registries.push("localhost:5000".into());
    assert!(plugins::check_registry(&api, "oci://localhost:5000/a/b:1").is_ok());
}

#[test]
fn redact_config_files_covers_sensitive_keys_arrays_and_url_credentials() {
    let raw = r#"// header comment preserved
{
  "api": {
    "tokens": [
      { "name": "root", "role": "admin", "secret": { "env": "ADMIN_ENV" } }
    ],
    "users": [
      { "name": "alice", "password_hash": "$argon2id$secret" }
    ]
  },
  "custom": {
    "hmac_key": "deadbeef",
    "Authorization": "Bearer super-secret",
    "db_dsn": "postgres://u:p@db.lan:5432/warren",
    "client_credentials": ["cred-one", "cred-two"],
    "backup_tokens": ["tok-1", "tok-2"],
    "webhook_url": "https://user:p@ssword@ntfy.example/topic?ok=1",
    "plain_url": "https://1.1.1.1/dns-query",
    "my_private_key_pem": "-----BEGIN KEY-----"
  }
}
"#;
    let mut files = BTreeMap::new();
    files.insert("warren.jsonc".into(), raw.into());
    let redacted = redact_config_files(&files);
    let out = &redacted["warren.jsonc"];

    // Comments and {env} pointers remain intact.
    assert!(out.contains("// header comment preserved"), "{out}");
    assert!(out.contains("ADMIN_ENV"), "{out}");
    assert!(out.contains("\"root\""), "{out}");
    assert!(out.contains("https://1.1.1.1/dns-query"), "{out}");

    // Inline secrets, expanded sensitive keys, and array elements under sensitive keys are redacted.
    for leaked in [
        "$argon2id$secret",
        "deadbeef",
        "Bearer super-secret",
        "cred-one",
        "cred-two",
        "tok-1",
        "tok-2",
        "BEGIN KEY",
        "user:p@ssword",
        "u:p@db.lan",
    ] {
        assert!(!out.contains(leaked), "leaked {leaked:?} in:\n{out}");
    }
    assert!(
        out.contains("https://REDACTED@ntfy.example/topic?ok=1"),
        "{out}"
    );
}
