//! Clients / pause / one-click rules over real HTTP and DNS, including pause sync to a peer.

use std::sync::Arc;

use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::*;

async fn node(tag: &str, peers: &[String]) -> (std::path::PathBuf, Arc<Server>, String) {
    // SAFETY: test-only env var, set before the servers start.
    unsafe { std::env::set_var("WARREN_E2E_CLIENTS_ADMIN", "clients-admin-secret") };
    let d = tmpdir(tag);
    std::fs::write(d.join("reader.tok"), "clients-reader-secret\n").unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"// clients e2e
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{0}/c.sock", "state_dir": "{0}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "rewrites": [ {{ "name": "nas.lan", "answer": "10.0.0.5" }} ],
  "blocking": {{ "groups": [ {{ "name": "lan", "clients": ["127.0.0.0/8"], "block": ["ads.example"] }}, {{ "name": "kids", "clients": ["10.9.0.0/16"] }} ] }},
  "cluster": {{ "peers": {1} }},
  "api": {{ "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "env": "WARREN_E2E_CLIENTS_ADMIN" }} }},
      {{ "name": "viewer", "secret": {{ "file": "reader.tok" }} }} ] }}
}}
"#,
            d.display(),
            serde_json::to_string(peers).unwrap()
        ),
    )
    .unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    (d, server, base)
}

async fn js(r: reqwest::Response) -> Value {
    serde_json::from_str(&r.text().await.unwrap()).unwrap()
}

async fn rcode(s: &Server, name: &str) -> String {
    query_rcode(s.dns_addrs[0], name)
        .await
        .map(|r| r.0)
        .unwrap_or_else(|| "DROPPED".into())
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_pause_rules_over_http() {
    let (pd, peer, peer_base) = node("clients-peer", &[]).await;
    let peer_url = peer_base.trim_end_matches("/api/v1").to_string();
    let (d, s, base) = node("clients-main", &[peer_url]).await;
    let c = reqwest::Client::new();
    let admin = "clients-admin-secret";
    let post = |u: String, b: Value| {
        c.post(u)
            .bearer_auth(admin)
            .header("content-type", "application/json")
            .body(b.to_string())
    };

    let blocked_before = rcode(&s, "ads.example").await;
    assert_eq!(blocked_before, rcode(&s, "x.ads.example").await);
    assert_ne!(blocked_before, rcode(&s, "nas.lan").await);

    // Read token cannot pause.
    let r = c
        .post(format!("{base}/pause"))
        .bearer_auth("clients-reader-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Global pause: syncs to the peer, shows in /status on both, unblocks DNS.
    let r = post(format!("{base}/pause"), json!({"ttl_secs": 300}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v = js(r).await;
    assert_eq!(v["peers"][0]["ok"], true, "{v}");
    for b in [&base, &peer_base] {
        let st = js(c
            .get(format!("{b}/status"))
            .bearer_auth("clients-reader-secret")
            .send()
            .await
            .unwrap())
        .await;
        assert!(st["pause"]["expires_at"].as_u64().unwrap() > 0, "{b}: {st}");
    }
    assert_ne!(rcode(&s, "ads.example").await, blocked_before);
    assert_ne!(rcode(&peer, "ads.example").await, blocked_before);
    let r = c
        .delete(format!("{base}/pause"))
        .bearer_auth(admin)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        js(c.get(format!("{peer_base}/pause"))
            .bearer_auth(admin)
            .send()
            .await
            .unwrap())
        .await["pause"]
            .is_null()
    );
    assert_eq!(rcode(&s, "ads.example").await, blocked_before);

    // Per-client pause.
    let r = post(
        format!("{base}/clients/127.0.0.1/pause"),
        json!({"ttl_secs": 60}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 200);
    assert_ne!(rcode(&s, "ads.example").await, blocked_before);
    c.delete(format!("{base}/clients/127.0.0.1/pause"))
        .bearer_auth(admin)
        .send()
        .await
        .unwrap();

    // One-click temporary allow for this client, then undo via the temp rule id.
    let r = post(format!("{base}/rules"), json!({"domain": "ads.example", "action": "allow", "scope": "client", "client": "127.0.0.1", "ttl_secs": 60})).send().await.unwrap();
    assert_eq!(r.status(), 201);
    let id = js(r).await["rule"]["id"].as_u64().unwrap();
    assert_ne!(rcode(&s, "ads.example").await, blocked_before);
    assert_eq!(
        c.delete(format!("{base}/temp-rules/{id}"))
            .bearer_auth(admin)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(rcode(&s, "ads.example").await, blocked_before);

    // Permanent group block via the comment-preserving editor.
    let r = post(
        format!("{base}/rules"),
        json!({"domain": "evil.test", "action": "block", "scope": "group", "group": "lan"}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(rcode(&s, "evil.test").await, blocked_before);
    assert!(
        std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .starts_with("// clients e2e")
    );

    // Assign group + block client entirely.
    let r = c
        .put(format!("{base}/clients/127.0.0.1/group"))
        .bearer_auth(admin)
        .header("content-type", "application/json")
        .body(json!({"group": "kids"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(js(r).await["group"], "kids");
    assert_ne!(rcode(&s, "ads.example").await, blocked_before);
    let r = c
        .put(format!("{base}/clients/127.0.0.1/blocked"))
        .bearer_auth(admin)
        .header("content-type", "application/json")
        .body(json!({"blocked": true}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(js(r).await["blocked"], true);
    assert_eq!(rcode(&s, "nas.lan").await, "DROPPED");

    s.shutdown().await;
    peer.shutdown().await;
    std::fs::remove_dir_all(d).ok();
    std::fs::remove_dir_all(pd).ok();
}
