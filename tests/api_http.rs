//! Management API over real HTTP (hyper listener on `server.http_listen`): login, read,
//! admin write, 401/403, CORS preflight, non-API routes unaffected.

use std::sync::Arc;

use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::*;

async fn start() -> (std::path::PathBuf, Arc<Server>, String) {
    // SAFETY: test-only env var, set before the server starts.
    unsafe { std::env::set_var("WARREN_E2E_API_ADMIN", "e2e-admin-secret") };
    let d = tmpdir("api-http");
    std::fs::write(d.join("reader.tok"), "e2e-reader-secret\n").unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"// e2e
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{0}/c.sock", "state_dir": "{0}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "rewrites": [ {{ "name": "nas.lan", "answer": "10.0.0.5" }} ],
  "api": {{
    "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "env": "WARREN_E2E_API_ADMIN" }} }},
      {{ "name": "viewer", "secret": {{ "file": "reader.tok" }} }}
    ],
    "cors_origins": ["http://ui.example"]
  }}
}}
"#,
            d.display()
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

#[tokio::test(flavor = "multi_thread")]
async fn api_over_http() {
    let (d, server, base) = start().await;
    let c = reqwest::Client::new();

    // 401 without / with a bad token.
    let r = c.get(format!("{base}/status")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let v: Value = js(r).await;
    assert_eq!(v["error"]["code"], "unauthorized");
    assert_eq!(
        c.get(format!("{base}/status"))
            .bearer_auth("nope")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Login as admin -> session token.
    let r = c
        .post(format!("{base}/auth/login"))
        .header("content-type", "application/json")
        .body(json!({"username": "root", "password": "e2e-admin-secret"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let login: Value = js(r).await;
    let tok = login["token"].as_str().unwrap().to_string();
    assert_eq!(login["role"], "admin");

    // Read status with the session token.
    let r = c
        .get(format!("{base}/status"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: Value = js(r).await;
    assert_eq!(st["rewrites"], 1);
    assert_eq!(st["version"], env!("CARGO_PKG_VERSION"));

    // Read token: GET ok, write forbidden.
    let r = c
        .get(format!("{base}/rewrites"))
        .bearer_auth("e2e-reader-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let document = c
        .get(format!("{base}/rewrites/config"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(document.status(), 200);
    let document = js(document).await;
    let body = json!({"hash": document["hash"], "rewrites": [{"name": "nas.lan", "answer": ["10.0.0.9"]}]});
    let r = c
        .put(format!("{base}/rewrites"))
        .bearer_auth("e2e-reader-secret")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(js(r).await["error"]["code"], "forbidden");

    // Admin write goes through the config file and reloads.
    let r = c
        .put(format!("{base}/rewrites"))
        .bearer_auth(&tok)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        server.resolver.config().rewrites[0]
            .answer
            .as_ref()
            .unwrap()
            .to_vec()[0]
            .to_string(),
        "10.0.0.9"
    );
    assert_eq!(
        query_a(server.dns_addrs[0], "nas.lan").await,
        vec!["10.0.0.9".to_string()]
    );
    assert!(
        std::fs::read_to_string(d.join("warren.jsonc"))
            .unwrap()
            .starts_with("// e2e")
    );

    // Bad JSON body -> 400.
    let r = c
        .post(format!("{base}/temp-rules"))
        .bearer_auth(&tok)
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // CORS: allowed origin preflight + header on real responses; others get nothing.
    let r = c
        .request(reqwest::Method::OPTIONS, format!("{base}/status"))
        .header("origin", "http://ui.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "http://ui.example"
    );
    let r = c
        .get(format!("{base}/status"))
        .bearer_auth(&tok)
        .header("origin", "http://evil.example")
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none());

    // Logout revokes the session; non-API routes unchanged.
    assert_eq!(
        c.post(format!("{base}/auth/logout"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        c.get(format!("{base}/status"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let health = base.replace("/api/v1", "/health");
    assert_eq!(c.get(&health).send().await.unwrap().status(), 200);
    assert_eq!(
        c.get(base.replace("/api/v1", "/nope.txt"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    server.shutdown().await;
    std::fs::remove_dir_all(d).ok();
}

/// Embedded web UI on `http_listen`: API / health / metrics / plugins win, other GETs are UI files
/// or the SPA shell, `api.ui: false` turns it off.
#[tokio::test(flavor = "multi_thread")]
async fn ui_routing() {
    let (d, server, base) = start().await;
    let root = format!("http://{}", server.http_addr.unwrap());
    let c = reqwest::Client::new();

    // API precedence: unknown API paths stay JSON 404/401, never index.html.
    let r = c.get(format!("{base}/status")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = c
        .get(format!("{base}/no-such-endpoint"))
        .bearer_auth("e2e-reader-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let r = c.get(format!("{root}/health")).send().await.unwrap();
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let r = c.get(format!("{root}/metrics")).send().await.unwrap();
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    // Generic plugin route requires auth when API auth is enabled, and only allows read methods.
    let r = c
        .get(format!("{root}/plugins/nope/top"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = c
        .get(format!("{root}/plugins/nope/top"))
        .bearer_auth("e2e-reader-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );

    // UI: index, SPA fallback for client routes, 404 for missing assets.
    let r = c.get(format!("{root}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(r.headers()["cache-control"], "no-cache");
    let index = r.text().await.unwrap();
    let r = c
        .get(format!("{root}/clients/192.168.0.5"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), index);
    assert_eq!(
        c.get(format!("{root}/_app/immutable/missing.js"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    // Real build embedded: assets referenced by index.html come back with long caching.
    if let Some(i) = index.find("/_app/immutable/") {
        let end = index[i..].find('"').unwrap();
        let r = c
            .get(format!("{root}{}", &index[i..i + end]))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.headers()["cache-control"],
            "public, max-age=31536000, immutable"
        );
    }

    // `api.ui: false`: non-API paths are plain 404 again.
    let path = d.join("warren.jsonc");
    let cfg = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"cors_origins\"", "\"ui\": false,\n    \"cors_origins\"");
    std::fs::write(&path, cfg).unwrap();
    server.reload().await.unwrap();
    let r = c.get(format!("{root}/clients")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
}
