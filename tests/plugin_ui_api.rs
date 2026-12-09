//! Plugin management API over real HTTP: inspect from a fake OCI registry (allowlisted),
//! permission review data, install (comment-preserving, pinned), upgrade diff, disable /
//! enable, remove with kv data, upload, registry allowlist, size cap and digest checks.

use std::sync::Arc;

use serde_json::{Value, json};
use sha2::Digest;
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

const ADMIN: &str = "plugui-admin-secret";

async fn start(reg_port: u16) -> (std::path::PathBuf, Arc<Server>, String) {
    // SAFETY: test-only env var, set before the server starts.
    unsafe { std::env::set_var("WARREN_PLUGUI_ADMIN", ADMIN) };
    let d = tmpdir("plugui");
    std::fs::write(d.join("reader.tok"), "plugui-reader\n").unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"// plugin ui e2e (this comment must survive)
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{0}/c.sock", "state_dir": "{0}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "plugins": [], // managed from the web UI
  "api": {{
    "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "env": "WARREN_PLUGUI_ADMIN" }} }},
      {{ "name": "viewer", "secret": {{ "file": "reader.tok" }} }}
    ],
    "plugin_registries": ["localhost:{1}"],
    "plugin_max_mb": 4
  }}
}}
"#,
            d.display(),
            reg_port
        ),
    )
    .unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    (d, server, base)
}

async fn req(
    c: &reqwest::Client,
    m: reqwest::Method,
    url: String,
    tok: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut r = c.request(m, url).bearer_auth(tok);
    if let Some(b) = body {
        r = r
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let r = r.send().await.unwrap();
    let st = r.status().as_u16();
    let t = r.text().await.unwrap();
    (
        st,
        if t.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&t).unwrap_or(Value::String(t))
        },
    )
}

async fn hash(c: &reqwest::Client, base: &str) -> String {
    req(
        c,
        reqwest::Method::GET,
        format!("{base}/config"),
        ADMIN,
        None,
    )
    .await
    .1["hash"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_management_over_http() {
    use reqwest::Method as M;
    let wasm = std::fs::read(build_plugin("rebinding")).unwrap();
    let sha = hex::encode(sha2::Sha256::digest(&wasm));
    let reg = fake_registry(wasm.clone()).await;
    let (d, server, base) = start(reg.port()).await;
    let c = reqwest::Client::new();
    let reference = format!("localhost:{}/o/p:1.0", reg.port());

    // Writes need admin; a read token may list.
    assert_eq!(
        req(
            &c,
            M::POST,
            format!("{base}/plugins/inspect"),
            "plugui-reader",
            Some(json!({"source": reference}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        req(&c, M::GET, format!("{base}/plugins"), "plugui-reader", None).await,
        (200, json!([]))
    );

    // Registry allowlist.
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins/inspect"),
        ADMIN,
        Some(json!({"source": "evil.example/o/p:1"})),
    )
    .await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (403, Some("registry_not_allowed")),
        "{v}"
    );

    // Inspect: pulled + verified into the store, not configured, nothing running.
    let (st, ins) = req(
        &c,
        M::POST,
        format!("{base}/plugins/inspect"),
        ADMIN,
        Some(json!({"source": reference})),
    )
    .await;
    assert_eq!(st, 200, "{ins}");
    assert_eq!(ins["sha256"], sha);
    assert_eq!(ins["api"], "0.2.0");
    assert_eq!(ins["hot"], true);
    assert!(
        ins["exports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "response.post"),
        "{ins}"
    );
    assert!(ins["config_schema"].is_object());
    assert_eq!(ins["size"], wasm.len());
    assert!(d.join("plugins/store").join(format!("{sha}.wasm")).exists());
    assert!(
        server.plugins.info().await.is_empty(),
        "inspect must not enable anything"
    );
    // A wrong pin fails the pull.
    let (st, _) = req(
        &c,
        M::POST,
        format!("{base}/plugins/inspect"),
        ADMIN,
        Some(json!({"source": reference, "sha256": "1".repeat(64)})),
    )
    .await;
    assert_eq!(st, 502);

    // Install needs explicit hooks and a pin that matches the store file.
    let entry = json!({"name": "rb", "source": reference, "sha256": sha, "hooks": {"allow": ["response.post"]}, "config": {}});
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins"),
        ADMIN,
        Some(json!({"plugin": {"name": "rb", "source": reference, "sha256": sha}})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    let mut bad = entry.clone();
    bad["sha256"] = json!("2".repeat(64));
    assert_eq!(
        req(
            &c,
            M::POST,
            format!("{base}/plugins"),
            ADMIN,
            Some(json!({"plugin": bad}))
        )
        .await
        .0,
        409
    );
    let mut bad = entry.clone();
    bad["hooks"]["allow"] = json!(["request.block"]);
    assert_eq!(
        req(
            &c,
            M::POST,
            format!("{base}/plugins"),
            ADMIN,
            Some(json!({"plugin": bad}))
        )
        .await
        .0,
        400
    );
    // Stale hash -> 409.
    assert_eq!(
        req(
            &c,
            M::POST,
            format!("{base}/plugins"),
            ADMIN,
            Some(json!({"plugin": entry, "hash": "deadbeef"}))
        )
        .await
        .0,
        409
    );

    let h = hash(&c, &base).await;
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins"),
        ADMIN,
        Some(json!({"plugin": entry, "hash": h})),
    )
    .await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["name"], "rb");
    assert_eq!(v["state"], "ok", "{v}");
    assert_eq!(v["sha256"], sha);
    assert!(
        v["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["level"] == "warn" && p["text"].as_str().unwrap().contains("response.post")),
        "{v}"
    );
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(
        text.starts_with("// plugin ui e2e (this comment must survive)") && text.contains(&sha),
        "{text}"
    );
    // Duplicate name.
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins"),
        ADMIN,
        Some(json!({"plugin": entry})),
    )
    .await;
    assert_eq!(st, 409, "{v}");

    // Upgrade / edit diff: grant kv + a secret file, nothing written.
    let mut up = entry.clone();
    up["capabilities"] = json!({"kv": true, "allow_http": ["192.168.0.1"]});
    up["secrets"] = json!({"unifi_key": {"file": "secrets/unifi.key"}});
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins/rb/diff"),
        ADMIN,
        Some(json!({"plugin": up})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let added: Vec<&str> = v["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["text"].as_str().unwrap())
        .collect();
    assert!(
        added.contains(&"own storage (kv)")
            && added
                .iter()
                .any(|a| a.starts_with("can reach https://192.168.0.1"))
            && added
                .iter()
                .any(|a| a.starts_with("can read secret unifi_key")),
        "{v}"
    );
    assert_eq!(v["sha256_before"], v["sha256_after"]);
    assert!(
        v["changed"]
            .as_array()
            .unwrap()
            .contains(&json!("capabilities")),
        "{v}"
    );
    // Apply it.
    let (st, v) = req(
        &c,
        M::PUT,
        format!("{base}/plugins/rb"),
        ADMIN,
        Some(json!({"plugin": up})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["secrets"]["unifi_key"]["file"], "secrets/unifi.key");
    assert_eq!(v["capabilities"]["kv"], true);

    // Disable / enable (zero hot-path cost when off: the hot set is empty).
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins/rb/enabled"),
        ADMIN,
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!((st, v["state"].as_str()), (200, Some("disabled")), "{v}");
    assert!(server.resolver.plugin_hot_set().get().is_empty());
    // Tamper with the store file: enabling must refuse.
    let store = d.join("plugins/store").join(format!("{sha}.wasm"));
    let mut t = wasm.clone();
    t.push(0);
    std::fs::write(&store, &t).unwrap();
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins/rb/enabled"),
        ADMIN,
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    std::fs::write(&store, &wasm).unwrap();
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins/rb/enabled"),
        ADMIN,
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!((st, v["state"].as_str()), (200, Some("ok")), "{v}");
    assert_eq!(server.resolver.plugin_hot_set().get().len(), 1);

    // Upload (offline install source) + size cap.
    let r = c
        .post(format!("{base}/plugins/upload"))
        .bearer_auth(ADMIN)
        .body(wasm.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let up: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(up["sha256"], sha);
    assert_eq!(up["used_by"], json!(["rb"]));
    let big = [b"\0asm".to_vec(), vec![0u8; 5 << 20]].concat();
    let r = c
        .post(format!("{base}/plugins/upload"))
        .bearer_auth(ADMIN)
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    let entry2 = json!({"name": "rb-local", "path": up["path"], "sha256": sha, "hooks": {"allow": []}, "enabled": false});
    let (st, v) = req(
        &c,
        M::POST,
        format!("{base}/plugins"),
        ADMIN,
        Some(json!({"plugin": entry2})),
    )
    .await;
    assert_eq!(st, 201, "{v}");

    // Remove keeps the store module; delete_data drops state_dir/plugins/<name>.
    std::fs::create_dir_all(d.join("plugins/rb")).unwrap();
    std::fs::write(d.join("plugins/rb/kv.json"), "{}").unwrap();
    let (st, v) = req(
        &c,
        M::DELETE,
        format!("{base}/plugins/rb?delete_data=1"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!((st, v["data_removed"].as_bool()), (200, Some(true)), "{v}");
    assert!(store.exists() && !d.join("plugins/rb").exists());
    let (st, _) = req(
        &c,
        M::DELETE,
        format!("{base}/plugins/rb-local"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let text = std::fs::read_to_string(d.join("warren.jsonc")).unwrap();
    assert!(
        text.contains("// plugin ui e2e") && !text.contains("\"rb\""),
        "{text}"
    );
    assert_eq!(
        req(&c, M::GET, format!("{base}/plugins"), ADMIN, None).await,
        (200, json!([]))
    );
    // Every change was a recorded reload.
    let snaps = req(&c, M::GET, format!("{base}/snapshots"), ADMIN, None)
        .await
        .1;
    let reasons: Vec<String> = snaps
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["reason"].as_str().map(String::from))
        .collect();
    assert!(
        reasons.iter().any(|r| r.contains("plugin rb installed"))
            && reasons.iter().any(|r| r.contains("plugin rb removed")),
        "{reasons:?}"
    );

    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
