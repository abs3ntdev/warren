//! Lossless rewrite editing at the real HTTP/config-file boundary.
use serde_json::{Value, json};
use warren::{config::Config, server::Server};
mod common;
use common::tmpdir;

async fn response_json(response: reqwest::Response) -> Value {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

#[test]
fn rewrite_ui_examples_validate_against_the_public_rust_schema() {
    let fixture: Value =
        serde_json::from_str(include_str!("../ui/src/lib/rewrites.contract.json")).unwrap();
    let schema: Value = serde_json::from_str(&warren::api::schema_json()).unwrap();
    for (name, example) in [
        ("RewritesDocument", fixture["document"].clone()),
        ("ViewConfig", fixture["views"][0].clone()),
    ] {
        let contract = json!({"$schema":"https://json-schema.org/draft/2020-12/schema", "$defs":schema["$defs"], "$ref":format!("#/$defs/{name}")});
        let validator = jsonschema::validator_for(&contract).unwrap();
        assert!(
            validator.is_valid(&example),
            "{name}: {:?}",
            validator
                .iter_errors(&example)
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rewrite_document_preserves_split_horizon_order_and_fragments_and_rejects_stale_writes() {
    let dir = tmpdir("rewrite-contract");
    std::fs::write(dir.join("admin.token"), "rewrite-admin").unwrap();
    let rules = json!([
        {"name":"same.lan", "answers":{"lan":"10.0.0.2", "tailnet":["100.64.0.2", "fd00::2"], "default":"192.0.2.2"}, "views":["lan","tailnet"], "ttl":91},
        {"name":"same.lan", "answer":["10.0.0.3"], "ttl":0},
        {"name":"*.lan", "action":"upstream", "views":["tailnet"], "ttl":100}
    ]);
    std::fs::write(
        dir.join("10-rewrites.jsonc"),
        format!("// rules header\n{{\"rewrites\":{rules},\"rebinding\":{{\"enabled\":false}}}}\n"),
    )
    .unwrap();
    let untouched = r#"// unrelated policy must stay byte-for-byte
{"blocking":{"groups":[{"name":"default","clients":[],"allow":["keep.example"]}]}}
"#;
    std::fs::write(dir.join("20-policy.jsonc"), untouched).unwrap();
    let views = json!([
        {"name":"lan","clients":["10.0.0.0/8"],"providers":["static"]},
        {"name":"tailnet","clients":["100.64.0.0/10"],"providers":["static","docker"]}
    ]);
    let local = json!({
        "server":{"listen":["127.0.0.1:0"],"http_listen":"127.0.0.1:0","state_dir":dir.join("state"),"control_socket":dir.join("control.sock")},
        "upstream":{"servers":["udp://127.0.0.1:9"],"dnssec_check":{"enabled":false}},
        "api":{"tokens":[{"name":"admin","role":"admin","secret":{"file":"admin.token"}}]},
        "views":views
    }).to_string();
    std::fs::write(dir.join("local.jsonc"), &local).unwrap();
    let server = Server::start(Config::load(&dir).unwrap(), Some(dir.clone()))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    let client = reqwest::Client::new();
    let get = |path: &str| {
        client
            .get(format!("{base}/{path}"))
            .bearer_auth("rewrite-admin")
    };
    assert_eq!(
        response_json(get("views").send().await.unwrap()).await,
        views
    );
    let original = response_json(get("rewrites/config").send().await.unwrap()).await;
    assert!(original["hash"].is_string());
    let mut changed = original.clone();
    changed["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"new.lan","answer":"10.0.0.4"}));
    let response = client
        .put(format!("{base}/rewrites"))
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body(changed.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let saved = response_json(response).await;
    assert_ne!(saved["hash"], original["hash"]);
    assert_eq!(
        &saved["rewrites"].as_array().unwrap()[..3],
        original["rewrites"].as_array().unwrap().as_slice()
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("20-policy.jsonc")).unwrap(),
        untouched
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("local.jsonc")).unwrap(),
        local
    );
    let text = std::fs::read_to_string(dir.join("10-rewrites.jsonc")).unwrap();
    assert!(text.starts_with("// rules header\n"));
    assert!(!text.contains("\"source\""));
    assert_eq!(Config::load(&dir).unwrap().rewrites.len(), 4);
    let stale = client
        .put(format!("{base}/rewrites"))
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body(original.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(
        std::fs::read_to_string(dir.join("10-rewrites.jsonc")).unwrap(),
        text
    );
    let mut metadata = saved.clone();
    metadata["rewrites"][0]["source"] = json!("docker");
    let rejected = client
        .put(format!("{base}/rewrites"))
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body(metadata.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);
    let legacy = client
        .put(format!("{base}/rewrites"))
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body("[]")
        .send()
        .await
        .unwrap();
    assert_eq!(legacy.status(), 400);
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn single_file_rewrites_keep_identity_overlay_and_refuse_overlay_owned_rules() {
    let dir = tmpdir("rewrite-single-overlay");
    std::fs::write(dir.join("admin.token"), "rewrite-admin").unwrap();
    let path = dir.join("warren.jsonc");
    std::fs::write(&path, r#"// shared policy
{"upstream":{"servers":["udp://127.0.0.1:9"],"dnssec_check":{"enabled":false}},"rewrites":[{"name":"nas.lan","answer":"10.0.0.2"}]}"#).unwrap();
    let identity = json!({
        "server":{"listen":["127.0.0.1:0"],"http_listen":"127.0.0.1:0","state_dir":dir.join("state"),"control_socket":dir.join("control.sock")},
        "api":{"tokens":[{"name":"admin","role":"admin","secret":{"file":"admin.token"}}]}
    });
    let local_text = format!("// node identity\n{identity}\n");
    std::fs::write(dir.join("local.jsonc"), &local_text).unwrap();
    let server = Server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1/rewrites", server.http_addr.unwrap());
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{base}/config"))
        .bearer_auth("rewrite-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut document = response_json(response).await;
    document["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"new.lan","answer":"10.0.0.3"}));
    let response = client
        .put(&base)
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body(document.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let saved = response_json(response).await;
    assert_eq!(Config::load(&path).unwrap().rewrites.len(), 2);
    assert_eq!(
        std::fs::read_to_string(dir.join("local.jsonc")).unwrap(),
        local_text
    );
    let shared = std::fs::read_to_string(&path).unwrap();
    let mut overlay = identity;
    overlay["rewrites"] = json!([{"name":"local.lan","answer":"10.0.0.4"}]);
    std::fs::write(dir.join("local.jsonc"), overlay.to_string()).unwrap();
    let rejected = client
        .put(&base)
        .bearer_auth("rewrite-admin")
        .header("content-type", "application/json")
        .body(saved.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 409);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), shared);
    assert_eq!(
        client
            .get(format!("{base}/config"))
            .bearer_auth("rewrite-admin")
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}
