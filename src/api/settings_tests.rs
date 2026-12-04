use super::*;

// This boundary owns fragment selection and preservation. A merged-array rewrite used
// to be tempting, but would duplicate entries when the loader concatenates fragments.
#[test]
fn selected_leaf_preserves_comments_and_refuses_split_arrays() {
    let files = BTreeMap::from([
        ("a.jsonc".into(), "// keep header\n{\"upstream\": {\"timeout_ms\": 100, /* keep strategy */ \"strategy\": \"race_all\"}, \"forwarders\": [{\"zone\":\"a.lan\",\"servers\":[\"127.0.0.1:53\"]}]}".into()),
        ("b.jsonc".into(), "// untouched fragment\n{\"forwarders\": [{\"zone\":\"b.lan\",\"servers\":[\"127.0.0.2:53\"]}]}".into()),
    ]);
    let request = DnsSettingsChange {
        hash: files_hash(&files),
        changes: BTreeMap::from([("upstream.timeout_ms".into(), json!(300))]),
        preview_hash: None,
    };
    let out = candidate(&files, &request).unwrap();
    assert_eq!(out["b.jsonc"], files["b.jsonc"]);
    assert!(out["a.jsonc"].contains("// keep header"));
    assert!(out["a.jsonc"].contains("/* keep strategy */"));
    let cfg = edit::validate(&out).unwrap();
    assert_eq!(cfg.upstream.timeout_ms, 300);
    assert_eq!(cfg.forwarders.len(), 2);
    let split = DnsSettingsChange {
        changes: BTreeMap::from([("forwarders".into(), json!([]))]),
        ..request
    };
    assert!(
        candidate(&files, &split)
            .unwrap_err()
            .message
            .contains("several config files")
    );
}

#[test]
fn acme_reference_edit_preserves_other_certificate_options_and_rejects_parent_child_changes() {
    let files = BTreeMap::from([(
        "dns.jsonc".into(),
        r#"{
      "server": {"tls": {"doh_listen": ["127.0.0.1:443"], "acme": {
        "domains": ["dns.example.com"],
        "directory_url": "https://ca.example/directory", // keep private CA reference
        "cloudflare": {"api_token_env": "OLD_TOKEN_ENV", "zone_id": "keep-zone"}
      }}}
    }"#
        .into(),
    )]);
    let request = DnsSettingsChange {
        hash: files_hash(&files),
        changes: BTreeMap::from([(
            "server.tls.acme.cloudflare.api_token_env".into(),
            json!("NEW_TOKEN_ENV"),
        )]),
        preview_hash: None,
    };
    let out = candidate(&files, &request).unwrap();
    assert!(out["dns.jsonc"].contains("// keep private CA reference"));
    let tls = edit::validate(&out).unwrap().server.tls.unwrap();
    let acme = tls.acme.unwrap();
    assert_eq!(acme.cloudflare.api_token_env, "NEW_TOKEN_ENV");
    assert_eq!(acme.cloudflare.zone_id.as_deref(), Some("keep-zone"));
    assert_eq!(acme.directory_url, "https://ca.example/directory");
    let ambiguous = DnsSettingsChange {
        changes: BTreeMap::from([
            ("server.tls.acme".into(), Value::Null),
            (
                "server.tls.acme.domains".into(),
                json!(["other.example.com"]),
            ),
        ]),
        ..request
    };
    assert!(
        candidate(&files, &ambiguous)
            .unwrap_err()
            .message
            .contains("parent and its child")
    );
}

#[tokio::test]
async fn preview_never_probes_or_writes_and_router_guards_confirmation_roles_and_stale_hash() {
    use crate::{
        api::{ApiRequest, handle},
        config::Config,
        server::Server,
    };
    async fn request(
        state: &AppState,
        method: &str,
        path: &str,
        token: &str,
        body: Value,
    ) -> ApiResponse {
        handle(
            state,
            ApiRequest::new(method, &format!("/api/v1{path}"))
                .bearer(token)
                .json(body),
        )
        .await
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "warren-dns-settings-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "settings-admin-token").unwrap();
    std::fs::write(dir.join("read.token"), "settings-read-token").unwrap();
    let candidate_upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let path = dir.join("config.jsonc");
    let original = format!(
        r#"// preserved
{{"server":{{"listen":["127.0.0.1:0"],"http_listen":null,"state_dir":{},"control_socket":{}}},"upstream":{{"servers":["127.0.0.1:9"],"timeout_ms":100}},"api":{{"tokens":[{{"name":"admin","role":"admin","secret":{{"file":"admin.token"}}}},{{"name":"read","role":"read","secret":{{"file":"read.token"}}}}]}}}}"#,
        json!(dir),
        json!(dir.join("control.sock"))
    );
    std::fs::write(&path, &original).unwrap();
    let state = AppState::new(
        Server::start(Config::load(&path).unwrap(), Some(path.clone()))
            .await
            .unwrap(),
    );
    // Seed an uncached historical name. Ordinary settings review must not send it to
    // the candidate endpoint, unlike the explicit general-purpose config impact tool.
    state.server.resolver.top_names().record(
        "private-history.example",
        hickory_proto::rr::RecordType::A,
        "127.0.0.1".parse().unwrap(),
    );
    let reader = "settings-read-token";
    let admin = "settings-admin-token";
    assert_eq!(
        request(&state, "GET", "/settings/dns", reader, Value::Null)
            .await
            .status,
        200
    );
    let files = sources(&state).unwrap();
    let hash = files_hash(&files);
    let make = |preview_hash: Option<String>| {
        json!({
            "hash": hash,
            "changes": { "upstream.timeout_ms": 321, "server.listen": ["127.0.0.1:5301"], "upstream.servers": [format!("udp://{}", candidate_upstream.local_addr().unwrap())] },
            "preview_hash": preview_hash
        })
    };
    let response = request(&state, "POST", "/settings/dns/preview", reader, make(None)).await;
    assert_eq!(response.status, 200, "{:?}", response.body);
    let p = response.body.unwrap();
    let mut packet = [0u8; 512];
    assert_eq!(
        candidate_upstream
            .try_recv_from(&mut packet)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    assert_eq!(state.cfg().upstream.timeout_ms, 100);
    let changes = p["changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|v| v["field"] == "server.listen" && v["restart_required"] == true)
    );
    assert!(
        changes
            .iter()
            .any(|v| v["field"] == "upstream.timeout_ms" && v["restart_required"] == false)
    );
    assert_eq!(
        request(&state, "PUT", "/settings/dns", admin, make(None))
            .await
            .status,
        400
    );
    assert_eq!(
        request(
            &state,
            "PUT",
            "/settings/dns",
            admin,
            make(Some("wrong".into()))
        )
        .await
        .status,
        409
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let preview_hash = p["preview_hash"].as_str().unwrap().to_string();
    assert_eq!(
        request(
            &state,
            "PUT",
            "/settings/dns",
            reader,
            make(Some(preview_hash.clone()))
        )
        .await
        .status,
        403
    );
    let saved = request(
        &state,
        "PUT",
        "/settings/dns",
        admin,
        make(Some(preview_hash.clone())),
    )
    .await;
    assert_eq!(saved.status, 200, "{:?}", saved.body);
    assert_eq!(state.cfg().upstream.timeout_ms, 321);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .starts_with("// preserved")
    );
    // Binding is startup-only. A successful config reload must not claim a new listener.
    assert_ne!(state.server.dns_addrs[0].port(), 5301);
    assert_eq!(
        request(
            &state,
            "PUT",
            "/settings/dns",
            admin,
            make(Some(preview_hash))
        )
        .await
        .status,
        409
    );
    state.server.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}
