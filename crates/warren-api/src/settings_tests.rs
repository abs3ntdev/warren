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
    use crate::{ApiRequest, handle};
    use warren_config::Config;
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
        crate::start_server(Config::load(&path).unwrap(), Some(path.clone()), None)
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

#[test]
fn tls_extended_fields_edit_and_reject_parent_conflict() {
    let files = BTreeMap::from([(
        "dns.jsonc".into(),
        r#"{
      // keep top comment
      "server": {
        "tls": {
          "doh_listen": ["127.0.0.1:443"],
          "cert_file": "cert.pem",
          "key_file": "key.pem"
        }
      }
    }"#
        .into(),
    )]);
    let cfg = edit::validate(&files).unwrap();
    let root = serde_json::to_value(&cfg).unwrap();
    assert_eq!(
        field_value(&cfg, &root, "server.tls.trusted_proxies").unwrap(),
        json!([])
    );
    assert_eq!(
        field_value(&cfg, &root, "server.tls.client_id").unwrap(),
        json!(false)
    );
    assert_eq!(
        field_value(&cfg, &root, "server.tls.ddr").unwrap(),
        json!({"enabled": false, "ipv4": [], "ipv6": [], "ttl": 3600})
    );

    let req = DnsSettingsChange {
        hash: files_hash(&files),
        changes: BTreeMap::from([
            (
                "server.tls.trusted_proxies".into(),
                json!(["127.0.0.1/32", "10.0.0.0/8"]),
            ),
            ("server.tls.client_id".into(), json!(true)),
            (
                "server.tls.ddr".into(),
                json!({
                    "enabled": true,
                    "hostname": "dns.example.com",
                    "ipv4": ["192.0.2.1"],
                    "ipv6": [],
                    "ttl": 1800
                }),
            ),
        ]),
        preview_hash: None,
    };
    let out = candidate(&files, &req).unwrap();
    assert!(out["dns.jsonc"].contains("// keep top comment"));
    let updated = edit::validate(&out).unwrap();
    let tls = updated.server.tls.as_ref().unwrap();
    assert_eq!(tls.trusted_proxies.len(), 2);
    assert!(tls.client_id);
    assert!(tls.ddr.enabled);
    assert_eq!(tls.ddr.hostname.as_deref(), Some("dns.example.com"));
    assert_eq!(tls.ddr.ttl, 1800);

    for child in [
        "server.tls.trusted_proxies",
        "server.tls.client_id",
        "server.tls.ddr",
    ] {
        let conflict = DnsSettingsChange {
            hash: files_hash(&files),
            changes: BTreeMap::from([
                ("server.tls".into(), Value::Null),
                (child.into(), json!(false)),
            ]),
            preview_hash: None,
        };
        assert!(
            candidate(&files, &conflict)
                .unwrap_err()
                .message
                .contains("parent and its child"),
            "expected parent/child conflict for {child}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wave4_and_wave5_settings_normalize_defaults_preview_save_and_clear() {
    use crate::{ApiRequest, handle};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use warren_config::{BlockResponseMode, Config};
    static N: AtomicUsize = AtomicUsize::new(0);

    async fn call(state: &AppState, method: &str, path: &str, body: Value) -> ApiResponse {
        handle(
            state,
            ApiRequest::new(method, &format!("/api/v1{path}"))
                .bearer("w45-admin")
                .json(body),
        )
        .await
    }

    let dir = std::env::temp_dir().join(format!(
        "warren-settings-w45-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "w45-admin").unwrap();
    let path = dir.join("config.jsonc");
    let initial = format!(
        r#"// keep settings comment
{{"server":{{"listen":["127.0.0.1:0"],"http_listen":null,"state_dir":{},"control_socket":{}}},"upstream":{{"servers":["udp://127.0.0.1:9"],"dnssec_check":{{"enabled":false}}}},"api":{{"tokens":[{{"name":"admin","role":"admin","secret":{{"file":"admin.token"}}}}]}}}}"#,
        json!(dir.join("state")),
        json!(dir.join("control.sock"))
    );
    std::fs::write(&path, &initial).unwrap();

    let state = AppState::new(
        crate::start_server(Config::load(&path).unwrap(), Some(path.clone()), None)
            .await
            .unwrap(),
    );

    // 1. GET /settings/dns normalizes all Wave 4/5 defaults (never null where a default exists)
    //    and excludes server.nsid from restart_fields.
    let got = call(&state, "GET", "/settings/dns", Value::Null).await;
    assert_eq!(got.status, 200, "{:?}", got.body);
    let body = got.body.unwrap();
    let vals = &body["values"];
    assert_eq!(vals["blocking.response_mode"], "nxdomain");
    assert_eq!(vals["blocking.response_ip"], json!([]));
    assert_eq!(vals["blocking.ede"], false);
    assert_eq!(vals["blocking.icloud_private_relay"], false);
    assert_eq!(vals["upstream.pools"], json!({}));
    assert!(vals["upstream.ecs"].is_null());
    assert!(vals["server.nsid"].is_null());
    assert!(vals["server.tls.trusted_proxies"].is_null());
    assert!(vals["server.tls.client_id"].is_null());
    assert!(vals["server.tls.ddr"].is_null());
    assert_eq!(vals["querylog.enabled"], false);
    assert_eq!(vals["querylog.max_entries"], 50_000);
    assert_eq!(vals["querylog.persist"], false);
    assert_eq!(vals["querylog.exclude_clients"], json!([]));
    assert_eq!(vals["querylog.exclude_domains"], json!([]));
    assert_eq!(vals["querylog.anonymize_client_ip"], false);
    assert_eq!(vals["alerts.webhooks"], json!([]));
    assert_eq!(vals["cluster.sync.sync_temp_rules"], true);

    let restart_fields: Vec<&str> = body["restart_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!restart_fields.contains(&"server.nsid"));
    assert!(restart_fields.contains(&"server.listen"));
    assert!(restart_fields.contains(&"server.tls.ddr"));
    assert!(restart_fields.contains(&"server.tls.client_id"));
    assert!(restart_fields.contains(&"server.tls.trusted_proxies"));

    // 2. Preview + PUT all new non-TLS settings in one edit and verify live reload + comment preservation.
    let hash = body["hash"].as_str().unwrap().to_string();
    let changes = json!({
        "blocking.response_mode": "custom_ip",
        "blocking.response_ip": ["192.0.2.10"],
        "blocking.ede": true,
        "blocking.icloud_private_relay": true,
        "upstream.pools": {
            "kids": {"servers": ["udp://127.0.0.1:9"], "strategy": "strict_order", "timeout_ms": 1500}
        },
        "upstream.ecs": {
            "enabled": true,
            "ipv4_prefix": 24,
            "ipv6_prefix": 56,
            "custom_ip": "198.51.100.5"
        },
        "server.nsid": "warren-edge-1",
        "querylog.enabled": true,
        "querylog.max_entries": 2500,
        "querylog.persist": true,
        "querylog.exclude_clients": ["127.0.0.1/32"],
        "querylog.exclude_domains": ["local.test"],
        "querylog.anonymize_client_ip": true,
        "alerts.webhooks": [
            {"url": "https://hooks.example.com/alert", "format": "discord", "token_env": "HOOK_SECRET"}
        ],
        "cluster.sync.sync_temp_rules": false
    });

    let prev = call(
        &state,
        "POST",
        "/settings/dns/preview",
        json!({"hash": hash, "changes": changes}),
    )
    .await;
    assert_eq!(prev.status, 200, "{:?}", prev.body);
    let prev_body = prev.body.unwrap();
    let diff = prev_body["changes"].as_array().unwrap();
    assert_eq!(diff.len(), 15, "{diff:?}");
    for entry in diff {
        assert_eq!(
            entry["restart_required"], false,
            "expected no restart for {}",
            entry["field"]
        );
    }
    let nsid_diff = diff.iter().find(|e| e["field"] == "server.nsid").unwrap();
    assert!(nsid_diff["before"].is_null());
    assert_eq!(nsid_diff["after"], "warren-edge-1");
    assert_eq!(nsid_diff["restart_required"], false);

    let preview_hash = prev_body["preview_hash"].as_str().unwrap().to_string();
    let put = call(
        &state,
        "PUT",
        "/settings/dns",
        json!({"hash": hash, "changes": changes, "preview_hash": preview_hash}),
    )
    .await;
    assert_eq!(put.status, 200, "{:?}", put.body);
    let saved_body = put.body.unwrap();

    let live = state.cfg();
    assert_eq!(live.blocking.response_mode, BlockResponseMode::CustomIp);
    assert_eq!(live.blocking.response_ip.len(), 1);
    assert!(live.blocking.ede);
    assert!(live.blocking.icloud_private_relay);
    assert!(live.upstream.pools.contains_key("kids"));
    assert_eq!(
        live.upstream.ecs.as_ref().and_then(|e| e.custom_ip),
        Some("198.51.100.5".parse().unwrap())
    );
    assert_eq!(live.server.nsid.as_deref(), Some("warren-edge-1"));
    assert!(live.querylog.enabled);
    assert_eq!(live.querylog.max_entries, 2500);
    assert!(live.querylog.persist);
    assert_eq!(live.querylog.exclude_clients.len(), 1);
    assert_eq!(live.querylog.exclude_domains, vec!["local.test"]);
    assert!(live.querylog.anonymize_client_ip);
    assert_eq!(live.alerts.webhooks.len(), 1);
    assert!(!live.cluster.sync.sync_temp_rules);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .starts_with("// keep settings comment")
    );

    // 3. GET /upstreams exposes configured pool names.
    let ups = call(&state, "GET", "/upstreams", Value::Null).await;
    assert_eq!(ups.status, 200, "{:?}", ups.body);
    assert_eq!(ups.body.unwrap()["pools"], json!(["kids"]));

    // 4. Clearing nullable fields (server.nsid, upstream.ecs) to null works cleanly.
    let hash2 = saved_body["hash"].as_str().unwrap().to_string();
    let clear_changes = json!({
        "server.nsid": null,
        "upstream.ecs": null
    });
    let prev2 = call(
        &state,
        "POST",
        "/settings/dns/preview",
        json!({"hash": hash2, "changes": clear_changes}),
    )
    .await;
    assert_eq!(prev2.status, 200, "{:?}", prev2.body);
    let prev2_body = prev2.body.unwrap();
    let diff2 = prev2_body["changes"].as_array().unwrap();
    assert_eq!(diff2.len(), 2, "{diff2:?}");
    for entry in diff2 {
        assert!(entry["after"].is_null());
        assert_eq!(entry["restart_required"], false);
    }
    let put2 = call(
        &state,
        "PUT",
        "/settings/dns",
        json!({
            "hash": hash2,
            "changes": clear_changes,
            "preview_hash": prev2_body["preview_hash"]
        }),
    )
    .await;
    assert_eq!(put2.status, 200, "{:?}", put2.body);
    assert!(state.cfg().server.nsid.is_none());
    assert!(state.cfg().upstream.ecs.is_none());

    state.server.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn wave7_tls_fields_defaults_edit_and_parent_conflict() {
    let files = BTreeMap::from([(
        "dns.jsonc".into(),
        r#"{
      // keep wave7 tls comment
      "server": {
        "tls": {
          "doh_listen": ["127.0.0.1:443"],
          "cert_file": "cert.pem",
          "key_file": "key.pem"
        }
      }
    }"#
        .into(),
    )]);
    let cfg = edit::validate(&files).unwrap();
    let root = serde_json::to_value(&cfg).unwrap();
    assert_eq!(
        field_value(&cfg, &root, "server.tls.doh3_listen").unwrap(),
        json!([])
    );
    assert_eq!(
        field_value(&cfg, &root, "server.tls.pad_responses").unwrap(),
        json!(true)
    );
    assert!(is_restart_field("server.tls.doh3_listen"));
    assert!(is_restart_field("server.tls.pad_responses"));
    assert!(!is_restart_field("server.dns_cookies"));

    let req = DnsSettingsChange {
        hash: files_hash(&files),
        changes: BTreeMap::from([
            ("server.tls.doh3_listen".into(), json!(["127.0.0.1:8443"])),
            ("server.tls.pad_responses".into(), json!(false)),
        ]),
        preview_hash: None,
    };
    let out = candidate(&files, &req).unwrap();
    assert!(out["dns.jsonc"].contains("// keep wave7 tls comment"));
    let updated = edit::validate(&out).unwrap();
    let tls = updated.server.tls.as_ref().unwrap();
    assert_eq!(tls.doh3_listen, vec!["127.0.0.1:8443".parse().unwrap()]);
    assert!(!tls.pad_responses);

    for child in ["server.tls.doh3_listen", "server.tls.pad_responses"] {
        let conflict = DnsSettingsChange {
            hash: files_hash(&files),
            changes: BTreeMap::from([
                ("server.tls".into(), Value::Null),
                (child.into(), json!(false)),
            ]),
            preview_hash: None,
        };
        assert!(
            candidate(&files, &conflict)
                .unwrap_err()
                .message
                .contains("parent and its child"),
            "expected parent/child conflict for {child}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wave7_settings_normalize_defaults_preview_and_live_reload() {
    use crate::{ApiRequest, handle};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use warren_config::Config;
    static N: AtomicUsize = AtomicUsize::new(0);

    async fn call(state: &AppState, method: &str, path: &str, body: Value) -> ApiResponse {
        handle(
            state,
            ApiRequest::new(method, &format!("/api/v1{path}"))
                .bearer("w7-admin")
                .json(body),
        )
        .await
    }

    let dir = std::env::temp_dir().join(format!(
        "warren-settings-w7-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "w7-admin").unwrap();
    let path = dir.join("config.jsonc");
    let initial = format!(
        r#"// keep wave7 comment
{{"server":{{"listen":["127.0.0.1:0"],"http_listen":null,"state_dir":{},"control_socket":{}}},"upstream":{{"servers":["udp://127.0.0.1:9"],"dnssec_check":{{"enabled":false}}}},"api":{{"tokens":[{{"name":"admin","role":"admin","secret":{{"file":"admin.token"}}}}]}}}}"#,
        json!(dir.join("state")),
        json!(dir.join("control.sock"))
    );
    std::fs::write(&path, &initial).unwrap();

    let state = AppState::new(
        crate::start_server(Config::load(&path).unwrap(), Some(path.clone()), None)
            .await
            .unwrap(),
    );

    let got = call(&state, "GET", "/settings/dns", Value::Null).await;
    assert_eq!(got.status, 200, "{:?}", got.body);
    let body = got.body.unwrap();
    let vals = &body["values"];
    assert_eq!(vals["upstream.mode"], "forward");
    assert_eq!(
        vals["upstream.recursor"],
        json!({
            "dnssec": true,
            "ns_cache_size": 4096,
            "record_cache_size": 65536,
            "validation_cache_size": 8192,
            "max_recursion_depth": 24,
            "ipv4_only": false,
            "prime": true,
            "root_hints_file": null,
            "qname_minimization": "relaxed",
            "case_randomization": false,
            "opportunistic_encryption": true,
            "reprime_interval_secs": 21600,
            "max_outbound_qps": 0
        })
    );
    assert_eq!(
        vals["upstream.dnscrypt"],
        json!({
            "relays": [],
            "routes": {},
            "require_anonymized": false,
            "cert_refresh_secs": 14400,
            "resolvers_url": null,
            "relays_url": null
        })
    );
    assert_eq!(vals["server.dns_cookies"], true);
    assert!(vals["server.tls.doh3_listen"].is_null());
    assert!(vals["server.tls.pad_responses"].is_null());

    let restart_fields: Vec<&str> = body["restart_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!restart_fields.contains(&"server.dns_cookies"));
    assert!(!restart_fields.contains(&"upstream.mode"));
    assert!(!restart_fields.contains(&"upstream.recursor"));
    assert!(!restart_fields.contains(&"upstream.dnscrypt"));
    assert!(restart_fields.contains(&"server.tls.doh3_listen"));
    assert!(restart_fields.contains(&"server.tls.pad_responses"));

    let hash = body["hash"].as_str().unwrap().to_string();
    let relay_stamp =
        warren_upstream::stamp::encode_dnscrypt_relay_stamp("1.2.3.4:443".parse().unwrap());
    let changes = json!({
        "upstream.mode": "recursive",
        "upstream.recursor": {
            "dnssec": false,
            "ns_cache_size": 2048,
            "record_cache_size": 4096,
            "validation_cache_size": 2048,
            "max_recursion_depth": 16,
            "ipv4_only": true,
            "prime": false,
            "root_hints_file": null,
            "qname_minimization": "strict",
            "case_randomization": true,
            "opportunistic_encryption": false,
            "reprime_interval_secs": 3600,
            "max_outbound_qps": 500
        },
        "upstream.dnscrypt": {
            "relays": [relay_stamp],
            "routes": {},
            "require_anonymized": true,
            "cert_refresh_secs": 7200,
            "resolvers_url": null,
            "relays_url": null
        },
        "server.dns_cookies": false
    });

    let prev = call(
        &state,
        "POST",
        "/settings/dns/preview",
        json!({"hash": hash, "changes": changes}),
    )
    .await;
    assert_eq!(prev.status, 200, "{:?}", prev.body);
    let prev_body = prev.body.unwrap();
    let diff = prev_body["changes"].as_array().unwrap();
    assert_eq!(diff.len(), 4, "{diff:?}");
    for entry in diff {
        assert_eq!(
            entry["restart_required"], false,
            "expected reload-only for {}",
            entry["field"]
        );
    }

    let put = call(
        &state,
        "PUT",
        "/settings/dns",
        json!({
            "hash": hash,
            "changes": changes,
            "preview_hash": prev_body["preview_hash"]
        }),
    )
    .await;
    assert_eq!(put.status, 200, "{:?}", put.body);

    let live = state.cfg();
    assert_eq!(
        serde_json::to_value(live.upstream.mode).unwrap(),
        json!("recursive")
    );
    assert!(!live.upstream.recursor.dnssec);
    assert_eq!(live.upstream.recursor.ns_cache_size, 2048);
    assert_eq!(live.upstream.recursor.record_cache_size, 4096);
    assert_eq!(live.upstream.recursor.validation_cache_size, 2048);
    assert_eq!(live.upstream.recursor.max_recursion_depth, 16);
    assert!(live.upstream.recursor.ipv4_only);
    assert!(!live.upstream.recursor.prime);
    assert!(live.upstream.recursor.root_hints_file.is_none());
    assert_eq!(
        live.upstream.recursor.qname_minimization,
        warren_config::QNameMinimizationMode::Strict
    );
    assert!(live.upstream.recursor.case_randomization);
    assert!(!live.upstream.recursor.opportunistic_encryption);
    assert_eq!(live.upstream.recursor.reprime_interval_secs, 3600);
    assert_eq!(live.upstream.recursor.max_outbound_qps, 500);
    assert_eq!(live.upstream.dnscrypt.relays, vec![relay_stamp]);
    assert!(live.upstream.dnscrypt.require_anonymized);
    assert_eq!(live.upstream.dnscrypt.cert_refresh_secs, 7200);
    assert!(live.upstream.dnscrypt.resolvers_url.is_none());
    assert!(live.upstream.dnscrypt.relays_url.is_none());
    assert!(!live.server.dns_cookies);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .starts_with("// keep wave7 comment")
    );

    state.server.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}
