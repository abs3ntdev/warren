//! Portable configuration security and lifecycle at the authenticated HTTP boundary.
//! All DNS/list endpoints are local fakes. Preview never changes files or resolver policy.
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::AsyncWriteExt;
use warren::{config::Config, server::Server};
mod common;
use common::*;

async fn start(single_file: bool) -> (std::path::PathBuf, Arc<Server>, String) {
    let dir = tmpdir("portable-backups");
    std::fs::write(dir.join("admin.token"), "backup-admin-secret").unwrap();
    std::fs::write(dir.join("read.token"), "backup-read-secret").unwrap();
    std::fs::write(dir.join("10-policy.jsonc"), r#"// keep policy header
{
  "upstream": { "servers": ["udp://127.0.0.1:9"], "timeout_ms": 50, "dnssec_check": { "enabled": false } },
  "rewrites": [{ "name": "nas.lan", "answer": "10.1.2.3" }],
  "blocking": { "groups": [{ "name": "family", "clients": ["10.0.0.0/8"], "allow": ["old.example"], "block": ["ads.example"], "blocked_ttl": 123 }] },
  "stats": { "system": { "domains": ["health.example"] } },
  "search_leaks": { "suffixes": ["old.lan"], "answer": true },
  "rebinding": { "private_domains": ["lan"], "enabled": false }
}
"#).unwrap();
    let local = json!({
        "server": {"listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "state_dir": dir.join("state"), "control_socket": dir.join("control.sock")},
        "api": {"tokens": [
            {"name": "admin", "role": "admin", "secret": {"file": "admin.token"}},
            {"name": "read", "role": "read", "secret": {"file": "read.token"}}
        ]}
    });
    std::fs::write(
        dir.join("local.jsonc"),
        format!("// local identity stays here\n{local}\n"),
    )
    .unwrap();
    let path = if single_file {
        dir.join("10-policy.jsonc")
    } else {
        dir.clone()
    };
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1/backups", server.http_addr.unwrap());
    (dir, server, base)
}

async fn post(
    client: &reqwest::Client,
    base: &str,
    route: &str,
    token: &str,
    body: Value,
) -> (u16, Value) {
    let response = client
        .post(format!("{base}/{route}"))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    (status, body)
}
fn restore_body(backup: &Value, preview: &Value) -> Value {
    json!({"backup": backup, "hash": preview["hash"], "candidate_hash": preview["candidate_hash"], "confirmed": true})
}

async fn list_server() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/domains", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            read_request(&mut stream).await;
            count.fetch_add(1, Ordering::SeqCst);
            let body = "ads.test\n";
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    (url, requests, task)
}

#[tokio::test(flavor = "multi_thread")]
async fn portable_configuration_restores_new_groups_views_lists_and_reuses_snapshot_rollback() {
    let (dir, server, base) = start(false).await;
    let client = reqwest::Client::new();
    let original = std::fs::read_to_string(dir.join("10-policy.jsonc")).unwrap();
    let local = std::fs::read_to_string(dir.join("local.jsonc")).unwrap();
    let snapshots_before = server.snapshots().list().unwrap();
    let (status, mut backup) =
        post(&client, &base, "export", "backup-admin-secret", Value::Null).await;
    assert_eq!(status, 200, "{backup}");
    assert_eq!(backup["format"], "warren-portable-config");
    for secret in [
        "backup-admin-secret",
        "admin.token",
        "read.token",
        "control.sock",
        "state_dir",
        "password_hash",
    ] {
        assert!(
            !backup.to_string().contains(secret),
            "Export leaked {secret}"
        );
    }
    assert_eq!(
        backup["config"]["blocking"]["groups"][0]["clients"],
        json!(["10.0.0.0/8"])
    );
    let (url, requests, list_task) = list_server().await;
    let c = &mut backup["config"];
    c["rewrites"][0]["answer"] = json!(["10.9.8.7"]);
    c["views"] = json!([{"name": "lan", "clients": ["127.0.0.1/32"]}]);
    c["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "camera.lan", "answers": {"lan": "10.8.7.6"}, "views": ["lan"]}));
    c["blocking"]["lists"]["portable"] =
        json!({"url": url, "format": "domains", "max_bytes": 65536});
    c["blocking"]["groups"].as_array_mut().unwrap().push(json!({
        "name": "new-group", "clients": ["192.0.2.0/24"], "lists": ["portable"], "services": ["youtube"],
        "schedules": [{"name": "evening", "days": ["mon"], "start": "18:00", "end": "19:00", "block": ["game.test"]}]
    }));
    c["forwarders"] = json!([{"zone": "corp.test", "servers": ["udp://127.0.0.1:9"]}]);
    c["stats"] = json!({});
    c["search_leaks"] = json!({"suffixes": [], "answer": false, "negative_ttl": 3600});
    c["cache"]["max_entries"] = json!(12345);
    let (status, preview) = post(
        &client,
        &base,
        "preview",
        "backup-admin-secret",
        json!({"backup": backup}),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert!(preview["changes"].as_array().unwrap().len() >= 5);
    assert!(preview["warnings"].to_string().contains("propagate"));
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "Preview fetched an uploaded URL"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("10-policy.jsonc")).unwrap(),
        original
    );
    assert_eq!(query_a(server.dns_addrs[0], "nas.lan").await, ["10.1.2.3"]);
    let mut unconfirmed = restore_body(&backup, &preview);
    unconfirmed["confirmed"] = json!(false);
    assert_eq!(
        post(
            &client,
            &base,
            "restore",
            "backup-admin-secret",
            unconfirmed
        )
        .await
        .0,
        400
    );
    let (status, result) = post(
        &client,
        &base,
        "restore",
        "backup-admin-secret",
        restore_body(&backup, &preview),
    )
    .await;
    assert_eq!(status, 200, "{result}");
    assert_eq!(query_a(server.dns_addrs[0], "nas.lan").await, ["10.9.8.7"]);
    assert_eq!(
        query_a(server.dns_addrs[0], "camera.lan").await,
        ["10.8.7.6"]
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("local.jsonc")).unwrap(),
        local
    );
    assert!(
        std::fs::read_to_string(dir.join("10-policy.jsonc"))
            .unwrap()
            .starts_with("// keep policy header")
    );
    let cfg = server.resolver.config();
    assert_eq!(cfg.blocking.groups.len(), 2);
    assert_eq!(cfg.blocking.groups[1].schedules[0].name, "evening");
    assert_eq!(cfg.blocking.groups[1].lists, ["portable"]);
    assert_eq!(cfg.cache.max_entries, 12345);
    assert!(
        cfg.stats.system.domains.is_empty(),
        "Empty portable stats must clear target system domains"
    );
    assert!(
        cfg.search_leaks.suffixes.is_empty(),
        "Empty portable search suffixes must clear target values"
    );
    assert!(!cfg.search_leaks.answer);
    assert_eq!(cfg.forwarders[0].zone, "corp.test");
    assert!(!cfg.rebinding.enabled);
    assert!(server.snapshots().list().unwrap().len() > snapshots_before.len());
    assert_eq!(
        post(
            &client,
            &base,
            "restore",
            "backup-admin-secret",
            restore_body(&backup, &preview)
        )
        .await
        .0,
        409
    );
    let rollback = client
        .post(format!(
            "{}/snapshots/{}/rollback",
            base.trim_end_matches("/backups"),
            snapshots_before[0].id
        ))
        .bearer_auth("backup-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rollback.status(), 200);
    assert_eq!(query_a(server.dns_addrs[0], "nas.lan").await, ["10.1.2.3"]);
    assert_eq!(
        std::fs::read_to_string(dir.join("10-policy.jsonc")).unwrap(),
        original
    );
    server.shutdown().await;
    list_task.abort();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn portable_configuration_rejects_readers_paths_credentials_versions_and_ambiguous_fragments()
{
    let (dir, server, base) = start(false).await;
    let client = reqwest::Client::new();
    for route in ["export", "preview", "restore"] {
        assert_eq!(
            post(&client, &base, route, "backup-read-secret", json!({}))
                .await
                .0,
            403
        );
        assert_eq!(post(&client, &base, route, "wrong", json!({})).await.0, 401);
    }
    let (_, backup) = post(&client, &base, "export", "backup-admin-secret", Value::Null).await;
    let mut unknown = backup.clone();
    unknown["config"]["plugins"] = json!([{"path": "/etc/shadow"}]);
    let mut file = backup.clone();
    file["config"]["blocking"]["lists"]["bad"] = json!({"path": "../../etc/shadow", "url": "http://127.0.0.1:9/", "format": "auto", "max_bytes": 100});
    let mut credential = backup.clone();
    credential["config"]["blocking"]["lists"]["bad"] = json!({"url": "http://user:password@127.0.0.1:9/?token=x", "format": "auto", "max_bytes": 100});
    let mut version = backup.clone();
    version["version"] = json!(2);
    let mut huge = backup.clone();
    huge["excluded"] = json!(["x".repeat(1024 * 1024)]);
    for invalid in [unknown, file, credential, version, huge] {
        let (status, error) = post(
            &client,
            &base,
            "preview",
            "backup-admin-secret",
            json!({"backup": invalid}),
        )
        .await;
        assert_eq!(status, 400, "{error}");
    }
    let original = std::fs::read_to_string(dir.join("10-policy.jsonc")).unwrap();
    std::fs::write(
        dir.join("20-fragment.jsonc"),
        "// preserve this fragment\n{\"rewrites\": []}",
    )
    .unwrap();
    let (status, error) = post(
        &client,
        &base,
        "preview",
        "backup-admin-secret",
        json!({"backup": backup}),
    )
    .await;
    assert_eq!(status, 400, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("several")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("10-policy.jsonc")).unwrap(),
        original
    );
    server.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn portable_configuration_guards_sibling_overlay_and_exact_preview_candidate() {
    let (dir, server, base) = start(true).await;
    let client = reqwest::Client::new();
    let (_, mut backup) = post(&client, &base, "export", "backup-admin-secret", Value::Null).await;
    backup["config"]["rewrites"][0]["answer"] = json!(["10.9.8.7"]);
    let (_, preview) = post(
        &client,
        &base,
        "preview",
        "backup-admin-secret",
        json!({"backup": backup}),
    )
    .await;
    let old_local = std::fs::read_to_string(dir.join("local.jsonc")).unwrap();
    let local = format!("{old_local}\n// independently edited overlay\n");
    std::fs::write(dir.join("local.jsonc"), &local).unwrap();
    assert_eq!(
        post(
            &client,
            &base,
            "restore",
            "backup-admin-secret",
            restore_body(&backup, &preview)
        )
        .await
        .0,
        409
    );
    assert_eq!(query_a(server.dns_addrs[0], "nas.lan").await, ["10.1.2.3"]);
    let (status, preview) = post(
        &client,
        &base,
        "preview",
        "backup-admin-secret",
        json!({"backup": backup}),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    let mut altered = backup.clone();
    altered["config"]["cache"]["max_entries"] = json!(9999);
    assert_eq!(
        post(
            &client,
            &base,
            "restore",
            "backup-admin-secret",
            restore_body(&altered, &preview)
        )
        .await
        .0,
        409
    );
    let (status, result) = post(
        &client,
        &base,
        "restore",
        "backup-admin-secret",
        restore_body(&backup, &preview),
    )
    .await;
    assert_eq!(status, 200, "{result}");
    assert_eq!(
        std::fs::read_to_string(dir.join("local.jsonc")).unwrap(),
        local
    );
    assert_eq!(query_a(server.dns_addrs[0], "nas.lan").await, ["10.9.8.7"]);
    server.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn portable_export_omits_nonportable_lists_and_reports_missing_dependencies() {
    let (dir, server, base) = start(false).await;
    let client = reqwest::Client::new();
    let (url, requests, task) = list_server().await;
    // Export reads configuration, not list contents or uploaded paths. Do not reload or fetch.
    let extra = json!({"blocking": {"lists": {
        "public": {"url": url}, "private": {"url": "http://user:export-secret@127.0.0.1:9/domains?key=secret"},
        "disk": {"path": "/must/not/be/read/backup-private-list"}
    }}});
    std::fs::write(dir.join("20-lists.jsonc"), extra.to_string()).unwrap();
    let (status, backup) = post(&client, &base, "export", "backup-admin-secret", Value::Null).await;
    assert_eq!(status, 200, "{backup}");
    assert!(
        backup["config"]["blocking"]["lists"]
            .get("public")
            .is_some()
    );
    assert!(
        backup["config"]["blocking"]["lists"]
            .get("private")
            .is_none()
    );
    assert!(backup["config"]["blocking"]["lists"].get("disk").is_none());
    assert!(!backup.to_string().contains("export-secret"));
    assert!(!backup.to_string().contains("/must/not/be/read"));
    assert!(backup["excluded"].to_string().contains("disk"));
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    // Missing excluded dependencies fail validation, not a partial apply on fresh config.
    std::fs::remove_file(dir.join("20-lists.jsonc")).unwrap();
    let mut missing = backup;
    missing["config"]["blocking"]["groups"][0]["lists"] = json!(["disk"]);
    let (status, error) = post(
        &client,
        &base,
        "preview",
        "backup-admin-secret",
        json!({"backup": missing}),
    )
    .await;
    assert_eq!(status, 400, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dependencies")
    );
    server.shutdown().await;
    task.abort();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn exported_configuration_recovers_fresh_destination_without_replacing_identity() {
    let (source_dir, source_server, source_base) = start(false).await;
    let (target_dir, target_server, target_base) = start(false).await;
    let client = reqwest::Client::new();
    let text = std::fs::read_to_string(source_dir.join("10-policy.jsonc")).unwrap();
    let mut source: Value = warren::config::parse_jsonc(&text, "source").unwrap();
    source["blocking"]["groups"][0]["services"] = json!(["youtube"]);
    source["blocking"]["groups"][0]["schedules"] =
        json!([{"name": "night", "start": "22:00", "end": "06:00", "block": ["game.test"]}]);
    source["views"] = json!([{"name": "lan", "clients": ["127.0.0.1/32"]}]);
    source["rewrites"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "camera.lan", "answers": {"lan": "10.8.7.6"}, "views": ["lan"]}));
    source["forwarders"] = json!([{"zone": "corp.test", "servers": ["udp://127.0.0.1:9"]}]);
    std::fs::write(source_dir.join("10-policy.jsonc"), source.to_string()).unwrap();
    source_server.reload().await.unwrap();
    // Fresh destination has only its local identity/auth plus a local fake upstream.
    let fresh = "// fresh target\n{\"upstream\":{\"servers\":[\"udp://127.0.0.1:9\"],\"dnssec_check\":{\"enabled\":false}}}";
    std::fs::write(target_dir.join("10-policy.jsonc"), fresh).unwrap();
    target_server.reload().await.unwrap();
    assert!(target_server.resolver.config().blocking.groups.is_empty());
    let local = std::fs::read_to_string(target_dir.join("local.jsonc")).unwrap();
    let (_, backup) = post(
        &client,
        &source_base,
        "export",
        "backup-admin-secret",
        Value::Null,
    )
    .await;
    let (status, preview) = post(
        &client,
        &target_base,
        "preview",
        "backup-admin-secret",
        json!({"backup": backup}),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(
        std::fs::read_to_string(target_dir.join("10-policy.jsonc")).unwrap(),
        fresh
    );
    let (status, result) = post(
        &client,
        &target_base,
        "restore",
        "backup-admin-secret",
        restore_body(&backup, &preview),
    )
    .await;
    assert_eq!(status, 200, "{result}");
    let recovered = target_server.resolver.config();
    assert_eq!(recovered.blocking.groups[0].name, "family");
    assert_eq!(
        recovered.blocking.groups[0].clients[0].to_string(),
        "10.0.0.0/8"
    );
    assert_eq!(recovered.blocking.groups[0].schedules[0].name, "night");
    assert_eq!(recovered.blocking.groups[0].services, ["youtube"]);
    assert_eq!(recovered.views[0].name, "lan");
    assert_eq!(recovered.forwarders[0].zone, "corp.test");
    assert_eq!(
        query_a(target_server.dns_addrs[0], "camera.lan").await,
        ["10.8.7.6"]
    );
    assert_eq!(
        std::fs::read_to_string(target_dir.join("local.jsonc")).unwrap(),
        local
    );
    assert!(
        std::fs::read_to_string(target_dir.join("10-policy.jsonc"))
            .unwrap()
            .starts_with("// fresh target")
    );
    source_server.shutdown().await;
    target_server.shutdown().await;
    std::fs::remove_dir_all(source_dir).ok();
    std::fs::remove_dir_all(target_dir).ok();
}
