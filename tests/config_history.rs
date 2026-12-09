//! config-history plugin + core `config.apply` / config-reloaded detail, end to end:
//! versions recorded on start/reload, `history` / `diff` / `show`, rollback via
//! `config.apply` (validated, written, reloaded, recorded), and GitHub backup against a
//! local fake contents API (token sent as a header, never logged).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use warren::config::Config;

mod common;
use common::wasm::build_plugin;
use common::*;

fn cfg(d: &Path, answer: &str, plugin: Value) -> String {
    // Comment proves raw sources (not re-serialized JSON) are versioned.
    format!(
        "// managed by test\n{}\n",
        serde_json::to_string_pretty(&json!({
            "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                        "control_socket": d.join("control.sock"), "state_dir": d },
            "upstream": { "servers": ["udp://127.0.0.1:9"], "timeout_ms": 300 },
            "cache": { "enabled": false },
            "rewrites": [ { "name": "app.lan", "answer": answer } ],
            "plugins": [plugin],
        }))
        .unwrap()
    )
}

fn plugin(github: Option<Value>) -> Value {
    let mut p = json!({
        "name": "config-history",
        "path": build_plugin("config-history"),
        "capabilities": { "kv": true },
        "config": { "keep": 50 },
    });
    if let Some(g) = github {
        let api = g["api"].as_str().unwrap().to_string();
        let host = api.trim_start_matches("http://").to_string();
        p["capabilities"]["allow_http"] = json!([host]);
        p["secrets"] = json!({ "github_token": { "env": "WARREN_TEST_GH_TOKEN" } });
        p["config"]["github"] = g;
    }
    p
}

async fn hcall(d: &Path, method: &str, params: Value) -> anyhow::Result<Value> {
    warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": "config-history", "method": method, "params": params}),
    )
    .await
}

async fn eventually<T, F: std::future::Future<Output = Option<T>>>(mut f: impl FnMut() -> F) -> T {
    for _ in 0..200 {
        if let Some(v) = f().await {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not met within 10s");
}

/// The plugin event bus is process-global: servers in parallel tests would see each other's
/// config events, so these tests run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn wait_revs(d: &Path, n: usize) -> Value {
    eventually(|| async {
        let v = hcall(d, "history", json!({"n": 50})).await.ok()?;
        (v.as_array()?.len() == n).then_some(v)
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn records_diffs_and_rolls_back() {
    let _g = SERIAL.lock().await;
    let d = tmpdir("cfghist");
    let path = d.join("warren.jsonc");
    std::fs::write(&path, cfg(&d, "10.0.0.1", plugin(None))).unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let h = wait_revs(&d, 1).await;
    assert_eq!(h[0]["source"], "start");
    assert_eq!(
        h[0]["hash"],
        warren::cluster::config_hash(&server.resolver.config())
    );

    // Unchanged reload is not a new version.
    server.reload().await.unwrap();
    std::fs::write(&path, cfg(&d, "10.0.0.2", plugin(None))).unwrap();
    server.reload_with_reason("edit").await.unwrap();
    let h = wait_revs(&d, 2).await;
    assert_eq!(
        (h[0]["rev"].as_u64(), h[0]["source"].as_str()),
        (Some(2), Some("edit"))
    );

    let diff = hcall(&d, "diff", json!({"from": "HEAD~1"})).await.unwrap();
    let changes = diff["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{diff}");
    assert_eq!(
        changes[0],
        json!({"path": "rewrites[name=app.lan].answer", "old": "10.0.0.1", "new": "10.0.0.2"})
    );
    assert!(
        diff["text"]
            .as_str()
            .unwrap()
            .contains("+      \"answer\": \"10.0.0.2\","),
        "{diff}"
    );

    // Rollback = show + config.apply.
    let show = hcall(&d, "show", json!({"rev": "1"})).await.unwrap();
    assert!(
        show["files"]["warren.jsonc"]
            .as_str()
            .unwrap()
            .starts_with("// managed by test")
    );
    let r = warren::control::call(
        &d.join("control.sock"),
        "config.apply",
        json!({"files": show["files"], "dir": show["dir"], "source": "rollback to 1"}),
    )
    .await
    .unwrap();
    assert_eq!(r["config_hash"], show["hash"]);
    assert!(std::fs::read_to_string(&path).unwrap().contains("10.0.0.1"));
    let h = wait_revs(&d, 3).await;
    assert_eq!(h[0]["source"], "rollback to 1");
    assert_eq!(h[0]["id"], h[2]["id"], "same content as rev 1");

    // Invalid config is rejected and nothing changes.
    let bad = warren::control::call(
        &d.join("control.sock"),
        "config.apply",
        json!({"files": {"warren.jsonc": "{\"nope\": 1}"}}),
    )
    .await;
    assert!(bad.unwrap_err().to_string().contains("does not validate"));
    let bad = warren::control::call(
        &d.join("control.sock"),
        "config.apply",
        json!({"files": {"../x.jsonc": "{}"}}),
    )
    .await;
    assert!(
        bad.unwrap_err()
            .to_string()
            .contains("bad config file name")
    );
    assert!(std::fs::read_to_string(&path).unwrap().contains("10.0.0.1"));
    assert!(hcall(&d, "show", json!({"rev": "HEAD~9"})).await.is_err());

    // Versions survive a restart (kv on disk).
    server.shutdown().await;
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let h = wait_revs(&d, 3).await;
    assert_eq!(h[0]["rev"], 3, "restart with same content adds nothing");
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// Decode a complete chunked body, or None if more bytes are needed.
fn dechunk(mut s: &str) -> Option<String> {
    let mut out = String::new();
    loop {
        let i = s.find("\r\n")?;
        let n = usize::from_str_radix(s[..i].split(';').next()?.trim(), 16).ok()?;
        if n == 0 {
            return Some(out);
        }
        let data = s.get(i + 2..i + 2 + n)?;
        out += data;
        s = s.get(i + 4 + n..)?;
    }
}

/// Minimal fake of GitHub's contents API: GET (sha or 404) and PUT (store), recording auth.
async fn fake_github() -> (String, Arc<Mutex<Vec<(String, String, String)>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let log: Arc<Mutex<Vec<(String, String, String)>>> = Default::default();
    let files: Arc<Mutex<BTreeMap<String, String>>> = Default::default();
    let lg = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (lg, files) = (lg.clone(), files.clone());
            tokio::spawn(async move {
                let mut buf = vec![];
                let mut b = [0u8; 8192];
                let (head, body) = loop {
                    let n = s.read(&mut b).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    let t = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = t.find("\r\n\r\n") {
                        let head = t[..i].to_string();
                        let lower = head.to_ascii_lowercase();
                        let rest = &t[i + 4..];
                        if lower.contains("transfer-encoding: chunked") {
                            if let Some(body) = dechunk(rest) {
                                break (head, body);
                            }
                        } else {
                            let cl: usize = lower
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap())
                                })
                                .unwrap_or(0);
                            if rest.len() >= cl {
                                break (head, rest[..cl].to_string());
                            }
                        }
                    }
                };
                let first = head.lines().next().unwrap().to_string();
                let auth = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .starts_with("authorization:")
                            .then(|| l[14..].trim().to_string())
                    })
                    .unwrap_or_default();
                let mut parts = first.split(' ');
                let (method, target) = (
                    parts.next().unwrap().to_string(),
                    parts.next().unwrap().to_string(),
                );
                let path = target.split('?').next().unwrap().to_string();
                lg.lock()
                    .unwrap()
                    .push((format!("{method} {path}"), auth, body.clone()));
                let (code, resp) = match method.as_str() {
                    "GET" => match files.lock().unwrap().get(&path) {
                        Some(sha) => ("200 OK", json!({"sha": sha}).to_string()),
                        None => ("404 Not Found", json!({"message": "Not Found"}).to_string()),
                    },
                    "PUT" => {
                        let v: Value = serde_json::from_str(&body).unwrap();
                        files.lock().unwrap().insert(
                            path.clone(),
                            format!("sha-{}", v["content"].as_str().unwrap().len()),
                        );
                        ("201 Created", json!({"content": {}}).to_string())
                    }
                    _ => ("405 Method Not Allowed", "{}".into()),
                };
                let _ = s.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}", resp.len()).as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), log)
}

#[tokio::test(flavor = "multi_thread")]
async fn backs_up_to_github_contents_api() {
    let _g = SERIAL.lock().await;
    let d = tmpdir("cfghist-gh");
    let (api, log) = fake_github().await;
    // SAFETY: test-only env var, set before the server (and its plugin threads) start.
    unsafe { std::env::set_var("WARREN_TEST_GH_TOKEN", "s3cret-token") };
    let gh = json!({"repo": "me/cfg", "branch": "main", "path": "nodes/a", "api": api});
    let path = d.join("warren.jsonc");
    std::fs::write(&path, cfg(&d, "10.0.0.1", plugin(Some(gh.clone())))).unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let puts = || {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(r, ..)| r.starts_with("PUT"))
            .cloned()
            .collect::<Vec<_>>()
    };
    eventually(|| async { (!puts().is_empty()).then_some(()) }).await;
    let p = &puts()[0];
    assert_eq!(p.0, "PUT /repos/me/cfg/contents/nodes/a/warren.jsonc");
    assert_eq!(p.1, "Bearer s3cret-token");
    let body: Value = serde_json::from_str(&p.2).unwrap();
    assert_eq!(body["branch"], "main");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .starts_with("start (rev 1, config_hash "),
        "{body}"
    );
    assert!(body.get("sha").is_none(), "new file has no sha");

    std::fs::write(&path, cfg(&d, "10.0.0.2", plugin(Some(gh)))).unwrap();
    server.reload_with_reason("edit").await.unwrap();
    eventually(|| async { (puts().len() == 2).then_some(()) }).await;
    let body: Value = serde_json::from_str(&puts()[1].2).unwrap();
    assert!(
        body["sha"].as_str().unwrap().starts_with("sha-"),
        "update passes the previous blob sha: {body}"
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .starts_with("edit (rev 2,")
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

/// Management API `/history*` proxies to the real config-history plugin (method names and
/// params must match its control contract: `history {n}`, `show {rev}`, `diff {from, to}`).
#[tokio::test(flavor = "multi_thread")]
async fn api_history_proxy_matches_plugin_methods() {
    let _g = SERIAL.lock().await;
    // SAFETY: test-only env var, set before the server starts.
    unsafe { std::env::set_var("WARREN_TEST_HIST_API", "hist-admin") };
    let d = tmpdir("cfghist-api");
    let path = d.join("warren.jsonc");
    let with_api = |answer: &str| {
        let mut v: Value = serde_json::from_str(
            cfg(&d, answer, plugin(None)).trim_start_matches("// managed by test\n"),
        )
        .unwrap();
        v["api"] = json!({ "tokens": [{ "name": "root", "role": "admin", "secret": { "env": "WARREN_TEST_HIST_API" } }] });
        serde_json::to_string_pretty(&v).unwrap()
    };
    std::fs::write(&path, with_api("10.0.0.1")).unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    wait_revs(&d, 1).await;
    std::fs::write(&path, with_api("10.0.0.2")).unwrap();
    server.reload_with_reason("edit").await.unwrap();
    wait_revs(&d, 2).await;

    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    let c = reqwest::Client::new();
    let get = |p: &str| {
        let r = c.get(format!("{base}{p}")).bearer_auth("hist-admin").send();
        async move {
            let r = r.await.unwrap();
            let s = r.status();
            let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
            assert_eq!(s, 200, "{v}");
            v
        }
    };
    let st = get("/status").await;
    assert_eq!(st["history"], true, "{st}");
    let h = get("/history?n=5").await;
    assert_eq!(h.as_array().unwrap().len(), 2, "{h}");
    assert_eq!(
        (h[0]["rev"].as_u64(), h[0]["source"].as_str()),
        (Some(2), Some("edit"))
    );
    let one = get("/history/1").await;
    assert_eq!(one["rev"], 1);
    assert!(
        one["files"].as_object().is_some_and(|f| !f.is_empty()),
        "{one}"
    );
    let diff = get("/history/diff?from=HEAD~1").await;
    let changes = diff["changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["path"] == "rewrites[name=app.lan].answer" && c["new"] == "10.0.0.2"),
        "{diff}"
    );
    assert_eq!(diff["to"]["rev"], 2);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
