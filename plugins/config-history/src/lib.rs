//! config-history: versions every config change, serves `history` / `show` / `diff` over
//! `warren plugin call`, and optionally backs each version up to a GitHub repo.
//!
//! The host emits `config-reloaded` on start and on every successful reload (including
//! `warren config apply`) with JSON detail `{source, hash, dir, files, config}`. Versions are
//! stored in the plugin's kv (`capabilities.kv: true`) under `v/<rev>`.
//!
//! Rollback is core-side: `warren rollback <rev>` calls `show` here and hands the returned
//! files to the generic `config.apply` (validate, write, reload).
//!
//! GitHub backup (`github` config): each new version is PUT through the contents API to
//! `<path>/<file>` on `branch`, with commit message `<source> (rev N, config_hash H)`. The
//! token comes from secret `github_token` and is never logged.

mod store;

use std::cell::RefCell;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use warren_plugin_sdk::log;
use warren_plugin_sdk::prelude::*;

use store::{Changed, Kv, Store, Version};

const SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "keep": { "type": "integer", "minimum": 0, "default": 200, "description": "Versions kept in kv (0 = unlimited)." },
    "github": {
      "type": "object",
      "additionalProperties": false,
      "required": ["repo"],
      "description": "Off-box backup via the GitHub contents API. Token: secret `github_token`. Host must be in capabilities.allow_http.",
      "properties": {
        "repo": { "type": "string", "pattern": "^[^/]+/[^/]+$", "description": "owner/name" },
        "branch": { "type": "string", "default": "main" },
        "path": { "type": "string", "default": "warren", "description": "Directory in the repo for the config files." },
        "api": { "type": "string", "default": "https://api.github.com" },
        "timeout_ms": { "type": "integer", "minimum": 500, "default": 8000 }
      }
    }
  }
}"#;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Github {
    repo: String,
    #[serde(default = "d_branch")]
    branch: String,
    #[serde(default = "d_path")]
    path: String,
    #[serde(default = "d_api")]
    api: String,
    #[serde(default = "d_timeout")]
    timeout_ms: u64,
}
fn d_branch() -> String {
    "main".into()
}
fn d_path() -> String {
    "warren".into()
}
fn d_api() -> String {
    "https://api.github.com".into()
}
fn d_timeout() -> u64 {
    8000
}
fn d_keep() -> usize {
    200
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Cfg {
    #[serde(default = "d_keep")]
    keep: usize,
    github: Option<Github>,
}

thread_local! {
    static CFG: RefCell<Option<Cfg>> = const { RefCell::new(None) };
}

fn cfg() -> Cfg {
    CFG.with(|c| c.borrow().clone()).unwrap_or(Cfg { keep: d_keep(), github: None })
}

struct HostKv;
impl Kv for HostKv {
    fn get(&self, k: &str) -> Option<String> {
        kv::get(k)
    }
    fn set(&mut self, k: &str, v: &str) -> Result<(), String> {
        kv::set(k, v)
    }
    fn delete(&mut self, k: &str) -> Result<(), String> {
        kv::delete(k)
    }
    fn keys(&self, p: &str) -> Vec<String> {
        kv::keys(p)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            o.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

async fn gh(g: &Github, token: &str, method: &str, url: &str, body: Option<String>) -> Result<(u16, Value), String> {
    use wstd::http::{Body, Client, Method, Request};
    let mut client = Client::new();
    let t = Duration::from_millis(g.timeout_ms);
    client.set_connect_timeout(t);
    client.set_first_byte_timeout(t);
    client.set_between_bytes_timeout(t);
    let req = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?)
        .uri(url)
        .header("authorization", format!("Bearer {token}"))
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "warren-plugin-config-history/0.1")
        .header("content-type", "application/json")
        .body(body.map(Body::from).unwrap_or_else(Body::empty))
        .map_err(|e| e.to_string())?;
    // Never include the request (it carries the token) in errors.
    let resp = client.send(req).await.map_err(|e| format!("{method} {url}: {e:?}"))?;
    let status = resp.status().as_u16();
    let text = resp.into_body().str_contents().await.map_err(|e| format!("{method} {url}: {e:?}"))?.to_string();
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// PUT every changed file of `v` to GitHub (with sensitive inline values redacted) and
/// DELETE files removed from `v`. Unchanged blobs are skipped by comparing git blob shas.
async fn push_github(g: &Github, v: &Version, prev: Option<&Version>) -> Result<usize, String> {
    let token = host::secret("github_token").ok_or("secret github_token not configured")?;
    let path = g.path.trim_matches('/');
    let base = if path.is_empty() {
        format!("{}/repos/{}/contents", g.api.trim_end_matches('/'), g.repo)
    } else {
        format!("{}/repos/{}/contents/{path}", g.api.trim_end_matches('/'), g.repo)
    };
    let mut remote: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut listed = false;
    let (dir_st, dir_val) = gh(g, &token, "GET", &format!("{base}?ref={}", g.branch), None).await?;
    match dir_st {
        200 => {
            if let Some(arr) = dir_val.as_array() {
                listed = true;
                for item in arr {
                    if item.get("type").and_then(Value::as_str) == Some("file")
                        && let (Some(name), Some(sha)) = (item.get("name").and_then(Value::as_str), item.get("sha").and_then(Value::as_str))
                    {
                        remote.insert(name.to_string(), sha.to_string());
                    }
                }
            }
        }
        404 => {}
        s => return Err(format!("GET {path}: HTTP {s}: {}", dir_val.get("message").and_then(Value::as_str).unwrap_or(""))),
    }

    let mut pushed = 0;
    for (name, raw_text) in &v.files {
        let text = store::redact_jsonc(raw_text);
        let url = format!("{base}/{name}");
        let sha = if let Some(s) = remote.get(name) {
            Some(s.clone())
        } else if !listed || name.contains('/') {
            let (st, cur) = gh(g, &token, "GET", &format!("{url}?ref={}", g.branch), None).await?;
            match st {
                200 => cur.get("sha").and_then(Value::as_str).map(String::from),
                404 => None,
                s => return Err(format!("GET {name}: HTTP {s}: {}", cur.get("message").and_then(Value::as_str).unwrap_or(""))),
            }
        } else {
            None
        };
        if sha.as_deref() == Some(&git_blob_sha(text.as_bytes())) {
            continue;
        }
        let mut body = json!({
            "message": format!("{} (rev {}, config_hash {})", v.source, v.rev, v.hash),
            "content": b64(text.as_bytes()),
            "branch": g.branch,
            "committer": { "name": "warren", "email": "warren@localhost" },
        });
        if let Some(s) = sha {
            body["sha"] = json!(s);
        }
        let (st, r) = gh(g, &token, "PUT", &url, Some(body.to_string())).await?;
        if !(200..300).contains(&st) {
            return Err(format!("PUT {name}: HTTP {st}: {}", r.get("message").and_then(Value::as_str).unwrap_or("")));
        }
        pushed += 1;
    }

    // Delete files removed from the config (either present in the previous version or
    // leftover config files in the remote directory).
    let mut to_delete: std::collections::BTreeMap<String, Option<String>> = std::collections::BTreeMap::new();
    if let Some(p) = prev {
        for name in p.files.keys().filter(|n| !v.files.contains_key(*n)) {
            to_delete.insert(name.clone(), remote.get(name).cloned());
        }
    }
    for (name, sha) in &remote {
        if !v.files.contains_key(name) && (name.ends_with(".jsonc") || (name.ends_with(".json") && !name.ends_with(".schema.json"))) {
            to_delete.entry(name.clone()).or_insert_with(|| Some(sha.clone()));
        }
    }
    for (name, known_sha) in to_delete {
        let url = format!("{base}/{name}");
        let sha = match known_sha {
            Some(s) => Some(s),
            None => {
                let (st, cur) = gh(g, &token, "GET", &format!("{url}?ref={}", g.branch), None).await?;
                match st {
                    200 => cur.get("sha").and_then(Value::as_str).map(String::from),
                    404 => None,
                    s => return Err(format!("GET {name}: HTTP {s}: {}", cur.get("message").and_then(Value::as_str).unwrap_or(""))),
                }
            }
        };
        let Some(sha) = sha else { continue };
        let body = json!({
            "message": format!("{} (rev {}, config_hash {}): remove {name}", v.source, v.rev, v.hash),
            "sha": sha,
            "branch": g.branch,
            "committer": { "name": "warren", "email": "warren@localhost" },
        });
        let (st, r) = gh(g, &token, "DELETE", &url, Some(body.to_string())).await?;
        if !(200..300).contains(&st) && st != 404 {
            return Err(format!("DELETE {name}: HTTP {st}: {}", r.get("message").and_then(Value::as_str).unwrap_or("")));
        }
        pushed += 1;
    }
    Ok(pushed)
}

/// Git blob id (`sha1("blob <len>\0" + data)`), to skip unchanged files.
fn git_blob_sha(data: &[u8]) -> String {
    let mut m = format!("blob {}\0", data.len()).into_bytes();
    m.extend_from_slice(data);
    sha1_hex(&m)
}

fn sha1_hex(msg: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut m = msg.to_vec();
    let bits = (msg.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bits.to_be_bytes());
    for chunk in m.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn on_config_changed(detail: &str) {
    let c: Changed = match serde_json::from_str(detail) {
        Ok(c) => c,
        Err(e) => return log::warn(format!("config-reloaded detail not understood (old host?): {e}")),
    };
    let cfg = cfg();
    let mut k = HostKv;
    let mut store = Store { kv: &mut k, keep: cfg.keep };
    let prev = store.get(store.head_rev());
    let v = match store.record(c, now_ms()) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => return log::warn(format!("recording config version failed: {e}")),
    };
    log::info(format!("config version {} recorded ({}, hash {})", v.rev, v.source, v.hash));
    host::counter("versions", &[], 1);
    if let Some(g) = &cfg.github {
        match wstd::runtime::block_on(push_github(g, &v, prev.as_ref())) {
            Ok(n) => {
                host::counter("github_pushes", &[], 1);
                log::info(format!("rev {} backed up to github {} ({n} file(s) updated)", v.rev, g.repo));
            }
            Err(e) => {
                host::counter("github_push_failures", &[], 1);
                log::warn(format!("github backup of rev {} failed: {e}", v.rev));
            }
        }
    }
}

fn control(method: &str, params: &str) -> Result<Value, String> {
    let p: Value = serde_json::from_str(params).unwrap_or(Value::Null);
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(String::from);
    let mut kv = HostKv;
    let st = Store { kv: &mut kv, keep: cfg().keep };
    Ok(match method {
        "history" => {
            let n = p.get("n").and_then(Value::as_u64).unwrap_or(20) as usize;
            json!(st.log(n))
        }
        "show" => {
            let v = st.resolve(&s("rev").unwrap_or_else(|| "HEAD".into()))?;
            json!({ "rev": v.rev, "id": v.id, "time_ms": v.time_ms, "source": v.source, "hash": v.hash, "dir": v.dir, "files": v.files })
        }
        "diff" => {
            let a = st.resolve(&s("from").ok_or("missing from")?)?;
            let b = st.resolve(&s("to").unwrap_or_else(|| "HEAD".into()))?;
            json!({
                "from": store::Entry::from(&a),
                "to": store::Entry::from(&b),
                "changes": store::semantic_diff(&a.config, &b.config),
                "text": store::text_diff(&a.files, &b.files),
            })
        }
        _ => return Err(format!("unknown method {method} (history, show, diff)")),
    })
}

struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[Hook::Events, Hook::Control];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let c: Cfg = parse_config(&config)?;
        CFG.with(|x| *x.borrow_mut() = Some(c));
        Ok(Filters::default())
    }

    fn on_event(e: Event) {
        if e.kind == EventKind::ConfigReloaded {
            on_config_changed(&e.detail);
        }
    }

    fn control(method: String, params: String) -> Result<String, String> {
        control(&method, &params).map(|v| v.to_string())
    }
}

warren_plugin_sdk::export!(P);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_blob_ids_match_git() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        // `printf 'hello\n' | git hash-object --stdin`
        assert_eq!(git_blob_sha(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a");
        let long = vec![b'x'; 1000];
        assert_eq!(sha1_hex(&long).len(), 40);
    }

    #[test]
    fn base64() {
        assert_eq!(b64(b"hello\n"), "aGVsbG8K");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(b64(b"a"), "YQ==");
        assert_eq!(b64(b""), "");
    }
}
