//! Plugin management from the web UI: inspect (pull + offline load, nothing enabled),
//! upload, install, edit / upgrade, enable / disable and remove.
//!
//! Every write is a `plugins[]` edit through the comment-preserving editor ([`super::modify`]),
//! so it is validated, snapshotted, recorded by config-history and synced to the peer like any
//! other config change. Modules are only ever installed with a `sha256` pin that matches the file
//! in `state_dir/plugins/store/`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::edit::{self, Sel};
use super::{ApiError, ApiResponse, ApiResult, AppState, created, modify, ok};
use warren_config::{ApiConfig, Config};
use warren_plugins::config::{CapabilitiesConfig, PluginConfig};
use warren_plugins::hot;
use warren_plugins::runtime::Inspection;

const HOT_HOOKS: &[&str] = &[hot::FILTER, hot::RESOLVE, hot::BLOCK, hot::POST];

/// `POST /plugins/inspect` body.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct InspectReq {
    /// OCI reference (`ghcr.io/owner/warren-plugin-x:1.0.0`). The registry must be in
    /// `api.plugin_registries`.
    pub source: String,
    /// Optional expected sha256: the pull fails unless the registry serves exactly this module.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Result of inspect / upload: the module is in the store but not configured or running.
#[derive(Debug, Serialize, JsonSchema)]
pub struct Inspected {
    /// OCI reference (inspect) or `null` (upload).
    pub source: Option<String>,
    /// Store file (`state_dir/plugins/store/<sha256>.wasm`): the `path` an upload installs with.
    pub path: String,
    #[serde(flatten)]
    pub module: Inspection,
    /// Configured plugins already running this exact module.
    pub used_by: Vec<String>,
}

/// `POST /plugins` (install) and `PUT /plugins/{name}` (edit / upgrade) body.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PluginWrite {
    /// The complete `plugins[]` entry. Must carry `sha256`, and `source` or a store `path`.
    #[schemars(with = "Value")]
    pub plugin: Value,
    /// `GET /config` `hash`; `409` when the config changed since it was read.
    #[serde(default)]
    pub hash: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EnableReq {
    pub enabled: bool,
    #[serde(default)]
    pub hash: Option<String>,
}

/// One human-readable permission line.
#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub struct Permission {
    /// `warn` for hot-path hooks, raw sockets, wildcard plugin calls, disabled TLS checks.
    pub level: &'static str,
    /// `hook`, `http`, `net`, `tls`, `secret`, `kv`, `dns`, `call`.
    pub kind: &'static str,
    pub text: String,
}

/// `POST /plugins/{name}/diff`: what an edit or upgrade changes.
#[derive(Debug, Serialize, JsonSchema)]
pub struct PluginDiff {
    pub name: String,
    pub sha256_before: Option<String>,
    pub sha256_after: Option<String>,
    pub source_before: Option<String>,
    pub source_after: Option<String>,
    pub added: Vec<Permission>,
    pub removed: Vec<Permission>,
    /// Top-level entry keys whose value changes (`config`, `limits`, ...).
    pub changed: Vec<String>,
}

/// Peer view of one plugin (from the drift checker's last `/health` of each peer).
#[derive(Debug, Serialize, JsonSchema)]
pub struct PeerPlugin {
    pub peer: String,
    /// `null` when the peer was not reached yet.
    pub reachable: Option<bool>,
    pub running: bool,
    pub sha256: Option<String>,
    pub same_module: bool,
}

/// Permission lines of a plugin entry (`filters`: zones from the running module's `init`).
pub fn permissions(
    p: &PluginConfig,
    exports: Option<&[String]>,
    zones: &[String],
) -> Vec<Permission> {
    let mut out = vec![];
    let line = |level, kind, text: String| Permission { level, kind, text };
    let exports_has = |h: &str| exports.is_none_or(|e| e.iter().any(|x| x == h));
    let allowed: Vec<String> = match &p.hooks.allow {
        Some(a) => a.iter().filter(|h| exports_has(h)).cloned().collect(),
        None => exports.map(|e| e.to_vec()).unwrap_or_default(),
    };
    for h in &allowed {
        if HOT_HOOKS.contains(&h.as_str()) {
            let scope = if zones.is_empty() {
                "every query".to_string()
            } else {
                format!("every query for zones {}", zones.join(", "))
            };
            out.push(line(
                "warn",
                "hook",
                format!("runs {h} on {scope} (DNS hot path)"),
            ));
        } else {
            out.push(line(
                "info",
                "hook",
                match h.as_str() {
                    hot::RULES => "publishes DNS rules (rules.refresh)".into(),
                    hot::LOG => "receives the query log (log.batch)".into(),
                    hot::EVENTS => "receives server events (events.on)".into(),
                    hot::CONTROL => "answers API / CLI calls (control.call)".into(),
                    hot::BLOCKLIST => {
                        format!("feeds blocklist {} (blocklist.fetch)", p.blocklist_name())
                    }
                    other => format!("runs {other}"),
                },
            ));
        }
    }
    let c: &CapabilitiesConfig = &p.capabilities;
    for h in &c.allow_http {
        let tls = if c.insecure_tls.iter().any(|x| x == h) {
            " (TLS not verified)"
        } else if c.tls_pins.contains_key(h) {
            " (pinned certificate)"
        } else {
            ""
        };
        out.push(line(
            if tls.contains("not") { "warn" } else { "info" },
            "http",
            format!("can reach https://{h} and http://{h}{tls}"),
        ));
    }
    for a in &c.allow_net {
        let host = a.rsplit_once(':').map(|(h, _)| h).unwrap_or(a);
        let broad = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified())
            || host == "*";
        out.push(line(
            if broad { "warn" } else { "info" },
            "net",
            format!("can open TCP/UDP sockets to {a}"),
        ));
    }
    if c.kv {
        out.push(line("info", "kv", "own storage (kv)".into()));
    }
    if c.dns_resolve {
        out.push(line(
            "info",
            "dns",
            "can resolve names through this server".into(),
        ));
    }
    for (t, ms) in &c.call_plugins {
        for m in ms {
            out.push(line(
                if m == "*" { "warn" } else { "info" },
                "call",
                if m == "*" {
                    format!("can call any method of plugin {t}")
                } else {
                    format!("can call plugin {t}.{m}")
                },
            ));
        }
    }
    for (k, s) in &p.secrets {
        let from = match (&s.file, &s.env) {
            (Some(f), _) => format!("file {}", f.display()),
            (_, Some(e)) => format!("env {e}"),
            _ => "?".into(),
        };
        out.push(line(
            "info",
            "secret",
            format!("can read secret {k} ({from})"),
        ));
    }
    out
}

fn store_dir(cfg: &Config) -> PathBuf {
    cfg.server.state_dir.join("plugins").join("store")
}

fn limits(api: &ApiConfig) -> warren_plugins::oci::Limits {
    warren_plugins::oci::Limits {
        max_bytes: api.plugin_max_mb.max(1) << 20,
        timeout: std::time::Duration::from_secs(api.plugin_pull_timeout_secs.max(1)),
    }
}

/// The registry host of `source` must be allowlisted.
pub fn check_registry(api: &ApiConfig, source: &str) -> ApiResult<()> {
    let r =
        warren_plugins::oci::parse(source).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    if !api
        .plugin_registries
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&r.registry))
    {
        return Err(ApiError::new(
            403,
            "registry_not_allowed",
            format!(
                "registry {} is not in api.plugin_registries ({})",
                r.registry,
                api.plugin_registries.join(", ")
            ),
        ));
    }
    Ok(())
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn sandbox() -> ApiResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("warren-inspect-{}", super::auth::random_hex(16)));
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&dir).map_err(|e| ApiError::internal(e.into()))?;
    Ok(dir)
}

async fn inspect_bytes(bytes: Vec<u8>) -> ApiResult<Inspection> {
    let dir = sandbox()?;
    let r = warren_plugins::runtime::inspect(bytes, &dir).await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    r.map_err(|e| ApiError::new(422, "invalid_plugin", format!("{e:#}")))
}

fn used_by(cfg: &Config, sha: &str) -> Vec<String> {
    cfg.plugins
        .iter()
        .filter(|p| {
            p.sha256
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(sha))
        })
        .map(|p| p.name.clone())
        .collect()
}

/// `POST /plugins/inspect`: pull into the store (digest verified), inspect offline.
pub async fn inspect(state: &AppState, r: InspectReq) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let source = r.source.trim().trim_start_matches("oci://").to_string();
    check_registry(&cfg.api, &source)?;
    if let Some(s) = &r.sha256
        && !valid_sha(s)
    {
        return Err(ApiError::bad_request("sha256 must be 64 hex chars"));
    }
    let (sha, path) = warren_plugins::oci::pull_limited(
        &source,
        r.sha256.as_deref(),
        &cfg.server.state_dir,
        limits(&cfg.api),
    )
    .await
    .map_err(|e| ApiError::new(502, "pull_failed", format!("{e:#}")))?;
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|e| ApiError::internal(e.into()))?;
    let module = inspect_bytes(bytes).await?;
    debug_assert_eq!(module.sha256, sha);
    ok(Inspected {
        source: Some(source),
        path: path.display().to_string(),
        used_by: used_by(&cfg, &sha),
        module,
    })
}

/// `POST /plugins/upload` (raw `.wasm` body): store as `<sha256>.wasm`, inspect offline.
pub async fn upload(state: &AppState, body: &[u8]) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let max = cfg.api.plugin_max_mb.max(1) << 20;
    if body.len() as u64 > max {
        return Err(ApiError::new(
            413,
            "payload_too_large",
            format!(
                "module is over the {} MiB limit (api.plugin_max_mb)",
                cfg.api.plugin_max_mb
            ),
        ));
    }
    if !body.starts_with(b"\0asm") {
        return Err(ApiError::bad_request(
            "not a wasm module (upload the raw .wasm file)",
        ));
    }
    // Inspect first: a module that does not load never reaches the store.
    let module = inspect_bytes(body.to_vec()).await?;
    let dest = warren_plugins::oci::store_path(&cfg.server.state_dir, &module.sha256);
    if !dest.exists() {
        let dir = store_dir(&cfg);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| ApiError::internal(e.into()))?;
        let tmp = dir.join(format!(
            ".{}.{}.upload",
            module.sha256,
            super::auth::random_hex(8)
        ));
        if let Err(e) = tokio::fs::write(&tmp, body).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::internal(e.into()));
        }
        if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::internal(e.into()));
        }
    }
    created(Inspected {
        source: None,
        path: dest.display().to_string(),
        used_by: used_by(&cfg, &module.sha256),
        module,
    })
}

/// Parse, normalize and check a proposed entry: valid config, pinned, module present in the
/// store (or at `path`) with a matching digest, allowed registry, config valid for the schema.
async fn check_entry(state: &AppState, v: Value) -> ApiResult<(PluginConfig, Inspection)> {
    let cfg = state.cfg();
    let mut p: PluginConfig =
        serde_json::from_value(v).map_err(|e| ApiError::bad_request(format!("plugin: {e}")))?;
    p.validate()
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let sha = p
        .sha256
        .clone()
        .ok_or_else(|| {
            ApiError::bad_request("plugin: sha256 is required (inspect or upload the module first)")
        })?
        .to_ascii_lowercase();
    p.sha256 = Some(sha.clone());
    if let Some(src) = &p.source {
        check_registry(&cfg.api, src)?;
    }
    if p.hooks.allow.is_none() {
        return Err(ApiError::bad_request(
            "plugin: hooks.allow is required (grant hooks explicitly)",
        ));
    }
    let file = p.module_path(
        &warren_plugins::base_dir(state.server.config_path.as_deref()),
        &cfg.server.state_dir,
    );
    // Confine API-submitted `path` strictly inside `state_dir/plugins/store/` so arbitrary
    // host files cannot be probed for existence or SHA-256 digests.
    let file = if p.path.is_some() {
        let store = store_dir(&cfg);
        let canon_store = tokio::fs::canonicalize(&store).await.map_err(|_| {
            ApiError::bad_request(
                "plugin path must reference a module in state_dir/plugins/store/ (upload it first)",
            )
        })?;
        let canon_file = tokio::fs::canonicalize(&file).await.map_err(|_| {
            ApiError::bad_request(
                "plugin path must reference an existing module in state_dir/plugins/store/",
            )
        })?;
        if !canon_file.starts_with(&canon_store) || !canon_file.is_file() {
            return Err(ApiError::bad_request(
                "plugin path must stay inside state_dir/plugins/store/",
            ));
        }
        canon_file
    } else {
        file
    };
    let bytes = tokio::fs::read(&file).await.map_err(|_| {
        ApiError::conflict(format!(
            "module {} is not in the store; inspect or upload it first",
            file.display()
        ))
    })?;
    let got = hex::encode(Sha256::digest(&bytes));
    if got != sha {
        return Err(ApiError::conflict(format!(
            "digest mismatch: pinned {sha}, {} has {got}",
            file.display()
        )));
    }
    let module = inspect_bytes(bytes).await?;
    for h in p.hooks.allow.as_deref().unwrap_or_default() {
        if !module.exports.iter().any(|e| e == h) {
            return Err(ApiError::bad_request(format!(
                "plugin: hooks.allow names {h:?}, which the module does not export ({})",
                module.exports.join(", ")
            )));
        }
    }
    warren_plugins::runtime::validate_config(&module.config_schema, &p.config)
        .map_err(|e| ApiError::bad_request(format!("plugin config: {e:#}")))?;
    Ok((p, module))
}

fn entry_json(p: &PluginConfig) -> Value {
    // Serialize, then drop defaults so the written entry stays short and readable.
    let mut v = serde_json::to_value(p).unwrap_or_default();
    let d = serde_json::to_value(PluginConfig {
        name: p.name.clone(),
        path: None,
        source: None,
        sha256: None,
        enabled: true,
        hooks: Default::default(),
        capabilities: Default::default(),
        secrets: Default::default(),
        limits: Default::default(),
        failure: Default::default(),
        config: json!({}),
    })
    .unwrap_or_default();
    if let (Some(o), Some(d)) = (v.as_object_mut(), d.as_object()) {
        o.retain(|k, x| k == "name" || k == "hooks" || d.get(k) != Some(x));
        if let Some(h) = o.get_mut("hooks").and_then(Value::as_object_mut) {
            let dh = d["hooks"].as_object().cloned().unwrap_or_default();
            h.retain(|k, x| k == "allow" || dh.get(k) != Some(x));
        }
        for k in ["capabilities", "limits"] {
            if let Some(c) = o.get_mut(k).and_then(Value::as_object_mut) {
                let dc = d[k].as_object().cloned().unwrap_or_default();
                c.retain(|kk, x| dc.get(kk) != Some(x));
            }
        }
    }
    v
}

fn el<'a>(name: &'a str) -> [Sel<'a>; 2] {
    [Sel::Key("plugins"), Sel::Named("name", name)]
}

/// `POST /plugins`: install (append a pinned entry, reload).
pub async fn install(state: &AppState, r: PluginWrite) -> ApiResult<ApiResponse> {
    let (p, _) = check_entry(state, r.plugin).await?;
    let name = p.name.clone();
    let v = entry_json(&p);
    let cfg = modify(
        state,
        r.hash.as_deref(),
        &format!("api: plugin {name} installed ({})", short(&p)),
        |cur, files, _| {
            if cur.plugins.iter().any(|x| x.name == name) {
                return Err(ApiError::conflict(format!(
                    "a plugin named {name} already exists"
                )));
            }
            Ok(edit::append_element(files, &[], "plugins", &v)?)
        },
    )
    .await?;
    created(view_for(state, &cfg, &name, true).await)
}

fn short(p: &PluginConfig) -> String {
    format!(
        "sha256 {}",
        p.sha256.as_deref().map(|s| &s[..12]).unwrap_or("?")
    )
}

/// Replace the element at `path` in place (comments around it survive).
fn replace_element(
    files: &BTreeMap<String, String>,
    path: &[Sel],
    v: &Value,
) -> ApiResult<BTreeMap<String, String>> {
    let target = edit::locate(files, path)
        .ok_or_else(|| ApiError::not_found("plugin entry not found in the config files"))?;
    let root = jsonc_parser::cst::CstRootNode::parse(&files[&target], &edit::parse_options())
        .map_err(|e| ApiError::bad_request(format!("{target}: {e}")))?;
    let arr = root
        .object_value()
        .and_then(|o| o.array_value("plugins"))
        .ok_or_else(|| ApiError::not_found("plugins array not found"))?;
    let Sel::Named(_, name) = path[1] else {
        unreachable!()
    };
    let node = arr
        .elements()
        .into_iter()
        .find(|e| {
            e.as_object()
                .and_then(|o| o.get("name")?.value())
                .and_then(|x| x.as_string_lit()?.decoded_value().ok())
                .as_deref()
                == Some(name)
        })
        .and_then(|e| e.as_object())
        .ok_or_else(|| ApiError::not_found("plugin entry not found"))?;
    node.replace_with(edit::to_input(v));
    let mut out = files.clone();
    out.insert(target, root.to_string());
    Ok(out)
}

/// `PUT /plugins/{name}`: edit capabilities / config / limits, or upgrade to a new module.
pub async fn update(state: &AppState, name: &str, r: PluginWrite) -> ApiResult<ApiResponse> {
    let (p, _) = check_entry(state, r.plugin).await?;
    if p.name != name {
        return Err(ApiError::bad_request(
            "renaming a plugin is not supported (remove and install)",
        ));
    }
    let old = state
        .cfg()
        .plugins
        .iter()
        .find(|x| x.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no plugin named {name}")))?;
    let what = if old.sha256 != p.sha256 {
        format!("upgraded to {}", short(&p))
    } else {
        "updated".into()
    };
    let v = entry_json(&p);
    let cfg = modify(
        state,
        r.hash.as_deref(),
        &format!("api: plugin {name} {what}"),
        |_, files, _| replace_element(files, &el(name), &v),
    )
    .await?;
    ok(view_for(state, &cfg, name, true).await)
}

/// `POST /plugins/{name}/diff`: permission / module diff of a proposed entry (nothing written).
pub async fn diff(state: &AppState, name: &str, r: PluginWrite) -> ApiResult<ApiResponse> {
    let old = state
        .cfg()
        .plugins
        .iter()
        .find(|x| x.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no plugin named {name}")))?;
    let (new, module) = check_entry(state, r.plugin).await?;
    let info = state
        .server
        .plugins
        .info()
        .await
        .into_iter()
        .find(|i| i.name == name);
    let old_exports: Option<Vec<String>> = info
        .as_ref()
        .filter(|i| !i.exports.is_empty())
        .map(|i| i.exports.iter().map(|s| s.to_string()).collect());
    let zones = info
        .as_ref()
        .and_then(|i| i.filters.as_ref())
        .map(|f| f.zones.clone())
        .unwrap_or_default();
    ok(plugin_diff(
        &old,
        old_exports.as_deref(),
        &new,
        &module.exports,
        &zones,
    ))
}

pub fn plugin_diff(
    old: &PluginConfig,
    old_exports: Option<&[String]>,
    new: &PluginConfig,
    new_exports: &[String],
    zones: &[String],
) -> PluginDiff {
    let a: BTreeSet<Permission> = permissions(old, old_exports, zones).into_iter().collect();
    let b: BTreeSet<Permission> = permissions(new, Some(new_exports), zones)
        .into_iter()
        .collect();
    let (ov, nv) = (
        serde_json::to_value(old).unwrap_or_default(),
        serde_json::to_value(new).unwrap_or_default(),
    );
    let keys: BTreeSet<&String> = ov
        .as_object()
        .into_iter()
        .flatten()
        .chain(nv.as_object().into_iter().flatten())
        .map(|(k, _)| k)
        .collect();
    PluginDiff {
        name: new.name.clone(),
        sha256_before: old.sha256.clone(),
        sha256_after: new.sha256.clone(),
        source_before: old.source.clone(),
        source_after: new.source.clone(),
        added: b.difference(&a).cloned().collect(),
        removed: a.difference(&b).cloned().collect(),
        changed: keys
            .into_iter()
            .filter(|k| ov.get(*k) != nv.get(*k))
            .cloned()
            .collect(),
    }
}

/// `POST /plugins/{name}/enabled`. Enabling re-checks the pinned digest of the module file.
pub async fn set_enabled(state: &AppState, name: &str, r: EnableReq) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let p = cfg
        .plugins
        .iter()
        .find(|x| x.name == name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no plugin named {name}")))?;
    if r.enabled
        && let Some(pin) = &p.sha256
    {
        let file = p.module_path(
            &warren_plugins::base_dir(state.server.config_path.as_deref()),
            &cfg.server.state_dir,
        );
        if let Ok(b) = tokio::fs::read(&file).await {
            let got = hex::encode(Sha256::digest(&b));
            if !got.eq_ignore_ascii_case(pin) {
                return Err(ApiError::conflict(format!(
                    "digest mismatch: pinned {pin}, {} has {got}; not enabled",
                    file.display()
                )));
            }
        } else if p.source.is_none() {
            return Err(ApiError::conflict(format!(
                "module {} is missing; not enabled",
                file.display()
            )));
        }
    }
    let verb = if r.enabled { "enabled" } else { "disabled" };
    let cfg = modify(
        state,
        r.hash.as_deref(),
        &format!("api: plugin {name} {verb}"),
        |_, files, _| {
            // `enabled` defaults to true: drop the key when enabling (keeps entries minimal) unless present.
            Ok(edit::set_element_field(files, &el(name), "enabled", &json!(r.enabled))?.0)
        },
    )
    .await?;
    ok(view_for(state, &cfg, name, true).await)
}

/// `DELETE /plugins/{name}?hash=&delete_data=1`. The store module is kept; `delete_data`
/// also removes `state_dir/plugins/<name>/` (kv, caches, spool).
pub async fn remove(
    state: &AppState,
    name: &str,
    q: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    if !state.cfg().plugins.iter().any(|x| x.name == name) {
        return Err(ApiError::not_found(format!("no plugin named {name}")));
    }
    let cfg = modify(
        state,
        q.get("hash").map(String::as_str),
        &format!("api: plugin {name} removed"),
        |_, files, _| Ok(edit::remove_element(files, &el(name))?.0),
    )
    .await?;
    let mut data_removed = false;
    if q.get("delete_data")
        .is_some_and(|v| v == "1" || v == "true")
    {
        let d = cfg.server.state_dir.join("plugins").join(name);
        // Names are validated [a-z0-9_-], so this cannot escape plugins/.
        if d.is_dir() {
            data_removed = tokio::fs::remove_dir_all(&d).await.is_ok();
        }
        let _ = tokio::fs::remove_file(
            cfg.server
                .state_dir
                .join("providers")
                .join(format!("plugin-{name}.json")),
        )
        .await;
    }
    ok(json!({"removed": name, "data_removed": data_removed}))
}

/// `DELETE /plugins/{name}/data`: delete kv / caches of a plugin that is not configured.
pub async fn delete_data(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    if cfg.plugins.iter().any(|x| x.name == name) {
        return Err(ApiError::conflict(format!(
            "plugin {name} is configured; remove it first"
        )));
    }
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(ApiError::bad_request("bad plugin name"));
    }
    let d = cfg.server.state_dir.join("plugins").join(name);
    let existed = d.is_dir();
    if existed {
        tokio::fs::remove_dir_all(&d)
            .await
            .map_err(|e| ApiError::internal(e.into()))?;
    }
    ok(json!({"name": name, "data_removed": existed}))
}

/// `GET /plugins` row: `plugin info` plus management fields.
/// Non-admin callers have `config`, `secrets`, and `entry` omitted.
pub async fn view_for(state: &AppState, cfg: &Config, name: &str, admin: bool) -> Value {
    views(state, cfg, admin)
        .await
        .into_iter()
        .find(|v| v["name"] == name)
        .unwrap_or(Value::Null)
}

pub async fn views(state: &AppState, cfg: &Config, admin: bool) -> Vec<Value> {
    let infos = state.server.plugins.info().await;
    let peers: Vec<(String, Option<warren_observability::build::BuildInfo>)> = cfg
        .cluster
        .peers
        .iter()
        .map(|p| (p.clone(), warren_observability::build::peer(p)))
        .collect();
    infos
        .into_iter()
        .map(|i| {
            let c = cfg.plugins.iter().find(|p| p.name == i.name);
            let exports: Vec<String> = i.exports.iter().map(|s| s.to_string()).collect();
            let zones = i
                .filters
                .as_ref()
                .map(|f| f.zones.clone())
                .unwrap_or_default();
            let perms = c
                .map(|c| {
                    permissions(
                        c,
                        (!exports.is_empty()).then_some(exports.as_slice()),
                        &zones,
                    )
                })
                .unwrap_or_default();
            let breaker_open = i.breaker.as_ref().is_some_and(|b| b.open);
            let st = i
                .status
                .as_ref()
                .map(|s| format!("{:?}", s.state).to_lowercase());
            let state_ = if !i.enabled {
                "disabled"
            } else if breaker_open {
                "breaker_open"
            } else if i.load_error.is_some() || st.as_deref() == Some("error") || i.sha256.is_none()
            {
                "error"
            } else if st.as_deref() == Some("stale") {
                "degraded"
            } else {
                "ok"
            };
            let last_error = i
                .load_error
                .clone()
                .or_else(|| i.status.as_ref().and_then(|s| s.last_error.clone()));
            let secrets: BTreeMap<String, Value> = c
                .map(|c| {
                    c.secrets
                        .iter()
                        .map(|(k, s)| (k.clone(), json!({"file": s.file, "env": s.env})))
                        .collect()
                })
                .unwrap_or_default();
            let read_methods: Vec<String> = {
                let mut m: Vec<String> = super::READ_METHODS
                    .iter()
                    .filter(|(p, _)| *p == "*" || *p == i.name)
                    .map(|(_, meth)| (*meth).to_string())
                    .collect();
                for e in &cfg.api.read_methods {
                    if let Some((p, meth)) = e.split_once(':')
                        && p == i.name
                        && !m.iter().any(|x| x == meth)
                    {
                        m.push(meth.to_string());
                    }
                }
                m
            };
            let pinned = c.and_then(|c| c.sha256.clone());
            let peer_rows: Vec<PeerPlugin> = peers
                .iter()
                .map(|(url, b)| {
                    let sha = b.as_ref().and_then(|b| b.plugins.get(&i.name).cloned());
                    PeerPlugin {
                        peer: url.clone(),
                        reachable: b.as_ref().map(|_| true),
                        running: sha.is_some(),
                        same_module: sha.is_some() && sha == i.sha256,
                        sha256: sha,
                    }
                })
                .collect();
            let mut v = serde_json::to_value(&i).unwrap_or_default();
            if let Some(o) = v.as_object_mut() {
                o.insert("state".into(), json!(state_));
                o.insert("last_error".into(), json!(last_error));
                o.insert("pinned_sha256".into(), json!(pinned));
                o.insert(
                    "digest_ok".into(),
                    json!(pinned.as_ref().is_none_or(|p| {
                        i.sha256.as_ref().is_none_or(|s| s.eq_ignore_ascii_case(p))
                    })),
                );
                o.insert(
                    "config_path".into(),
                    json!(
                        c.and_then(|c| c.path.as_ref())
                            .map(|p| p.display().to_string())
                    ),
                );
                o.insert(
                    "hooks_allow".into(),
                    json!(c.and_then(|c| c.hooks.allow.clone())),
                );
                if admin {
                    o.insert(
                        "config".into(),
                        c.map(|c| c.config.clone()).unwrap_or(json!({})),
                    );
                    o.insert("secrets".into(), json!(secrets));
                }
                o.insert("permissions".into(), json!(perms));
                o.insert(
                    "calls".into(),
                    json!(warren_observability::metrics::global().plugin_call_stats(&i.name)),
                );
                o.insert("read_methods".into(), json!(read_methods));
                o.insert("peers".into(), json!(peer_rows));
                o.insert(
                    "kv_bytes".into(),
                    json!(
                        std::fs::metadata(
                            cfg.server
                                .state_dir
                                .join("plugins")
                                .join(&i.name)
                                .join("kv.json")
                        )
                        .ok()
                        .map(|m| m.len())
                    ),
                );
                if admin {
                    o.insert("entry".into(), c.map(entry_json).unwrap_or(Value::Null));
                }
            }
            v
        })
        .collect()
}

/// `GET /plugins/store`: modules in the store (name = sha256) with the plugins using them.
pub fn store(state: &AppState) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(store_dir(&cfg)) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(sha) = n.strip_suffix(".wasm").filter(|s| valid_sha(s)) {
                out.push(json!({"sha256": sha, "size": e.metadata().map(|m| m.len()).unwrap_or(0), "used_by": used_by(&cfg, sha)}));
            }
        }
    }
    ok(out)
}

/// Helper for http.rs: is this the (large-body) upload route?
pub fn is_upload(method: &::http::Method, path: &str) -> bool {
    *method == ::http::Method::POST
        && path
            .strip_prefix(super::PREFIX)
            .is_some_and(|rest| rest.trim_matches('/') == "plugins/upload")
}
