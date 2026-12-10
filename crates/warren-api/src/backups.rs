//! Portable, allowlisted DNS configuration. Uploaded paths are never interpreted.
//! Deliberately excludes identity, credentials, opaque plugin config and file references.
use std::collections::BTreeMap;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResponse, ApiResult, AppState, edit, files_hash, modify, ok};
use warren_config as config;
use warren_config::Config;

pub const MAX_BACKUP_BYTES: usize = 1024 * 1024;
pub const RESTORE_SOURCE: &str = "api: portable configuration restored";
const FORMAT: &str = "warren-portable-config";
const EXCLUDED: &[&str] = &[
    "Server listeners, TLS identity, state paths and control socket",
    "API authentication, tokens, passwords, session keys and credential references",
    "Cluster identity, peers and synchronization settings",
    "Provider connections, alert destinations and opaque plugin configuration",
    "Plugin modules, OCI references, pins and plugin secrets",
    "local.jsonc overrides and local blocklist/service/catalog file references",
    "Credential-bearing list URLs (userinfo, query or fragment)",
    "Databases, query history, cache contents and stored snapshots",
];

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortableList {
    pub url: String,
    pub format: config::ListFormat,
    pub max_bytes: u64,
}

/// File references are intentionally absent. Existing file-backed lists are preserved.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortableBlocking {
    pub enabled: bool,
    pub nxdomain_ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<config::BlockResponseMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_ip: Option<Vec<IpAddr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ede: Option<bool>,
    pub adaptive_ttl: Option<config::AdaptiveTtl>,
    pub refresh_secs: u64,
    pub lists: BTreeMap<String, PortableList>,
    pub groups: Vec<config::GroupConfig>,
    pub firefox_canary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icloud_private_relay: Option<bool>,
}

/// Explicit top-level allowlist. New config sections are excluded until reviewed.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortableConfig {
    pub acl: config::AclConfig,
    pub upstream: config::UpstreamConfig,
    pub cache: config::CacheConfig,
    pub rebinding: config::RebindingConfig,
    pub views: Vec<config::ViewConfig>,
    pub rewrites: Vec<config::RewriteConfig>,
    pub rewrite: config::RewriteSettings,
    pub forwarders: Vec<config::ForwarderConfig>,
    pub blocking: PortableBlocking,
    pub ratelimit: warren_dns_data::ratelimit::RateLimitConfig,
    pub health: config::HealthConfig,
    pub stats: config::StatsConfig,
    pub search_leaks: warren_config::search_leak::SearchLeaks,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub format: String,
    pub version: u32,
    pub config: PortableConfig,
    /// Export-time omissions. Informational only, never interpreted as paths or settings.
    pub excluded: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewReq {
    pub backup: Backup,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreReq {
    pub backup: Backup,
    pub hash: String,
    pub candidate_hash: String,
    pub confirmed: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SectionDiff {
    pub section: String,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PreviewResp {
    pub hash: String,
    pub candidate_hash: String,
    pub changes: Vec<SectionDiff>,
    pub included: Vec<String>,
    pub excluded: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RestoreResp {
    pub restored: bool,
    pub config_hash: String,
}

fn bad(e: impl std::fmt::Display) -> ApiError {
    ApiError::bad_request(e.to_string())
}

fn safe_list_url(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && value.len() <= 2048
    })
}

fn check(backup: &Backup) -> ApiResult<()> {
    if backup.format != FORMAT || backup.version != 1 {
        return Err(bad(
            "Unsupported backup format or version. Expected warren-portable-config version 1.",
        ));
    }
    let value = serde_json::to_value(backup).map_err(bad)?;
    if serde_json::to_vec(&value).map_err(bad)?.len() > MAX_BACKUP_BYTES {
        return Err(bad("Backup exceeds the 1 MiB limit"));
    }
    fn bounded(value: &Value, depth: usize, count: &mut usize) -> ApiResult<()> {
        *count += 1;
        if *count > 100_000 || depth > 24 {
            return Err(bad("Backup exceeds field/depth limits"));
        }
        match value {
            Value::String(s) if s.len() > 8192 => {
                return Err(bad("Backup string exceeds 8192 bytes"));
            }
            Value::Array(a) => {
                if a.len() > 8192 {
                    return Err(bad("Backup array exceeds 8192 entries"));
                }
                for v in a {
                    bounded(v, depth + 1, count)?;
                }
            }
            Value::Object(o) => {
                for (key, v) in o {
                    if key.len() > 256 {
                        return Err(bad("Backup field name exceeds 256 bytes"));
                    }
                    bounded(v, depth + 1, count)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    bounded(&value, 0, &mut 0)?;
    let c = &backup.config;
    if c.rewrites.len() > 4096
        || c.blocking.groups.len() > 256
        || c.blocking.lists.len() > 512
        || c.views.len() > 256
        || c.forwarders.len() > 1024
    {
        return Err(bad(
            "Backup exceeds section limits (4096 rewrites, 256 groups/views, 512 lists, 1024 forwarders)",
        ));
    }
    let mut group_names = std::collections::BTreeSet::new();
    for group in &c.blocking.groups {
        if group.name.is_empty()
            || group.name.len() > 128
            || !group_names.insert(&group.name)
            || group.schedules.len() > 128
        {
            return Err(bad(
                "Group names must be unique and 1..128 bytes, with at most 128 schedules per group",
            ));
        }
    }
    if c.cache.max_entries > 10_000_000
        || c.cache.predictive.max_names > 1_000_000
        || c.ratelimit.max_clients > 1_048_576
        || c.blocking
            .adaptive_ttl
            .as_ref()
            .is_some_and(|a| a.max_entries > 1_000_000)
    {
        return Err(bad(
            "Backup exceeds resource limits (10 million cache entries, one million predictive/adaptive entries or rate-limit clients)",
        ));
    }
    if c.blocking.refresh_secs == 0
        || (c.cache.persist && c.cache.persist_interval_secs == 0)
        || (c.cache.predictive.enabled && c.cache.predictive.interval_secs == 0)
    {
        return Err(bad(
            "Enabled background intervals must be greater than zero",
        ));
    }
    for (name, list) in &c.blocking.lists {
        if name.is_empty()
            || name.len() > 128
            || !safe_list_url(&list.url)
            || list.max_bytes == 0
            || list.max_bytes > (256 << 20)
        {
            return Err(bad(
                "List definitions require a name, a byte cap from 1 byte to 256 MiB, and an HTTP(S) URL without credentials, query or fragment. Local paths are not portable.",
            ));
        }
    }
    // Endpoint parsing is structural only. Preview must not look up hostnames, read local
    // files or fetch URLs supplied by an uploaded backup. Full config validation follows.
    for s in c
        .upstream
        .servers
        .iter()
        .chain(&c.upstream.fallback_servers)
        .chain(c.forwarders.iter().flat_map(|f| &f.servers))
    {
        warren_upstream::Upstream::parse_with_bootstrap(s, &c.upstream.bootstrap_servers)
            .map_err(bad)?;
    }
    Ok(())
}

fn portable(cfg: &Config) -> Backup {
    let mut excluded: Vec<String> = EXCLUDED.iter().map(|s| (*s).into()).collect();
    let lists = cfg.blocking.lists.iter().filter_map(|(name, list)| {
        if list.path.is_none() && let Some(url) = &list.url && safe_list_url(url) {
            return Some((name.clone(), PortableList { url: url.clone(), format: list.format, max_bytes: list.max_bytes }));
        }
        excluded.push(format!("List {name:?} omitted: local file or potentially credential-bearing URL. Group references remain and require this dependency on the destination."));
        None
    }).collect();
    Backup {
        format: FORMAT.into(),
        version: 1,
        excluded,
        config: PortableConfig {
            acl: cfg.acl.clone(),
            upstream: cfg.upstream.clone(),
            cache: cfg.cache.clone(),
            rebinding: cfg.rebinding.clone(),
            views: cfg.views.clone(),
            rewrites: cfg.rewrites.clone(),
            rewrite: cfg.rewrite.clone(),
            forwarders: cfg.forwarders.clone(),
            blocking: PortableBlocking {
                enabled: cfg.blocking.enabled,
                nxdomain_ttl: cfg.blocking.nxdomain_ttl,
                response_mode: Some(cfg.blocking.response_mode),
                response_ip: Some(cfg.blocking.response_ip.clone()),
                ede: Some(cfg.blocking.ede),
                adaptive_ttl: cfg.blocking.adaptive_ttl.clone(),
                refresh_secs: cfg.blocking.refresh_secs,
                lists,
                groups: cfg.blocking.groups.clone(),
                firefox_canary: cfg.blocking.firefox_canary,
                icloud_private_relay: Some(cfg.blocking.icloud_private_relay),
            },
            ratelimit: cfg.ratelimit.clone(),
            health: cfg.health.clone(),
            stats: cfg.stats.clone(),
            search_leaks: cfg.search_leaks.clone(),
        },
    }
}

fn shared_files(files: &BTreeMap<String, String>) -> ApiResult<BTreeMap<String, String>> {
    let out: BTreeMap<_, _> = files
        .iter()
        .filter(|(n, _)| n.as_str() != config::LOCAL_FILE)
        .map(|(n, t)| (n.clone(), t.clone()))
        .collect();
    if out.is_empty() {
        return Err(bad(
            "No shared configuration files. local.jsonc is never exported or edited.",
        ));
    }
    Ok(out)
}

fn with_local_overlay(
    path: &std::path::Path,
    files: &BTreeMap<String, String>,
) -> ApiResult<BTreeMap<String, String>> {
    let mut effective = files.clone();
    if !path.is_dir()
        && path
            .file_name()
            .is_some_and(|name| name != config::LOCAL_FILE)
    {
        let local = path.with_file_name(config::LOCAL_FILE);
        if local.is_file() {
            effective.insert(
                config::LOCAL_FILE.into(),
                std::fs::read_to_string(local).map_err(bad)?,
            );
        }
    }
    Ok(effective)
}

/// Merge and deserialize without installing process-global service/catalog overrides.
fn parse_shared(files: &BTreeMap<String, String>) -> ApiResult<Config> {
    let mut value = json!({});
    for (name, text) in files {
        let parsed = config::parse_jsonc::<Value>(text, name).map_err(bad)?;
        config::merge_values(&mut value, parsed);
    }
    serde_json::from_value(value).map_err(bad)
}

fn candidate(
    backup: &Backup,
    files: &BTreeMap<String, String>,
) -> ApiResult<BTreeMap<String, String>> {
    check(backup)?;
    let mut out = shared_files(files)?;
    let value = serde_json::to_value(&backup.config).map_err(bad)?;
    let object = value
        .as_object()
        .expect("PortableConfig serializes as an object");
    for (section, value) in object {
        if section == "blocking" {
            for (field, value) in value.as_object().expect("PortableBlocking object") {
                if field == "lists" {
                    // Merge reviewed portable definitions, preserving excluded local/secret lists.
                    for (name, list) in value.as_object().expect("lists object") {
                        // Existing per-list fragments are refused by set_section if ambiguous.
                        // A path-backed destination list cannot be silently converted to a URL.
                        let current = parse_shared(&out)?;
                        if current
                            .blocking
                            .lists
                            .get(name)
                            .is_some_and(|l| l.path.is_some())
                        {
                            return Err(bad(format!(
                                "List {name:?} is file-backed on this node. Rename or explicitly remove it before restoring a portable URL definition."
                            )));
                        }
                        out = edit::set_section(&out, &["blocking", "lists"], name, list)
                            .map_err(bad)?;
                    }
                } else {
                    out = edit::set_section(&out, &["blocking"], field, value).map_err(bad)?;
                }
            }
        } else if matches!(section.as_str(), "stats" | "search_leaks") {
            // Their serializers omit empty/default members. Replace the section so a
            // portable empty value clears old target settings rather than retaining them.
            out = edit::set_section(&out, &[], section, value).map_err(bad)?;
        } else if let Some(fields) = value.as_object() {
            // Leaf edits preserve unrelated settings and comments within each section.
            for (field, value) in fields {
                out = edit::set_section(&out, &[section], field, value).map_err(bad)?;
            }
        } else {
            out = edit::set_section(&out, &[], section, value).map_err(bad)?;
        }
    }
    if let Some(local) = files.get(config::LOCAL_FILE) {
        out.insert(config::LOCAL_FILE.into(), local.clone());
    }
    edit::validate(&out).map_err(|e| bad(format!("Backup cannot be restored with this node's preserved settings. Check excluded list/plugin/service dependencies: {e:#}")))?;
    Ok(out)
}

pub async fn export(state: &AppState) -> ApiResult<ApiResponse> {
    let _guard = state.server.sync.write_lock.lock().await;
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| bad("Server has no config path"))?;
    let (_, files) = edit::read_sources(path)?;
    let backup = portable(&parse_shared(&shared_files(&files)?)?);
    check(&backup)?;
    ok(backup)
}

pub async fn preview(state: &AppState, req: PreviewReq) -> ApiResult<ApiResponse> {
    check(&req.backup)?;
    let _guard = state.server.sync.write_lock.lock().await;
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| bad("Server has no config path"))?;
    let (_, raw) = edit::read_sources(path)?;
    let files = with_local_overlay(path, &raw)?;
    let next = candidate(&req.backup, &files)?;
    let before = serde_json::to_value(portable(&edit::validate(&files).map_err(bad)?).config)
        .map_err(bad)?;
    let after =
        serde_json::to_value(portable(&edit::validate(&next).map_err(bad)?).config).map_err(bad)?;
    let shared_before =
        serde_json::to_value(portable(&parse_shared(&shared_files(&files)?)?).config)
            .map_err(bad)?;
    let shared_after = serde_json::to_value(portable(&parse_shared(&shared_files(&next)?)?).config)
        .map_err(bad)?;
    let mut changes = vec![];
    for (section, value) in shared_after.as_object().expect("config object") {
        if shared_before[section] != *value {
            changes.push(SectionDiff {
                section: section.clone(),
                before: shared_before[section].clone(),
                after: value.clone(),
            });
        }
    }
    let mut warnings = vec![
        "Configuration-only backup, not full disaster recovery. Restore secrets, plugins and local files separately.".into(),
        "Restore follows your existing cluster synchronization policy. In automatic mode shared changes may propagate to peers. Review before confirming.".into(),
        "Group clients, schedules, views, upstreams and forwarding rules will change. Review IP ranges and destinations for this network.".into(),
        "Existing local.jsonc overrides and nonportable lists are preserved. Missing excluded list/plugin/service dependencies cause validation to fail.".into(),
        "URLs, URL paths, hostnames and IP addresses may be sensitive. This is not a guarantee that a backup is secret-free. Store it securely.".into(),
        "Comments outside replaced values and unrelated fragments are preserved. Split array definitions are refused rather than flattened.".into(),
    ];
    if before == after && !changes.is_empty() {
        warnings.push("Local overrides currently mask these shared changes. They may become effective if local overrides are later removed.".into());
    }
    let mut excluded: Vec<String> = EXCLUDED.iter().map(|s| (*s).into()).collect();
    excluded.extend(req.backup.excluded);
    excluded.sort();
    excluded.dedup();
    ok(PreviewResp {
        hash: files_hash(&files), candidate_hash: files_hash(&next), changes,
        included: vec![
            "Resolver upstreams, forwarding, cache, ACL, rate limiting and health policy".into(),
            "Global blocking policy (response mode, custom IPs, EDE, TTLs, canaries) and full group definitions, clients, schedules, services and list references".into(),
            "Reviewed HTTP(S) list definitions without userinfo, query or fragment (merged by name)".into(),
            "Rewrites including per-view answers, view definitions, rebinding and search-leak policy".into(),
        ],
        excluded, warnings,
    })
}

pub async fn restore(state: &AppState, req: RestoreReq) -> ApiResult<ApiResponse> {
    if !req.confirmed || req.hash.is_empty() || req.candidate_hash.is_empty() {
        return Err(bad(
            "Explicit confirmation and both preview hashes are required",
        ));
    }
    check(&req.backup)?;
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| bad("Server has no config path"))?;
    modify(state, None, RESTORE_SOURCE, |_, files, _| {
        let effective = with_local_overlay(path, files)?;
        if files_hash(&effective) != req.hash {
            return Err(ApiError::conflict(
                "Configuration changed since preview (stale hash)",
            ));
        }
        let mut next = candidate(&req.backup, &effective)?;
        if files_hash(&next) != req.candidate_hash {
            return Err(ApiError::conflict(
                "Backup or candidate changed since preview. Review a fresh preview.",
            ));
        }
        next.retain(|name, _| files.contains_key(name));
        Ok(next)
    })
    .await?;
    ok(RestoreResp {
        restored: true,
        config_hash: warren_server::cluster::config_hash(&state.cfg()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiRequest, handle};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn api_post(state: &AppState, route: &str, body: Value) -> (u16, Value) {
        let resp = handle(
            state,
            ApiRequest::new("POST", &format!("/api/v1/backups/{route}"))
                .bearer("backup-test-admin")
                .json(body),
        )
        .await;
        (resp.status, resp.body.unwrap_or(Value::Null))
    }

    async fn start_node(blocking_json: Value) -> (std::path::PathBuf, std::sync::Arc<AppState>) {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "warren-backup-unit-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.token"), "backup-test-admin").unwrap();
        let policy = json!({
            "upstream": {
                "servers": ["udp://127.0.0.1:9"],
                "timeout_ms": 50,
                "dnssec_check": { "enabled": false }
            },
            "blocking": blocking_json
        });
        std::fs::write(dir.join("10-policy.jsonc"), format!("{policy}\n")).unwrap();
        let local = json!({
            "server": {
                "listen": ["127.0.0.1:0"],
                "http_listen": null,
                "state_dir": dir.join("state"),
                "control_socket": dir.join("control.sock")
            },
            "api": {
                "tokens": [{
                    "name": "admin",
                    "role": "admin",
                    "secret": { "file": "admin.token" }
                }]
            }
        });
        std::fs::write(dir.join("local.jsonc"), format!("{local}\n")).unwrap();
        let cfg = Config::load(&dir).unwrap();
        let server = crate::start_server(cfg, Some(dir.clone()), None)
            .await
            .unwrap();
        (dir, AppState::new(server))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn portable_backup_roundtrips_global_blocking_policy_and_accepts_legacy_v1() {
        let (dir_a, node_a) = start_node(json!({
            "enabled": true,
            "nxdomain_ttl": 90,
            "response_mode": "custom_ip",
            "response_ip": ["192.0.2.10", "2001:db8::10"],
            "icloud_private_relay": true,
            "ede": true,
            "adaptive_ttl": {
                "threshold_per_hour": 50,
                "ttl": 600,
                "max_entries": 1000
            }
        }))
        .await;
        let (dir_b, node_b) = start_node(json!({
            "enabled": true,
            "nxdomain_ttl": 30,
            "response_mode": "zero_ip",
            "icloud_private_relay": false,
            "ede": false
        }))
        .await;

        // 1. Export from Node A and confirm global blocking policy fields are present.
        let (status, backup_a) = api_post(&node_a, "export", Value::Null).await;
        assert_eq!(status, 200, "{backup_a}");
        let blk_a = &backup_a["config"]["blocking"];
        assert_eq!(blk_a["response_mode"], "custom_ip");
        assert_eq!(blk_a["response_ip"], json!(["192.0.2.10", "2001:db8::10"]));
        assert_eq!(blk_a["icloud_private_relay"], true);
        assert_eq!(blk_a["ede"], true);
        assert_eq!(blk_a["nxdomain_ttl"], 90);
        assert_eq!(blk_a["adaptive_ttl"]["ttl"], 600);

        // 2. Preview on Node B and confirm blocking diff reports before/after global policy.
        let (status, preview) = api_post(&node_b, "preview", json!({ "backup": backup_a })).await;
        assert_eq!(status, 200, "{preview}");
        let blocking_diff = preview["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["section"] == "blocking")
            .expect("blocking section diff");
        assert_eq!(blocking_diff["before"]["response_mode"], "zero_ip");
        assert_eq!(blocking_diff["before"]["response_ip"], json!([]));
        assert_eq!(blocking_diff["before"]["icloud_private_relay"], false);
        assert_eq!(blocking_diff["before"]["ede"], false);
        assert_eq!(blocking_diff["after"]["response_mode"], "custom_ip");
        assert_eq!(
            blocking_diff["after"]["response_ip"],
            json!(["192.0.2.10", "2001:db8::10"])
        );
        assert_eq!(blocking_diff["after"]["icloud_private_relay"], true);
        assert_eq!(blocking_diff["after"]["ede"], true);

        // 3. Restore onto Node B and confirm Node B adopts every global blocking policy field.
        let (status, restored) = api_post(
            &node_b,
            "restore",
            json!({
                "backup": backup_a,
                "hash": preview["hash"],
                "candidate_hash": preview["candidate_hash"],
                "confirmed": true
            }),
        )
        .await;
        assert_eq!(status, 200, "{restored}");
        let cfg_b = node_b.cfg();
        assert_eq!(
            cfg_b.blocking.response_mode,
            config::BlockResponseMode::CustomIp
        );
        assert_eq!(
            cfg_b.blocking.response_ip,
            vec![
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "2001:db8::10".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(cfg_b.blocking.icloud_private_relay);
        assert!(cfg_b.blocking.ede);
        assert_eq!(cfg_b.blocking.nxdomain_ttl, 90);
        let adaptive = cfg_b.blocking.adaptive_ttl.as_ref().expect("adaptive_ttl");
        assert_eq!(adaptive.threshold_per_hour, 50);
        assert_eq!(adaptive.ttl, 600);
        assert_eq!(adaptive.max_entries, 1000);

        // 4. Legacy v1 archive without the new optional fields still previews and restores cleanly,
        //    preserving Node B's existing global blocking policy while applying legacy fields.
        let mut legacy = backup_a.clone();
        let legacy_blk = legacy["config"]["blocking"].as_object_mut().unwrap();
        legacy_blk.remove("response_mode");
        legacy_blk.remove("response_ip");
        legacy_blk.remove("icloud_private_relay");
        legacy_blk.remove("ede");
        legacy_blk.insert("nxdomain_ttl".into(), json!(77));

        let (status, legacy_preview) =
            api_post(&node_b, "preview", json!({ "backup": legacy })).await;
        assert_eq!(status, 200, "{legacy_preview}");
        let (status, legacy_restored) = api_post(
            &node_b,
            "restore",
            json!({
                "backup": legacy,
                "hash": legacy_preview["hash"],
                "candidate_hash": legacy_preview["candidate_hash"],
                "confirmed": true
            }),
        )
        .await;
        assert_eq!(status, 200, "{legacy_restored}");
        let cfg_b = node_b.cfg();
        assert_eq!(cfg_b.blocking.nxdomain_ttl, 77);
        assert_eq!(
            cfg_b.blocking.response_mode,
            config::BlockResponseMode::CustomIp
        );
        assert_eq!(cfg_b.blocking.response_ip.len(), 2);
        assert!(cfg_b.blocking.icloud_private_relay);
        assert!(cfg_b.blocking.ede);

        // 5. Restoring a backup with refused/false/empty clears prior custom IPs and flags.
        let mut reset = backup_a.clone();
        reset["config"]["blocking"]["response_mode"] = json!("refused");
        reset["config"]["blocking"]["response_ip"] = json!([]);
        reset["config"]["blocking"]["icloud_private_relay"] = json!(false);
        reset["config"]["blocking"]["ede"] = json!(false);
        reset["config"]["blocking"]["adaptive_ttl"] = Value::Null;
        let (status, reset_preview) =
            api_post(&node_b, "preview", json!({ "backup": reset })).await;
        assert_eq!(status, 200, "{reset_preview}");
        let (status, reset_restored) = api_post(
            &node_b,
            "restore",
            json!({
                "backup": reset,
                "hash": reset_preview["hash"],
                "candidate_hash": reset_preview["candidate_hash"],
                "confirmed": true
            }),
        )
        .await;
        assert_eq!(status, 200, "{reset_restored}");
        let cfg_b = node_b.cfg();
        assert_eq!(
            cfg_b.blocking.response_mode,
            config::BlockResponseMode::Refused
        );
        assert!(cfg_b.blocking.response_ip.is_empty());
        assert!(!cfg_b.blocking.icloud_private_relay);
        assert!(!cfg_b.blocking.ede);
        assert!(cfg_b.blocking.adaptive_ttl.is_none());

        node_a.server.shutdown().await;
        node_b.server.shutdown().await;
        std::fs::remove_dir_all(dir_a).ok();
        std::fs::remove_dir_all(dir_b).ok();
    }
}
