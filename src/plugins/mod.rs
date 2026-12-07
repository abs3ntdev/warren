//! Sandboxed WebAssembly plugins (phase 1: `rule-provider` world, see PLUGINS.md).
//!
//! Each enabled plugin with `hooks.rules` publishes its `refresh()` output into the shared
//! [`RewriteStore`] as provider `plugin:<name>`. Plugins register after the built-in
//! providers, so precedence on exact ties is `static` > `pangolin` > `docker` > plugins
//! (in config order). Rule snapshots reuse the provider disk cache
//! (`state_dir/providers/plugin-<name>.json`) and health lives in [`ProviderStatuses`].
//!
//! Hot reload: [`PluginManager::apply`] diffs the new `plugins` list against the running
//! set. Unchanged plugins (same config + same file hash) keep running; changed ones are
//! loaded fresh and swapped in only if load + schema validation + `init` succeed,
//! otherwise the previous instance keeps running and the error is recorded.

pub mod bg;
pub mod blocklist;
pub mod config;
pub mod hot;
pub mod net;
pub mod oci;
pub mod runtime;
pub mod spool;
pub(crate) mod tls_pin;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};

pub use config::PluginConfig;

use crate::providers::ProviderStatuses;
use crate::providers::cache::{SnapshotCache, key_hash};
use crate::rewrite::{RewriteSink, RewriteStore};

/// Provider name in the rewrite store / status map.
pub fn provider_name(plugin: &str) -> String {
    format!("plugin:{plugin}")
}

struct Running {
    instance: Arc<runtime::Loaded>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// Dedicated handle for `start_log` so `shutdown()` can give it a bounded drain window.
    log_task: Option<tokio::task::JoinHandle<()>>,
    /// Other background tasks (`events.on`, `blocklist-source`).
    bg: Vec<tokio::task::JoinHandle<()>>,
    log: Option<bg::LogSink>,
}

impl Running {
    async fn stop(mut self) {
        let tasks: Vec<_> = self
            .task
            .take()
            .into_iter()
            .chain(self.log_task.take())
            .chain(std::mem::take(&mut self.bg))
            .collect();
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        for t in self.task.iter().chain(self.log_task.iter()).chain(&self.bg) {
            t.abort();
        }
    }
}

/// `warren plugin list|info` entry.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub name: String,
    pub enabled: bool,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// SHA-256 of the running module (None if never loaded).
    pub sha256: Option<String>,
    pub provider: String,
    pub status: Option<crate::providers::ProviderStatus>,
    /// Last load / reload error (the previous instance, if any, keeps running).
    pub load_error: Option<String>,
    pub hooks: config::HooksConfig,
    pub capabilities: config::CapabilitiesConfig,
    pub limits: config::LimitsConfig,
    pub failure: config::FailurePolicy,
    /// WIT package version of the running module (`0.1.0` / `0.2.0`).
    pub api: Option<&'static str>,
    /// Hooks the running module exports.
    pub exports: Vec<&'static str>,
    /// Hot-hook filters returned by `init` (v0.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filters: Option<hot::Filters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaker: Option<hot::BreakerStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_schema: Option<serde_json::Value>,
}

/// Hot plugins in pipeline order (config order), swapped atomically on reload.
#[derive(Clone, Default)]
pub struct HotSet {
    hooks: Arc<std::sync::RwLock<Arc<Vec<Arc<runtime::Loaded>>>>>,
    /// `query-log` sinks (fed by the pipeline after each response).
    pub logs: bg::LogSinks,
}

impl HotSet {
    /// Snapshot for one query (one Arc clone; empty when no hot plugins).
    pub fn get(&self) -> Arc<Vec<Arc<runtime::Loaded>>> {
        self.hooks.read().unwrap().clone()
    }
    fn set(&self, v: Vec<Arc<runtime::Loaded>>) {
        *self.hooks.write().unwrap() = Arc::new(v);
    }
}

pub struct PluginManager {
    /// Name -> running v0.2 instance, for `host.call-plugin` (kept in sync with `running`
    /// so callers never take the `running` lock from inside a plugin call).
    callable: Arc<std::sync::RwLock<BTreeMap<String, Arc<runtime::Loaded>>>>,
    store: RewriteStore,
    statuses: ProviderStatuses,
    state_dir: PathBuf,
    base_dir: PathBuf,
    running: tokio::sync::Mutex<BTreeMap<String, Running>>,
    hot: HotSet,
    services: std::sync::Mutex<Option<Arc<dyn hot::HostServices>>>,
    configs: std::sync::Mutex<Vec<PluginConfig>>,
    load_errors: std::sync::Mutex<BTreeMap<String, String>>,
    list_sink: std::sync::Mutex<Option<Arc<dyn blocklist::ListSink>>>,
    /// Where `hooks.rules.groups` plugins publish dynamic group membership.
    group_sink: std::sync::Mutex<Option<crate::blocking::Blocker>>,
}

/// Directory relative plugin paths and secret files resolve against.
pub fn base_dir(config_path: Option<&Path>) -> PathBuf {
    match config_path {
        Some(p) if p.is_dir() => p.to_path_buf(),
        Some(p) => p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ".".into()),
        None => ".".into(),
    }
}

impl PluginManager {
    pub fn new(
        store: RewriteStore,
        statuses: ProviderStatuses,
        state_dir: PathBuf,
        base_dir: PathBuf,
        hot: HotSet,
    ) -> Self {
        Self {
            callable: Default::default(),
            hot,
            services: Default::default(),
            store,
            statuses,
            state_dir,
            base_dir,
            running: Default::default(),
            configs: Default::default(),
            load_errors: Default::default(),
            list_sink: Default::default(),
            group_sink: Default::default(),
        }
    }

    /// Host services for `dns.resolve` / `node()` (set once the server exists).
    pub fn set_services(&self, s: Arc<dyn hot::HostServices>) {
        *self.services.lock().unwrap() = Some(s);
    }

    /// Where `blocklist-source` plugins publish their lists (set once the resolver exists).
    pub fn set_list_sink(&self, s: Arc<dyn blocklist::ListSink>) {
        *self.list_sink.lock().unwrap() = Some(s);
    }

    /// Blocking engine receiving `hooks.rules.groups` membership (set once the resolver exists).
    pub fn set_group_sink(&self, b: crate::blocking::Blocker) {
        *self.group_sink.lock().unwrap() = Some(b);
    }

    fn list_cache_for(&self, cfg: &PluginConfig) -> blocklist::ListCache {
        let cfg_json = serde_json::to_string(&cfg.config).unwrap_or_default();
        let max_age = cfg
            .hooks
            .blocklist
            .as_ref()
            .and_then(|b| b.cache_max_age_secs);
        blocklist::ListCache::new(
            &self.state_dir,
            &cfg.name,
            key_hash(&[&cfg.name, &cfg.blocklist_name(), &cfg_json]),
            max_age,
        )
    }

    fn cache_for(&self, cfg: &PluginConfig) -> SnapshotCache {
        let cfg_json = serde_json::to_string(&cfg.config).unwrap_or_default();
        let max_age = cfg.hooks.rules.as_ref().and_then(|r| r.cache_max_age_secs);
        SnapshotCache::new(
            &self.state_dir,
            &format!("plugin-{}", cfg.name),
            key_hash(&[&cfg.name, &cfg_json]),
            max_age,
        )
    }

    /// Apply a (new) plugin list. Never fails: per-plugin errors are logged and recorded.
    pub async fn apply(&self, plugins: &[PluginConfig]) {
        *self.configs.lock().unwrap() = plugins.to_vec();
        let mut running = self.running.lock().await;
        let wanted: BTreeMap<&str, &PluginConfig> = plugins
            .iter()
            .filter(|p| p.enabled)
            .map(|p| (p.name.as_str(), p))
            .collect();

        // Stop removed / disabled plugins and withdraw their rules.
        let gone: Vec<String> = running
            .keys()
            .filter(|n| !wanted.contains_key(n.as_str()))
            .cloned()
            .collect();
        for n in gone {
            if let Some(r) = running.remove(&n) {
                let pname = r.instance.cfg().provider();
                let old_blocklist = r
                    .instance
                    .v2()
                    .is_some_and(|h| h.exports.blocklist)
                    .then(|| r.instance.cfg().blocklist_name());
                // Abort and wait first: a task mid-poll on another worker could otherwise write its
                // status or rules after we remove them below, leaving stale entries.
                r.stop().await;
                self.store.sink(&pname).publish(vec![]);
                self.statuses.remove(&pname);
                if let Some(list) = old_blocklist {
                    if let Some(s) = self.list_sink.lock().unwrap().clone() {
                        s.set_plugin_list(&list, &blocklist::ListData::default());
                    }
                    self.statuses.remove(&blocklist::status_name(&list));
                }
            }
            if let Some(b) = self.group_sink.lock().unwrap().as_ref() {
                b.set_dynamic(&n, Default::default());
            }
            spool::remove(&n);
            runtime::remove_metrics(&n);
            tracing::info!(plugin = %n, "plugin stopped");
        }

        for (name, cfg) in wanted {
            let pname = cfg.provider();
            if let Some(r) = running.get(name)
                && r.instance.cfg() == cfg
                && file_sha(&cfg.module_path(&self.base_dir, &self.state_dir))
                    .await
                    .as_deref()
                    == Some(r.instance.sha256())
            {
                continue;
            }
            let first = !running.contains_key(name);
            let sink = self.store.sink(&pname);
            let list_sink = self.list_sink.lock().unwrap().clone();
            if first
                && cfg.hooks.blocklist.is_some()
                && let Some(ls) = &list_sink
            {
                let sname = blocklist::status_name(&cfg.blocklist_name());
                self.statuses.register(&sname);
                // Cached list is live before the first (possibly slow or failing) fetch.
                if let Some((data, at)) = self.list_cache_for(cfg).load() {
                    let n = ls.set_plugin_list(&cfg.blocklist_name(), &data);
                    self.statuses.cached(&sname, n, at);
                    tracing::info!(plugin = %name, entries = n, "plugin: serving cached blocklist until first fetch");
                }
            }
            let cache = self.cache_for(cfg);
            if first && cfg.hooks.rules.is_some() {
                self.statuses.register(&pname);
                // Cached rules go live before the (possibly slow or failing) first load.
                if let Some((rules, fetched_at)) = cache.load() {
                    let ptrs = if cfg.hooks.rules.as_ref().is_some_and(|r| r.ptr) {
                        ptr_rules(&rules, &self.store)
                    } else {
                        vec![]
                    };
                    let n = rules.len() + ptrs.len();
                    sink.publish_with_ptr(rules, ptrs);
                    self.statuses.cached(&pname, n, fetched_at);
                    tracing::info!(plugin = %name, rules = n, "plugin: serving cached snapshot until first refresh");
                }
            }
            let services = self.services.lock().unwrap().clone();
            let caller: Arc<dyn hot::PluginCaller> =
                Arc::new(Caller(Arc::downgrade(&self.callable)));
            match runtime::load_any(cfg, &self.base_dir, &self.state_dir, services, Some(caller))
                .await
            {
                Ok(inst) => {
                    let inst = Arc::new(inst);
                    tracing::info!(plugin = %name, sha256 = %inst.sha256(), api = inst.api(), "plugin loaded");
                    self.load_errors.lock().unwrap().remove(name);
                    // Only after load succeeds: stop & await the previous instance's tasks
                    // before starting new ones (no races on spool, status, or disk caches)
                    // and clean up any renamed/removed provider, blocklist, group, or spool state.
                    if let Some(prev) = running.remove(name) {
                        let old_pname = prev.instance.cfg().provider();
                        let old_blocklist = prev
                            .instance
                            .v2()
                            .is_some_and(|h| h.exports.blocklist)
                            .then(|| prev.instance.cfg().blocklist_name());
                        prev.stop().await;
                        if old_pname != pname {
                            self.store.sink(&old_pname).publish(vec![]);
                            self.statuses.remove(&old_pname);
                        }
                        if let Some(old_list) = old_blocklist {
                            let keep_same = inst.v2().is_some_and(|h| h.exports.blocklist)
                                && cfg.blocklist_name() == old_list;
                            if !keep_same {
                                if let Some(ls) = &list_sink {
                                    ls.set_plugin_list(&old_list, &blocklist::ListData::default());
                                }
                                self.statuses.remove(&blocklist::status_name(&old_list));
                            }
                        }
                        let new_has_spool = inst
                            .v2()
                            .is_some_and(|h| h.exports.log || h.exports.log_ext)
                            && cfg.hooks.log.spool_max_mb > 0;
                        if !new_has_spool {
                            spool::remove(name);
                        }
                    }
                    if (!inst.has_rules() || !cfg.hooks.rules.as_ref().is_some_and(|r| r.groups))
                        && let Some(b) = self.group_sink.lock().unwrap().as_ref()
                    {
                        b.set_dynamic(name, Default::default());
                    }
                    let task = if inst.has_rules() {
                        if !first || cfg.hooks.rules.is_none() {
                            self.statuses.register(&pname);
                        }
                        let groups = self
                            .group_sink
                            .lock()
                            .unwrap()
                            .clone()
                            .filter(|_| cfg.hooks.rules.as_ref().is_some_and(|r| r.groups));
                        Some(bg::bg_runtime().spawn(run_rules(
                            inst.clone(),
                            sink,
                            cache,
                            self.statuses.clone(),
                            self.store.clone(),
                            groups,
                        )))
                    } else {
                        // Hot-only plugin: no rule provider status, withdraw stale rules.
                        sink.publish(vec![]);
                        self.statuses.remove(&pname);
                        None
                    };
                    let mut bgt = vec![];
                    let mut log = None;
                    let mut log_task = None;
                    if let Some(h) = inst.v2() {
                        if h.exports.log || h.exports.log_ext {
                            let (s, t) = bg::start_log(inst.clone(), h, &self.state_dir);
                            log = Some(s);
                            log_task = Some(t);
                        }
                        if h.exports.events {
                            bgt.push(bg::start_events(inst.clone()));
                        }
                        if h.exports.blocklist {
                            match &list_sink {
                                Some(ls) => {
                                    if !first {
                                        self.statuses.register(&blocklist::status_name(
                                            &cfg.blocklist_name(),
                                        ));
                                    }
                                    bgt.push(bg::bg_runtime().spawn(blocklist::run(
                                        inst.clone(),
                                        ls.clone(),
                                        self.list_cache_for(cfg),
                                        self.statuses.clone(),
                                    )));
                                }
                                None => {
                                    tracing::warn!(plugin = %name, "blocklist-source export ignored: no blocking engine attached")
                                }
                            }
                        }
                    }
                    running.insert(
                        name.to_string(),
                        Running {
                            instance: inst,
                            task,
                            log_task,
                            bg: bgt,
                            log,
                        },
                    );
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::error!(plugin = %name, "plugin load failed{}: {msg}", if first { "" } else { ", keeping previous instance" });
                    if cfg.hooks.rules.is_some() {
                        self.statuses.failed(&pname, &e);
                    }
                    self.load_errors
                        .lock()
                        .unwrap()
                        .insert(name.to_string(), msg);
                }
            }
        }
        // Hot set in config order.
        let order: Vec<&str> = plugins
            .iter()
            .filter(|p| p.enabled)
            .map(|p| p.name.as_str())
            .collect();
        let hot: Vec<_> = order
            .iter()
            .filter_map(|n| running.get(*n))
            .filter(|r| r.instance.hot().is_some())
            .map(|r| r.instance.clone())
            .collect();
        self.hot.set(hot);
        self.hot.logs.set(
            order
                .iter()
                .filter_map(|n| running.get(*n)?.log.clone())
                .collect(),
        );
        *self.callable.write().unwrap() = running
            .iter()
            .filter(|(_, r)| r.instance.v2().is_some())
            .map(|(n, r)| (n.clone(), r.instance.clone()))
            .collect();
        crate::build::set_plugins(
            running
                .iter()
                .map(|(n, r)| (n.clone(), r.instance.sha256().to_string()))
                .collect(),
        );
    }

    /// `control.call` on a running plugin.
    pub async fn call(&self, name: &str, method: &str, params: &str) -> anyhow::Result<String> {
        let inst = self
            .running
            .lock()
            .await
            .get(name)
            .map(|r| r.instance.clone());
        let inst = inst.ok_or_else(|| anyhow::anyhow!("plugin {name} is not running"))?;
        let h = inst
            .v2()
            .ok_or_else(|| anyhow::anyhow!("plugin {name} uses API 0.1 (no control hook)"))?;
        h.control(method, params).await
    }

    pub async fn info(&self) -> Vec<PluginInfo> {
        let running = self.running.lock().await;
        let configs = self.configs.lock().unwrap().clone();
        let errs = self.load_errors.lock().unwrap().clone();
        configs
            .into_iter()
            .map(|c| {
                let r = running.get(&c.name);
                let provider = c.provider();
                PluginInfo {
                    status: self.statuses.get(&provider),
                    provider,
                    enabled: c.enabled,
                    path: c.module_path(&self.base_dir, &self.state_dir),
                    source: c.source.clone(),
                    sha256: r.map(|r| r.instance.sha256().to_string()),
                    load_error: errs.get(&c.name).cloned(),
                    config_schema: r.map(|r| r.instance.schema().clone()),
                    api: r.map(|r| r.instance.api()),
                    exports: r
                        .map(|r| match &*r.instance {
                            runtime::Loaded::V1(_) => vec![hot::RULES],
                            runtime::Loaded::V2(h) => h.exports.names(),
                        })
                        .unwrap_or_default(),
                    filters: r.and_then(|r| r.instance.hot()).map(|h| h.filters.clone()),
                    breaker: r.and_then(|r| r.instance.hot()).map(|h| h.breaker()),
                    failure: c.failure,
                    hooks: c.hooks,
                    capabilities: c.capabilities,
                    limits: c.limits,
                    name: c.name,
                }
            })
            .collect()
    }

    /// Stop all plugin tasks, giving query-log tasks a bounded window to flush buffered logs.
    pub async fn shutdown(&self) {
        self.hot.set(vec![]);
        self.hot.logs.set(vec![]);
        self.callable.write().unwrap().clear();
        let drained: BTreeMap<String, Running> = {
            let mut running = self.running.lock().await;
            std::mem::take(&mut *running)
        };
        let mut log_tasks = vec![];
        let mut log_aborts = vec![];
        for (_name, mut r) in drained {
            if let Some(t) = r.task.take() {
                t.abort();
            }
            for t in std::mem::take(&mut r.bg) {
                t.abort();
            }
            // Drop the last LogSink so `start_log` drains remaining queued events and exits.
            r.log = None;
            if let Some(t) = r.log_task.take() {
                log_aborts.push(t.abort_handle());
                log_tasks.push(t);
            }
        }
        if !log_tasks.is_empty()
            && tokio::time::timeout(Duration::from_secs(2), futures::future::join_all(log_tasks))
                .await
                .is_err()
        {
            for a in log_aborts {
                a.abort();
            }
        }
    }
}

/// `warren plugin verify`: load a component standalone (no network, temp state dir).
pub async fn verify(
    path: &Path,
    plugin_config: Option<&str>,
    sha256: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    use anyhow::Context;
    let config: serde_json::Value = match plugin_config {
        Some(s) => serde_json::from_str(s).context("--plugin-config must be JSON")?,
        None => serde_json::json!({}),
    };
    let cfg: PluginConfig = serde_json::from_value(serde_json::json!({
        "name": "verify",
        "path": path.canonicalize().with_context(|| format!("{}", path.display()))?,
        "sha256": sha256,
        "config": config,
    }))?;
    cfg.validate()?;
    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|e| anyhow::anyhow!("rng failed: {e}"))?;
    let tmp = std::env::temp_dir().join(format!(
        "warren-verify-{}-{}",
        std::process::id(),
        hex::encode(rand_bytes)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp)
            .with_context(|| format!("creating temp dir {}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&tmp).with_context(|| format!("creating temp dir {}", tmp.display()))?;
    let r = runtime::load_any(&cfg, Path::new("."), &tmp, None, None).await;
    let _ = std::fs::remove_dir_all(&tmp);
    let inst = r?;
    Ok(serde_json::json!({
        "api": inst.api(),
        "sha256": inst.sha256(),
        "exports": match &inst { runtime::Loaded::V1(_) => vec![hot::RULES], runtime::Loaded::V2(h) => h.exports.names() },
        "filters": inst.v2().map(|h| serde_json::to_value(&h.filters).unwrap_or_default()),
        "config_schema": inst.schema(),
    }))
}

async fn file_sha(p: &Path) -> Option<String> {
    let b = tokio::fs::read(p).await.ok()?;
    Some(hex::encode(Sha256::digest(&b)))
}

/// `control("groups")` result of a `hooks.rules.groups` plugin.
#[derive(serde::Deserialize)]
struct GroupsReply {
    #[serde(default)]
    members: Vec<GroupMember>,
}

#[derive(serde::Deserialize)]
struct GroupMember {
    ip: String,
    group: String,
    #[serde(default)]
    source: Option<String>,
}

fn parse_groups(
    plugin: &str,
    text: &str,
) -> anyhow::Result<BTreeMap<std::net::IpAddr, crate::blocking::DynamicMember>> {
    let r: GroupsReply = serde_json::from_str(text).map_err(|e| anyhow::anyhow!("groups: {e}"))?;
    let mut out = BTreeMap::new();
    for m in r.members {
        let Ok(ip) = m.ip.parse::<std::net::IpAddr>() else {
            tracing::warn!(plugin, ip = %m.ip, "groups: bad ip ignored");
            continue;
        };
        let ip = match ip {
            std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
            v => v,
        };
        out.entry(ip).or_insert(crate::blocking::DynamicMember {
            group: m.group,
            source: m.source.unwrap_or_else(|| format!("plugin:{plugin}")),
        });
    }
    Ok(out)
}

/// Add PTR rules (`hooks.rules.ptr`) for the plugin's A/AAAA answers, skipping addresses that
/// config `rewrites` answer (explicit config wins).
fn ptr_rules(
    rules: &[crate::rewrite::RewriteRule],
    store: &RewriteStore,
) -> Vec<crate::rewrite::PtrRule> {
    let statics: Vec<crate::rewrite::RewriteRule> = store
        .all()
        .into_iter()
        .filter(|(p, _)| p == crate::rewrite::STATIC_PROVIDER)
        .map(|(_, r)| r)
        .collect();
    let skip: std::collections::HashSet<std::net::IpAddr> = statics
        .iter()
        .flat_map(|r| match &r.target {
            crate::rewrite::RewriteTarget::Answer { ips, .. } => ips.clone(),
            _ => vec![],
        })
        .collect();
    // Names a config rewrite claims never get a PTR from the plugin (it would point at a name
    // that answers something else).
    let claimed: std::collections::HashSet<&str> =
        statics.iter().map(|r| r.pattern.as_str()).collect();
    let owners: Vec<crate::rewrite::RewriteRule> = rules
        .iter()
        .filter(|r| !claimed.contains(r.pattern.as_str()))
        .cloned()
        .collect();
    crate::rewrite::reverse_rules(&owners, &skip)
}

async fn run_rules(
    inst: Arc<runtime::Loaded>,
    sink: RewriteSink,
    cache: SnapshotCache,
    statuses: ProviderStatuses,
    store: RewriteStore,
    groups: Option<crate::blocking::Blocker>,
) {
    let name = inst.cfg().name.clone();
    let pname = inst.cfg().provider();
    let ptr = inst.cfg().hooks.rules.as_ref().is_some_and(|r| r.ptr);
    let interval = Duration::from_secs(
        inst.cfg()
            .hooks
            .rules
            .as_ref()
            .map(|r| r.interval_secs)
            .unwrap_or(60)
            .max(1),
    );
    loop {
        let started = std::time::Instant::now();
        match inst.refresh().await {
            Ok(rules) => {
                let ptrs = if ptr {
                    ptr_rules(&rules, &store)
                } else {
                    vec![]
                };
                let n = rules.len() + ptrs.len();
                if let Err(e) = cache.store(&rules) {
                    tracing::warn!(plugin = %name, "writing rule cache {} failed: {e:#}", cache.path().display());
                }
                sink.publish_with_ptr(rules, ptrs);
                statuses.ok(&pname, n);
                crate::metrics::global().plugin_call(
                    &name,
                    "rules.refresh",
                    "ok",
                    started.elapsed(),
                );
                tracing::debug!(plugin = %name, rules = n, "plugin refresh ok");
                if let (Some(b), Some(h)) = (&groups, inst.v2()) {
                    match h
                        .control("groups", "{}")
                        .await
                        .and_then(|t| parse_groups(&name, &t))
                    {
                        Ok(m) => b.set_dynamic(&name, m),
                        Err(e) => tracing::warn!(plugin = %name, "dynamic groups: {e:#}"),
                    }
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let result = if msg.contains("out of fuel") {
                    "fuel"
                } else if msg.contains("timed out") {
                    "timeout"
                } else {
                    "error"
                };
                crate::metrics::global().plugin_call(
                    &name,
                    "rules.refresh",
                    result,
                    started.elapsed(),
                );
                tracing::warn!(plugin = %name, "plugin refresh failed, keeping last snapshot: {msg}");
                statuses.failed(&pname, &e);
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// `host.call-plugin` dispatcher over the manager's snapshot of running plugins.
struct Caller(std::sync::Weak<std::sync::RwLock<BTreeMap<String, Arc<runtime::Loaded>>>>);

impl hot::PluginCaller for Caller {
    fn call(
        &self,
        target: String,
        method: String,
        params: String,
    ) -> futures::future::BoxFuture<'static, Result<String, hot::XCallError>> {
        use hot::XCallError as E;
        let inst = self
            .0
            .upgrade()
            .and_then(|m| m.read().unwrap().get(&target).cloned());
        Box::pin(async move {
            let inst =
                inst.ok_or_else(|| E::NotRunning(format!("plugin {target} is not running")))?;
            let h = inst.v2().ok_or_else(|| {
                E::NotRunning(format!("plugin {target} uses API 0.1 (no control hook)"))
            })?;
            h.control_as(&method, &params, true).await.map_err(|e| {
                let msg = format!("{target}: {e:#}");
                if msg.starts_with(&format!("{target}: {}", hot::BUSY)) {
                    E::Busy(msg)
                } else {
                    E::Failed(msg)
                }
            })
        })
    }
}
