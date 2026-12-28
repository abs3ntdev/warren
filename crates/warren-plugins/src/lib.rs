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

use warren_dns_data::provider_state::{ProviderStatus, ProviderStatuses, SnapshotCache, key_hash};
use warren_dns_data::rewrite::{RewriteSink, RewriteStore};

pub use warren_config::plugins::{base_dir, provider_name};
pub use warren_dns_data::log_sinks::HotSet;

struct Running {
    instance: Arc<runtime::Loaded>,
    task: Option<tokio::task::JoinHandle<()>>,
    /// Separate from abortable tasks: reload and shutdown drain accepted events.
    log_task: Option<tokio::task::JoinHandle<()>>,
    /// Other background tasks (`events.on`, `blocklist-source`).
    bg: Vec<tokio::task::JoinHandle<()>>,
    log: Option<Arc<dyn warren_observability::events::PluginLogSink>>,
}

impl Running {
    async fn stop(mut self) {
        // The manager has already detached this sink. Closing the channel flushes
        // even a partial batch, without waiting for the configured flush interval.
        self.log = None;
        let tasks: Vec<_> = self
            .task
            .take()
            .into_iter()
            .chain(std::mem::take(&mut self.bg))
            .collect();
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        if let Some(t) = &mut self.log_task
            && tokio::time::timeout(Duration::from_secs(2), &mut *t)
                .await
                .is_err()
        {
            // Join after cancellation so the next worker cannot race a spool write.
            t.abort();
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
    pub status: Option<ProviderStatus>,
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

/// A cache and its status can be live even when there has never been a running guest.
#[derive(Default)]
struct Publications {
    rules: Option<String>,
    list: Option<String>,
}

#[derive(Default)]
struct ManagerState {
    configs: Vec<PluginConfig>,
    running: BTreeMap<String, Running>,
    published: BTreeMap<String, Publications>,
    load_errors: BTreeMap<String, String>,
}

pub struct PluginManager {
    /// Name -> running v0.2 instance, for `host.call-plugin` (kept in sync with `running`
    /// so callers never take the `running` lock from inside a plugin call).
    callable: Arc<std::sync::RwLock<BTreeMap<String, Arc<runtime::Loaded>>>>,
    store: RewriteStore,
    statuses: ProviderStatuses,
    state_dir: PathBuf,
    base_dir: PathBuf,
    state: tokio::sync::Mutex<ManagerState>,
    hot: HotSet,
    services: std::sync::Mutex<Option<Arc<dyn hot::HostServices>>>,
    list_sink: std::sync::Mutex<Option<Arc<dyn blocklist::ListSink>>>,
    /// Where `hooks.rules.groups` plugins publish dynamic group membership.
    group_sink: std::sync::Mutex<Option<warren_blocking::Blocker>>,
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
            state: Default::default(),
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
    pub fn set_group_sink(&self, b: warren_blocking::Blocker) {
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

    // Another plugin may already have claimed the name earlier in this apply.
    fn withdraw(&self, old: Publications, state: &ManagerState) {
        if let Some(provider) = old.rules
            && !state
                .published
                .values()
                .any(|p| p.rules.as_ref() == Some(&provider))
        {
            self.store.sink(&provider).publish(vec![]);
            self.statuses.remove(&provider);
        }
        if let Some(list) = old.list
            && !state
                .published
                .values()
                .any(|p| p.list.as_ref() == Some(&list))
        {
            if let Some(sink) = self.list_sink.lock().unwrap().clone() {
                sink.set_plugin_list(&list, &blocklist::ListData::default());
            }
            self.statuses.remove(&blocklist::status_name(&list));
        }
    }

    fn sync_logs(&self, state: &ManagerState) {
        self.hot.logs.set(
            state
                .configs
                .iter()
                .filter_map(|c| state.running.get(&c.name)?.log.clone())
                .collect(),
        );
    }

    /// Apply a (new) plugin list. Never fails: per-plugin errors are logged and recorded.
    pub async fn apply(&self, plugins: &[PluginConfig]) {
        let mut state = self.state.lock().await;
        state.configs = plugins.to_vec();
        let wanted = plugins.iter().filter(|p| p.enabled);

        // Stop removed / disabled plugins and withdraw their rules.
        let gone: Vec<String> = state
            .published
            .keys()
            .filter(|n| !wanted.clone().any(|cfg| cfg.name == **n))
            .cloned()
            .collect();
        let stopping: Vec<_> = gone
            .iter()
            .filter_map(|n| state.running.remove(n))
            .collect();
        if !stopping.is_empty() {
            self.sync_logs(&state);
            futures::future::join_all(stopping.into_iter().map(Running::stop)).await;
        }
        for n in gone {
            self.withdraw(state.published.remove(&n).unwrap(), &state);
            state.load_errors.remove(&n);
            if let Some(b) = self.group_sink.lock().unwrap().as_ref() {
                b.set_dynamic(&n, Default::default());
            }
            spool::remove(&n);
            runtime::remove_metrics(&n);
            tracing::info!(plugin = %n, "plugin stopped");
        }

        for cfg in wanted {
            let name = cfg.name.as_str();
            let pname = cfg.provider();
            if let Some(r) = state.running.get(name)
                && r.instance.cfg() == cfg
                && file_sha(&cfg.module_path(&self.base_dir, &self.state_dir))
                    .await
                    .as_deref()
                    == Some(r.instance.sha256())
            {
                state.load_errors.remove(name);
                continue;
            }
            let first = !state.running.contains_key(name);
            let sink = self.store.sink(&pname);
            let list_sink = self.list_sink.lock().unwrap().clone();
            if first {
                let cached = Publications {
                    rules: cfg.hooks.rules.as_ref().map(|_| pname.clone()),
                    list: cfg
                        .hooks
                        .blocklist
                        .as_ref()
                        .and(list_sink.as_ref())
                        .map(|_| cfg.blocklist_name()),
                };
                if let Some(old) = state.published.insert(cfg.name.clone(), cached) {
                    self.withdraw(old, &state);
                }
            }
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
                    state.load_errors.remove(name);
                    // Swap directly to the new bounded queue. Its worker must not open
                    // the spool until the previous generation finishes draining.
                    let (log, worker) = inst
                        .v2()
                        .filter(|h| h.exports.log || h.exports.log_ext)
                        .map(|h| bg::prepare_log(inst.clone(), h, &self.state_dir))
                        .unzip();
                    let next = Running {
                        instance: inst.clone(),
                        task: None,
                        log_task: None,
                        bg: vec![],
                        log,
                    };
                    if let Some(prev) = state.running.insert(name.to_string(), next) {
                        self.sync_logs(&state);
                        prev.stop().await;
                        if worker.is_none() || cfg.hooks.log.spool_max_mb == 0 {
                            spool::remove(name);
                        }
                    }
                    let live = Publications {
                        rules: inst.has_rules().then(|| pname.clone()),
                        list: (list_sink.is_some()
                            && inst.v2().is_some_and(|h| h.exports.blocklist))
                        .then(|| cfg.blocklist_name()),
                    };
                    if let Some(old) = state.published.insert(cfg.name.clone(), live) {
                        self.withdraw(old, &state);
                    }
                    if (!inst.has_rules() || !cfg.hooks.rules.as_ref().is_some_and(|r| r.groups))
                        && let Some(b) = self.group_sink.lock().unwrap().as_ref()
                    {
                        b.set_dynamic(name, Default::default());
                    }
                    let running = state.running.get_mut(name).unwrap();
                    running.log_task = worker.map(|w| bg::bg_runtime().spawn(w));
                    running.task = if inst.has_rules() {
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
                        None
                    };
                    if let Some(h) = inst.v2() {
                        if h.exports.events {
                            running.bg.push(bg::start_events(inst.clone()));
                        }
                        if h.exports.blocklist {
                            match &list_sink {
                                Some(ls) => {
                                    if !first || cfg.hooks.blocklist.is_none() {
                                        self.statuses.register(&blocklist::status_name(
                                            &cfg.blocklist_name(),
                                        ));
                                    }
                                    running.bg.push(bg::bg_runtime().spawn(blocklist::run(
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
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::error!(plugin = %name, "plugin load failed{}: {msg}", if first { "" } else { ", keeping previous instance" });
                    if first {
                        let owned = &state.published[name];
                        if let Some(provider) = &owned.rules {
                            self.statuses.failed(provider, &e);
                        }
                        if let Some(list) = &owned.list {
                            self.statuses.failed(&blocklist::status_name(list), &e);
                        }
                    }
                    state.load_errors.insert(name.to_string(), msg);
                }
            }
        }
        // Reorder even unchanged guests, using the actual publication on failed replacements.
        let running = &state.running;
        let order: Vec<&str> = plugins
            .iter()
            .filter(|p| p.enabled)
            .map(|p| p.name.as_str())
            .collect();
        let providers: Vec<_> = order
            .iter()
            .filter_map(|n| state.published.get(*n)?.rules.clone())
            .collect();
        self.store.set_provider_tail(&providers);
        let hot: Vec<Arc<dyn warren_observability::events::HotPlugin>> = order
            .iter()
            .filter_map(|n| running.get(*n))
            .filter(|r| r.instance.hot().is_some())
            .map(|r| r.instance.clone() as Arc<dyn warren_observability::events::HotPlugin>)
            .collect();
        self.hot.set(hot);
        self.sync_logs(&state);
        *self.callable.write().unwrap() = running
            .iter()
            .filter(|(_, r)| r.instance.v2().is_some())
            .map(|(n, r)| (n.clone(), r.instance.clone()))
            .collect();
        warren_observability::build::set_plugins(
            running
                .iter()
                .map(|(n, r)| (n.clone(), r.instance.sha256().to_string()))
                .collect(),
        );
    }

    /// `control.call` on a running plugin.
    pub async fn call(&self, name: &str, method: &str, params: &str) -> anyhow::Result<String> {
        let inst = self
            .state
            .lock()
            .await
            .running
            .get(name)
            .map(|r| r.instance.clone());
        let inst = inst.ok_or_else(|| anyhow::anyhow!("plugin {name} is not running"))?;
        let h = inst
            .v2()
            .ok_or_else(|| anyhow::anyhow!("plugin {name} uses API 0.1 (no control hook)"))?;
        h.control(method, params).await
    }

    pub async fn info(&self) -> Vec<PluginInfo> {
        let state = self.state.lock().await;
        state
            .configs
            .clone()
            .into_iter()
            .map(|c| {
                let r = state.running.get(&c.name);
                let provider = r.map_or_else(|| c.provider(), |r| r.instance.cfg().provider());
                PluginInfo {
                    status: self.statuses.get(&provider),
                    provider,
                    enabled: c.enabled,
                    path: c.module_path(&self.base_dir, &self.state_dir),
                    source: c.source.clone(),
                    sha256: r.map(|r| r.instance.sha256().to_string()),
                    load_error: state.load_errors.get(&c.name).cloned(),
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
        let mut state = self.state.lock().await;
        self.hot.set(vec![]);
        self.hot.logs.set(vec![]);
        self.callable.write().unwrap().clear();
        let drained = std::mem::take(&mut state.running);
        futures::future::join_all(drained.into_values().map(Running::stop)).await;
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
) -> anyhow::Result<BTreeMap<std::net::IpAddr, warren_blocking::DynamicMember>> {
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
        out.entry(ip).or_insert(warren_blocking::DynamicMember {
            group: m.group,
            source: m.source.unwrap_or_else(|| format!("plugin:{plugin}")),
        });
    }
    Ok(out)
}

/// Add PTR rules (`hooks.rules.ptr`) for the plugin's A/AAAA answers, skipping addresses that
/// config `rewrites` answer (explicit config wins).
fn ptr_rules(
    rules: &[warren_dns_data::rewrite::RewriteRule],
    store: &RewriteStore,
) -> Vec<warren_dns_data::rewrite::PtrRule> {
    let statics: Vec<warren_dns_data::rewrite::RewriteRule> = store
        .all()
        .into_iter()
        .filter(|(p, _)| p == warren_dns_data::rewrite::STATIC_PROVIDER)
        .map(|(_, r)| r)
        .collect();
    let skip: std::collections::HashSet<std::net::IpAddr> = statics
        .iter()
        .flat_map(|r| match &r.target {
            warren_dns_data::rewrite::RewriteTarget::Answer { ips, .. } => ips.clone(),
            _ => vec![],
        })
        .collect();
    // Names a config rewrite claims never get a PTR from the plugin (it would point at a name
    // that answers something else).
    let claimed: std::collections::HashSet<&str> =
        statics.iter().map(|r| r.pattern.as_str()).collect();
    let owners: Vec<warren_dns_data::rewrite::RewriteRule> = rules
        .iter()
        .filter(|r| !claimed.contains(r.pattern.as_str()))
        .cloned()
        .collect();
    warren_dns_data::rewrite::reverse_rules(&owners, &skip)
}

/// Completion-relative timer for periodic rule providers, local to one running task.
/// A transient failure gets the usual interval; sustained failures wait 2x, 4x,
/// then 8x. A successful refresh immediately restores the configured cadence.
pub struct RefreshTimer {
    interval: Duration,
    multiplier: u32,
}

impl RefreshTimer {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            interval: Duration::from_secs(interval_secs.max(1)),
            multiplier: 1,
        }
    }

    pub async fn wait(&mut self, success: bool) {
        let delay = if success { 1 } else { self.multiplier };
        self.multiplier = if success { 1 } else { (delay * 2).min(8) };
        tokio::time::sleep(self.interval.saturating_mul(delay)).await;
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn sustained_outage_caps_the_actual_wait_at_eight_intervals() {
    let mut timer = RefreshTimer::new(60);
    for expected in [60, 120, 240, 480, 480, 480] {
        let start = tokio::time::Instant::now();
        timer.wait(false).await;
        assert_eq!(start.elapsed(), Duration::from_secs(expected));
    }
}

async fn run_rules(
    inst: Arc<runtime::Loaded>,
    sink: RewriteSink,
    cache: SnapshotCache,
    statuses: ProviderStatuses,
    store: RewriteStore,
    groups: Option<warren_blocking::Blocker>,
) {
    let name = inst.cfg().name.clone();
    let pname = inst.cfg().provider();
    let ptr = inst.cfg().hooks.rules.as_ref().is_some_and(|r| r.ptr);
    let mut timer = RefreshTimer::new(
        inst.cfg()
            .hooks
            .rules
            .as_ref()
            .map(|r| r.interval_secs)
            .unwrap_or(60),
    );
    loop {
        let started = std::time::Instant::now();
        let result = inst.refresh().await;
        let success = result.is_ok();
        match result {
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
                warren_observability::metrics::global().plugin_call(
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
                warren_observability::metrics::global().plugin_call(
                    &name,
                    "rules.refresh",
                    result,
                    started.elapsed(),
                );
                tracing::warn!(plugin = %name, "plugin refresh failed, keeping last snapshot: {msg}");
                statuses.failed(&pname, &e);
            }
        }
        timer.wait(success).await;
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
