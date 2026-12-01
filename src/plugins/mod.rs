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

pub mod config;
pub mod runtime;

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
    instance: Arc<runtime::Instance>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `warren plugin list|info` entry.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub name: String,
    pub enabled: bool,
    pub path: PathBuf,
    /// SHA-256 of the running module (None if never loaded).
    pub sha256: Option<String>,
    pub provider: String,
    pub status: Option<crate::providers::ProviderStatus>,
    /// Last load / reload error (the previous instance, if any, keeps running).
    pub load_error: Option<String>,
    pub hooks: config::HooksConfig,
    pub capabilities: config::CapabilitiesConfig,
    pub limits: config::LimitsConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_schema: Option<serde_json::Value>,
}

pub struct PluginManager {
    store: RewriteStore,
    statuses: ProviderStatuses,
    state_dir: PathBuf,
    base_dir: PathBuf,
    running: tokio::sync::Mutex<BTreeMap<String, Running>>,
    configs: std::sync::Mutex<Vec<PluginConfig>>,
    load_errors: std::sync::Mutex<BTreeMap<String, String>>,
}

/// Directory relative plugin paths and secret files resolve against.
pub fn base_dir(config_path: Option<&Path>) -> PathBuf {
    match config_path {
        Some(p) if p.is_dir() => p.to_path_buf(),
        Some(p) => p.parent().map(Path::to_path_buf).unwrap_or_else(|| ".".into()),
        None => ".".into(),
    }
}

impl PluginManager {
    pub fn new(store: RewriteStore, statuses: ProviderStatuses, state_dir: PathBuf, base_dir: PathBuf) -> Self {
        Self {
            store,
            statuses,
            state_dir,
            base_dir,
            running: Default::default(),
            configs: Default::default(),
            load_errors: Default::default(),
        }
    }

    fn cache_for(&self, cfg: &PluginConfig) -> SnapshotCache {
        let cfg_json = serde_json::to_string(&cfg.config).unwrap_or_default();
        let max_age = cfg.hooks.rules.as_ref().and_then(|r| r.cache_max_age_secs);
        SnapshotCache::new(&self.state_dir, &format!("plugin-{}", cfg.name), key_hash(&[&cfg.name, &cfg_json]), max_age)
    }

    /// Apply a (new) plugin list. Never fails: per-plugin errors are logged and recorded.
    pub async fn apply(&self, plugins: &[PluginConfig]) {
        *self.configs.lock().unwrap() = plugins.to_vec();
        let mut running = self.running.lock().await;
        let wanted: BTreeMap<&str, &PluginConfig> = plugins.iter().filter(|p| p.enabled).map(|p| (p.name.as_str(), p)).collect();

        // Stop removed / disabled plugins and withdraw their rules.
        let gone: Vec<String> = running.keys().filter(|n| !wanted.contains_key(n.as_str())).cloned().collect();
        for n in gone {
            running.remove(&n);
            self.store.sink(&provider_name(&n)).publish(vec![]);
            self.statuses.remove(&provider_name(&n));
            tracing::info!(plugin = %n, "plugin stopped");
        }

        for (name, cfg) in wanted {
            let pname = provider_name(name);
            if let Some(r) = running.get(name)
                && r.instance.cfg == *cfg
                && file_sha(&runtime::resolve_path(&self.base_dir, &cfg.path)).await.as_deref() == Some(r.instance.sha256.as_str())
            {
                continue;
            }
            let first = !running.contains_key(name);
            let sink = self.store.sink(&pname);
            let cache = self.cache_for(cfg);
            if first {
                self.statuses.register(&pname);
                // Cached rules go live before the (possibly slow or failing) first load.
                if let Some((rules, fetched_at)) = cache.load() {
                    let n = rules.len();
                    sink.publish(rules);
                    self.statuses.cached(&pname, n, fetched_at);
                    tracing::info!(plugin = %name, rules = n, "plugin: serving cached snapshot until first refresh");
                }
            }
            match runtime::load(cfg, &self.base_dir, &self.state_dir).await {
                Ok(inst) => {
                    let inst = Arc::new(inst);
                    tracing::info!(plugin = %name, sha256 = %inst.sha256, "plugin loaded");
                    self.load_errors.lock().unwrap().remove(name);
                    let task = tokio::spawn(run_rules(inst.clone(), sink, cache, self.statuses.clone()));
                    // Replacing drops (aborts) the previous instance's task.
                    running.insert(name.to_string(), Running { instance: inst, task });
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::error!(plugin = %name, "plugin load failed{}: {msg}", if first { "" } else { ", keeping previous instance" });
                    self.statuses.failed(&pname, &e);
                    self.load_errors.lock().unwrap().insert(name.to_string(), msg);
                }
            }
        }
    }

    pub async fn info(&self) -> Vec<PluginInfo> {
        let running = self.running.lock().await;
        let configs = self.configs.lock().unwrap().clone();
        let errs = self.load_errors.lock().unwrap().clone();
        configs
            .into_iter()
            .map(|c| {
                let r = running.get(&c.name);
                let provider = provider_name(&c.name);
                PluginInfo {
                    status: self.statuses.get(&provider),
                    provider,
                    enabled: c.enabled,
                    path: runtime::resolve_path(&self.base_dir, &c.path),
                    sha256: r.map(|r| r.instance.sha256.clone()),
                    load_error: errs.get(&c.name).cloned(),
                    config_schema: r.map(|r| r.instance.schema.clone()),
                    hooks: c.hooks,
                    capabilities: c.capabilities,
                    limits: c.limits,
                    name: c.name,
                }
            })
            .collect()
    }

    /// Stop all plugin tasks.
    pub async fn shutdown(&self) {
        self.running.lock().await.clear();
    }
}

async fn file_sha(p: &Path) -> Option<String> {
    let b = tokio::fs::read(p).await.ok()?;
    Some(hex::encode(Sha256::digest(&b)))
}

async fn run_rules(inst: Arc<runtime::Instance>, sink: RewriteSink, cache: SnapshotCache, statuses: ProviderStatuses) {
    let name = inst.cfg.name.clone();
    let pname = provider_name(&name);
    let interval = Duration::from_secs(inst.cfg.hooks.rules.as_ref().map(|r| r.interval_secs).unwrap_or(60).max(1));
    loop {
        let started = std::time::Instant::now();
        match inst.refresh().await {
            Ok(rules) => {
                let n = rules.len();
                if let Err(e) = cache.store(&rules) {
                    tracing::warn!(plugin = %name, "writing rule cache {} failed: {e:#}", cache.path().display());
                }
                sink.publish(rules);
                statuses.ok(&pname, n);
                crate::metrics::global().plugin_call(&name, "rules.refresh", "ok", started.elapsed());
                tracing::debug!(plugin = %name, rules = n, "plugin refresh ok");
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
                crate::metrics::global().plugin_call(&name, "rules.refresh", result, started.elapsed());
                tracing::warn!(plugin = %name, "plugin refresh failed, keeping last snapshot: {msg}");
                statuses.failed(&pname, &e);
            }
        }
        tokio::time::sleep(interval).await;
    }
}
