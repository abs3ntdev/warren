//! Dynamic rewrite providers (phase 2): Pangolin, Docker and Tailscale.
//!
//! Precedence on exact ties is registration order: `static` > `pangolin` > `docker` > `tailscale` >
//! `plugin:<name>` (WASM plugins, see [`crate::plugins`]).
//! More specific patterns still win regardless of provider (exact > wildcard).

pub mod cache;
pub mod docker;
pub mod pangolin;
pub mod tailscale;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::config::ProvidersConfig;
use crate::rewrite::RewriteStore;

/// Health of one provider, shown in `/health` and `stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProviderStatus {
    /// `ok`, `cached` (serving the on-disk snapshot, no live success yet), `stale` (last
    /// refresh failed, serving last-good or cached snapshot), `error` or `starting`.
    pub state: String,
    pub rules: usize,
    pub last_success_unix: Option<u64>,
    pub last_attempt_unix: Option<u64>,
    pub last_error: Option<String>,
    /// `fetched_at` of the on-disk snapshot loaded at startup, if any.
    pub cached_at_unix: Option<u64>,
}

/// Shared status map for all providers.
#[derive(Clone, Default)]
pub struct ProviderStatuses(Arc<RwLock<BTreeMap<String, ProviderStatus>>>);

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl ProviderStatuses {
    pub fn register(&self, name: &str) {
        self.0.write().unwrap().insert(name.into(), ProviderStatus { state: "starting".into(), ..Default::default() });
    }
    pub fn ok(&self, name: &str, rules: usize) {
        let t = now();
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        s.state = "ok".into();
        s.rules = rules;
        s.last_success_unix = Some(t);
        s.last_attempt_unix = Some(t);
        s.last_error = None;
    }
    /// Rules were loaded from the on-disk cache before the first fetch.
    pub fn cached(&self, name: &str, rules: usize, fetched_at: u64) {
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        s.state = "cached".into();
        s.rules = rules;
        s.cached_at_unix = Some(fetched_at);
    }
    pub fn failed(&self, name: &str, err: &anyhow::Error) {
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        if s.state != "stale" && s.state != "error" {
            crate::plugins::bg::emit(crate::plugins::hot::ex::events::EventKind::ProviderFailed, name, format!("{err:#}"));
        }
        s.state = if s.last_success_unix.is_some() || s.cached_at_unix.is_some() { "stale" } else { "error" }.into();
        s.last_attempt_unix = Some(now());
        s.last_error = Some(format!("{err:#}"));
    }
    pub fn remove(&self, name: &str) {
        self.0.write().unwrap().remove(name);
    }
    pub fn get(&self, name: &str) -> Option<ProviderStatus> {
        self.0.read().unwrap().get(name).cloned()
    }
    pub fn snapshot(&self) -> BTreeMap<String, ProviderStatus> {
        self.0.read().unwrap().clone()
    }
}

/// Register enabled providers (in precedence order) and spawn them.
pub fn start(cfg: &ProvidersConfig, state_dir: &Path, store: &RewriteStore, statuses: &ProviderStatuses) -> Vec<tokio::task::JoinHandle<()>> {
    // Register sinks up front so ordering is deterministic even if docker publishes first.
    let mut handles = vec![];
    if let Some(p) = cfg.pangolin.as_ref().filter(|p| p.enabled) {
        let sink = store.sink(pangolin::NAME);
        statuses.register(pangolin::NAME);
        let prov = pangolin::PangolinProvider::new(p.clone(), statuses.clone()).with_cache(state_dir);
        // Synchronous: cached rules are live before the server starts answering.
        prov.load_cache(&sink);
        handles.push(store.spawn(Arc::new(prov)));
    }
    if let Some(d) = cfg.docker.as_ref().filter(|d| d.enabled) {
        let sink = store.sink(docker::NAME);
        statuses.register(docker::NAME);
        let prov = docker::DockerProvider::new(d.clone(), statuses.clone()).with_cache(state_dir);
        prov.load_cache(&sink);
        handles.push(store.spawn(Arc::new(prov)));
    }
    if let Some(t) = cfg.tailscale.as_ref().filter(|t| t.enabled) {
        let sink = store.sink(tailscale::NAME);
        statuses.register(tailscale::NAME);
        let prov = tailscale::TailscaleProvider::new(t.clone(), statuses.clone()).with_cache(state_dir);
        prov.load_cache(&sink);
        handles.push(store.spawn(Arc::new(prov)));
    }
    handles
}
