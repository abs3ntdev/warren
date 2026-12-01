//! Dynamic rewrite providers (phase 2): Pangolin and Docker.
//!
//! Precedence on exact ties is registration order: `static` > `pangolin` > `docker`.
//! More specific patterns still win regardless of provider (exact > wildcard).

pub mod docker;
pub mod pangolin;

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::config::ProvidersConfig;
use crate::rewrite::RewriteStore;

/// Health of one provider, shown in `/health` and `stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProviderStatus {
    /// `ok`, `stale` (last refresh failed, serving last-good snapshot) or `starting`.
    pub state: String,
    pub rules: usize,
    pub last_success_unix: Option<u64>,
    pub last_attempt_unix: Option<u64>,
    pub last_error: Option<String>,
}

/// Shared status map for all providers.
#[derive(Clone, Default)]
pub struct ProviderStatuses(Arc<RwLock<BTreeMap<String, ProviderStatus>>>);

fn now() -> u64 {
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
    pub fn failed(&self, name: &str, err: &anyhow::Error) {
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        s.state = if s.last_success_unix.is_some() { "stale" } else { "error" }.into();
        s.last_attempt_unix = Some(now());
        s.last_error = Some(format!("{err:#}"));
    }
    pub fn get(&self, name: &str) -> Option<ProviderStatus> {
        self.0.read().unwrap().get(name).cloned()
    }
    pub fn snapshot(&self) -> BTreeMap<String, ProviderStatus> {
        self.0.read().unwrap().clone()
    }
}

/// Register enabled providers (in precedence order) and spawn them.
pub fn start(cfg: &ProvidersConfig, store: &RewriteStore, statuses: &ProviderStatuses) -> Vec<tokio::task::JoinHandle<()>> {
    // Register sinks up front so ordering is deterministic even if docker publishes first.
    let mut handles = vec![];
    if let Some(p) = cfg.pangolin.as_ref().filter(|p| p.enabled) {
        store.sink(pangolin::NAME);
        statuses.register(pangolin::NAME);
        handles.push(store.spawn(Arc::new(pangolin::PangolinProvider::new(p.clone(), statuses.clone()))));
    }
    if let Some(d) = cfg.docker.as_ref().filter(|d| d.enabled) {
        store.sink(docker::NAME);
        statuses.register(docker::NAME);
        handles.push(store.spawn(Arc::new(docker::DockerProvider::new(d.clone(), statuses.clone()))));
    }
    handles
}
