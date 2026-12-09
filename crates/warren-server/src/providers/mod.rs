//! Dynamic rewrite providers (phase 2): Pangolin and Docker.
//!
//! Precedence on exact ties is registration order: `static` > `pangolin` > `docker` >
//! `plugin:<name>` (WASM plugins, see [`crate::plugins`]).
//! More specific patterns still win regardless of provider (exact > wildcard).

pub mod cache;
pub mod docker;
pub mod pangolin;

use std::path::Path;
use std::sync::Arc;

use warren_config::ProvidersConfig;
use warren_dns_data::rewrite::RewriteStore;

pub use warren_dns_data::provider_state::{ProviderStatus, ProviderStatuses, now};

/// Register enabled providers (in precedence order) and spawn them.
pub fn start(
    cfg: &ProvidersConfig,
    state_dir: &Path,
    store: &RewriteStore,
    statuses: &ProviderStatuses,
) -> Vec<tokio::task::JoinHandle<()>> {
    // Register sinks up front so ordering is deterministic even if docker publishes first.
    let mut handles = vec![];
    if let Some(p) = cfg.pangolin.as_ref().filter(|p| p.enabled) {
        let sink = store.sink(pangolin::NAME);
        statuses.register(pangolin::NAME);
        let prov =
            pangolin::PangolinProvider::new(p.clone(), statuses.clone()).with_cache(state_dir);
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
    handles
}
