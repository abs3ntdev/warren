//! warren: split-horizon DNS server with per-group blocking and traceable decisions.

pub use warren_api as api;
pub use warren_api::control;
pub use warren_blocking as blocking;
pub use warren_config as config;
pub use warren_config::bypass;
pub use warren_config::search_leak;
pub use warren_dns_data::{
    cache, log_sinks, provider_state, querylog, ratelimit, rewrite, singleflight, temp_rules,
};
pub use warren_import as import;
pub use warren_observability::{alerts, build, events, metrics};
pub use warren_pipeline as pipeline;
pub use warren_pipeline::contract_test;
pub use warren_plugins as plugins;
pub use warren_server::{cluster, config_sync, providers, snapshot};
pub use warren_tls as tls_listen;
pub use warren_ui as ui;
pub use warren_upstream as upstream;
pub use warren_zones as zones;

pub mod cli;
pub mod mcp;

pub mod server {
    pub use warren_server::server::*;

    /// Bind all listeners and start background jobs using the API + embedded UI HTTP server
    /// and Unix control socket.
    pub async fn start(
        cfg: crate::config::Config,
        config_path: Option<std::path::PathBuf>,
    ) -> anyhow::Result<std::sync::Arc<Server>> {
        crate::start_server(cfg, config_path).await
    }
}

/// Bind all listeners and start background jobs using the API + embedded UI HTTP server
/// and Unix control socket.
pub async fn start_server(
    cfg: config::Config,
    config_path: Option<std::path::PathBuf>,
) -> anyhow::Result<std::sync::Arc<server::Server>> {
    let ui = warren_api::http_server::UiHandler {
        reserved: warren_ui::reserved,
        serve: warren_ui::serve,
    };
    warren_server::Server::start_with(cfg, config_path, warren_api::server_hooks(Some(ui))).await
}
