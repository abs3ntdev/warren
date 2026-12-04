//! warren: split-horizon DNS server with per-group blocking and traceable decisions.

pub mod alerts;
pub mod api;
pub mod blocking;
pub mod build;
pub mod bypass;
pub mod cache;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod config_sync;
pub mod control;
pub mod import;
pub mod metrics;
pub mod pipeline;
pub mod plugins;
pub mod providers;
pub mod ratelimit;
pub mod rewrite;
pub mod search_leak;
pub mod server;
pub mod singleflight;
pub mod snapshot;
pub mod temp_rules;
pub mod tls_listen;
pub mod ui;
pub mod upstream;
