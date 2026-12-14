//! Network listeners (UDP/TCP DNS, encrypted TLS), background jobs, cluster drift & config sync,
//! config snapshots, dynamic rewrite providers, and server lifecycle.

pub mod cluster;
pub mod config_sync;
pub mod providers;
pub mod readiness;
pub mod server;
pub mod snapshot;

pub use server::{
    ControlServerHook, HttpServerHook, Server, ServerHooks, SseEvent, render_metrics_with,
};
