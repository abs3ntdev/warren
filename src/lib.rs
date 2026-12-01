//! splitdns: split-horizon DNS server with per-group blocking and traceable decisions.

pub mod blocking;
pub mod cache;
pub mod cli;
pub mod config;
pub mod control;
pub mod pipeline;
pub mod rewrite;
pub mod server;
pub mod temp_rules;
pub mod upstream;
