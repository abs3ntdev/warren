//! Core DNS data structures for warren: rewrites, temporary rules, response cache,
//! per-client rate limiting, singleflight coalescing, adaptive blocked TTLs,
//! provider state/cache, local query log, and query log sinks.

pub mod adaptive;
pub mod cache;
pub mod log_sinks;
pub mod provider_state;
pub mod querylog;
pub mod ratelimit;
pub mod rewrite;
pub mod singleflight;
pub mod temp_rules;
