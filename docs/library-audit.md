# warren library audit (2026-12-02)

Read-only analysis. Versions from `cargo search` today. `cargo audit`: **no RUSTSEC vulnerabilities**, 1 warning (`pin-project-lite 0.2.18` is yanked, fix with `cargo update -p pin-project-lite`).

## Build facts

- `target/release/warren`: **54,008,360 bytes (~54 MB)**. Cargo.toml has **no `[profile.release]`** (no LTO, no strip, codegen-units=16, panic=unwind).
- cargo-bloat is not installed (`cargo install cargo-bloat` to get per-crate numbers). Expected top contributors, from the dependency graph: wasmtime + cranelift (by far the largest), wasmtime-wasi/wasi-http (+hyper), jsonschema (+regex/fancy-regex/url), hickory-proto, reqwest+rustls+ring, debug symbols (unstripped), zstd/liblzma C libs, clap.
- 413 packages in Cargo.lock.

### `cargo tree -d` (normal edges) duplicates

| Crate | Versions | Cause | Action |
|---|---|---|---|
| sha2 / digest / block-buffer / crypto-common / cpufeatures | 0.10 vs 0.11 | cranelift-codegen uses sha2 0.10, warren uses 0.11 | skip; or pin warren to `sha2 = "0.10"` to drop 5 dup crates (tiny cost) |
| hashbrown | 0.16 vs 0.17 | gimli (wasmtime) | skip, upstream |
| getrandom | 0.2 vs 0.4 | ring vs others | skip, upstream |
| syn | 2 vs 3 | proc macros (build-time only) | skip |
| wasm-encoder/wasmparser | same version twice (features) | wasmtime | skip |

## Prioritized findings

| # | Where | Current | Suggestion | Benefit | Effort | Rec |
|---|---|---|---|---|---|---|
| 1 | `Cargo.toml` (missing) | default release profile, 54 MB binary | add `[profile.release] lto="thin"` (or `"fat"`), `codegen-units=1`, `strip="symbols"`; keep `panic` default (wasmtime traps) | Expect roughly 40-60% smaller binary, a few % faster hot path. Not a crate change | S | **do** |
| 2 | `src/server.rs:289-320` | hand-rolled HTTP/1.1 server for `/health` and `/metrics`: one 2 KB `read`, `split_whitespace().nth(1)`, no keep-alive/HEAD/method check, partial reads break | `hyper 1.13` + `hyper-util` (already in the tree through wasmtime-wasi-http, so near-zero size cost), or `axum 0.8.9` if more endpoints are coming | Correct framing, slowloris resistance, query strings handled. Reuses existing deps | S-M | **do** (hyper) |
| 3 | `src/providers/docker.rs:52-80` | hand-rolled HTTP/1.0 over a unix socket plus a custom `dechunk` | `hyper 1.13` client over `tokio::net::UnixStream` (`hyperlocal 0.9` or ~20 lines with `hyper::client::conn::http1`) | Removes the fragile chunk decoder and string-based header parsing. Non-UTF8 bodies are safe | S | **do** |
| 4 | `src/metrics.rs:1-405` | hand-rolled Prometheus text exposition, a global `Mutex<State>` with BTreeMap label maps, and a histogram whose `observe` loops over all buckets | `prometheus-client 0.26` (OpenMetrics, typed families, atomic counters, no global lock), or `metrics 0.24` + `metrics-exporter-prometheus 0.19` | Removes the global mutex on the per-query path (`Metrics::query`). Correct escaping/format. Less code | M | **consider** (do it if profiling shows lock contention) |
| 5 | `Cargo.toml` `jsonschema 0.64` (used to validate config) | full JSON-Schema engine (regex, url, fancy-regex, ahash...) used only to check config against a schema we already generate with `schemars` | rely on serde `deny_unknown_fields` + typed errors (`serde_path_to_error 0.1`), keep schemars for editor schema output | Smaller binary and compile time. One less large dep | M | **consider** (keep if schema errors are a UX feature) |
| 6 | `zstd = "0.13"` | latest is 0.14.5 | bump to `zstd 0.14` | Maintenance | S | **do** |
| 7 | `src/upstream.rs:110-150` | global `Mutex<HashMap<String, Vec<(Box<dyn Conn>, Instant)>>>` pool for TCP/DoT; `pool_put` allocates `label.to_string()` per put; no pipelining | keep it small, but key by `Arc<str>`/upstream index. For real DoT/DoH pipelining consider `hickory-resolver 0.26` name servers / `hickory-proto` `DnsMultiplexer` | Fewer allocations. Multiplexing means fewer TLS handshakes | M-L | **consider** |
| 8 | `src/temp_rules.rs:149-175` | hand-rolled `parse_duration` (`1h30m`) | `humantime 2.4` (`parse_duration`, also `serde` via `humantime-serde 1.1`) | Fewer edge cases (overflow: `n * unit` can overflow u64 today), reusable in config | S | **consider** |
| 9 | `src/singleflight.rs` (108 lines) | `Mutex<HashMap<K, Shared<BoxFuture>>>` + spawned task | crates exist (`async_singleflight 0.5`, moka `get_with`/`try_get_with` which coalesces), but the current code already has the right semantics (detached so cancellation is safe, `in_flight` query) | Little | S | **skip** (well done, tiny) |
| 10 | `src/cache.rs` (moka 0.12 sync) | moka with TTL done manually (`stored_at`/`ttl` + stale serving) | `quick_cache 0.7` (S3-FIFO, lighter, faster gets, no background housekeeping thread) | Lower get latency and memory than moka. Moka's expiry policy isn't used anyway | S-M | **consider**, benchmark first |
| 11 | `src/alerts.rs:85-110` | hand-rolled dedupe + per-hour window rate limiter with two Mutexes | `governor 0.10` for the hourly quota. Dedupe map stays | Marginal | S | **skip** (low volume path) |
| 12 | `plugins/pg-querylog/src/pg.rs` (256 lines) | hand-rolled Postgres wire protocol + SCRAM-SHA-256/MD5 auth over WASI sockets | `postgres-protocol 0.6` (message framing + `authentication::sasl::ScramSha256`) works in wasm32-wasip2 without tokio | Removes security-sensitive SCRAM code you maintain yourself. Correct escaping/framing | M | **consider** |
| 13 | `plugins/pg-querylog/Cargo.toml` | `sha2 0.10`, `hmac 0.12`, `pbkdf2 0.12`, `md-5 0.10`, `getrandom 0.3` | `sha2 0.11`, `hmac 0.13`, `pbkdf2 0.13`, `md-5 0.11`, `getrandom 0.4` (bump together, RustCrypto 0.11 digest line) | Maintenance, matches host | S | **do** |
| 14 | `src/import/zone.rs` | byte scanning of Technitium's binary zone files for embedded RRs | hickory-proto `BinDecoder`/`Record::read` could decode the found RR candidates | Format is undocumented, so a heuristic scan is unavoidable. A library saves little | S | **skip** |
| 15 | `src/blocking/set.rs` (hash `step`/`finish`, suffix walk, compact table) | hand-rolled suffix-incremental hash (8-byte chunks, murmur3 fmix64 finalizer) + packed open-addressing table, benched against `fst` in `benches/blocking.rs` | Alternatives considered: `foldhash 0.2`/`rapidhash 4`/`ahash` (cannot hash per-label incrementally, which the suffix walk needs, so each suffix would be rehashed: O(labels²)), `fst` (already benched and slower for point lookups), `hashbrown` (larger per-entry memory) | None demonstrated as fast or as compact | — | **skip (keep hand-rolled)** per constraint |
| 16 | `src/blocking/fetch.rs` | flate2 `MultiGzDecoder`, `liblzma`, `zstd` with `read_capped` | fine. Optionally `flate2` with `zlib-rs` backend (`default-features=false, features=["zlib-rs"]`) for faster pure-Rust inflate | Faster gzip, pure Rust | S | **consider** |
| 17 | `src/config.rs:457-480` jsonc-parser 0.34 | already a library, latest | — | — | — | **skip** |
| 18 | DNS wire (`hickory-proto 0.26.4`) | already latest; cache serialization (`src/cache.rs:175-190`) is a small custom binary format | could use `postcard 1` + serde, but the format is 15 lines and stable | Little | S | **skip** |
| 19 | `reqwest 0.13`, `rustls 0.23`+`ring`, `wasmtime 51`, `clap 4.6`, `ipnet 2.12`, `idna 1`, `arc-swap 1.9.5`, `moka 0.12.16`, `tracing`, `schemars 1.2`, `wit-bindgen 0.63`, `wstd 0.6` | current | Optionally switch rustls provider to `aws-lc-rs` (faster TLS, but C build dependency) | — | — | **skip** |
| 20 | `cargo update` | `pin-project-lite 0.2.18` yanked | `cargo update -p pin-project-lite` | Hygiene | S | **do** |

## Notes

- Cron/timers: refresh loops (`server.rs:330-365`, `providers/*.rs`, `plugins/blocklist.rs:235`) use `tokio::time::sleep` in `select!`. `tokio::time::interval` with `MissedTickBehavior::Delay` would avoid drift, but this is cosmetic. Skip.
- CLI uses clap derive. IP nets use ipnet. Hashing for integrity uses sha2+hex. All appropriate.
- Retries/backoff: no generic retry code found worth replacing (`upstream.rs:333` is a test sleep).
