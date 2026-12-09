# AGENTS.md

warren (formerly splitdns) is a Rust DNS server (replacing Technitium) managed by agents through a CLI with `--json`, a Unix control socket and JSONC config in git. Read `SPEC.md` for the roadmap, but use current source and this file for implemented architecture: the server includes the core resolver, background query logging, plugins and the embedded web UI.

## Build and test

```sh
cargo fmt --all -- --check
cargo build
cargo clippy --all-targets -- -D warnings
cargo test                      # unit + e2e (tests/e2e.rs starts real servers on random ports)
cargo check -p warren-<crate>   # fast incremental check for one crate (skips wasmtime for non-plugin crates)
cargo test -p warren-<crate>    # fast isolated unit tests for one crate
```

All four must pass before committing. Formatting-only sweeps belong in a separate mechanical commit. Use conventional commits (`feat:`, `fix:`, `test:`, `docs:`...).

E2E tests use fake UDP upstreams on 127.0.0.1 and never touch the network. Keep it that way. Exception:
`tests/bg_plugins.rs::pg_querylog_writes_rows_and_prunes` starts `postgres:17-alpine` via docker (prints SKIPPED
and passes when docker is unavailable).

`tests/plugins.rs` builds `plugins/pangolin` and `tests/plugins/misbehave` for `wasm32-wasip2` with a nested
`cargo build` (first run ~10 s), so `rustup target add wasm32-wasip2` is required. Set
`WARREN_TEST_PLUGINS_DIR=<dir with pangolin.wasm, misbehave.wasm>` to use prebuilt components instead.

## CLI

| Command | What it does |
|---|---|
| `warren -c <cfg> serve` | Run the server. SIGHUP reloads config, SIGTERM/Ctrl-C persists cache and exits. |
| `warren -c <cfg> validate [path] [--json]` | Parse + validate config (file, or directory of `*.jsonc` / `*.json`). Errors are `file:line:col: message`. |
| `warren schema [-o path]` | Print / write the config JSON Schema (draft 2020-12, descriptions from doc comments). |
| `warren explain <name> [--client IP] [-t TYPE] [--json]` | Run the pipeline for `name` as `client` and print each stage's decision. |
| `warren why <name> [--client IP] [-t TYPE] [--json]` | `explain` plus a one-line verdict and, for blocks, a suggestion like `warren allow <name> --for 1h --group G`. |
| `warren test <spec> [--json]` | Run declarative JSONC DNS contract tests offline against the config. |
| `warren triage --client <ip> [--since 5m] [--limit 10] [--json]` | Diagnose recent DNS blocks for a client and rank likely breakage culprits. |
| `warren mcp [--allow-writes]` | Run a native MCP server over stdio (newline-delimited JSON-RPC 2.0); `--allow-writes` exposes mutating temp-rule and rollback tools. |
| `warren top [--client IP] [--blocked] [--since 1h] [--limit 10] [--plugin insights]` | Busiest clients with top / top-blocked domains, qpm and new-domain rate. Sugar for `plugin call insights top` (needs the `insights` plugin). |
| `warren ping` | Check that the running server responds on the control socket (exits 0 on pong, 1 otherwise). |
| `warren reload` | Ask the running server to reload config. |
| `warren stats` | Cache/list/rewrite stats (JSON). |
| `warren upstreams` | Upstream scoreboard: score, breaker state, EWMA latency/error/timeout/divergence. |
| `warren blocklist stats [--json]` | Compiled blocklist table: raw / unique / pruned / stored, per-list unique contribution and skipped lines by reason, table / arena / mask bytes, build ms. |
| `warren import-technitium <dir> [-o out.jsonc]` | Convert a Technitium appdata dir to JSONC (see Ops below). |
| `warren import-pihole <dir> [-o out.jsonc]` | Convert a Pi-hole v5/v6 config dir (`pihole.toml`, `custom.list`, `adlists.list`) to JSONC. |
| `warren import-adguard <path> [-o out.jsonc]` | Convert an `AdGuardHome.yaml` file (or dir containing it) to JSONC. |
| `warren import-adguard-upstreams <file> [--bootstrap-server IP]...` | Convert a local AdGuard upstream rule file into a validated configuration snippet. |
| `warren allow\|block <domain> [--for 1h] [--group G] [--reason ..]` | Expiring temp rule (suffix match, all groups by default). Persisted in `state_dir/temp_rules.json`. |
| `warren temp list` / `temp remove <id>` | List / delete live temp rules. |
| `warren snapshots` | Stored config snapshots, newest first (`id`, `created_at`, `hash`, `reason`). |
| `warren history [-n 20]` | Config versions recorded by the `config-history` plugin, newest first. |
| `warren rollback [id]` | Restore a snapshot's files into the config path and reload. Default: newest snapshot whose hash differs from the running config. |
| `warren diff <candidate> [--top 1000] [--format json\|markdown]` | Compare answers for the top-N queried names against `candidate` (file or dir), formatted as JSON (default) or Markdown (PR summary); non-path args diff `config-history` revisions. |
| `warren plugin list` / `plugin info <name>` | WASM plugins: state, rule count, module sha256, last load error; `info` adds api version, exported hooks, filters, breaker state, limits, capabilities and the plugin's config schema. |
| `warren plugin verify <path> [--plugin-config json] [--sha256 hex]` | Offline load + `init` of a component: API version, hooks, filters, sha256. |
| `warren plugin pull <oci-ref> [--sha256 hex]` | Anonymous OCI pull into `state_dir/plugins/store/`; prints the `source` + `sha256` for the config. |
| `warren plugin call <name> <method> [json]` | Plugin `control.call` (JSON in/out), e.g. `pg-querylog stats`. |
| `warren user add\|passwd\|remove\|list <name> [--role admin\|read] [--password-stdin]` | Local web UI users in `api.users` (argon2id). Edits the config file in place (comments kept, validated first), password from the tty (no echo) or stdin. Then `warren reload`. |
| `warren notify-state MASTER\|BACKUP\|FAULT\|STOP` | keepalived notify hook: records `warren_vrrp_state` on the server (persisted in `state_dir/vrrp_state.json`, restored on start) and sends an ntfy alert. |
| `warren zone list\|show\|check\|export\|transfer\|notify\|dnssec ds\|sign\|rollover` | Manage authoritative DNS zones: list/inspect live zones, validate BIND zone files offline (`check <file> --origin <name>`), export BIND text, trigger secondary AXFR/IXFR, send RFC 1996 `NOTIFY`, and view registrar `DS` records, re-sign, or roll ZSK/KSK (`--kind zsk\|ksk`). |

`--socket PATH` (or `WARREN_SOCKET`) overrides the control socket, otherwise it is read from `server.control_socket` in the config. `WARREN_CONFIG` overrides `-c`. Logging: `RUST_LOG=debug`.

## Control socket

Newline-delimited JSON-RPC 2.0 on a Unix socket. Methods: `ping`, `stats`, `reload`, `explain {name, qtype?, client?}`, `cache.flush`, `cache.save`, `lists.refresh`, `blocklist.stats`, `rewrites.lookup {name}`, `temp.add {domain, action: allow|block, group?, ttl_secs, reason?}`, `temp.list`, `temp.remove {id}`, `snapshots.list`, `snapshots.rollback {id?}`, `top {limit?}`, `diff {config: <jsonc text>, limit?}`, `zones.list`, `zones.show {name}`, `zones.export {name}`, `zones.transfer {name}`, `zones.notify {name}`, `zones.dnssec.status {name}`, `zones.dnssec.sign {name}`, `zones.dnssec.rollover {name, kind}`.

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"explain","params":{"name":"app.asdf.cafe","client":"192.168.0.5"}}' | socat - UNIX-CONNECT:/var/lib/warren/control.sock
```

HTTP on `server.http_listen`: `GET /health` (JSON incl. `config_hash`, `providers`, `version`; `503` + `status: degraded` + `reason` when every upstream is down per `health {upstream_failures: 3, upstream_down_secs: 30}`, computed from the upstream scoreboard's `failing_since` only on request, zero query-path cost), `GET /metrics` (Prometheus) and `GET /plugins/<name>/<method>?k=v` (`GET`-only, `405` otherwise; restricted to `read_allowed()` methods, `403` otherwise; requires `Authorization: Bearer <token>` (`401`) whenever management API auth is enabled; calls plugin `control.call(method, {"k": "v"})`, JSON; `404` unknown plugin, `400` plugin error), e.g. `/plugins/insights/summary?since=1h` for a Grafana JSON/Infinity datasource.
Every other path on `http_listen` is the embedded web UI (`src/ui.rs`, rust-embed of `ui/build`, chosen by `build.rs`; a placeholder page when `ui/build` is missing so `cargo test` needs no node): GET/HEAD files with mime types, `/_app/immutable/*` cached for a year, everything else `no-cache`, unknown route-like paths get `index.html`, missing assets (`/_app/*` or a known file extension) 404. `api.ui: false` disables UI serving at runtime without removing embedded assets or disabling the API, health or metrics endpoints. This runtime toggle is the accepted deployment control, and no build-time UI exclusion feature is required. Build the UI first (`just ui`) for a real bundle; the Dockerfile and CI do.
Control method `vrrp.state {state}` backs `notify-state`.

## Pipeline (`crates/warren-pipeline/src/lib.rs`)

Every stage appends a `TraceStep {stage, decision, rule, detail}`. `decided_by` names the stage that produced the answer.

1. `acl`: drop clients outside `acl.allow`, ANY queries, malformed/non-query opcodes.
2. `temp_rules`: expiring allow/block per group and optional client IP (`src/temp_rules.rs`). Domain `*` = pause blocking (global / group / client). Empty store = one atomic load. `acl.deny` drops listed clients in stage 1.
3. `authoritative`: hosted `Primary`, `Secondary`, and `Stub` zones (`zones[]`) with RFC 1034/4592 resolution, `ANAME`/`ALIAS` apex flattening (`MAX_ANAME_DEPTH = 4`), and split-horizon `views[]`/`clients` scoping (longest CIDR prefix wins). Also dispatches RFC 2136 dynamic `UPDATE`, RFC 1996 `NOTIFY`, and `AXFR`/`IXFR`/RFC 9103 XoT transfers. Zero-cost `AtomicBool` fast path when no zones are enabled.
4. `rewrite`: most specific wins (exact > longer wildcard > shorter). `answer` IPs, static `CNAME`/`TXT`/`MX`/`SRV`/`PTR`/`CAA` records, or `action = "upstream"` to punch a hole in a wildcard. Ties go to the earliest registered provider (`static` first).
5. `forwarder`: conditional forwarding by zone suffix (longest zone wins). Forwarded names skip blocking and rebinding.
6. `blocking`: client -> group by `client_ids` (DoH/DoT/DoQ) or longest CIDR match; group `allow` > `block` > lists (or allowlist mode with `groups[].default_action: block`), plus `groups[].audit_lists` shadow mode (log/count hits without blocking), `groups[].safesearch` (VIP CNAME redirection), `groups[].block_qtypes` (empty NODATA), and `blocking.icloud_private_relay` (NXDOMAIN for `mask.icloud.com` / `mask-h2.icloud.com`). Suffix matching. Configurable block response modes (`blocking.response_mode` / `groups[].response_mode`: `nxdomain`, `zero_ip`, `nodata`, `refused`, `custom_ip` + `response_ip`) and optional RFC 8914 EDE (`blocking.ede`). Default NXDOMAIN uses SOA TTL `blocking.nxdomain_ttl` (alias `blocked_ttl`), overridden per group by `groups[].blocked_ttl`, raised by `blocking.adaptive_ttl {threshold_per_hour, ttl, max_entries}` for (client, name) pairs blocked more than N times an hour. `src/blocking/adaptive.rs`: counted on the log drain thread (needs a query-log plugin), storms published as an ArcSwap set read only in the cold `blocked_ttl_slow`. The blocked path calls out-of-line `nxdomain_blocked`, which reads one precomputed `fixed_blocked_ttl` when no override is set. Metrics `warren_blocked_ttl_extended_total`, `warren_blocked_ttl_hot_pairs`. Cachegrind vs e6ef9eb: default 14,724.00 -> 14,724.67, blocking_group 22,712.99 -> 22,350.99.
7. `cache` then `upstream`: quick_cache cache with resolver-managed TTL, serve-stale and prefetch (background refresh when stale or near expiry). Upstreams (`udp://`, `tcp://`, `tls://ip:853#sni`, `https://ip[:port]/path[#dns-name]`, `h3://`, `quic://`, supported `sdns://` stamps) follow the configured strategy (`race_all`, `fastest_n`, or `strict_order`), with named `upstream.pools` assignable per group (`groups[].upstream`) and optional RFC 7871 EDNS Client Subnet (`upstream.ecs`). Explicit `bootstrap_servers` resolve named endpoints, never the normal resolver pipeline. Optional `fallback_servers` get a separate timeout only on primary-tier failure, not NXDOMAIN/NODATA or a conditional-forwarder failure. Cache policy/capacity changes on reload publish a fresh cache generation with reset cache counters; unchanged policy retains warm entries. In-flight requests keep their old generation and cannot refill its replacement. The background persister follows runtime enable/persist/interval changes; manual save remains explicit.
8. `rebinding`: strip private A/AAAA from upstream answers unless name is under `rebinding.private_domains`.

## Layout (15-crate Cargo workspace)

The repository is a 15-crate Cargo workspace: 14 library crates under `crates/warren-*` plus the thin root `warren` binary/re-export crate (`src/main.rs`, `src/lib.rs`, `src/cli.rs`, `src/mcp.rs`). Use `cargo check -p warren-<crate>` and `cargo test -p warren-<crate>` for fast isolated iteration (non-plugin crates do not compile `wasmtime`).

| Crate | Path | Responsibility |
|---|---|---|
| `warren` (root) | `src/` | Thin binary entrypoint (`main.rs`), CLI (`cli.rs`), MCP stdio server (`mcp.rs`), and crate re-exports (`lib.rs`) |
| `warren-config` | `crates/warren-config/` | JSONC config structs (`deny_unknown_fields` + schemars), directory merging, CST editor (`edit.rs`), catalog/services, validation, `search_leak`, `upstream_spec` |
| `warren-observability` | `crates/warren-observability/` | Prometheus metrics (`metrics.rs`), trace/log/SSE events (`events.rs`), alerts (`alerts.rs`), build identity (`build.rs`) |
| `warren-dns-data` | `crates/warren-dns-data/` | Hot-path DNS data stores: `cache` (quick_cache + persistence + predictive prefetch), `rewrite`, `temp_rules`, `ratelimit`, `adaptive`, `querylog`, `singleflight`, `log_sinks`, `provider_state` |
| `warren-blocking` | `crates/warren-blocking/` | Compiled blocklist table (`set.rs`), list parsers/fetchers (`parse.rs`, `fetch.rs`), built-in encrypted-DNS list, overlap & impact analysis (`impact.rs`) |
| `warren-zones` | `crates/warren-zones/` | Authoritative DNS (`Primary`/`Secondary`/`Stub`), BIND parser (`bind.rs`), TSIG (`tsig.rs`), dynamic `UPDATE` (`update.rs`), `AXFR`/`IXFR`/XoT/`NOTIFY` (`transfer.rs`), DNSSEC (`dnssec.rs`) |
| `warren-upstream` | `crates/warren-upstream/` | Upstream transports (UDP/TCP/DoT/DoH/H3/DoQ/DNSCrypt/stamps), racing/scoreboard (`score.rs`), DNSSEC health checks (`dnssec.rs`), native recursive resolver (`recursor.rs`) |
| `warren-pipeline` | `crates/warren-pipeline/` | `Resolver`, ordered resolution pipeline, zero-parse sync wire fast path (`try_handle_bytes_sync`), declarative contract test runner (`contract_test.rs`) |
| `warren-plugins` | `crates/warren-plugins/` | WASM plugin host (`wasmtime`), hot/bg hooks, OCI pull, TLS pins, spool, blocklist source adapter (`wit/`, `plugins/`, `sdk/`) |
| `warren-tls` | `crates/warren-tls/` | Encrypted client listeners (DoT/DoH/DoQ), `CertStore`, ACME DNS-01 (`acme.rs`) |
| `warren-server` | `crates/warren-server/` | `Server` lifecycle, UDP/TCP listeners (incl. inline sync UDP fast path & Linux `IP_PKTINFO`), built-in `providers/` (Pangolin/Docker), `cluster.rs`, `config_sync.rs`, `snapshot.rs` |
| `warren-auth` | `crates/warren-auth/` | API auth: static tokens, local argon2id users, stateless HMAC sessions, login lockout (`auth.rs`), OIDC (`oidc.rs`) |
| `warren-ui` | `crates/warren-ui/` | Embedded web UI (`rust-embed` of `ui/build` with placeholder fallback when unbuilt) |
| `warren-api` | `crates/warren-api/` | HTTP management API (`/api/v1/*`, `/health`, `/metrics`), Unix control socket (`control.rs`), diagnostics, backups, settings, zones/plugins/bypass/impact handlers |
| `warren-import` | `crates/warren-import/` | Offline config importers: Technitium (`lib.rs`, `zone.rs`), Pi-hole (`pihole.rs`), AdGuard (`adguard.rs`) |

Key module notes:

- `crates/warren-config/src/lib.rs`: config structs (serde `deny_unknown_fields` + schemars; top-level `$schema` key allowed), JSONC parsing via `jsonc-parser` (comments + trailing commas only), directory merging (objects merge, arrays concatenate), validation, `to_jsonc` writer (`$schema` first, `//` header).
- `crates/warren-plugins/src/`: WASM plugin host (see WASM plugins below). `wit/`: plugin interface. `plugins/`: reference plugins (separate crates).
- `crates/warren-dns-data/src/rewrite.rs`: `RewriteProvider` trait, `RewriteStore`, `RewriteSink`. Pangolin/Docker providers implement `RewriteProvider` and call `sink.publish(rules)` with full snapshots; start them with `RewriteStore::spawn`.
- `crates/warren-zones/src/`: authoritative DNS server. `lib.rs` (`ZoneStore` with `AtomicBool` fast path, Primary/Secondary/Stub zones, split-horizon `views`/`clients`, `ANAME` flattening, IXFR delta journal), `bind.rs` (BIND master zone parser/formatter incl. `ANAME`), `tsig.rs` (RFC 8945 HMAC-SHA256/384/512 TSIG verification/signing), `update.rs` (RFC 2136 dynamic `UPDATE` + atomic zone file writes), `transfer.rs` (RFC 1995/1996/5936/9103 `AXFR`/`IXFR`/XoT/`NOTIFY`), `dnssec.rs` (online ECDSA P-256/P-384 & Ed25519 signing, NSEC/NSEC3, KSK/ZSK rollovers, registrar `DS`). Management API: `crates/warren-api/src/zones.rs` (`/api/v1/zones`, `/api/v1/tsig`).
- `crates/warren-blocking/src/lib.rs`: groups, URL fetch (raw body cached in `state_dir/lists/`), and the compiled table: every list plus group `allow`/`block` merged into one `blocking::set::CompiledSet` (u64 fingerprint slots + byte arena + deduped per-source masks), swapped atomically via ArcSwap and rebuilt in `spawn_blocking`. `parse.rs`: list formats (`format`, default auto). `fetch.rs`: gzip/zstd/xz decode, `max_bytes` cap. Bench: `WARREN_BENCH_LISTS=dir cargo bench --bench blocking`.
- `crates/warren-blocking/src/impact.rs` + `crates/warren-api/src/impact.rs`: impact preview ("what would this break?", `/api/v1/blocklists/impact`). A candidate `Blocker` (live lists copied + the change) and the live one are both asked via `Blocker::check` for every distinct `(client, qname)` from pg-querylog `pairs`; async job (progress, cancel, 10 min cache) off the DNS path. Test: `tests/bg_plugins.rs::pg_blocklist_impact_replays_history` (docker Postgres).
- `crates/warren-dns-data/src/cache.rs`: cache, persistence to `state_dir/cache.bin` (periodic + on shutdown, loaded at startup).
- `crates/warren-upstream/src/lib.rs`: UDP (TCP fallback on TC), TCP, DoT, DoH (RFC 8484 POST), forced HTTP/3, DoQ, supported DNS stamps and racing.
- `crates/warren-upstream/src/dnssec.rs`: background `upstream.dnssec_check` (default on, every 600 s, first after 30 s). Asks each upstream directly (not via race/scoreboard) for `names` with DO=1 (expects AD) and `bad_names` (default `dnssec-failed.org.`, expects SERVFAIL). Per upstream `validates` true/false/null, `checked_at`, `detail`, `regressed` (validated before, not now: `warn!` + `warren_upstream_dnssec_regressions_total`). Exposed as `dnssec` on `/api/v1/upstreams` rows and `warren_upstream_dnssec_*`. `penalize` (default off) multiplies the `fastest_n` score by `penalty`; the hot `select` path pays one relaxed atomic load when off.
- `crates/warren-upstream/src/recursor.rs`: native iterative recursive resolver (`upstream.mode = "recursive"`, backed by `hickory-resolver` `Recursor` with relaxed QNAME minimization, root/TLD priming, and IPv4-only auto-detect) with local cryptographic DNSSEC validation, cross-zone CNAME negative revalidation, RFC 4035/6840 provably-insecure `DS` fallback, lock-free `RecursorSnapshot` (`GET /api/v1/recursor`), and Prometheus metrics (`warren_recursor_queries_total`, `warren_recursor_dnssec_total{outcome}`, `warren_recursor_cname_revalidated_total`, `warren_recursor_timeouts_total`, `warren_recursor_errors_total`, `warren_recursor_primed`, `warren_recursor_ipv4_only`).
- `crates/warren-dns-data/src/ratelimit.rs`: per-client token bucket (`ratelimit`, default OFF, 200 qps, burst 400, `action` drop|refused|truncate). RFC 1918/loopback/link-local/ULA clients skip it unless `limit_private` (100.64.0.0/10 tailnet is limited); `exempt` CIDRs + literal-IP `cluster.peers` always skip. Lock-free: fixed table of `max_clients` slots (power of two), 4 probes, packed `AtomicU64` (tokens in 1/1000 units, 32-bit coarse ms tick via CLOCK_MONOTONIC_COARSE) updated by CAS; eviction takes the longest-idle probe slot. Each listener (UDP, TCP, DoT, DoH, DoQ) checks `ratelimit().enabled()` and then calls `Resolver::handle_bytes_limited`, else plain `handle_bytes` (byte-identical to no limiter), so all are covered (none exempt); `truncate` (TC=1) is UDP only, stream transports get REFUSED (`drop`: DoH 403, DoQ stream reset). Warn log at most 1/min/client. `GET /api/v1/ratelimit`, `warren_ratelimit_*` (per-client top 20). Internal paths (`explain`, plugin `dns.resolve`, `diff`) are not limited. Cost (cachegrind instr/lookup, `handle_bytes`, base 14,723 @1ecca83): off +3, on+public about +1,170 (limited path incl. extra async layer). Measure: `WARREN_LOOKUP_ITERS=N target/release/deps/lookup-* <default|rl_off_public|rl_on_public>` under `valgrind --tool=cachegrind` at two N.
- `crates/warren-server/src/server.rs`: listeners (with inline synchronous UDP fast path via `try_handle_bytes_sync` + non-blocking `try_send_to` / `try_send_with_pktinfo`), `/health`, `server.nsid` (RFC 5001 NSID), background list refresh, cache persistence, and the built-in local `querylog` (`crates/warren-dns-data/src/querylog.rs`: bounded ring buffer with optional `state_dir/querylog.jsonl` persistence and `PrivacyFilter` for `exclude_clients`, `exclude_domains`, and `anonymize_client_ip`, applied to both local and plugin query logs).
- `crates/warren-tls/src/lib.rs`: `server.tls` encrypted client listeners: DoT (`dot_listen`), DoH (`doh_listen` + `doh_path`, GET/POST, HTTP/1.1 + h2 via hyper-util auto, `Cache-Control: max-age=<min ttl>`, ACL drop -> 403) and DoQ (`doq_listen`, quinn, ALPN `doq`, one query per stream). Client IP for ACL/groups is the real peer (or right-to-left `X-Forwarded-For` on DoH from `server.tls.trusted_proxies`). Optional `server.tls.client_id` extracts per-client IDs from DoH `/dns-query/<id>` or DoT/DoQ wildcard SNI for `groups[].client_ids`, and `server.tls.ddr` answers RFC 9462 `_dns.resolver.arpa` SVCB queries. Optional `tls.acl` filters before the handshake. Certs in a shared `CertStore` (ArcSwap resolver): `cert_file`/`key_file` polled every 10 s, or `acme` (`crates/warren-tls/src/acme.rs`, instant-acme DNS-01 via Cloudflare, token read from the env var named in `cloudflare.api_token_env`, files in `state_dir/acme/` 0600, renew `renew_before_days` (30) before expiry, failure -> ntfy `acme:renew` with backoff). Metric `warren_client_requests_total{protocol=udp|tcp|dot|doh|doq}`. Tests: `tests/encrypted.rs` (self-signed round trips), `warren_tls::acme::tests` (mock ACME CA + mock Cloudflare; `WARREN_ACME_TEST_DOMAIN` + `WARREN_ACME_TEST_CF_TOKEN` runs a real LE staging issuance).
- `crates/warren-auth/src/auth.rs` + `crates/warren-auth/src/oidc.rs`: API auth. Static `api.tokens` (unchanged, for automation/peer sync), local `api.users` (argon2id, `warren user`), OIDC (`api.oidc`, `openidconnect` crate: code + PKCE + nonce + state, discovery, JWKS). Sessions are stateless HMAC-signed bearer tokens (`ws1.`), key from `api.session_secret` (shared file = valid on both nodes; unset = random per process). OIDC flow state and the callback -> SPA hand-off use signed HttpOnly SameSite=Lax cookies scoped to `/api/v1/auth/oidc`; the API itself never authenticates by cookie. Login lockout per (IP, user) in `auth::LoginLimiter`. Docs: `docs/API.md` "Authentication" + "Pocket ID". Tests: `warren_auth::auth::tests`, `warren_auth::oidc::tests`, `warren_api::tests::local_users_login_and_lockout`, `tests/oidc.rs` (mock OpenID provider), `ui/e2e/login.spec.ts`.
- `crates/warren-api/src/control.rs`: control socket server + client. `src/cli.rs`: clap CLI.
- `examples/config.jsonc`: mirrors the production Technitium setup. `examples/warren.schema.json` is generated: after changing any config struct or doc comment run `cargo run -- schema -o examples/warren.schema.json` (`tests/ops.rs::schema_file_is_up_to_date` enforces it).

## Rewrite providers (src/providers/)

Configured under `providers.pangolin` and `providers.docker` (each object opt-in; `"enabled": false` disables). Exact-name ties: `static` > `pangolin` > `docker`; a more specific pattern always wins over a wildcard, whatever the provider. The `rewrite` trace step's `rule` is `<provider>:<pattern>`.

- **pangolin** (`pangolin.rs`): polls `GET {endpoint}/v1/org/{org_id}/resources` (paginated, Bearer key) every `refresh_secs`. API key comes from `api_key_file` or env `api_key_env` (default `PANGOLIN_API_KEY`); never put it in config. Resources with a site/target named in `sites` (default `Home`, `Home Host`) answer `local_answer` (Caddy 192.168.0.229); others get `action = upstream`. On failure the last-good snapshot stays and status goes `stale`.
- **docker** (`docker.rs`): `GET /containers/json` filtered by `network` (default `shipyard`) over unix `socket`. Name = label `warren.host` or container name lowercased, plus `.suffix`. Optional `caddy_map_out` writes a `map {host} {local_services}` snippet (host -> container name) atomically when it changes. Each refresh also lists all containers (unfiltered) and publishes client attribution (`attributions()`, ArcSwap): container IPs map to the container name, bridge gateways (e.g. 172.19.0.1) to `docker (bridge <network>)` with the containers behind them. Served at `GET /clients/attribution`; the UI uses it as a fallback for client names (devices plugin names win).
- **Disk cache** (`cache.rs`, shared by both): after each successful refresh the rules are written atomically (tmp + rename, only when changed) to `state_dir/providers/<name>.json` as `{version, fetched_at, key_hash, rules}`. `key_hash` is FNV of the source identity (pangolin: endpoint + org_id, docker: socket + network + suffix). On start the file is published before the first fetch; files with unknown version, mismatched hash, bad JSON or older than optional `cache_max_age_secs` (default: no expiry) are ignored with a warning.
- Status (`state` ok/cached/stale/error/starting, `rules`, `last_error`, `cached_at_unix`, timestamps) is in `GET /health` under `providers` and in `Server::providers`. `cached` = serving the disk snapshot before any live success, `stale` = a fetch failed while serving last-good or cached rules. Metrics: `warren_provider_cache_loaded`, `warren_provider_cache_age_seconds`.
- Tests (`tests/providers.rs`) mock Pangolin over local HTTP and Docker over a unix socket. Never point tests at real Pangolin/Docker.

## WASM plugins (src/plugins/, wit/, plugins/)

Two WIT packages: `wit/warren-plugin.wit` (`warren:plugin@0.1.0`, phase 1 `rule-provider`: `config-schema`, `init`,
`refresh`) and `wit/v0.2/warren-plugin.wit` (`warren:plugin@0.2.0`: `lifecycle` + `rules` + hot hooks
`request-filter`, `request-resolve`, `request-block`, `response-post`; imports `host` incl. `alert`/`node`, `kv`, `dns`).
`runtime::load_any` compiles the component and picks v0.2 when it exports `warren:plugin/lifecycle@0.2.0`, else v0.1;
both become `runtime::Loaded`. Do not edit the v0.1 WIT (existing plugins depend on it); evolve v0.2.

- `hot.rs` (v0.2): per-interface `GuestIndices` resolved once, a pool of initialized instances (`limits.instances`),
  epoch deadline `limits.hot_timeout_us` (engine epoch tick is 1 ms), `failure` policy, per-hook consecutive-failure
  breaker (`limits.breaker_failures`/`breaker_secs`, alert + `warren_plugin_breaker_trips_total`). `Filters` from `init`
  are checked before entering WASM (`warren_plugin_filtered_total`). wasi:sockets go through `socket_addr_check` against
  `capabilities.allow_net` (`net.rs` `NetAllow`: IP literals + live addresses of names; names resolve at load and on
  the additive `net.resolve` import, bg hooks only, 30 s TTL, system resolver, never the pipeline). `dns.resolve` -> `HostServices` (server.rs `PluginServices`) ->
  `Resolver::resolve_for_plugin`, which runs the pipeline with plugins disabled (recursion guard).
- Pipeline (`pipeline.rs`): `handle` -> `handle_with(plugins)` -> `handle_core` + `plugin_post`. Order: ACL ->
  request.filter -> temp rules -> authoritative -> rewrites -> request.resolve -> forwarders -> request.block -> built-in blocking ->
  cache/upstream -> rebinding -> response.post. Plugin steps use `Stage::Plugin` with `rule = plugin:<name>:<hook>`;
  failures add `error_fail_open` steps or decide `servfail` (fail_closed). The hot set is `Resolver::plugin_hot_set()`
  (an `Arc<Vec<..>>` swapped by `PluginManager::apply`; sandboxes used by `diff` never run plugins).

- `config.rs`: `plugins: [...]` entries (`name`, `path`, `sha256`, `enabled`, `hooks.rules.{interval_secs,cache_max_age_secs}`,
  `capabilities.{allow_http,kv}`, `secrets.<k>.{file|env}`, `limits.{memory_mb,bg_timeout_ms,control_timeout_ms,fuel}`, `config`), all `deny_unknown_fields`.
  Relative `path` / secret files resolve against the config dir. `config` is validated against the plugin's own `config-schema` at load.
- `runtime.rs`: one shared wasmtime engine (fuel + epoch interruption, 1 ms epoch thread). Every call
  instantiates a fresh store (`init` then `refresh`), with a memory limit, optional fuel and a wall-clock deadline (epoch trap for CPU,
  tokio timeout for awaited I/O). WASI is linked with no dirs/env/args and TCP/UDP/name lookup disabled. `wasi:http` goes through
  `AllowList::send_request`, which denies any authority not in `allow_http` (`host` = any port, `host:port` = exact); denials are logged and added to the call error.
  Compiled components are cached at `state_dir/plugins/.modules/<sha256>-<engine hash>.cwasm`. kv is a JSON map in `state_dir/plugins/<name>/kv.json`.
- `mod.rs` (`PluginManager`): rules publish as provider `plugin:<name>`, registered after the built-ins, so exact ties go
  `static` > `pangolin` > `docker` > plugins (config order). It reuses `providers::cache::SnapshotCache` (`state_dir/providers/plugin-<name>.json`,
  key = name + config JSON) and `ProviderStatuses` (so `/health`, `warren_provider_*` and provider alerts work). Cached rules are published
  before the first load. `apply()` runs at start and on every reload (reload awaits it): unchanged plugins (same config + same file sha) keep running,
  changed ones are loaded fresh and swapped only on success, and a failed load keeps the previous instance (`load_error` in `plugin list`). Removed plugins withdraw their rules.
- Metrics: `warren_plugin_calls_total{plugin,hook,result=ok|error|timeout|fuel}`, `warren_plugin_call_duration_seconds`, and plugin-emitted
  `warren_plugin_<name>_total{plugin,..}` (counter) / `warren_plugin_<name>{plugin,..}` (gauge).
- Reference plugin `plugins/pangolin` (standalone crate, `wit-bindgen` + `wstd`, `wasm32-wasip2`) mirrors `src/providers/pangolin.rs`; API key from
  secret `api_key`. Build with `just plugins` -> `plugins/dist/pangolin.wasm`. The image ships it at `/usr/share/warren/plugins/pangolin.wasm`.
  The built-in pangolin provider stays until side-by-side validation is done.
- Reference plugins (all on `sdk/rust`, API 0.2): `plugins/pangolin` (rules), `plugins/rebinding` (response.post),
  `plugins/failover-a` (request.resolve + TCP health checks in `rules`, shared via kv), `plugins/pg-querylog`
  (query-log -> PostgreSQL over allow_net, using `postgres-protocol` message framing and authentication helpers), `plugins/blocklist-http` (blocklist-source).
  `plugins/tailscale` (rules: tailnet devices -> `<host>.<suffix>` A/AAAA; secrets `api_key` or
  `oauth_client_id`+`oauth_client_secret`; tag filters; tests in `tests/plugin_tailscale.rs`). There is no built-in
  tailscale provider.
  `plugins/devices` (query-log + rules + control: device inventory, PTR/lease/UniFi names, new-device alerts, bypass
  detector; contract in PLUGINS.md `### devices`; tests in `tests/plugin_devices.rs`, `tests/plugin_unifi.rs` (HTTPS
  mock UniFi with a pinned self-signed cert), native `cargo test` in the crate for `src/unifi.rs` and
  `src/names.rs`). UniFi DHCP name sync (`unifi.records`, `names::plan_names`: alias/hostname/fixed IP,
  stable owners, conflicts, grace period) and network groups (`unifi.groups`, `plan_groups`).
  `WARREN_UNIFI_LIVE_DIR=<dir with sta.json, user.json> cargo test live_preview -- --nocapture` previews
  saved controller responses offline.
- Host-side `hooks.rules.{provider, ptr, groups}` (any rules plugin): `provider` renames the rule source
  (e.g. `unifi`; validated unique), `ptr` derives PTR rules (`rewrite::reverse_rules`; config rewrites
  win), `groups` applies the plugin's `control("groups")` reply via `Blocker::set_dynamic`: members are
  compiled into the groups' `clients` as host routes (exact config entries win), so `group_for` is
  unchanged and costs nothing when empty. PTR targets live in a cold side table
  (`RewriteStore::ptr_for`, answered by `synth_ptr`) behind `Upstream` placeholders, so `RewriteTarget`
  and the lookup path are unchanged. Cachegrind (instr/lookup vs base 27d92f5): `default` 14,726.00 ->
  14,725.99, `blocking_group` 22,345.50 -> 22,342.60. Keep new `Blocker` `Inputs` state boxed: a bare
  map field shifted glibc malloc state (+370 instr/lookup). API: `ClientInfo.group_source`,
  `Group.dynamic_clients`, `Rewrite.{ptr, shadowed_by}`.
- `capabilities.tls_pins` / `insecure_tls` (`plugins/tls_pin.rs`): per-host leaf-cert SHA-256 pin or no verification
  for `wasi:http` HTTPS (self-signed appliances); other hosts keep webpki. Handshake signatures are still checked.
- Built-in blocking sources (`blocking.rs` `configure` / `expand_builtins`, no extra lookup cost): group
  `block_encrypted_dns` adds list `builtin:encrypted-dns` (`src/blocking/encrypted_dns.txt`, also compiled into the
  devices plugin), `blocking.firefox_canary` (default on) adds `use-application-dns.net` to every group's `block`.
  API `/bypass` (`src/api/bypass.rs`), UI `/bypass`. Core is vendor-neutral: `src/bypass.rs` (`bypass` config:
  `exclude`, `traffic`) holds the flow contract types (`FlowsRequest`/`FlowsReply`/`FlowRow`) and the analysis
  (flows vs pg-querylog `answer_ips` / cache `answer_ips()`, scored suspects with evidence, request-time only,
  cached `traffic.cache_secs`). Flows come from every enabled plugin with `hooks.flows: true` via
  `control("flows")` (devices plugin: UniFi `v2 traffic-flows` + gateways as `exclude`, `plugins/devices/src/unifi.rs`
  `flow_row`). The old top-level `unifi` key is deprecated: load + `validate` warn, `exclude`/`traffic` map into `bypass` when absent (rolling deploys stay safe). Tests: `bypass::tests`,
  `tests/unifi_traffic.rs` (devices plugin vs HTTPS mock controller; ignored `replay_bypass_snapshot` scores a
  captured snapshot offline), `tests/plugin_example_leases.rs` (`plugins/example-leases`: names + PTR, groups,
  flows, list without UniFi). Contract docs: PLUGINS.md "Integrating your router/controller".
- `host.call-plugin(name, method, params)` (hot.rs `call_plugin`): calls another plugin's `control.call` via
  `PluginManager::callable` (name -> running instance snapshot, updated in `apply`; never take `running` from
  inside a plugin call). Gated by `capabilities.call_plugins` (target -> methods), only when `State2.bg` (set in
  `bg_call`, `refresh`, `fetch_blocklist`), refused when `State2.nested` (the target of a call), 1 MiB caps,
  bounded wait on the target's bg mutex (`busy`). Metric `warren_plugin_xcalls_total{from,to,result}`.
  Tests: `tests/xcall_plugins.rs` (hotprobe `call`/`big`/`spin_ms`/`xcall_*`).
  `plugins/insights` (query-log -> bounded per-client stats: space-saving top-k, minute/hour buckets, two-generation
  bloom for never-seen names; anomaly alerts via `host::alert` for qpm spikes and new-domain bursts with warm-up,
  cooldown and `allow_clients`; client names from `devices.list` via `host.call-plugin` once per `rules.refresh`
  (refresh runs in a fresh instance, so it hands names over in kv `names`); control `top`, `summary`, `client`, `stats`; `stats.rs` unit tests run natively with
  `cargo test`, e2e in `tests/insights.rs`).
  `just plugins` builds all ten (incl. `plugins/config-history`, `plugins/insights`, `plugins/example-leases`) into `plugins/dist/`.
  v0.1 loading stays covered by `tests/plugins/misbehave`.
- System traffic (`stats.system {clients, domains}`, `bg.rs` `Tagger`): tagged on the log drain thread (never per
  query; the hot path is unchanged) and delivered through the additive `query-log-ext` interface (`tagged-event
  {event, tags}`, bit 1 system, bit 2 search leak; world `full-ext`, which the Rust SDK uses, so `full` and the Go SDK
  are unchanged). pg-querylog stores `tags`; `stats` excludes system rows unless `include_system`, `search` takes
  `system=include|exclude|only`; `/stats` filters `top_names` at read time; insights skips them. UI toggle
  `app.includeSystem` (localStorage `warren.includeSystem`).
- Search-domain leaks (`src/search_leak.rs`, `search_leaks {suffixes, answer, negative_ttl}`): `<fqdn with an ICANN
  public suffix>.<suffix>` (e.g. `sentry.io.lan`) is tagged bit 2 on the drain thread; pg-querylog `search_leaks`,
  API `/querylog/search-leaks`, UI `/insights/search-leaks`. `answer: true` (opt-in) answers them NXDOMAIN with
  `negative_ttl` in a cold branch after rewrites (trace `rewrite:nxdomain`, rule `search_leak:<suffix>`); off = one
  field check per query.
- Background hooks (`bg.rs`): `query-log` (bounded mpsc per plugin, `LogSinks` fed from `Resolver::handle_bytes`,
  never blocks; drops -> `warren_plugin_log_dropped_total{plugin,reason}`), `events` (global broadcast `bg::bus()`,
  `bg::emit(kind, subject, detail)` from control.rs vrrp, blocking.rs list failure, upstream.rs, server reload,
  hot.rs breaker, providers `failed`), `control` (`PluginManager::call`, control method `plugins.call`). They run on
  `HotPlugin::bg_call` (one lazily created instance, tokio mutex, `bg_timeout_ms`). `Loaded::v2()` = any v0.2 plugin;
  `Loaded::hot()` = has per-query hooks.
- Optional `manifest` export restricts `Exports` to the listed interfaces (SDK components export the whole `full` world).
- OCI (`oci.rs`): `pull(ref, pin, state_dir)` anonymous bearer flow, picks the wasm layer, verifies digest + pin,
  stores `state_dir/plugins/store/<sha>.wasm`. `PluginConfig` has `path` xor `source` (source requires `sha256`);
  use `cfg.module_path(base_dir, state_dir)`, not `cfg.path`. CLI: `plugin verify|pull|call` (cli.rs), `plugins::verify`.
- Web UI plugin management (`src/api/plugins.rs`, UI `/plugins`): inspect (OCI pull, offline `runtime::inspect`, nothing enabled), upload, install / edit / upgrade (pinned entry via the CST editor, `hooks.allow` masks exports in `hot::probe_exports`), diff, enable, remove. Config `api.plugin_registries|plugin_max_mb|plugin_pull_timeout_secs`. Tests: `tests/plugin_ui_api.rs` (fake registry over HTTP), `ui/e2e/plugins.spec.ts`.
- SDKs: `sdk/rust` (wit symlink -> `wit/v0.2`; `export!` macro wires every interface to the `Plugin` trait) and
  `sdk/go` (generated `gen/` via `just go-bindings`, which copies `wit/v0.2` into `sdk/go/wit/deps`; world
  `warren:go-sdk/plugin` = wasi:cli imports + `full`). After changing `wit/v0.2`, rerun `just go-bindings`.
- Blocklist source (`blocklist.rs`): `blocklist::run` timer -> `HotPlugin::fetch_blocklist` -> `ListData` ->
  `ListCache` (`state_dir/plugins/<name>/blocklist.json`) -> `ListSink::set_plugin_list(list_name, data)`. The sink is
  set in server.rs (`BlockerSink` over `Blocker::set_list`); swap the adapter, not the plugin code, when the blocking
  engine changes. `config.rs` validation accepts group lists provided by enabled plugins (`PluginConfig::blocklist_name`).
  Reference plugin `plugins/blocklist-http`; tests `tests/blocklist_plugins.rs`.
- Tests: `tests/bg_plugins.rs` (log batching/drops, events, control, verify, OCI pull against a fake registry,
  pg-querylog with docker `postgres:17-alpine`, Go example when `WARREN_TEST_GO_PLUGIN` is set; CI builds it with TinyGo 0.44).
- Tests: `tests/plugins.rs` (v0.1: pangolin.wasm vs mock Pangolin, cache across restart, http allowlist, fuel/timeout/memory via
  `tests/plugins/misbehave`, hot reload, sha256). `tests/hot_plugins.rs` (v0.2 via `tests/plugins/hotprobe`, which exports every hook
  driven by its config: each hook with real DNS + explain, filters skip WASM, fail_open/fail_closed + breaker, dns.resolve guard,
  allow_net denial, latency bench printing p50/p99, rebinding + failover-a). Guest crates are built by `tests/common/wasm.rs`.
  Assert on per-call metrics or state, never on wall-clock totals that include compilation (CI runners are slow).
- Changing the v0.2 WIT: edit `wit/v0.2/warren-plugin.wit`, rebuild the v0.2 guest crates, keep `bindgen!` in `hot.rs` in sync.

## Workflows

- **Add a rewrite**: add `{ "name": "host.example", "answer": "192.168.0.10" }` to `rewrites` in a `*.jsonc` file, `warren validate`, commit, `warren reload`, verify with `warren explain <name> --json`.
- **Add a config option**: add the field + doc comment to the struct in `src/config.rs`, regenerate `examples/warren.schema.json`, update `examples/config.jsonc`.
- **Why is X blocked?** `warren explain X --client <ip> --json`: look at the `blocking` step's `rule` and `detail` (list name + group).
- **Add a pipeline stage**: add a `Stage` variant, record `trace.step`/`trace.decide`, add an e2e test in `tests/e2e.rs`.

## Observability, alerts, cluster

- `src/metrics.rs`: global registry (`metrics::global()`), hand-rolled text exposition (no deps). Recorded in `Resolver::handle_bytes` (per-query stage/action/group/qtype + latency), `upstream::race` (per-upstream latency/errors), `blocking::fetch_list` (last success/failures). Cache, list sizes and provider status are read live at scrape time (`Server::render_metrics`). New metric: add a field + render block, assert it in `tests/observe.rs`.
- `src/alerts.rs`: `alerts.ntfy {url, topic, token_file, dedupe_secs, max_per_hour, node}` and `alerts.webhooks` (outbound webhooks in `generic`, `discord`, `slack`, `gotify`, or `apprise` formats). Call `alerts::fire(key, title, msg, prio)` anywhere (no-op if unconfigured); `alerts::resolved(key)` on recovery resets dedupe. Keys in use: `list:<name>`, `upstreams:<set>`, `provider:<name>`, `drift:<peer>`, `peer:<peer>`.
- `src/cluster.rs`: `cluster {peers, interval_secs, drift_grace_checks, node_name, peer_token_file, sync}`. `config_hash` excludes `server` and `cluster` (node-local). Drift alerts only after N consecutive mismatches. Peers that report `sync_hash` on `/health` are compared on the shared files only (so `local.jsonc` differences are not drift).
- `src/build.rs` + `build.rs`: build identity. `build.rs` bakes `WARREN_GIT_SHA` (env override for Docker/CI: `--build-arg WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD)`; else `git rev-parse`; else `unknown`) into `/status` `commit`, `/health` `build {version, commit, plugins}`, `warren --version` and `warren_build_info{commit}`. The drift checker records each peer's `/health` `build`; `/status` `build_drift` lists version / commit / plugin-sha differences. The UI bakes its own commit + server version via vite `define` (`__WARREN_UI_COMMIT__`, `__WARREN_UI_VERSION__`, shown in the sidebar) and `DriftBanner.svelte` warns on peer drift, UI vs server version/commit mismatch, and a mock-mode UI (localStorage `warren.mock=1` on a real build) in front of a real server.
- `local.jsonc` (`config::LOCAL_FILE`): node-local overlay, loaded last in directory mode and as a sibling of a single config file. `config::overlay_values`: objects merge, arrays of objects with `name` merge by name, anything else replaces. Never synced.
- `src/config_sync.rs` (`Server::sync`): `cluster.sync {mode: auto|manual|off (default auto), debounce_ms, watch_files, sync_temp_rules (default true), sync_dnssec_keys (default false)}`. The node that changed the shared files (API edit or file change, polled every 250 ms when `watch_files`) pushes `{node, files, hash, history, dnssec_keys?}` to `POST /api/v1/cluster/sync/receive` on every peer with the token from `cluster.peer_token_file` (also needed as an admin `api.tokens` entry). When `sync_dnssec_keys` is enabled, `state_dir/dnssec/<zone>/<file>` key material is included in the sync hash and payload and written atomically (`0700`/`0600`) so HA primaries sign with identical KSK/ZSK keys. When `sync_temp_rules` is enabled and `mode != off`, temp-rule changes also push active rules to `POST /api/v1/cluster/sync/temp-rules` on peers. Receiver applies only if its current shared hash is in the sender's history (fast-forward), else `409 sync_conflict` and both sides list the conflict (`GET /cluster/sync`); `force` push or `pull` resolves. Applied changes validate with the receiver's `local.jsonc`, write atomically, reload with source `peer:<node>` (history/snapshots record it; event `origin: "peer"`) and are never re-pushed (no ping-pong). Hash history: `state_dir/config-sync.json`. VRRP-master-authoritative was rejected (a flap or split brain would revert backup-side edits). Tests: `config_sync::tests`, `config::overlay_tests`, `api::tests::cluster_sync_handlers`, `tests/config_sync.rs` (two live nodes).
- Tests: `tests/observe.rs` (scrape), `alerts::tests` (mock ntfy HTTP), `cluster::tests` (drift vs mock peer). Never hit real ntfy.

## Ops: import, temp rules, snapshots, diff

- Structured DNS settings (`src/api/settings.rs`, `ui/src/lib/components/DnsSettings.svelte`,
  Settings page): typed forms coexist with JSONC. `GET /api/v1/settings/dns`,
  `POST /settings/dns/preview` (read), `PUT /settings/dns` (admin). Selected leaves use the
  existing CST editor and raw-file hash guard; PUT also requires the reviewed candidate hash.
  Ordinary form preview validates and shows field differences without querying upstreams.
  DNS/HTTP/encrypted listener configuration binds at startup, so changes need a service restart.
  Do not automatically restart a node or claim that reload rebinds its listeners.
- DNS workbench (`src/api/diagnostics.rs`, UI `/tools/dns`): read-only target metadata and
  admin-only explicit DNS probes over literal UDP/TCP/DoT or an exact configured endpoint from metadata. Direct probes do not
  pass through the resolver, cache or health scoreboard. Local-listener probes intentionally
  exercise normal DNS behavior. Literal targets, standard custom ports (or exact configured
  endpoints), verified DoT identity, bounded deadlines/concurrency/response size. No routing
  edits, background queries, arbitrary hostname resolution or arbitrary HTTP fetch capability.
  Public API boundary coverage is in `tests/dns_diagnostics.rs`.
- Portable backups (`src/api/backups.rs`, UI `/backups`): admin-only export/preview/restore.
  Explicit versioned allowlist includes resolver/forwarding/cache/ACL and blocking policy,
  full groups, views, rewrites and safe HTTP(S) list definitions. Preserves node identity,
  auth, TLS, cluster settings, local overlays, plugins, providers and local file dependencies.
  Uploads cannot name config file paths. Preview performs no network requests. Restore binds
  current files and exact candidate hashes, uses normal CST/reload/snapshot rollback, and follows
  existing cluster sync policy. Never describe this as a full disaster recovery archive or
  guarantee that URL paths/topology contain no sensitive information. Demo actions are disabled.
  Security and recovery acceptance: `tests/backups.rs`; browser workflow: `ui/e2e/backups.spec.ts`.
- `src/import/`: `import-technitium` reads only `apps/{Advanced Blocking,DNS Rebinding Protection,Drop Requests}/dnsApp.config` and `zones/*.zone`. Other apps (e.g. the Postgres query logger, which holds credentials) are listed as TODOs and **never opened**. Mapping: groups + `networkGroupMap` -> `blocking.groups[].clients`, `blockListUrls`/`adblockListUrls` -> named `blocking.lists`, `allowed`/`blocked` -> `allow`/`block`, `blockingAnswerTtl` -> `nxdomain_ttl`, update interval -> `refresh_secs`, rebinding `privateDomains` -> `rebinding.private_domains`, Drop Requests `allowedNetworks` -> `acl.allow`, blocked `ANY` -> `acl.drop_any`. Unsupported bits (regex lists, `blockAsNxDomain=false`, extra private nets, CNAME/PTR records) become `# TODO:` comments. Zone files are Technitium binary: `import/zone.rs` scans for embedded wire-format RRs (A/AAAA/CNAME/PTR and FWD `0xFF01`). Forwarder zones -> `[[forwarders]]`, primary zones -> `[[rewrites]]`. Review TODOs before applying; zone files can hold several record versions, so check mixed public/private answers.
- `src/temp_rules.rs`: `TempRules::attach(path)` loads + persists on every change (expired rules are dropped). Server attaches `state_dir/temp_rules.json` at start.
- `src/snapshot.rs`: `SnapshotStore` in `state_dir/snapshots/<unix_millis>-<hash>.json` stores raw source files (comments kept) + `cluster::config_hash`. Recorded by `Server` on start and every successful `reload_with_reason` (deduped if files unchanged, keeps 100). Rollback refuses snapshots that don't validate and, in directory mode, removes `*.jsonc` / `*.json` files not in the snapshot.
- Diff: `Resolver` counts `(name, qtype)` -> last client in `TopNames` (bounded, decays). `snapshot::diff` builds two `Resolver::sandbox`es (current + candidate) that copy live dynamic rewrites, lists and temp rules, **read** the live cache but never write it, never prefetch and are not counted. Cache misses go to upstream like a normal lookup.
- Tests: `tests/ops.rs` (import on `tests/fixtures/technitium` + validate, temp rule expiry/persistence via the real CLI, rollback roundtrip, diff without side effects).

## Deploy (`deploy/`, see deploy/README.md)

Dockerfile (cargo-zigbuild static musl, distroless, amd64+arm64), `deploy/docker/docker-compose.yml` (Unraid), `deploy/systemd/` (DietPi unit + sync timer), `deploy/sync.sh` (git pull, validate, reload, rollback), `deploy/keepalived/` (conf, `check_dns.sh` real dig, `notify.sh`), `deploy/grafana/warren.json`. `just check` runs build/clippy/test/shellcheck, `just cross` builds both musl targets, `just plugins` builds the WASM plugins into `plugins/dist/`. CI: `.github/workflows/ci.yml`. Tailscale split DNS setup is in deploy/README.md.

## Roadmap boundary

Query logging is implemented through background query-log hooks and the pg-querylog plugin, with query-history API and UI integration. DoH upstreams and client listeners are implemented. Upstream HTTPS defaults to port 443. It verifies the configured hostname, or for a literal address, the fragment's DNS name or (without a fragment) the IP SAN. Credentials and query strings are not accepted.

`docs/library-audit.md` distinguishes the historical 2026-12-02 audit from current decisions. Hyper HTTP, quick_cache, postgres-protocol and the release profile are already in place, not pending migrations.
