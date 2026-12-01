# AGENTS.md

splitdns is a Rust DNS server (replacing Technitium) managed by agents through a CLI with `--json`, a Unix control socket and JSONC config in git. Read `SPEC.md` for the full roadmap. Phase 1 (this code) is the core server.

## Build and test

```sh
cargo build
cargo clippy --all-targets -- -D warnings
cargo test                      # unit + e2e (tests/e2e.rs starts real servers on random ports)
```

All three must pass before committing. Use conventional commits (`feat:`, `fix:`, `test:`, `docs:`...).

E2E tests use fake UDP upstreams on 127.0.0.1 and never touch the network. Keep it that way.

## CLI

| Command | What it does |
|---|---|
| `splitdns -c <cfg> serve` | Run the server. SIGHUP reloads config, SIGTERM/Ctrl-C persists cache and exits. |
| `splitdns -c <cfg> validate [path] [--json]` | Parse + validate config (file, or directory of `*.jsonc` / `*.json`). Errors are `file:line:col: message`. |
| `splitdns schema [-o path]` | Print / write the config JSON Schema (draft 2020-12, descriptions from doc comments). |
| `splitdns explain <name> [--client IP] [-t TYPE] [--json]` | Run the pipeline for `name` as `client` and print each stage's decision. |
| `splitdns reload` | Ask the running server to reload config. |
| `splitdns stats` | Cache/list/rewrite stats (JSON). |
| `splitdns import-technitium <dir> [-o out.jsonc]` | Convert a Technitium appdata dir to JSONC (see Ops below). |
| `splitdns allow\|block <domain> [--for 1h] [--group G] [--reason ..]` | Expiring temp rule (suffix match, all groups by default). Persisted in `state_dir/temp_rules.json`. |
| `splitdns temp list` / `temp remove <id>` | List / delete live temp rules. |
| `splitdns snapshots` | Stored config snapshots, newest first (`id`, `created_at`, `hash`, `reason`). |
| `splitdns rollback [id]` | Restore a snapshot's files into the config path and reload. Default: newest snapshot whose hash differs from the running config. |
| `splitdns diff <candidate> [--top 1000]` | JSON: answers that would change for the top-N queried names if `candidate` (file or dir) were applied. |
| `splitdns notify-state MASTER\|BACKUP\|FAULT\|STOP` | keepalived notify hook: records `splitdns_vrrp_state` on the server and sends an ntfy alert. |

`--socket PATH` (or `SPLITDNS_SOCKET`) overrides the control socket, otherwise it is read from `server.control_socket` in the config. `SPLITDNS_CONFIG` overrides `-c`. Logging: `RUST_LOG=debug`.

## Control socket

Newline-delimited JSON-RPC 2.0 on a Unix socket. Methods: `ping`, `stats`, `reload`, `explain {name, qtype?, client?}`, `cache.flush`, `cache.save`, `lists.refresh`, `rewrites.lookup {name}`, `temp.add {domain, action: allow|block, group?, ttl_secs, reason?}`, `temp.list`, `temp.remove {id}`, `snapshots.list`, `snapshots.rollback {id?}`, `top {limit?}`, `diff {config: <jsonc text>, limit?}`.

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"explain","params":{"name":"app.asdf.cafe","client":"192.168.0.5"}}' | socat - UNIX-CONNECT:/var/lib/splitdns/control.sock
```

HTTP on `server.http_listen`: `GET /health` (JSON incl. `config_hash`, `providers`, `version`) and `GET /metrics` (Prometheus).
Control method `vrrp.state {state}` backs `notify-state`.

## Pipeline (src/pipeline.rs)

Every stage appends a `TraceStep {stage, decision, rule, detail}`. `decided_by` names the stage that produced the answer.

1. `acl`: drop clients outside `acl.allow`, ANY queries, malformed/non-query opcodes.
2. `temp_rules`: expiring allow/block per group (`src/temp_rules.rs`).
3. `rewrite`: most specific wins (exact > longer wildcard > shorter). `answer` IPs or `action = "upstream"` to punch a hole in a wildcard. Ties go to the earliest registered provider (`static` first).
4. `forwarder`: conditional forwarding by zone suffix (longest zone wins). Forwarded names skip blocking and rebinding.
5. `blocking`: client -> group by longest CIDR match; group `allow` > `block` > lists. Suffix matching. NXDOMAIN with SOA TTL `blocking.nxdomain_ttl`.
6. `cache` then `upstream`: moka cache with serve-stale and prefetch (background refresh when stale or near expiry). Upstreams (`udp://`, `tcp://`, `tls://ip:853#sni`) are raced, first success wins.
7. `rebinding`: strip private A/AAAA from upstream answers unless name is under `rebinding.private_domains`.

## Layout

- `src/config.rs`: config structs (serde `deny_unknown_fields` + schemars; top-level `$schema` key allowed), JSONC parsing via `jsonc-parser` (comments + trailing commas only), directory merging (objects merge, arrays concatenate), validation, `to_jsonc` writer (`$schema` first, `//` header).
- `src/rewrite.rs`: `RewriteProvider` trait, `RewriteStore`, `RewriteSink`. Phase 2 Pangolin/Docker providers implement `RewriteProvider` and call `sink.publish(rules)` with full snapshots; start them with `RewriteStore::spawn`.
- `src/blocking.rs`: list parsing (plain, `*.d`, `||d^`, hosts), groups, URL fetch with on-disk fallback in `state_dir/lists/`.
- `src/cache.rs`: cache, persistence to `state_dir/cache.bin` (periodic + on shutdown, loaded at startup).
- `src/upstream.rs`: UDP (TCP fallback on TC), TCP, DoT, racing.
- `src/server.rs`: listeners, `/health`, background list refresh and cache persistence.
- `src/control.rs`: control socket server + client. `src/cli.rs`: clap CLI.
- `examples/config.jsonc`: mirrors the production Technitium setup. `examples/splitdns.schema.json` is generated: after changing any config struct or doc comment run `cargo run -- schema -o examples/splitdns.schema.json` (`tests/ops.rs::schema_file_is_up_to_date` enforces it).

## Rewrite providers (src/providers/)

Configured under `providers.pangolin` and `providers.docker` (each object opt-in; `"enabled": false` disables). Exact-name ties: `static` > `pangolin` > `docker`; a more specific pattern always wins over a wildcard, whatever the provider. The `rewrite` trace step's `rule` is `<provider>:<pattern>`.

- **pangolin** (`pangolin.rs`): polls `GET {endpoint}/v1/org/{org_id}/resources` (paginated, Bearer key) every `refresh_secs`. API key comes from `api_key_file` or env `api_key_env` (default `PANGOLIN_API_KEY`); never put it in config. Resources with a site/target named in `sites` (default `Home`, `Home Host`) answer `local_answer` (Caddy 192.168.0.229); others get `action = upstream`. On failure the last-good snapshot stays and status goes `stale`.
- **docker** (`docker.rs`): `GET /containers/json` filtered by `network` (default `shipyard`) over unix `socket`. Name = label `splitdns.host` or container name lowercased, plus `.suffix`. Optional `caddy_map_out` writes a `map {host} {local_services}` snippet (host -> container name) atomically when it changes.
- **Disk cache** (`cache.rs`, shared by both): after each successful refresh the rules are written atomically (tmp + rename, only when changed) to `state_dir/providers/<name>.json` as `{version, fetched_at, key_hash, rules}`. `key_hash` is FNV of the source identity (pangolin: endpoint + org_id, docker: socket + network + suffix). On start the file is published before the first fetch; files with unknown version, mismatched hash, bad JSON or older than optional `cache_max_age_secs` (default: no expiry) are ignored with a warning.
- Status (`state` ok/cached/stale/error/starting, `rules`, `last_error`, `cached_at_unix`, timestamps) is in `GET /health` under `providers` and in `Server::providers`. `cached` = serving the disk snapshot before any live success, `stale` = a fetch failed while serving last-good or cached rules. Metrics: `splitdns_provider_cache_loaded`, `splitdns_provider_cache_age_seconds`.
- Tests (`tests/providers.rs`) mock Pangolin over local HTTP and Docker over a unix socket. Never point tests at real Pangolin/Docker.

## Workflows

- **Add a rewrite**: add `{ "name": "host.example", "answer": "192.168.0.10" }` to `rewrites` in a `*.jsonc` file, `splitdns validate`, commit, `splitdns reload`, verify with `splitdns explain <name> --json`.
- **Add a config option**: add the field + doc comment to the struct in `src/config.rs`, regenerate `examples/splitdns.schema.json`, update `examples/config.jsonc`.
- **Why is X blocked?** `splitdns explain X --client <ip> --json`: look at the `blocking` step's `rule` and `detail` (list name + group).
- **Add a pipeline stage**: add a `Stage` variant, record `trace.step`/`trace.decide`, add an e2e test in `tests/e2e.rs`.

## Observability, alerts, cluster

- `src/metrics.rs`: global registry (`metrics::global()`), hand-rolled text exposition (no deps). Recorded in `Resolver::handle_bytes` (per-query stage/action/group/qtype + latency), `upstream::race` (per-upstream latency/errors), `blocking::fetch_list` (last success/failures). Cache, list sizes and provider status are read live at scrape time (`Server::render_metrics`). New metric: add a field + render block, assert it in `tests/observe.rs`.
- `src/alerts.rs`: `alerts.ntfy {url, topic, token_file, dedupe_secs, max_per_hour, node}`. Call `alerts::fire(key, title, msg, prio)` anywhere (no-op if unconfigured); `alerts::resolved(key)` on recovery resets dedupe. Keys in use: `list:<name>`, `upstreams:<set>`, `provider:<name>`, `drift:<peer>`, `peer:<peer>`.
- `src/cluster.rs`: `cluster {peers, interval_secs, drift_grace_checks}`. `config_hash` excludes `server` and `cluster` (node-local). Drift alerts only after N consecutive mismatches.
- Tests: `tests/observe.rs` (scrape), `alerts::tests` (mock ntfy HTTP), `cluster::tests` (drift vs mock peer). Never hit real ntfy.

## Ops: import, temp rules, snapshots, diff

- `src/import/`: `import-technitium` reads only `apps/{Advanced Blocking,DNS Rebinding Protection,Drop Requests}/dnsApp.config` and `zones/*.zone`. Other apps (e.g. the Postgres query logger, which holds credentials) are listed as TODOs and **never opened**. Mapping: groups + `networkGroupMap` -> `blocking.groups[].clients`, `blockListUrls`/`adblockListUrls` -> named `blocking.lists`, `allowed`/`blocked` -> `allow`/`block`, `blockingAnswerTtl` -> `nxdomain_ttl`, update interval -> `refresh_secs`, rebinding `privateDomains` -> `rebinding.private_domains`, Drop Requests `allowedNetworks` -> `acl.allow`, blocked `ANY` -> `acl.drop_any`. Unsupported bits (regex lists, `blockAsNxDomain=false`, extra private nets, CNAME/PTR records) become `# TODO:` comments. Zone files are Technitium binary: `import/zone.rs` scans for embedded wire-format RRs (A/AAAA/CNAME/PTR and FWD `0xFF01`). Forwarder zones -> `[[forwarders]]`, primary zones -> `[[rewrites]]`. Review TODOs before applying; zone files can hold several record versions, so check mixed public/private answers.
- `src/temp_rules.rs`: `TempRules::attach(path)` loads + persists on every change (expired rules are dropped). Server attaches `state_dir/temp_rules.json` at start.
- `src/snapshot.rs`: `SnapshotStore` in `state_dir/snapshots/<unix_millis>-<hash>.json` stores raw source files (comments kept) + `cluster::config_hash`. Recorded by `Server` on start and every successful `reload_with_reason` (deduped if files unchanged, keeps 100). Rollback refuses snapshots that don't validate and, in directory mode, removes `*.jsonc` / `*.json` files not in the snapshot.
- Diff: `Resolver` counts `(name, qtype)` -> last client in `TopNames` (bounded, decays). `snapshot::diff` builds two `Resolver::sandbox`es (current + candidate) that copy live dynamic rewrites, lists and temp rules, **read** the live cache but never write it, never prefetch and are not counted. Cache misses go to upstream like a normal lookup.
- Tests: `tests/ops.rs` (import on `tests/fixtures/technitium` + validate, temp rule expiry/persistence via the real CLI, rollback roundtrip, diff without side effects).

## Deploy (`deploy/`, see deploy/README.md)

Dockerfile (cargo-zigbuild static musl, distroless, amd64+arm64), `deploy/docker/docker-compose.yml` (Unraid), `deploy/systemd/` (DietPi unit + sync timer), `deploy/sync.sh` (git pull, validate, reload, rollback), `deploy/keepalived/` (conf, `check_dns.sh` real dig, `notify.sh`), `deploy/grafana/splitdns.json`. `just check` runs build/clippy/test/shellcheck, `just cross` builds both musl targets. CI: `.github/workflows/ci.yml`. Tailscale split DNS setup is in deploy/README.md.

## Not yet implemented (later phases)

query log, DoH upstreams.
