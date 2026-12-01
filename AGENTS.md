# AGENTS.md

splitdns is a Rust DNS server (replacing Technitium) managed by agents through a CLI with `--json`, a Unix control socket and TOML config in git. Read `SPEC.md` for the full roadmap. Phase 1 (this code) is the core server.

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
| `splitdns -c <cfg> validate [--json]` | Parse + validate config (file or directory of `*.toml`). |
| `splitdns schema` | Print the config JSON Schema. |
| `splitdns explain <name> [--client IP] [-t TYPE] [--json]` | Run the pipeline for `name` as `client` and print each stage's decision. |
| `splitdns reload` | Ask the running server to reload config. |
| `splitdns stats` | Cache/list/rewrite stats (JSON). |
| `splitdns notify-state MASTER\|BACKUP\|FAULT\|STOP` | keepalived notify hook: records `splitdns_vrrp_state` on the server and sends an ntfy alert. |

`--socket PATH` (or `SPLITDNS_SOCKET`) overrides the control socket, otherwise it is read from `server.control_socket` in the config. `SPLITDNS_CONFIG` overrides `-c`. Logging: `RUST_LOG=debug`.

## Control socket

Newline-delimited JSON-RPC 2.0 on a Unix socket. Methods: `ping`, `stats`, `reload`, `explain {name, qtype?, client?}`, `cache.flush`, `cache.save`, `lists.refresh`, `rewrites.lookup {name}`, `temp.add {domain, action: allow|block, group?, ttl_secs}`, `temp.list`, `temp.remove {id}`.

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"explain","params":{"name":"app.asdf.cafe","client":"192.168.0.5"}}' | socat - UNIX-CONNECT:/run/splitdns/control.sock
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

- `src/config.rs`: TOML structs (schemars), directory merging (tables merge, arrays concatenate), validation.
- `src/rewrite.rs`: `RewriteProvider` trait, `RewriteStore`, `RewriteSink`. Phase 2 Pangolin/Docker providers implement `RewriteProvider` and call `sink.publish(rules)` with full snapshots; start them with `RewriteStore::spawn`.
- `src/blocking.rs`: list parsing (plain, `*.d`, `||d^`, hosts), groups, URL fetch with on-disk fallback in `state_dir/lists/`.
- `src/cache.rs`: cache, persistence to `state_dir/cache.bin` (periodic + on shutdown, loaded at startup).
- `src/upstream.rs`: UDP (TCP fallback on TC), TCP, DoT, racing.
- `src/server.rs`: listeners, `/health`, background list refresh and cache persistence.
- `src/control.rs`: control socket server + client. `src/cli.rs`: clap CLI.
- `examples/config.toml`: mirrors the production Technitium setup.

## Rewrite providers (src/providers/)

Configured under `[providers.pangolin]` and `[providers.docker]` (each section opt-in; `enabled = false` disables). Exact-name ties: `static` > `pangolin` > `docker`; a more specific pattern always wins over a wildcard, whatever the provider. The `rewrite` trace step's `rule` is `<provider>:<pattern>`.

- **pangolin** (`pangolin.rs`): polls `GET {endpoint}/v1/org/{org_id}/resources` (paginated, Bearer key) every `refresh_secs`. API key comes from `api_key_file` or env `api_key_env` (default `PANGOLIN_API_KEY`); never put it in config. Resources with a site/target named in `sites` (default `Home`, `Home Host`) answer `local_answer` (Caddy 192.168.0.229); others get `action = upstream`. On failure the last-good snapshot stays and status goes `stale`.
- **docker** (`docker.rs`): `GET /containers/json` filtered by `network` (default `shipyard`) over unix `socket`. Name = label `splitdns.host` or container name lowercased, plus `.suffix`. Optional `caddy_map_out` writes a `map {host} {local_services}` snippet (host -> container name) atomically when it changes.
- Status (`state` ok/stale/error/starting, `rules`, `last_error`, timestamps) is in `GET /health` under `providers` and in `Server::providers`.
- Tests (`tests/providers.rs`) mock Pangolin over local HTTP and Docker over a unix socket. Never point tests at real Pangolin/Docker.

## Workflows

- **Add a rewrite**: edit config, `splitdns validate`, commit, `splitdns reload`, verify with `splitdns explain <name> --json`.
- **Why is X blocked?** `splitdns explain X --client <ip> --json`: look at the `blocking` step's `rule` and `detail` (list name + group).
- **Add a pipeline stage**: add a `Stage` variant, record `trace.step`/`trace.decide`, add an e2e test in `tests/e2e.rs`.

## Observability, alerts, cluster

- `src/metrics.rs`: global registry (`metrics::global()`), hand-rolled text exposition (no deps). Recorded in `Resolver::handle_bytes` (per-query stage/action/group/qtype + latency), `upstream::race` (per-upstream latency/errors), `blocking::fetch_list` (last success/failures). Cache, list sizes and provider status are read live at scrape time (`Server::render_metrics`). New metric: add a field + render block, assert it in `tests/observe.rs`.
- `src/alerts.rs`: `[alerts.ntfy] url, topic, token_file, dedupe_secs, max_per_hour, node`. Call `alerts::fire(key, title, msg, prio)` anywhere (no-op if unconfigured); `alerts::resolved(key)` on recovery resets dedupe. Keys in use: `list:<name>`, `upstreams:<set>`, `provider:<name>`, `drift:<peer>`, `peer:<peer>`.
- `src/cluster.rs`: `[cluster] peers, interval_secs, drift_grace_checks`. `config_hash` excludes `server` and `cluster` (node-local). Drift alerts only after N consecutive mismatches.
- Tests: `tests/observe.rs` (scrape), `alerts::tests` (mock ntfy HTTP), `cluster::tests` (drift vs mock peer). Never hit real ntfy.

## Deploy (`deploy/`, see deploy/README.md)

Dockerfile (cargo-zigbuild static musl, distroless, amd64+arm64), `deploy/docker/docker-compose.yml` (Unraid), `deploy/systemd/` (DietPi unit + sync timer), `deploy/sync.sh` (git pull, validate, reload, rollback), `deploy/keepalived/` (conf, `check_dns.sh` real dig, `notify.sh`), `deploy/grafana/splitdns.json`. `just check` runs build/clippy/test/shellcheck, `just cross` builds both musl targets. CI: `.github/workflows/ci.yml`. Tailscale split DNS setup is in deploy/README.md.

## Not yet implemented (later phases)

temp-rule CLI commands, query log, snapshots/rollback/diff, `import-technitium`, DoH upstreams.
