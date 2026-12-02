# warren plugin system (spec)

Goal: Technitium-style extensibility with sandboxed WebAssembly plugins. Anything a
Technitium "DNS App" can do, a warren plugin should be able to do, without being
able to crash or slow the server.

Runtime: wasmtime + WebAssembly Component Model (WIT, `warren:plugin@0.1.0`).
Plugins can be written in any language with component tooling (Rust, Go, JS, Python, C#).

## Status

WIT packages: `wit/warren-plugin.wit` = `warren:plugin@0.1.0` (phase 1, `rule-provider` world, still loaded
unchanged) and `wit/v0.2/warren-plugin.wit` = `warren:plugin@0.2.0` (phase 2). The host detects the version from
the component's exports (`warren:plugin/lifecycle@0.2.0` = v0.2).

**Phase 1 implemented**: wasmtime host, `rules.refresh` -> rewrite provider `plugin:<name>` (disk cache, `/health`,
provider metrics/alerts), `host.log/counter/gauge/secret`, `kv`, `wasi:http` restricted to `allow_http`, memory/fuel/
timeout limits, compiled-module cache, hot reload keeping the previous instance on failure, `warren plugin list|info`,
reference plugin `plugins/pangolin`.

**Phase 2 implemented** (`src/plugins/hot.rs`, `wit/v0.2`, `plugins/rebinding`, `plugins/failover-a`, `tests/hot_plugins.rs`):

- [x] Hot hooks `request.filter` (allow/drop/refuse/rcode), `request.resolve` (answer/pass), `request.block`
  (block/allow/pass, with the client's group), `response.post` (modify rcode/answers/ttl). Guest worlds:
  `filter`, `resolver` (+ `rules` for background work), `blocker`, `post-processor`, `rule-provider`, `full`.
- [x] Pipeline order as specified below; every decision is a `plugin` trace step with `rule = plugin:<name>:<hook>`.
- [x] `init` returns filters (zones, qtypes, client CIDRs, groups); the host skips WASM unless all non-empty
  fields match (`warren_plugin_filtered_total`).
- [x] Instance pool per plugin (`limits.instances`, default 4, pre-instantiated and initialized; extra concurrent
  calls use a temporary instance; trapped instances are discarded). Epoch deadline `limits.hot_timeout_us`
  (default 2000, 1 ms epoch tick), `failure: fail_open | fail_closed`, circuit breaker
  (`limits.breaker_failures` consecutive failures of one hook -> skip the plugin for `limits.breaker_secs`, ntfy alert,
  `warren_plugin_breaker_trips_total`).
- [x] Imports: `dns.resolve(name, qtype)` through the server pipeline with plugins disabled (recursion guard,
  `capabilities.dns_resolve`), `host.alert(title, body, priority)` via ntfy, `host.node()` (name, VRRP state,
  config hash), clock/random from WASI, `wasi:sockets` TCP/UDP restricted to `capabilities.allow_net` (`host:port`,
  resolved at load; bind only to the wildcard ephemeral address, no listen/accept, no name lookup).
- [x] Reference plugins `plugins/rebinding` (response.post) and `plugins/failover-a` (request.resolve + TCP health
  checks in `rules`, health shared via kv). `just plugins`, CI artifact and the image ship all three at
  `/usr/share/warren/plugins/`.
- [x] Measured added latency per hot call (trivial plugin, pooled instance, x86_64 Ryzen 9 5900X, debug test build):
  p50 ~16 us, p99 ~34 us (`cargo test --test hot_plugins hot_call_latency_bench -- --nocapture`).

**Phase 3 implemented** (`src/plugins/bg.rs`, `src/plugins/oci.rs`, `sdk/`, `plugins/pg-querylog`, `tests/bg_plugins.rs`):

- [x] `query-log.batch(list<query-event>)`: after every response the pipeline does a non-blocking `try_send` into a
  bounded per-plugin queue (`hooks.log.queue`, default 10000); a full queue drops the event
  (`warren_plugin_log_dropped_total{reason="queue_full"}`). A task per plugin sends batches of up to
  `hooks.log.batch_size` (500) at least every `hooks.log.flush_ms` (1000). Failed batches are dropped and counted
  (`reason="batch_failed"`). Events carry timestamp, client, name, qtype, rcode, answers, `decision`
  (`<stage>:<verdict>`, e.g. `upstream:noerror`, `blocking:nxdomain`, `plugin:answer`), rule, group and latency.
- [x] `events.on(event)`: `vrrp-state` (`warren notify-state`), `list-update-failed`, `upstream-failed` (at most one
  per upstream per 10 s), `config-reloaded`, `plugin-breaker-open`, `provider-failed` (provider leaves `ok`).
  Broadcast with a 1024-event buffer per subscriber; a lagging plugin drops events (`reason="events_lagged"`).
- [x] `control.call(method, params-json) -> json`: `warren plugin call <name> <method> [json]` and control method
  `plugins.call {name, method, params}`.
- [x] Background hooks (`query-log`, `events`, `control`) share one dedicated instance per plugin (calls serialized,
  `limits.bg_timeout_ms`, recreated after a trap). It is separate from the hot pool, so in-memory state is not shared
  with hot hooks; use `kv` for that.
- [x] Optional `manifest.hooks() -> list<string>` export: components built from the all-hooks `full` world (both SDKs)
  declare which hooks are real; the host only calls those.
- [x] `warren plugin verify <path> [--plugin-config json] [--sha256 hex]` (offline load + init),
  `warren plugin pull <oci-ref> [--sha256 hex]` (anonymous OCI pull, bearer-token flow, layer digest verified and
  optionally pinned, stored at `state_dir/plugins/store/<sha256>.wasm`), config `"source": "<oci-ref>"` with a required
  `sha256` pin (pulled on first load if missing from the store). CI publishes each reference plugin to
  `ghcr.io/<owner>/warren-plugin-<name>:<version>` with `oras` (layer media type `application/wasm`).
- [x] `plugins/pg-querylog`: PostgreSQL query log over `allow_net` TCP (simple-query protocol; trust, cleartext, MD5 and
  SCRAM-SHA-256 auth; no TLS). Tested against `postgres:17-alpine` in docker (skipped with a message when docker is missing).
- [x] SDKs: `sdk/rust` (`warren-plugin-sdk`: `Plugin` trait with default no-op hooks + `export!`, re-exported types and
  imports, `norm` / `in_zone` / `parse_config` / `log::*`). All four reference plugins use it. `sdk/go` (TinyGo >= 0.34,
  wasip2): `warren.Register(warren.Plugin{...})` with func-valued hooks; example `sdk/go/examples/blocklist`
  built and tested in CI.

**Blocklist source** (`src/plugins/blocklist.rs`, `plugins/blocklist-http`, `tests/blocklist_plugins.rs`):

- [x] `blocklist-source.fetch() -> list-data` on `hooks.blocklist.interval_secs` (default 3600). `list-data` has
  structured `entries` ({domain, kind: block|allow, match: suffix|exact|subdomains-only}) and `raw` list texts
  ({text, format: hosts|adblock|domains|none}) that the host parses, so a plugin can just fetch and hand off.
- [x] The result is the named list `hooks.blocklist.list_name` (default: plugin name); `blocking.groups[].lists` may
  reference it (config validation accepts names provided by enabled blocklist plugins). Status `blocklist:<list>` in
  `/health`; cached at `state_dir/plugins/<name>/blocklist.json` (served before the first fetch, kept on failure,
  invalidated by config change, `cache_max_age_secs`); withdrawn when the plugin is removed.
- [x] Host coupling is the `ListSink` trait. The current adapter (`BlockerSink`) maps block+suffix entries and raw
  text onto `Blocker::set_list`; allow / exact / subdomains-only entries are skipped with a warning until the
  compiled blocking engine implements them.
- [x] SDKs: Rust `Hook::BlocklistSource` + `fetch_blocklist()` (`ListEntry::block/allow`, `RawList::new`), Go
  `Plugin.FetchBlocklist`. Reference plugin `plugins/blocklist-http` (URLs via allow_http + static block/allow).

Precedence: static rewrites > built-in providers > `plugin:<name>` rule providers (exact ties; more specific patterns
always win). `request.resolve` runs after all rewrites. Multiple hot plugins run in config order; the first
non-pass decision wins (all `response.post` hooks run in order).

Not yet: histograms, kv TTL, plugin schemas merged into `warren schema`, file-change watching, per-plugin fuel
accounting metrics, private-registry auth for `source`, rules from the Go SDK, TLS for pg-querylog.

Config as implemented (all fields `deny_unknown_fields`):

```jsonc
"plugins": [{
  "name": "failover",
  "path": "/usr/share/warren/plugins/failover-a.wasm", // relative paths resolve against the config dir
  // or "source": "ghcr.io/abs3ntdev/warren-plugin-failover-a:0.2.0" (exactly one of path/source)
  "sha256": "...",                                     // optional for path, required for source
  "hooks": { "rules": { "interval_secs": 10 },         // background timer (v0.1 requires it)
             "log": { "batch_size": 500, "flush_ms": 1000, "queue": 10000 } }, // query-log batching
  "capabilities": {
    "allow_http": ["pangolin-api.asdf.cafe"],          // wasi:http hosts (host = any port, host:port = exact)
    "allow_net": ["192.168.0.10:443", "192.168.0.11:443"], // wasi:sockets destinations
    "kv": true,
    "dns_resolve": false
  },
  "secrets": { "api_key": { "file": "pangolin.key" } }, // or { "env": "PANGOLIN_API_KEY" }
  "limits": { "memory_mb": 32, "bg_timeout_ms": 10000, "fuel": null,
              "hot_timeout_us": 2000, "instances": 4, "breaker_failures": 5, "breaker_secs": 30 },
  "failure": "fail_open",
  "config": { "names": { "app.home.arpa": ["192.168.0.10", "192.168.0.11"] }, "check_port": 443 }
}]
```

## Hooks (a plugin exports any subset)

| Hook | Path | Technitium analog | Example plugins |
|---|---|---|---|
| `rules.refresh() -> list<rule>` | background timer | (new) | Pangolin, Tailscale MagicDNS, Consul, k8s ingress, DHCP leases |
| `request.filter(query) -> allow/drop/refuse/rcode` | hot | IDnsRequestController | Drop Requests, geo/ASN ACL, rate limit, per-client schedules |
| `request.resolve(query) -> answer/pass` | hot | IDnsAuthoritativeRequestHandler, APP records | split horizon, failover/health-checked A records, weighted round robin, geo answers, wildcard IP (nip.io style) |
| `request.block(query, group) -> block/allow/pass` | hot | IDnsRequestBlockingHandler | Advanced Blocking style rules, regex/adblock syntax, parental schedules |
| `response.post(query, response) -> response` | hot | IDnsPostProcessor | DNS rebinding protection, NAT64/DNS64, TTL clamping, answer filtering by IP range |
| `log.batch(list<query-event>)` | async, batched | IDnsQueryLogger | Postgres / SQLite / ClickHouse / Loki query logs, analytics |
| `events.on(event)` | async | (new) | ntfy/Discord/webhook on failover, list failure, config reload |
| `control.call(method, json) -> json` | CLI/control socket | app API | `warren plugin call <name> <method>` custom commands for agents |
| `config-schema() -> string` | load time | app config | merged into `warren schema` so editors/agents validate plugin config |

Hot-path hooks declare **filters** at init (zones, qtypes, client CIDRs, groups) so the
host only enters WASM for matching queries. Each hot call has a timeout and a
configured failure policy (`fail_open` default, or `fail_closed`).

Pipeline order with plugins:
ACL -> `request.filter` -> temp rules -> rewrites (static + providers + `rules.refresh`)
-> `request.resolve` -> forwarders -> blocking (built-in + `request.block`) -> cache/upstream
-> rebinding -> `response.post` -> log (`log.batch`).
`explain` shows every plugin decision as `plugin:<name>:<hook>`.

## Host capabilities (imports), all capability-gated per plugin in config

- `log(level, msg)`; metrics: `counter(name, labels, n)`, `gauge(...)`, `histogram(...)`, exported under `warren_plugin_*{plugin="x"}`.
- `kv`: persistent per-plugin key/value store in `state_dir/plugins/<name>/` (get/set/delete/list, TTL).
- `secret(name)`: values from files/env declared in config; never in plugin config text.
- `wasi:http` outgoing, restricted to `allow_http` hosts.
- `wasi:sockets` TCP/UDP, restricted to `allow_net` host:port (e.g. Postgres).
- `dns.resolve(name, qtype)`: query through the server's own pipeline (cache + upstreams), with recursion guard.
- `clock`, `random`, `alert(title, body, priority)` via the configured ntfy.
- `node()`: node name, VRRP state (MASTER/BACKUP), config hash.

No filesystem, no env, no process spawning.

## Operations (agent friendly)

- `warren plugin list|info <name>|pull <oci>|verify|call <name> <method> [json]`
- Hot reload of a plugin on config reload or file change; failed init keeps the previous instance.
- Health in `/health` per plugin + per hook; metrics for calls, latency, errors, timeouts, fuel.
- Rule outputs from `rules.refresh` use the existing provider disk cache.
- SDK: `sdk/rust` crate (macros + types) and `sdk/go` (TinyGo/componentize) with examples.
- Reference plugins in-repo: `pangolin` (rules), `rebinding` (post), `pg-querylog` (log), `failover-a` (resolve with health checks).

## Authoring guide

### Quickstart (Rust)

```sh
rustup target add wasm32-wasip2
cargo new --lib my-plugin && cd my-plugin
```

`Cargo.toml`:

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
warren-plugin-sdk = { git = "https://github.com/abs3ntdev/warren", subdirectory = "sdk/rust" } # or path = ".../sdk/rust"
serde = { version = "1", features = ["derive"] }
```

`src/lib.rs`:

```rust
use warren_plugin_sdk::prelude::*;

struct P;

impl Plugin for P {
    // Only these hooks are called; everything else is a no-op default.
    const HOOKS: &'static [Hook] = &[Hook::RequestBlock, Hook::Control];

    fn init(_config: String) -> Result<Filters, String> {
        // Filters: the host skips WebAssembly entirely for queries that do not match.
        Ok(Filters { zones: vec!["ads.example".into()], ..Filters::default() })
    }

    fn block(q: Query) -> BlockAction {
        host::counter("blocked", &[], 1);
        if q.group.as_deref() == Some("kids") { BlockAction::Block } else { BlockAction::Pass }
    }

    fn control(method: String, params: String) -> Result<String, String> {
        match method.as_str() {
            "ping" => Ok(params),
            m => Err(format!("unknown method {m}")),
        }
    }
}

warren_plugin_sdk::export!(P);
```

```sh
cargo build --release --target wasm32-wasip2
warren plugin verify target/wasm32-wasip2/release/my_plugin.wasm --plugin-config '{}'
```

`verify` loads the component exactly like the server (linking, config-schema validation, `init`) and prints the API
version, the hooks it will call, the filters and the module sha256.

### Quickstart (Go / TinyGo)

```go
package main

import warren "github.com/abs3ntdev/warren/sdk/go"

func init() {
	warren.Register(warren.Plugin{
		Init:  func(config string) (warren.Filters, error) { return warren.Filters{Zones: []string{"ads.example"}}, nil },
		Block: func(q warren.Query) warren.BlockAction { return warren.BlockBlock },
	})
}

func main() {}
```

```sh
tinygo build -target=wasip2 -no-debug \
  --wit-package "$(go list -m -f '{{.Dir}}' github.com/abs3ntdev/warren/sdk/go)/wit" --wit-world plugin -o plugin.wasm .
```

See `sdk/go/examples/blocklist` (`just go-example`). The Go SDK covers every hook except returning rewrite rules
from `rules.refresh` (use it as a timer). TinyGo components are ~1 MB vs ~100-350 KB for Rust.

### Hooks and worlds

| Hook (WIT interface) | `Plugin` method (Rust) | When | Instance |
|---|---|---|---|
| `rules.refresh` | `refresh` | timer `hooks.rules.interval_secs` | fresh per call |
| `request-filter.filter` | `filter` | hot, after ACL | pool |
| `request-resolve.resolve` | `resolve` | hot, after rewrites | pool |
| `request-block.block` | `block` | hot, before built-in blocking | pool |
| `response-post.post` | `post` | hot, every response | pool |
| `query-log.batch` | `log_batch` | background, batched | bg |
| `events.on` | `on_event` | background | bg |
| `control.call` | `control` | `warren plugin call` | bg |
| `blocklist-source.fetch` | `fetch_blocklist` | timer `hooks.blocklist.interval_secs` | fresh per call |

Without an SDK, pick a narrow world from `wit/v0.2/warren-plugin.wit` (`filter`, `resolver`, `blocker`,
`post-processor`, `rule-provider`, `query-logger`, `event-handler`, `blocklist-provider`) or `full` plus a `manifest` export.

Each pooled instance has its own memory (`init` runs per instance); share state across instances and with the bg
instance through `kv`. Hot hooks must finish within `limits.hot_timeout_us` (default 2 ms) or the failure policy
applies; repeated failures open the circuit breaker (`events.on` gets `plugin-breaker-open`).

### Capabilities

Everything is denied unless configured: `capabilities.allow_http` (wasi:http hosts), `allow_net` (wasi:sockets
`ip:port` destinations; plugins cannot resolve names, so configure IPs or let the host resolve `host:port` at load),
`kv`, `dns_resolve`. Secrets come from `secrets` (`file` or `env`) via `host::secret(name)`; never put them in `config`.
No filesystem, no environment variables, no process spawning.

### Testing locally

1. Unit-test pure logic with `cargo test` on the host target (keep WIT calls at the edges).
2. `warren plugin verify plugin.wasm --plugin-config '{...}'` for load/init/schema errors.
3. Run a local server with the plugin and query it:
   `warren serve -c dev.jsonc` then `dig @127.0.0.1 -p 5353 name`, `warren explain name` (shows
   `plugin:<name>:<hook>` steps), `warren plugin info <name>` (exports, filters, breaker, last error).
4. Drive custom commands with `warren plugin call <name> <method> '{"json": "params"}'`.
5. Metrics: `curl :8053/metrics | grep warren_plugin_`.

### Publishing

```sh
oras push ghcr.io/<you>/warren-plugin-<name>:<version> --artifact-type application/vnd.warren.plugin.v1 plugin.wasm:application/wasm
warren plugin pull ghcr.io/<you>/warren-plugin-<name>:<version>   # prints the source + sha256 pin for the config
```

### blocklist-http

```jsonc
{
  "name": "oisd",
  "path": "/usr/share/warren/plugins/blocklist-http.wasm",
  "capabilities": { "allow_http": ["big.oisd.nl"] },
  "hooks": { "blocklist": { "interval_secs": 21600, "list_name": "oisd" } },
  "config": { "urls": ["https://big.oisd.nl/"], "format": "adblock", "block": ["extra.example"] }
}
// then: "blocking": { "groups": [{ "name": "lan", "clients": ["192.168.0.0/24"], "lists": ["oisd"] }] }
```

### pg-querylog

```jsonc
{
  "name": "querylog",
  "source": "ghcr.io/abs3ntdev/warren-plugin-pg-querylog:0.3.0", "sha256": "<from warren plugin pull>",
  "capabilities": { "allow_net": ["192.168.0.20:5432"] },
  "secrets": { "password": { "file": "pg.password" } },
  "hooks": { "log": { "batch_size": 500, "flush_ms": 2000 }, "rules": { "interval_secs": 3600 } }, // rules = retention tick
  "config": { "host": "192.168.0.20", "port": 5432, "db": "dns", "user": "warren", "table": "warren_querylog", "retention_days": 30 }
}
```

Table (created when `create_table`, default true): `ts timestamptz, client inet, qname text, qtype int, rcode int,
answer text[], decision text, rule text, client_group text, latency_us int` plus (schema v2) `id bigint identity,
stage text, action text, result text, upstream text`. On connect the plugin runs an idempotent migration: missing v2
columns are added with `ADD COLUMN IF NOT EXISTS` and v0.2 rows are backfilled from `decision`/`rule`, so existing
tables keep working and old rows are searchable. Indexes: `ts`, `(qname, ts)`, `(ts DESC, id DESC)`, `(client, ts DESC)`,
`(result, ts DESC)`, `qname text_pattern_ops`, and a `pg_trgm` GIN index on `qname` when the extension can be created
(skipped otherwise). Retention (`retention_days`, on each `rules` tick or `prune`) applies to all rows.
Writes and the read API use bind parameters (extended protocol); user input is never spliced into SQL.
Plain TCP only (no TLS): keep Postgres on a trusted network.

#### Query-history API (stable contract)

`warren plugin call <name> <method> '<json>'` (control `plugins.call`). Params are JSON objects (unknown keys are
rejected); omitted keys mean "no filter". Times in params are Unix epoch **milliseconds** or RFC 3339 strings; times in
results are RFC 3339 UTC strings (`ts`, `first_seen`, `last_seen`) or epoch ms (`series[].t`).

`result` classification (derived from the query-log `decision` = `stage:action`):
`cached` (stage `cache`), `blocked` (`blocking`, `temp_rules`, `acl`, or `plugin:nxdomain|refused|drop`),
`rewrite` (`rewrite`, `plugin:answer`), `error` (`*:servfail`, rcode SERVFAIL, or dropped), otherwise `allowed`.

| method | params | result |
|---|---|---|
| `search` | `since`, `until` (half-open `[since, until)`), `client` (IP), `domain`, `domain_match` (`substring` default, or `suffix`; a `*.`/`.` prefix on `domain` also means suffix = that domain and its subdomains), `qtype` (number), `result`, `group`, `limit` (default 100, clamped to 1..1000), `cursor` | `{rows: [{ts, client, name, qtype, rcode, stage, action, group, upstream, duration_us, answer: [string], result, rule}], next_cursor: string\|null}` newest first |
| `stats` | `since` (default now-24h), `until`, `bucket` (`1m`, `5m` default, `1h`), `top` (default 10, max 100), `client`, `group` | `{bucket, bucket_secs, totals: {total, blocked, cached, error, rewrite}, series: [{t, total, blocked, cached, error, rewrite}], top_domains, top_clients, top_blocked: [{key, count}], inserted, failed, pruned, connected, last_error}` (empty buckets are omitted) |
| `client_summary` | `client` (required IP), `since` (default now-24h), `top` | `{client, total, blocked, cached, error, rewrite, distinct_domains, first_seen, last_seen, avg_duration_us, groups, qtypes, top_domains, top_blocked: [{key, count}]}` |
| `status` | none | `{inserted, failed, pruned, connected, last_error}` (no database access) |
| `count` / `prune` | none | `{rows}` / `{deleted}` |

Pagination is keyset on `(ts, id)`: pass `next_cursor` back as `cursor` with the same filters until it is `null`.
Cursors are opaque strings. `upstream` is set for upstream-answered rows (the upstream label from the decision `rule`);
`rcode`, `group` and `upstream` may be `null`. `stats` called without params also returns the counters when the
database is unreachable (`{error, inserted, ...}`), as in v0.2.
