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
  config hash), clock/random from WASI, `wasi:sockets` TCP/UDP restricted to `capabilities.allow_net` (`host:port`;
  bind only to the wildcard ephemeral address, no listen/accept, no wasi name lookup). Names in `allow_net`
  resolve through the `net.resolve` import (see Capabilities).
- [x] Reference plugins `plugins/rebinding` (response.post) and `plugins/failover-a` (request.resolve + TCP health
  checks in `rules`, health shared via kv). `just plugins` builds all 10 in-repo reference plugins into `plugins/dist/`;
  CI artifacts and the container image ship the 9 bundled plugins (all except `example-leases`) at `/usr/share/warren/plugins/`.
- [x] Measured added latency per hot call (trivial plugin, pooled instance, x86_64 Ryzen 9 5900X, debug test build):
  p50 ~16 us, p99 ~34 us (`cargo test --test hot_plugins hot_call_latency_bench -- --nocapture`).

**Phase 3 implemented** (`src/plugins/bg.rs`, `src/plugins/oci.rs`, `sdk/`, `plugins/pg-querylog`, `tests/bg_plugins.rs`):

- [x] `query-log.batch(list<query-event>)`: after every response the pipeline does a non-blocking `try_send` into a
  bounded per-plugin queue (`hooks.log.queue`, default 10000); a full queue drops the event
  (`warren_plugin_log_dropped_total{reason="queue_full"}`). A task per plugin sends batches of up to
  `hooks.log.batch_size` (500) at least every `hooks.log.flush_ms` (1000). Failed batches are dropped and counted
  (`reason="batch_failed"`), unless `hooks.log.spool_max_mb` > 0: then they are appended to
  `state_dir/plugins/<name>/log-spool.jsonl` and replayed oldest first. After a replay failure, new batches
  queue on disk until retry (`hooks.log.spool_retry_secs`, default 30, even while idle). Over the cap the
  oldest spooled events are dropped (`reason="spool_full"`). Spool depth is in `/status` `log_spool.<plugin>`
  (see [delivery and replay](#delivery-and-replay)) and metrics
  `warren_plugin_log_spool_events` / `_bytes`, `warren_plugin_log_spooled_total`, `warren_plugin_log_replayed_total`.
  Recommended for pg-querylog (`"spool_max_mb": 64`). Events carry timestamp, client, name, qtype, rcode, answers, `decision`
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
  imports, `norm` / `in_zone` / `parse_config` / `log::*`). All 10 reference plugins use it. `sdk/go` (TinyGo >= 0.34,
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
- [x] Host coupling is the `ListSink` trait. `BlockerSink` (`src/plugins/blocklist.rs`) compiles structured entries
  (keeping full `block`/`allow` and `suffix`/`exact`/`subdomains-only` semantics) and raw list texts (via
  `blocking::parse` with declared or auto-detected format, including regexes) into the compiled `Blocker` table via
  `Blocker::set_list`.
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
             "log": { "batch_size": 500, "flush_ms": 1000, "queue": 10000, "spool_max_mb": 0, "spool_retry_secs": 30 } }, // query-log batching (+ on-disk spool when > 0)
  "capabilities": {
    "allow_http": ["pangolin-api.asdf.cafe"],          // wasi:http hosts (host = any port, host:port = exact)
    "allow_net": ["192.168.0.10:443", "192.168.0.11:443"], // wasi:sockets destinations
    "kv": true,
    "dns_resolve": false,
    "call_plugins": { "devices": ["name", "list"] }    // host.call-plugin allowlist (target -> methods, "*" = any)
  },
  "secrets": { "api_key": { "file": "pangolin.key" } }, // or { "env": "PANGOLIN_API_KEY" }
  "limits": { "memory_mb": 32, "bg_timeout_ms": 10000, "fuel": null, "control_timeout_ms": null, // control calls; null = bg_timeout_ms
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
| `config-schema() -> string` | load time | app config | validated at plugin load (merging into `warren schema` is not yet implemented) |

Hot-path hooks declare **filters** at init (zones, qtypes, client CIDRs, groups) so the
host only enters WASM for matching queries. Each hot call has a timeout and a
configured failure policy (`fail_open` default, or `fail_closed`).

Pipeline order with plugins:
ACL -> `request.filter` -> temp rules -> rewrites (static + providers + `rules.refresh`)
-> `request.resolve` -> forwarders -> blocking (built-in + `request.block`) -> cache/upstream
-> rebinding -> `response.post` -> log (`log.batch`).
`explain` shows every plugin decision as `plugin:<name>:<hook>`.

## Host capabilities (imports), all capability-gated per plugin in config

- `log(level, msg)`; metrics: `counter(name, labels, n)`, `gauge(...)` (histograms not yet implemented), exported under `warren_plugin_*{plugin="x"}`.
- `kv`: persistent per-plugin key/value store in `state_dir/plugins/<name>/` (get/set/delete/list; TTL not yet implemented).
- `secret(name)`: values from files/env declared in config; never in plugin config text.
- `wasi:http` outgoing, restricted to `allow_http` hosts.
- `wasi:sockets` TCP/UDP, restricted to `allow_net` host:port (e.g. Postgres).
- `net.resolve(host, port)`: addresses of an `allow_net` name, resolved by the host (background hooks only).
- `dns.resolve(name, qtype)`: query through the server's own pipeline (cache + upstreams), with recursion guard.
- `clock`, `random`, `alert(title, body, priority)` via the configured ntfy.
- `node()`: node name, VRRP state (MASTER/BACKUP), config hash.
- `call-plugin(name, method, params) -> result<string, string>`: call another running plugin's
  `control.call`. See [Plugin-to-plugin calls](#plugin-to-plugin-calls).

No filesystem, no env, no process spawning.

## Operations (agent friendly)

- `warren plugin list|info <name>|pull <oci>|verify|call <name> <method> [json]`; web UI: [Managing plugins from the web UI](#managing-plugins-from-the-web-ui)
- Hot reload of a plugin on config reload (file-change watching is not yet implemented); failed init keeps the previous instance.
- Health in `/health` per plugin + per hook; metrics for calls, latency, errors and timeouts (per-plugin fuel accounting metrics not yet implemented).
- `rules.refresh` and `view-rules.refresh` use the provider disk cache and retain the last good rules on error.
  After consecutive failures the host waits 1×, 2×, 4× then at most 8× `hooks.rules.interval_secs`
  from completion (minimum base 1 s).
  Success restores the normal interval. Built-in Pangolin uses the same backoff with `refresh_secs`.
- SDK: `sdk/rust` crate (macros + types) and `sdk/go` (TinyGo/componentize) with examples.
- Reference plugins in-repo (10): `pangolin` (rules), `tailscale` (rules), `devices` (log + rules + control: device inventory), `rebinding` (post), `pg-querylog` (log), `failover-a` (resolve with health checks), `blocklist-http` (blocklist-source), `config-history` (events + control: config versions, diff, rollback, GitHub backup), `insights` (log + rules + control: query analytics, uses `devices` names via call-plugin), `example-leases` (rules + control: minimal router leases/flows template).

## Managing plugins from the web UI

The **Plugins** page (`/plugins`, API in `docs/API.md` "Plugins") lists every configured plugin with
its state (`ok`, `stale`, `error`, `breaker open`, `disabled`), hooks, running and pinned sha256,
source (path or OCI ref), memory / fuel limits, last error, per-hook call counters (calls, errors,
filtered, average latency since start) and, with `cluster.peers`, whether each peer runs the same
module (from the drift checker's last `/health`; no extra requests). Without peers it says so.

The detail drawer shows the effective permissions in plain words ("can reach https://192.168.0.1
(pinned certificate)", "can read secret unifi_key (file secrets/unifi.key)", "own storage (kv)",
"can call plugin devices.list", "runs response.post on every query for zones X (DNS hot path)"),
the config (secret *values* never leave the server: only names and their file / env source), the
module (exports, `hooks.allow`, filters, kv size) and a method console (admin: any method; read
role: the allowlisted read methods only).

**Install** (admin):

1. Paste an OCI ref. `POST /plugins/inspect` pulls it into `state_dir/plugins/store/<sha256>.wasm`
   (registry must be in `api.plugin_registries`, default `["ghcr.io"]`; size `api.plugin_max_mb`,
   time `api.plugin_pull_timeout_secs`), verifies the digest and compiles + inspects it offline with
   nothing granted (no network, secrets, kv; `init` is not run). Nothing is configured or enabled.
   Offline: upload the `.wasm` instead (`POST /plugins/upload`, same caps, stored by sha256, the
   entry uses `path`).
2. Review: tick the hooks to run (`hooks.allow`; nothing is pre-ticked, hot-path hooks show a
   warning) and grant capabilities explicitly (HTTP hosts, `allow_net` with a warning for wildcard
   hosts, kv, `dns.resolve`, plugin calls). Secrets are references only (file path relative to the
   config dir, or an env var): the browser never sees or sends secret values. Set the name (must be
   unique), plugin config JSON (validated against the plugin's schema) and limits.
3. Install writes a pinned `plugins[]` entry through the comment-preserving config editor, guarded
   by the config `hash` (`409` if the config changed meanwhile), then reloads. The server re-checks
   the store file's digest against the pin first; a mismatch is refused.

`hooks.allow` is a config field: exports not listed are masked at load, so a disallowed hot hook is
never in the hot set (zero per-query cost). Hand-written entries without it keep the old behaviour
(every export runs).

**Manage**: enable / disable sets `enabled` (a disabled plugin is not loaded at all; enabling
re-verifies the pinned digest), *Edit permissions* reopens the review screen on the pinned module,
*Upgrade* pulls a new ref and shows the permission diff and new sha256 before saving, *Remove*
deletes the entry after typing the name (the store module stays; optionally also delete
`state_dir/plugins/<name>/`, i.e. kv, caches, spool). Every change is a normal config edit + reload,
so snapshots, config-history (with a source like `api: plugin x upgraded to sha256 ...`), rollback
and peer sync apply. All writes need the admin role.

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
| `query-log-ext.batch` | `log_batch_tagged` (`Hook::QueryLogExt`) | background, batched; replaces `query-log.batch` when exported | bg |
| `events.on` | `on_event` | background | bg |
| `control.call` | `control` | `warren plugin call` | bg |
| `blocklist-source.fetch` | `fetch_blocklist` | timer `hooks.blocklist.interval_secs` | fresh per call |
| `view-rules.refresh` | (raw WIT) | timer `hooks.rules.interval_secs`, replaces `rules.refresh` when exported | fresh per call |

Host-side `hooks.rules` options for any rules plugin: `provider` (rule source name instead of
`plugin:<name>`; must not clash with a built-in or another plugin), `ptr` (derive PTR rules for the
exact A/AAAA answers, config `rewrites` win) and `groups` (after each refresh, apply the plugin's
`control("groups")` reply `{"members": [{ip, group, source}]}` as dynamic group membership).

`query-log-ext` is additive in the same way: `batch(list<tagged-event>)` where `tagged-event = {event: query-event,
tags: u32}`. The host computes `tags` on the log drain thread (never per query): bit `1` system traffic
(`stats.system {clients, domains}`), bit `2` search-domain leak (`search_leaks.suffixes`). Unknown bits must be
ignored. Rust SDK: list `Hook::QueryLogExt` (keep `Hook::QueryLog` too so older hosts still deliver untagged
events) and override `log_batch_tagged`; its default drops the tags and calls `log_batch`. `TAG_SYSTEM` /
`TAG_SEARCH_LEAK` are exported. pg-querylog stores them in `tags`; insights skips system events unless
`include_system: true`.

`view-rules` is an additive interface in `warren:plugin@0.2.0` (no version bump: existing components never
import or export it and keep working). Each `view-rule` wraps a normal `rule` plus `views` (scope to client views
from the `views` config, empty = everyone) and `answers` (per-view IPs, key `default` = fallback). Build it with the
`view-rule-provider` world, or add `export view-rules` to your own world (and list `view-rules` in `manifest`).

Without an SDK, pick a narrow world from `wit/v0.2/warren-plugin.wit` (`filter`, `resolver`, `blocker`,
`post-processor`, `rule-provider`, `query-logger`, `event-handler`, `blocklist-provider`) or `full` plus a `manifest` export.

Each pooled instance has its own memory (`init` runs per instance); share state across instances and with the bg
instance through `kv`. Hot hooks must finish within `limits.hot_timeout_us` (default 2 ms) or the failure policy
applies; repeated failures open the circuit breaker (`events.on` gets `plugin-breaker-open`).

### Capabilities

Everything is denied unless configured: `capabilities.allow_http` (wasi:http hosts), `allow_net` (wasi:sockets
`host:port` destinations, IP literal or name, see below),
`kv`, `dns_resolve`, `call_plugins`. Secrets come from `secrets` (`file` or `env`) via `host::secret(name)`; never put them in `config`.

**Names in `allow_net` (`net.resolve`).** wasi name lookup stays disabled. Instead, the additive
`warren:plugin/net` interface (`resolve(host, port) -> result<list<string>, string>`, in `warren:plugin@0.2.0`
like `view-rules`: components that do not import it are unaffected, no version bump) resolves a name, but only
when exactly `host:port` is an `allow_net` entry; the returned addresses are what the socket check then allows.
Rust: `warren_plugin_sdk::resolve_addrs(host, port)` (IP literals return without a host call). Call it before
every (re)connect so a container that restarts with a new IP is followed.
- Host side (`src/plugins/net.rs`): system resolver (`/etc/hosts`, `/etc/resolv.conf`), 2 s timeout, single
  flight per entry, 30 s cache, failing names retried at most every 5 s while the last good addresses stay
  allowed. Names are also resolved at load (best effort: a failure warns, it does not fail the load). One
  warning per failure streak, then debug; info on recovery.
- Only from background hooks (rules, query-log, events, control, blocklist-source). Hot hooks and `init` get an
  error, so lookups never sit on the DNS request path.
- Recursion: this is not `dns.resolve` and never enters warren's pipeline. In the docker image
  `/etc/resolv.conf` points at docker's embedded DNS (127.0.0.11), which answers container names on user networks
  (e.g. `postgresql18` on `shipyard`) and forwards the rest to the daemon's upstreams. If a bare-metal node's
  resolv.conf points at warren itself, a lookup is an ordinary client query (bounded by the timeout, cached, and the
  query's own hot hooks never call `net.resolve`), so there is no loop; it just shows up in the query log. Prefer IP
  literals there (as on DietPi).
No filesystem, no environment variables, no process spawning.

### Plugin-to-plugin calls

`host.call-plugin(name, method, params)` runs the target plugin's `control.call(method, params)` and
returns its result (JSON text both ways). Rules:

- **Allowlist:** the caller lists each target and its methods in `capabilities.call_plugins`
  (`{"devices": ["name"]}`, `["*"]` = any method). Anything else fails with
  `call-plugin <name>.<method> not allowed`. A plugin cannot list itself.
- **Background hooks only:** `rules`, `query-log`, `events`, `control`, `blocklist-source`. From a hot hook
  (`request.*`, `response.post`) and `init` the call fails immediately, so a query never waits on another
  plugin.
- **Depth 1:** code running because another plugin called it cannot call further (`depth 1` error),
  so A -> B -> A cannot deadlock.
- **Limits:** params and result are capped at 1 MiB each. The target runs in its own sandbox
  (memory, fuel, `bg_timeout_ms`) on its background instance. If that instance stays busy longer than
  the target's `bg_timeout_ms`, the call fails with `busy`. Errors are prefixed with the target name
  (`devices: timed out after ...`). A target that is not running fails at once.
- **Metrics:** `warren_plugin_xcalls_total{from,to,result}` (`ok`, `error`, `busy`, `not_running`,
  `denied`, `hot`, `nested`, `too_large`), plus the target's own `warren_plugin_calls_total{hook="control.call"}`.

SDKs: Rust `host::call_plugin(name, method, &params)` and `call_json::<T>(name, method, &params)`;
Go `warren.CallPlugin(name, method, params)` and `warren.CallJSON(name, method, params, &out)`.

### Testing locally

1. Unit-test pure logic with `cargo test` on the host target (keep WIT calls at the edges).
2. `warren plugin verify plugin.wasm --plugin-config '{...}'` for load/init/schema errors.
3. Run a local server with the plugin and query it:
   `warren serve -c dev.jsonc` then `dig @127.0.0.1 -p 5353 name`, `warren explain name` (shows
   `plugin:<name>:<hook>` steps), `warren plugin info <name>` (exports, filters, breaker, last error).
4. Drive custom commands with `warren plugin call <name> <method> '{"json": "params"}'`.
5. Metrics: `curl :8053/metrics | grep warren_plugin_`.

### Integrating your router/controller

warren's core knows nothing about any vendor. Device names, network-aware groups, traffic flows for
the Bypass page and the device inventory all come from plugins through four small contracts. The
devices plugin's UniFi source is one implementation, and `plugins/example-leases` is a minimal
vendor-neutral one (leases + flows JSON over HTTP; e2e test `tests/plugin_example_leases.rs`). Use it as
a template for OPNsense / pfSense (Kea or ISC leases API), MikroTik (REST `/ip/dhcp-server/lease`),
OpenWrt (ubus), Firewalla, Omada, dnsmasq, or a netflow/sFlow collector. Implement any subset.

All four run in the background (`rules.refresh` timer or on request), never per query, so they cost
nothing on the lookup path. Reach the device over `wasi:http` (`capabilities.allow_http`; self-signed
appliances: `capabilities.tls_pins` / `insecure_tls`), keep credentials in `secrets` and read them with
`host::secret`. Never put secrets in errors.

| contract | plugin side | host config | host effect |
|---|---|---|---|
| names | `rules.refresh` returns A/AAAA `Rule`s (`<host>.<suffix>`) | `hooks.rules.provider: "<label>"`, `hooks.rules.ptr: true` | Rewrites (source `<label>`, read-only), PTR records for each address (config rewrites win) |
| groups | `control("groups")` | `hooks.rules.groups: true` | Clients join blocking groups as host routes (exact config entries win, unknown groups ignored) |
| flows | `control("flows")` | `hooks.flows: true` | Bypass page traffic-vs-DNS cross-check (`bypass.traffic`, `bypass.exclude`) |
| inventory | `control("list")` (+ `name`) | `api.devices_plugin: "<name>"`, or `call_plugins` in callers | Devices page, insights client names |

**1. Names.** Return one `Rule` per name: `Rule { pattern: "tv.lan", target: Target::Answer(Answer {
ips: ["192.168.40.23", "fd00::23"], ttl: 300 }) }`. Return the full snapshot every refresh (the host
diffs and caches it, `state_dir/providers/plugin-<name>.json`). With `hooks.rules.ptr`, the first rule
naming an address owns its PTR, so put primary names first. `provider` is any label you like (`dhcp`,
`opnsense`, `unifi`); it shows as the Rewrites `source` and must be unique.

**2. Groups.** After each successful refresh the host calls `control("groups", "{}")`:

```json
{ "members": [ { "ip": "192.168.40.23", "group": "iot", "source": "opnsense:vlan40" } ] }
```

`group` must name a `blocking.groups[]` entry. `source` is optional and opaque: warren shows it as the
client's `group_source` and the group's `dynamic_clients[].source` and never parses it (default
`plugin:<name>`). Pick something a human recognises (`<vendor>:<network>`). An empty list clears the
plugin's membership. IPv4-mapped IPv6 is canonicalised.

**3. Flows.** `GET /api/v1/bypass` (cached `bypass.traffic.cache_secs`) calls `control("flows")` on every
enabled plugin with `hooks.flows: true` and merges the replies:

```jsonc
// params
{ "since": 1796311000000, "until": 1796314600000, "limit": 10000, "clients": ["192.168.40.23"], // clients optional
  "refresh": true }                     // optional: the user pressed Refresh, caching sources should update
// reply
{
  "flows": [
    { "client": "192.168.40.23", "dst_ip": "1.1.1.1", "dst_port": 853, "proto": "tcp",
      "bytes": 4000, "ts": 1796314000000,
      "sni": "one.one.one.one",              // optional TLS SNI / DPI hostname
      "domains": [], "mac": "aa:bb:cc:dd:ee:ff", "name": "TV", "network": "IoT" } // optional
  ],
  "exclude": [ { "addr": "192.168.40.1", "reason": "gateway of IoT" } ],  // optional: IP, CIDR or MAC
  // optional freshness, shown on the Bypass page:
  "cached_at": 1796314590,              // unix s the source fetched these flows (caching sources)
  "truncated": false,                   // the window is incomplete (paging cap / time budget)
  "complete_since": 1796313000000,      // with truncated: flows are complete from here (ms)
  "error": null                         // last background refresh error (flows are older)
}
```

Times are unix milliseconds. Return outgoing internet flows only (drop LAN-to-LAN and traffic to the
router itself), newest first, at most `limit`. `mac` groups a device's IPv4 and IPv6 flows; without it
flows group by client IP. `exclude` lists infrastructure that must never be a suspect (gateways, your
own resolvers). The host owns everything else: matching destinations against the answers warren gave
each client (pg-querylog `answer_ips`, else the answer cache), DoT / DoH / plain-DNS classification,
scoring, `bypass.exclude`. An error from one source lands in `traffic.error` while the others still count.
When every source fails the host keeps the last good analysis (`traffic.stale: true` plus `error`); with
none yet it sets `traffic.available: false` and does not score traffic-derived signals (a quiet device is
not promoted to a suspect because its flows are unknown). Sources must be read-only: never change rules
on the device.

`flows` is answered on request, bounded by `limits.control_timeout_ms` (default `bg_timeout_ms`, 10 s).
Controllers are slow on big windows, so fetch in the background (`rules` tick) into kv and answer from
there, as the devices plugin does.

**4. Inventory.** `control("list")` returns `[{ip, mac, name, source, first_seen?, last_seen?, queries?,
vendor?, network?, vlan?, online?}]`. Point `api.devices_plugin` at your plugin for the Devices page, or
let other plugins read it through `host.call-plugin` (insights uses `list`). The bundled devices plugin
already merges passive query-log discovery, PTR and lease sources (`dnsmasq`, `json`, `openwrt`), so for
names alone a `leases` entry there may be enough.

Minimal config for the example (a router serving `/leases.json` and `/flows.json`):

```jsonc
"plugins": [{
  "name": "router",
  "path": "/usr/share/warren/plugins/example-leases.wasm",
  "hooks": { "rules": { "interval_secs": 60, "provider": "dhcp", "ptr": true, "groups": true }, "flows": true },
  "capabilities": { "allow_http": ["192.168.0.1"] },
  "config": {
    "leases_url": "http://192.168.0.1/leases.json", // [{ip, mac?, hostname?, network?}] or {"leases": [...]}
    "flows_url": "http://192.168.0.1/flows.json",   // the flows reply shape above
    "suffix": "lan", "networks": { "iot": "iot", "guest": "guest" }
  }
}],
"bypass": { "exclude": ["192.168.0.100"] }
```

The plugin is about 200 lines (`plugins/example-leases/src/lib.rs`); the core of it:

```rust
impl Plugin for ExampleLeases {
    const HOOKS: &'static [Hook] = &[Hook::Rules, Hook::Control];
    fn refresh() -> Result<Vec<Rule>, String> {            // names (+ PTR via hooks.rules.ptr)
        let c = cfg()?;
        Ok(rules(&c, &leases(&c)?))
    }
    fn control(method: String, params: String) -> Result<String, String> {
        match method.as_str() {
            "groups" => /* {"members": [{ip, group, source}]} */,
            "flows"  => /* filter flows_url rows to [since, until], clients, limit */,
            "list"   => /* [{ip, mac, name, network, source}] */,
            m => Err(format!("unknown method {m}")),
        }
    }
}
```

Check it offline with `warren plugin verify plugins/dist/example-leases.wasm --plugin-config '{...}'`
and live with `warren plugin call router flows '{"since":0,"until":9999999999999,"limit":10}'`.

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
  "capabilities": { "allow_net": ["192.168.0.20:5432"] },   // or ["postgresql18:5432"] with "host": "postgresql18"
  "secrets": { "password": { "file": "pg.password" } },
  "hooks": { "log": { "batch_size": 500, "flush_ms": 2000 }, "rules": { "interval_secs": 3600 } }, // rules = retention tick
  "config": { "host": "192.168.0.20", "port": 5432, "db": "dns", "user": "warren", "table": "warren_querylog", "retention_days": 30 }
}
```

Table (created when `create_table`, default true): `ts timestamptz, client inet, qname text, qtype int, rcode int,
answer text[], decision text, rule text, client_group text, latency_us int` plus (schema v2) `id bigint identity,
stage text, action text, result text, upstream text`, plus `tags integer NOT NULL DEFAULT 0` (the `query-log-ext`
tag bits: `1` = `stats.system`, `2` = search-domain leak; older rows and older hosts write 0). On connect the plugin runs an idempotent migration: missing v2
columns are added with `ADD COLUMN IF NOT EXISTS` and v0.2 rows are backfilled from `decision`/`rule`, so existing
tables keep working and old rows are searchable. Indexes: `ts`, `(qname, ts)`, `(ts DESC, id DESC)`, `(client, ts DESC)`,
`(result, ts DESC)`, `qname text_pattern_ops`, and a `pg_trgm` GIN index on `qname` when the extension can be created
(skipped otherwise). Retention (`retention_days`, on each `rules` tick or `prune`) applies to all raw rows; rollups use `rollup_retention_days`.
Writes and the read API use bind parameters (extended protocol); user input is never spliced into SQL.
Plain TCP only (no TLS): keep Postgres on a trusted network.

#### Delivery and replay

**Full raw logging remains the default.** Delivery is best effort, not exactly once. A retryable write error
allows one reconnect and retry of the batch. Host spool replay is a new batch, not a reconnect. Lost replies
or a partially committed raw batch can lead to duplicate rows or double-counted minutes.

`warren plugin call querylog status` (also included in `stats`) reports per-instance delivery counters:

- `write_attempts` includes `retry_attempts`. `failed_attempts` includes recovered errors; `failed_batches`
  and `failed` count final failures by batch and event. Policy skips aren't writes or failures.
- `committed_batches` and `inserted` count acknowledged batches and raw rows, not unique writes.
  `retry_committed_batches` and `retry_committed_rows` are the subsets recovered on reconnect.
  `last_success_ms` is the last successful write time (Unix ms, initially `null`).
- `replay_risk_batches` and `replay_risk_events` count exposure to duplicate delivery, not proven duplicates.

Separately, `GET /api/v1/status` → `log_spool.<plugin>` tracks host `replay_attempts`, `replay_failed_batches`
and `replay_failed_events`. `last_replay_success_ms` records plugin acknowledgement; `replayed` counts events
only after removal from disk. Cancellation or checkpoint failure can leave acknowledged events on disk
(`replay_risk_events`). `invalid_dropped` counts unreadable lines, distinct from capacity drops (`dropped`).

#### System query logging

Omitting `config.system_logging` or setting `mode: "all"` keeps **every** raw write and creates no extra table.
Only queries tagged by the host's `stats.system` are eligible for filtering. Untagged traffic (including older hosts)
and queries with just the search-leak tag always keep their raw rows. This policy does not change host logging or other plugins.

For example, add `"system_logging": {"mode": "aggregate", "slow_ms": 250}` to this plugin's `config`.

| `mode` | What happens to system queries |
|---|---|
| `all` (default) | Write every raw row. |
| `sample` | Write errors and slow queries in full. Keep an approximate `sample_percent` of other successes (integer 0–100, default 10). The event hash gives repeatable choices on replay with the same build. |
| `errors` | Write only errors, not slow successes. |
| `aggregate` | Write errors and slow queries in full. Count other successes by UTC minute of the event, without client, name or answer. |
| `off` | Skip all system queries, including errors. |

Here an error means a missing or nonzero DNS RCODE (including NXDOMAIN) or a `:servfail` decision, independent of the
UI `result` classification. Slow means latency at least `slow_ms` milliseconds (integer, default 1000; 0 disables).

Only `aggregate` uses `<table>_system_minutes` in the configured schema. With `create_table: false`, provision it with
`ts timestamptz PRIMARY KEY, total bigint NOT NULL CHECK (total > 0), latency_sum_us bigint NOT NULL, latency_max_us bigint NOT NULL`.
Keep the base table name to 48 ASCII characters or fewer to fit the suffix. Each batch adds to existing minute rows;
mixed raw and summary writes commit together. As with raw inserts, replay after a lost commit acknowledgement can count twice.
While aggregation is enabled, the rules tick and `prune` apply `retention_days` to minute starts as well as raw rows
(0 keeps both indefinitely). `deleted` and `pruned` count rows from both. Switching away leaves the minute table untouched.

`search`, `stats` history (including `system_hidden`), `count` and v3 analytics still reflect **raw rows only**.
Use `warren plugin call querylog system_minutes '{"limit":60}'` in aggregate mode for the separate summaries.
For read tokens or HTTP plugin access on hosts without a built-in allowance, add `"querylog:system_minutes"` to
`api.read_methods` (substitute the configured plugin name). `stats` and `status` include per-instance event counters:
`system_raw` (part of `inserted`), `system_skipped` and `system_aggregated` (events, not minutes). These advance only
on successful batches; `failed` counts events whose storage failed, not policy skips.

#### Query-history API (stable contract)

`warren plugin call <name> <method> '<json>'` (control `plugins.call`). Params are JSON objects (unknown keys are
rejected); omitted keys mean "no filter". Times in params are Unix epoch **milliseconds** or RFC 3339 strings; times in
results are RFC 3339 UTC strings (`ts`, `first_seen`, `last_seen`) or epoch ms (`series[].t`).

`result` classification (derived from the query-log `decision` = `stage:action`):
`cached` (stage `cache`), `blocked` (`blocking`, `temp_rules`, `acl`, or `plugin:nxdomain|refused|drop`),
`rewrite` (`rewrite`, `plugin:answer`), `error` (`*:servfail`, rcode SERVFAIL, or dropped), otherwise `allowed`.

| method | params | result |
|---|---|---|
| `search` | `since`, `until` (half-open `[since, until)`), `client` (IP), `domain`, `domain_match` (`substring` default, or `suffix`; a `*.`/`.` prefix on `domain` also means suffix = that domain and its subdomains), `qtype` (number), `result`, `group`, `system` (`include` default, `exclude`, `only`), `limit` (default 100, clamped to 1..1000), `cursor` | `{rows: [{ts, client, name, qtype, rcode, stage, action, group, upstream, duration_us, answer: [string], result, rule, system}], next_cursor: string\|null}` newest first |
| `stats` | `since` (default now-24h), `until`, `bucket` (`1m`, `5m` default, `1h`), `top` (default 10, max 100), `client`, `group`, `include_system` (default false) | `{bucket, bucket_secs, include_system, totals: {total, blocked, cached, error, rewrite, system_hidden}, series: [{t, total, blocked, cached, error, rewrite}], top_domains, top_clients, top_blocked: [{key, count}], inserted, system_raw, system_skipped, system_aggregated, failed, pruned, connected, last_error}` (empty buckets are omitted) |
| `system_minutes` | `since` (default now-24h), `until` (default now), `limit` (default 1440, clamped to 1..10080) | `{rows: [{t, total, latency_sum_us, latency_max_us, latency_avg_us}]}` nonempty minutes newest first, `t` = minute start in epoch ms in `[since, until)`, average rounded to nearest microsecond |
| `client_summary` | `client` (required IP), `since` (default now-24h), `top` | `{client, total, blocked, cached, error, rewrite, distinct_domains, first_seen, last_seen, avg_duration_us, groups, qtypes, top_domains, top_blocked: [{key, count}]}` |
| `pairs` | `since` (default now-7d), `until`, `limit` (5000, clamped 1..20000), `cursor` | `{rows: [[client, qname, total, blocked, rewrite]], next_cursor, total}` distinct client/name pairs in the window, keyset paged by `(client, qname)`; `total` (distinct pairs) only on the first page. Feeds `/blocklists/impact` |
| `answer_ips` | `since` (default now-24h), `clients` (IP list, empty = all), `limit` (50000, clamped 1..200000) | `{rows: [[client, ip]], truncated}` distinct A/AAAA answer addresses per client. Feeds the `/bypass` traffic cross-check |
| `search_leaks` | `since` (default now-24h), `until`, `client`, `limit` (50, max 500) | `{total, names: [{name, count, clients, client_ips, rcode}], clients: [{client, count, names, example}]}` rows with `tags & 2` (search-domain leaks) |
| `status` | none | `{inserted, system_raw, system_skipped, system_aggregated, failed, pruned, connected, last_error}` plus [delivery fields](#delivery-and-replay) (no database access) |
| `count` / `prune` | none | `{rows}` / `{deleted}` |

#### Analytics (schema v3 rollups)

On connect the plugin also creates (idempotently, under a `pg_advisory_lock`) `<table>_meta` (`schema_version` = 3,
watermarks), `<table>_hourly (hour, client)` counts by result + distinct names, `<table>_domains_daily (day, qname)`,
`<table>_upstream_hourly (hour, upstream)` (wins, latency sum, errors) + `<table>_upstream_hist (hour, upstream, bucket)`
(fixed log-scale latency histogram, 250 us .. 2 s), `<table>_seen (client, qname)` (exact first/last seen and the first
query's result) and `<table>_events` (`upstream-failed` events from `events.on`). The `rules` tick (and an analytics
read whose rollups are older than a minute) recomputes hours since the watermark with `ON CONFLICT DO UPDATE` and adds
first-seen pairs for rows with `id` above the last watermark, so reruns are harmless and the DNS path is untouched.
Rollups, seen pairs and events are kept `rollup_retention_days` (default 400), raw rows `retention_days`.
No config change is needed for `events`: the component exports it and the host subscribes it.

| method | params | result |
|---|---|---|
| `trends` | `range` (`7d` default, `30d`, `90d`, any `Nh/Nd/Nw`), `until` (ms), `bucket` (`day` default, `week`), `clients` (up to 5 IPs, array or comma list; default the 5 busiest), `top` (10, max 50) | `{range, bucket, since, until, totals: {total, blocked, cached, error, rewrite, blocked_pct, cache_pct, clients, domains}, series: [{t, total, blocked, cached, error, rewrite, blocked_pct, cache_pct, clients, domains}], clients: [{client, series: [{t, total, blocked, cached}]}], top_clients, top_domains: [{key, count, blocked}], rising, falling: [{name, count, prev, delta, change_pct \| null}]}`. `rising`/`falling` compare with the previous window of the same length; `change_pct` is null for names new this period |
| `upstreams` | `range` (`24h` default), `until`, `bucket` (`hour` up to 7d, else `day`) | `{range, bucket, since, until, total_wins, upstreams: [{upstream, wins, win_share, failures, timeouts, avg_ms, p50_ms, p95_ms, p99_ms, series: [{t, wins, errors, failures, timeouts, avg_ms, p50_ms, p95_ms, p99_ms}]}]}`. `wins` = queries answered by that upstream (the race winner under `race_all`). Percentiles are interpolated from the histogram (bucket resolution) |
| `new_domains` | `client`, `since` (default now-24h), `until`, `result` (of the first query), `domain` (substring), `limit` (100, max 1000), `burst` (50) | `{rows: [{first_seen, first_seen_ms, client, name, result, minute_count, burst}], total, burst_threshold, history_start}` newest first. `burst` = at least `burst` new names from that client in that minute (same threshold as insights `new_domains_per_minute`) |
| `rollup` | none | `{hourly, domains_daily, upstream_hourly, upstream_hist, seen, pruned}` rows written |

Why first-seen lives in Postgres, not insights: insights' never-seen check is a two-generation bloom of the last
~1000-2000 names per client, held in memory (lost on restart, approximate, and unable to answer "first seen when").
The `_seen` table is exact, survives restarts, covers all history, and costs one incremental
`INSERT .. SELECT .. GROUP BY` over new rows per tick (primary key `(client, qname)`). insights keeps doing what it is
good at, live alerting, and now remembers its last 200 alerts (`anomalies {client?, since_ms?, limit?}`, kv
`anomalies`) so the UI can flag bursts it alerted on.

Pagination is keyset on `(ts, id)`: pass `next_cursor` back as `cursor` with the same filters until it is `null`.
Cursors are opaque strings. `upstream` is set for upstream-answered rows (the upstream label from the decision `rule`);
`rcode`, `group` and `upstream` may be `null`. `stats` called without params also returns the counters when the
database is unreachable (`{error, inserted, ...}`), as in v0.2.

### devices

Device inventory (feature #10). Passive discovery from `query-log`, names from PTR lookups
(`dns.resolve`, at most `ptr_per_refresh` per tick, re-checked after `ptr_ttl_secs`) and optional
DHCP lease sources, state in `kv`, `host.alert` for never-seen clients.

```jsonc
{
  "name": "devices",
  "path": "/usr/share/warren/plugins/devices.wasm",
  "hooks": { "rules": { "interval_secs": 60 }, "log": { "batch_size": 500, "flush_ms": 2000 } }, // rules = leases + PTR tick
  "capabilities": { "kv": true, "dns_resolve": true, "allow_http": ["192.168.0.1"] },           // kv is required
  "secrets": { "router_user": { "env": "ROUTER_USER" }, "router_pass": { "file": "router.pass" } },
  "config": {
    "learning_secs": 86400,                       // no alerts for a day after the first start
    "alert_ignore": ["100.64.0.0/10"],            // tracked, never alerted
    "ignore": ["127.0.0.0/8"],                    // not tracked
    "leases": [
      // format: dnsmasq (leases file text), json (array; "path" + "fields" map dotted keys), openwrt (ubus luci-rpc)
      { "name": "router", "url": "http://192.168.0.1/ubus", "format": "openwrt",
        "username_secret": "router_user", "password_secret": "router_pass" }
      // { "name": "pihole", "url": "http://...", "format": "json", "bearer_secret": "tok",
      //   "path": "data.leases", "fields": { "ip": "ip", "mac": "hwaddr", "hostname": "name" } }
    ]
  }
}
```

Name precedence: manual `label` > DHCP lease > PTR. Lease auth: `bearer_secret`, or
`username_secret` + `password_secret` (HTTP basic for dnsmasq/json, ubus session login for
openwrt). Secret values never appear in logs or errors.

**UniFi source** (optional `unifi`): polls `GET {url}/proxy/network/api/s/{site}/stat/sta` (active
clients) and `rest/user` (known clients, skipped when `known: false`) on every `rules` tick with header
`X-API-KEY` from secret `api_key_secret`. UniFi OS gateways use a self-signed cert: pin it in the host
capability `tls_pins` (`host[:port]` -> SHA-256 of the leaf cert DER) or, less safely, list the host in
`insecure_tls`. Clients are merged by MAC (UniFi alias > hostname); every non-link-local IPv4/IPv6 gets a
`lease:<ip>` with source `unifi` (other lease sources win), so `list`/`name`, insights, the query log
and the client page show UniFi names. `list` rows for UniFi-known IPs add `vendor`, `network`, `vlan`,
`online`, `seen_by_unifi`, `hostname`, `ips`. Optional `records` publishes
`<label>.<suffix>` A/AAAA rewrites (DHCP name sync, below). On failure
the last good snapshot stays (kv `unifi:clients`), the error is in `unifi:error` and `/health`.

```jsonc
"capabilities": { "kv": true, "allow_http": ["192.168.0.1"],
                  "tls_pins": { "192.168.0.1": "<sha256 of the UCG cert DER>" } },
"secrets": { "unifi_key": { "file": "secrets/unifi-api-key" } },
"config": { "unifi": { "url": "https://192.168.0.1", "api_key_secret": "unifi_key", "records": { "suffix": "lan" } },
            "bypass": { "window_hours": 6, "min_bytes": 1048576, "ignore": ["Cameras", "192.168.40.0/24"] } }
```

**DHCP name sync** (`unifi.records`): every rules tick the plugin turns the UniFi snapshot into
`<label>.<suffix>` A/AAAA rules. Inputs: UniFi alias (primary name) and hostname (extra name, `aliases:
false` turns it off), fixed IPs (`use_fixedip` + `fixed_ip`, kept even when offline or old) and current
addresses (DHCP leases, IPv4 + non-link-local IPv6). Names are sanitized (`strip` domains such as `.local`
and the zone suffix removed, lowercase, `[a-z0-9-]`, max 63). When clients claim the same name, an
alias beats a primary hostname, which beats an extra hostname. Ties favor a fixed IP, then online,
then oldest `first_seen` (unknown last), then lowest MAC. Previous winners no longer break ties:
nodes with the same candidates pick the same owner on the next refresh.

**Pin a name** with `unifi.records.preferred_owners` (default `{}`). Use the sanitized label or its
FQDN in `suffix`, not the raw UniFi display name. Names and MACs are case-insensitive; a final DNS
dot is optional. Use six colon-separated hex pairs. Malformed entries, out-of-zone names and duplicate
normalized keys fail plugin load. Each pin remains until removed and applies only if that MAC would
normally claim the name; it doesn't create an alias, change PTR priority or override `reserved`.
A/AAAA follow the owner's current addresses, including an enabled reservation; offline clients with
a reservation publish only that address, not the old lease.

**Stabilize a pinned A record** with `unifi.records.preferred_ipv4` (default `{}`) when UniFi
alternates between known IPv4 addresses for one MAC. Keys follow the same rules as `preferred_owners`
and require a pin for that name. List the preferred address first, then known alternates. Empty lists,
duplicate addresses within a list, duplicate normalized names, malformed IPv4 strings, `0.0.0.0/8`,
loopback, link-local, multicast and reserved addresses (`240.0.0.0/4`, including broadcast) fail plugin load.

Only an online owner with no fixed IP and exactly one IPv4 in total qualifies. If that IPv4 is a listed
alternate, the name publishes the first address unless another MAC uses or reserves it. Otherwise the
normal addresses apply, including any new lease outside the list.

**Pair two interfaces** with `unifi.records.preferred_ipv4_peers` (default `{}`) if UniFi swaps leases
between Ethernet and Wi-Fi on the same device. Map a label or FQDN in `preferred_ipv4` to the second
interface's MAC. The same name and MAC rules as `preferred_owners` apply. A missing `preferred_ipv4`
entry, the owner's own MAC or a list instead of a single MAC fails plugin load.

The peer may hold the preferred address only if it is the sole online client using it, has no fixed IP,
and both interfaces' hostnames sanitize to the requested label. Matching aliases alone don't count.
Any other live claim or any reservation for that address, even on an offline client, blocks substitution.
In the example below, `hub.lan` keeps `.163` when the pinned interface moves to `.164` and the peer
takes `.163`. Only that name's A answer changes. The pin retains ownership and supplies the current
AAAA addresses. PTRs follow the published addresses with the usual priority, and inventory, groups and
alerts still use the observed addresses.

Without `online_only`, recently seen offline clients also qualify while their UniFi `last_seen` is
within `grace_secs` of the poll. Once the preferred claimant is missing or ineligible, **no other MAC
gets the name**. Only its own previous record can remain `stale` for `grace_secs` (default one day,
0 disables retention) since it was last current. Reassigned IPs are dropped. After grace the plugin
publishes no rule for that name until the owner returns. A failed poll still uses the last good snapshot.
The `names` method reports competing MACs as losers even if the configured owner is absent (gauge
`warren_plugin_unifi_name_conflicts`). They get nothing for that claim (`conflict: "skip"`) or an
available `<label>-<last 4 MAC hex>` (`"mac_suffix"`).

Host options on the plugin entry:
`hooks.rules.provider: "unifi"` (Rewrites `source`, views' `providers`, `/health`), `hooks.rules.ptr:
true` (PTR rules in `in-addr.arpa` / `ip6.arpa` for each address, owned by the primary name; addresses
or names claimed by config `rewrites` get none). Explicit config always wins: a config rewrite for the
same name answers and the unifi row in `GET /rewrites` carries `shadowed_by: "static:<name>"`.

**Network-aware groups** (`unifi.groups` + `hooks.rules.groups: true`): `{"IoT": "iot", "Guests": "guest",
"vlan:30": "cams", "ssid:Johnston-IOT": "iot"}` maps a UniFi network name, VLAN or SSID (SSID > network >
VLAN) to a blocking group. Online and fixed-IP clients join the group of their current network. After
each successful refresh the host calls `control("groups")` and applies the members as host routes in the
compiled group table (`Blocker::set_dynamic`), so lookups pay nothing extra; an empty map is free. Exact
config entries (`/32`, `/128` in a group's `clients`) win, unknown groups are ignored, nothing is written
to config. The source shows as `group_source` (`config` or `unifi:IoT`, `unifi:ssid:..`, `unifi:vlan:..`)
on `GET /clients/{ip}` and as `dynamic_clients` on `GET /groups` (client page and Groups page in the UI).

```jsonc
{
  "name": "devices",
  "path": "/usr/share/warren/plugins/devices.wasm",
  "hooks": { "rules": { "interval_secs": 60, "provider": "unifi", "ptr": true, "groups": true } },
  "capabilities": { "kv": true, "allow_http": ["192.168.0.1"], "tls_pins": { "192.168.0.1": "<sha256>" } },
  "secrets": { "unifi_key": { "file": "secrets/unifi-api-key" } },
  "config": { "unifi": {
    "url": "https://192.168.0.1", "api_key_secret": "unifi_key",
    "records": { "suffix": "lan", "ttl": 300, "grace_secs": 86400, "conflict": "skip", "reserved": ["gateway"],
                 "preferred_owners": { "hub": "02:00:00:00:00:01", "nas.lan": "02:00:00:00:00:02" },
                 "preferred_ipv4": { "hub.lan": ["192.168.0.163", "192.168.0.164"] },
                 "preferred_ipv4_peers": { "hub": "02:00:00:00:00:03" } },
    "groups": { "IoT": "iot", "Guests": "guest" }
  } }
}
```

**Bypass detector** (`bypass` method, behind `GET /api/v1/bypass`): from `query-log` the plugin counts
per client lookups of `builtin:encrypted-dns` hostnames and the Firefox canary (kv `doh:<ip>`); on call it
combines them with the UniFi snapshot (active, `bytes >= min_bytes`, no query from any of the device's IPs
in `window_hours`; `ignore` takes MACs, CIDRs or network names). Nothing runs per query. With
`hooks.flows: true` the same UniFi source also feeds the host's traffic cross-check through the
`flows` method (same `api_key_secret`, `allow_http` and `tls_pins`; read-only). Flows are fetched on every
rules tick into kv `unifi:flows` (`unifi.flows`: `cache` true, `window_mins` 60, `max_flows` 20000,
`max_age_secs` 300, `budget_ms` 6000) and `flows` answers from that cache in milliseconds. Each tick only
asks for flows newer than the last fetch (2 min overlap, deduped) with `direction: ["outgoing"]` filtered
on the controller and pages of 5000 (the API maximum). This matters on busy networks: UniFi OS returns at
most ~5000 rows per query (newest first) and answers deep pages in seconds each (13k flows/hour took ~18 s
to page through, over the 10 s limit). The cache rolls forward so it covers the whole window; a cache older
than `max_age_secs` or `refresh: true` tops it up before answering. Refresh errors keep the old cache and
are returned as `error`; `truncated` / `complete_since` say when the window is incomplete (first tick on a
very busy network, or `max_flows` reached).

**Contract for other plugins and agents.** kv is private to each plugin. Other plugins call the
control methods through `host.call-plugin` (allowlist it in the caller's config). Agents use
`plugins.call {name: "devices", method, params}` or `warren plugin call devices <method> [json]`:

```jsonc
// caller (e.g. insights) config: only name + list, never label/forget
"capabilities": { "call_plugins": { "devices": ["name", "list"] } }
```

```rust
// in a background hook (log_batch / refresh / control); cache results, e.g. in kv with a TTL,
// or bulk-load with "list" once per refresh instead of one call per event.
#[derive(serde::Deserialize)]
struct Named { name: Option<String> }
let n: Named = call_json("devices", "name", &serde_json::json!({ "ip": client }))?;
```


| method | params | result |
|---|---|---|
| `list` | none | `[{ip, mac, name, source, first_seen, last_seen, queries}]`, newest `last_seen` first. Lease-only devices have `queries: 0` and null times. |
| `name` | `{"ip": "192.168.0.5"}` | `{ip, name, source, mac}` (`name` null when unknown) |
| `label` | `{"ip", "name"}` | sets a manual name; empty/missing `name` clears it |
| `forget` | `{"ip"}` | `{ip, forgotten}`; removes activity, lease, PTR, label and DoH counters |
| `bypass` | `{"window_hours"?}` | `{generated_at, window_hours, source: {name, polled_at, clients, error} \| null, suspects}` (see docs/API.md "Bypass detector") |
| `unifi` | none | `{configured, polled_at, error, clients: [{mac, name, hostname, alias, vendor, network, vlan, ips, online, last_seen, first_seen, bytes, wired, fixed_ip, ssid}]}` |
| `names` | none | `{configured, suffix, records: [{name, mac, ips, kind: alias\|hostname\|mac_suffix, present, stale}], conflicts: [{name, owner, losers: [{mac, alternative}]}]}` |
| `groups` | none | `{members: [{ip, group, source, mac}]}` (what the host applies with `hooks.rules.groups`) |
| `flows` | `{since, until, limit, clients?, refresh?}` | `{flows: [FlowRow], exclude: [{addr, reason}], cached_at, truncated, complete_since?, fetch_ms, error?}` from the UniFi source (`v2 traffic-flows`, outgoing internet only, served from the rules-tick cache kv `unifi:flows`; LAN gateways from `rest/networkconf` as `exclude`). Set `hooks.flows: true` so the host's Bypass page uses it |

`source` is `label`, `lease:<source name>`, `unifi` or `ptr`. Times are unix seconds. IPs are canonical
(`::ffff:a.b.c.d` becomes `a.b.c.d`). kv layout (for debugging; read it via the file, not other
plugins): `dev:<ip>` `{first_seen,last_seen,queries}`, `lease:<ip>` `{name,mac,source}`,
`ptr:<ip>` `{name,checked}`, `label:<ip>` text, `meta:started` unix seconds. Metrics:
`warren_plugin_devices`, `warren_plugin_devices_new_total`, `warren_plugin_leases{source}`,
`warren_plugin_ptr_lookups_total`.

### config-history

Versions every config change (start, `reload`, `warren config apply`, rollbacks) in the plugin's kv, from the
`config-reloaded` event (detail JSON `{source, hash, dir, files, config}`: raw files with comments plus the parsed
config). Optional off-box backup: each new version is committed to a GitHub repo via the contents API.

```jsonc
{
  "name": "config-history",                       // the CLI looks for this name (override: WARREN_HISTORY_PLUGIN)
  "path": "/usr/share/warren/plugins/config-history.wasm",
  "capabilities": { "kv": true, "allow_http": ["api.github.com"] },   // allow_http only for github
  "secrets": { "github_token": { "env": "WARREN_GITHUB_TOKEN" } },    // never logged
  "config": { "keep": 200, "github": { "repo": "me/dns-config", "branch": "main", "path": "warren" } }
}
```

CLI: `warren history [-n 20]`, `warren diff <rev> [<rev2>]` (semantic diff of the parsed config, rules matched by
`name`, plus a line diff of the raw files), `warren rollback <rev>` (plugin `show` + core `config.apply`: validate,
write, reload; recorded as `rollback to N`). Revisions: `HEAD`, `HEAD~N`, a revision number, or an id/config-hash
prefix. Control methods: `history {n}`, `show {rev}`, `diff {from, to}`.
