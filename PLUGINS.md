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

Precedence: static rewrites > built-in providers > `plugin:<name>` rule providers (exact ties; more specific patterns
always win). `request.resolve` runs after all rewrites. Multiple hot plugins run in config order; the first
non-pass decision wins (all `response.post` hooks run in order).

Not yet: `log.batch`, `events.on`, `control.call`, histograms, kv TTL, `source` (OCI pull),
`plugin pull|verify|call`, plugin schemas merged into `warren schema`, file-change watching, SDK crates,
`pg-querylog`, per-plugin fuel accounting metrics.

Config as implemented (all fields `deny_unknown_fields`):

```jsonc
"plugins": [{
  "name": "failover",
  "path": "/usr/share/warren/plugins/failover-a.wasm", // relative paths resolve against the config dir
  "sha256": "...",                                     // optional, verified when set
  "hooks": { "rules": { "interval_secs": 10 } },       // background timer (v0.1 requires it)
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

## Config (target design)

```jsonc
"plugins": [{
  "name": "pangolin",
  "source": "ghcr.io/abs3ntdev/warren-pangolin:0.1.0", // or "path": "plugins/pangolin.wasm"
  "sha256": "...",
  "enabled": true,
  "hooks": { "rules": { "interval_secs": 60 } },
  "capabilities": {
    "allow_http": ["pangolin-api.asdf.cafe"],
    "allow_net": [],
    "kv": true,
    "dns_resolve": false
  },
  "secrets": { "api_key": { "file": "pangolin.key" } },
  "limits": { "memory_mb": 32, "hot_timeout_us": 2000, "bg_timeout_ms": 10000, "fuel": null },
  "failure": "fail_open",
  "config": { "org_id": "default", "sites": ["Home", "Home Host"], "local_answer": ["192.168.0.229"] }
}]
```

## Operations (agent friendly)

- `warren plugin list|info <name>|pull <oci>|verify|call <name> <method> [json]`
- Hot reload of a plugin on config reload or file change; failed init keeps the previous instance.
- Health in `/health` per plugin + per hook; metrics for calls, latency, errors, timeouts, fuel.
- Rule outputs from `rules.refresh` use the existing provider disk cache.
- SDK: `sdk/rust` crate (macros + types) and `sdk/go` (TinyGo/componentize) with examples.
- Reference plugins in-repo: `pangolin` (rules), `rebinding` (post), `pg-querylog` (log), `failover-a` (resolve with health checks).
