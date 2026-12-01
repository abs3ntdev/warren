# warren plugin system (spec)

Goal: Technitium-style extensibility with sandboxed WebAssembly plugins. Anything a
Technitium "DNS App" can do, a warren plugin should be able to do, without being
able to crash or slow the server.

Runtime: wasmtime + WebAssembly Component Model (WIT, `warren:plugin@0.1.0`).
Plugins can be written in any language with component tooling (Rust, Go, JS, Python, C#).

## Status

**Phase 1 implemented** (`src/plugins/`, `wit/warren-plugin.wit`, `plugins/pangolin`, `tests/plugins.rs`):

- [x] wasmtime host (component model, WASI 0.2), shared engine, compiled-module disk cache (`state_dir/plugins/.modules/`).
- [x] `rule-provider` world: `config-schema`, `init(config)`, `refresh -> result<list<rule>, string>` (= `rules.refresh`).
- [x] Imports: `host.log`, `host.counter`, `host.gauge`, `host.secret`, `kv` (get/set/delete/keys; no TTL yet), `wasi:http` outgoing restricted to `allow_http`.
  No filesystem, env, args, sockets or name lookup.
- [x] Config: `name`, `path`, `sha256` (verified when set), `enabled`, `hooks.rules.{interval_secs,cache_max_age_secs}`,
  `capabilities.{allow_http,kv}`, `secrets.<k>.{file|env}`, `limits.{memory_mb,bg_timeout_ms,fuel}`, `config` (validated against `config-schema`).
- [x] Rules publish as provider `plugin:<name>`, reusing the provider disk cache, `ProviderStatuses` (`/health`) and provider metrics + alerts.
  Precedence on exact ties: `static` > built-in `pangolin` > `docker` > plugins (config order); more specific patterns still win.
- [x] Hot reload on config reload; changed plugins swap only after a successful load + init (failed init keeps the previous instance).
- [x] Limits: memory, fuel, wall-clock timeout (CPU via epoch interruption, I/O via async timeout).
- [x] `warren plugin list|info <name>`; metrics `warren_plugin_calls_total`, `warren_plugin_call_duration_seconds`, plugin-emitted `warren_plugin_*{plugin="x"}`.
- [x] Reference plugin `plugins/pangolin` (`just plugins` -> `plugins/dist/pangolin.wasm`, shipped in the image at `/usr/share/warren/plugins/pangolin.wasm`).
  The built-in pangolin provider stays until side-by-side validation is complete.

Not yet: hot-path hooks (`request.*`, `response.post`), `log.batch`, `events.on`, `control.call`, `allow_net` sockets, `dns.resolve`,
`alert`, `node()`, histograms, kv TTL, `source` (OCI pull), `plugin pull|verify|call`, plugin schemas merged into `warren schema`,
file-change watching (reload is config-driven), SDK crates, other reference plugins.

Phase 1 config as implemented (`source`, `allow_net`, `dns_resolve`, `hot_timeout_us`, `failure` are not accepted yet):

```jsonc
"plugins": [{
  "name": "pangolin",
  "path": "/usr/share/warren/plugins/pangolin.wasm", // relative paths resolve against the config dir
  "sha256": "...",                                   // optional, verified when set
  "hooks": { "rules": { "interval_secs": 60 } },
  "capabilities": { "allow_http": ["pangolin-api.asdf.cafe"], "kv": false },
  "secrets": { "api_key": { "file": "pangolin.key" } }, // or { "env": "PANGOLIN_API_KEY" }
  "limits": { "memory_mb": 32, "bg_timeout_ms": 10000, "fuel": null },
  "config": { "endpoint": "https://pangolin-api.asdf.cafe", "org_id": "default", "sites": ["Home", "Home Host"], "local_answer": ["192.168.0.229"] }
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
