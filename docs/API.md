# warren management API (`/api/v1`)

Source of truth for the web UI and scripts. Implementation: `src/api/` (transport-agnostic handlers,
unit-tested in `src/api/tests.rs`). Body shapes are also published as JSON Schema in
[`docs/api.schema.json`](api.schema.json), generated from the Rust types and kept current by a test
(`WARREN_UPDATE_API_SCHEMA=1 cargo test --lib api::tests::schema_lists_types` regenerates it).

Served on `server.http_listen` next to `/health` and `/metrics`. **Disabled** (every route is
`404`) until at least one token, user or OIDC provider is configured.

`GET /health` (unauthenticated) returns `200 {"status":"ok", uptime_secs, providers, config_hash,
sync_hash, version, build}`. When every configured upstream has at least `health.upstream_failures`
(default 3) consecutive failures and no success for `health.upstream_down_secs` (default 30) it
returns `503` with `"status":"degraded"` and a `reason` string (other fields unchanged). Upstreams
never queried since start count as healthy.

## Configuration

```jsonc
"api": {
  "tokens": [
    { "name": "admin",  "role": "admin", "secret": { "env": "WARREN_API_ADMIN" } },
    { "name": "grafana",                 "secret": { "file": "grafana.token" } }   // role defaults to "read"
  ],
  "users": [                          // local logins (argon2id); manage with `warren user add|passwd|remove`
    { "name": "abs3nt", "role": "admin", "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$..." }
  ],
  "oidc": {                           // optional SSO, e.g. Pocket ID (see "Pocket ID" below)
    "issuer": "https://pocket.asdf.cafe",
    "client_id": "…",
    "client_secret": { "file": "oidc-client.secret" },
    "redirect_url": "https://warren.asdf.cafe/api/v1/auth/oidc/callback",
    "scopes": ["profile", "email", "groups"],   // default; "openid" is always added
    "groups_claim": "groups",                   // default
    "username_claim": "preferred_username",     // default (falls back to email, then sub)
    "admin_groups": ["warren-admins"],
    "read_groups": ["warren-readers"],
    "default_role": "deny",                     // deny (default) | read | admin, for users in neither list
    "allowed_users": [],                        // optional allowlist of user names / subs
    "display_name": "Pocket ID"                 // button label
  },
  "session_secret": { "file": "session.key" },  // >= 32 bytes, same on every node: sessions work on either node
  "session_ttl_secs": 43200,          // lifetime of session tokens (password, token exchange, OIDC)
  "login_max_failures": 5,            // failed logins per (client IP, user) before lockout
  "login_lockout_secs": 30,           // first lockout, doubling per further failure (max 1 h)
  "trusted_proxies": [],              // e.g. ["192.168.0.229/32"] (Caddy): use its X-Forwarded-For as client IP
  "cors_origins": [],                 // CORS off by default; list origins (or "*") to enable
  "querylog_plugin": null,            // default: plugin named "querylog" or whose path/source mentions pg-querylog
  "devices_plugin": "devices",
  "history_plugin": "config-history",
  "read_methods": [],                 // extra "plugin:method" / "plugin:*" a read token may call
  "advertise_addresses": [],         // plain DNS IPs shown on "Connect a device" (e.g. keepalived VIPs); default: non-wildcard server.listen IPs
  "plugin_registries": ["ghcr.io"],  // registries the web UI may install plugins from
  "plugin_max_mb": 32,                // max module size for UI pulls / uploads
  "plugin_pull_timeout_secs": 60
}
```

Secrets are read from env or file (relative to the config directory), trimmed, never logged and never
accepted inline. Changing `api` takes effect on reload.

## Conventions

- JSON bodies. Every response is `Cache-Control: no-store` (transport layer).
- **Auth:** `Authorization: Bearer <token>`. A token is either a configured static token or a session token
  from `POST /auth/login` / the OIDC flow. Static token comparisons are constant time (SHA-256 digests).
  See [Authentication](#authentication) for sessions, users, OIDC and lockout.
- **Roles:** `read` may call every `GET` (except admin-only `GET /history/diff`, `GET /history/{rev}`, `GET /cluster/sync/export`, `GET /onboarding/apple/profile`, and peer-only `GET /cluster/parity`), `POST /dnscrypt/decode`, `POST /settings/dns/preview`, `POST /auth/logout` and allowlisted plugin
  methods. Everything else needs `admin`.
- **Errors:** non-2xx with `{"error": {"code", "message"}}`. Codes: `unauthorized` (401), `invalid_credentials`
  (401, login), `too_many_attempts` (429, login lockout, with `Retry-After`), `forbidden` (403, read token on an admin route), `not_found` (404, also: API disabled, plugin
  not configured), `method_not_allowed` (405), `bad_request` (400, including config validation messages),
  `conflict` (409: duplicate name, stale `hash`, list in use, invalid config on disk), `plugin_error` (502),
  `internal` (500). `204` has no body.
- **Times:** unix seconds, except plugin-proxied query-log results (see the pg-querylog contract).
- **Config writes** (groups, allow, lists, rewrites, config, rollback) are serialized. Each one reads the
  on-disk sources, edits **only the affected section** through a JSONC CST (comments and formatting elsewhere
  survive), validates the whole config, writes atomically and hot-reloads. The reload is tagged with a source
  (`api: group kids updated`, `api: allow x (all groups)`, ...) that appears in snapshots and in the
  `config-reloaded` event (so the config-history plugin records it). Invalid result: `400`, nothing written.
  Failed reload: files restored, `400`. Directory configs: the fragment that defines the section is edited.
  A section defined in several fragments gives `400` (edit by hand).

## Auth

| method | path | body | response |
|---|---|---|---|
| GET | `/auth/config` | none, **no auth** | `AuthConfig` `{password, oidc: {name, start} \| null, shared_sessions}`: which login options the UI shows |
| POST | `/auth/login` | `{username, password}`: a local user (`api.users`), or for compatibility a token name + token value | `LoginResp` `{token, user, role, expires_at, method}`. `401 invalid_credentials`, `429 too_many_attempts` (+ `Retry-After`) |
| GET | `/auth/oidc/start` | none, **no auth**, browser navigation | `302` to the provider, sets the `warren_oidc` flow cookie |
| GET | `/auth/oidc/callback` | `?code&state` (from the provider), **no auth** | `302 /?oidc=ok` + `warren_handoff` cookie, or `302 /?oidc_error=<code>` (`access_denied`, `state_mismatch`, `expired`, `discovery`, `token_exchange`, `invalid_id_token`, `no_id_token`, `provider_error`, `not_configured`) |
| POST | `/auth/oidc/session` | none, **no auth** (reads the hand-off cookie; `Origin` header is required and must match the UI's origin) | `LoginResp` once, clears the cookie. `401` without a pending login, `403` missing or cross-origin `Origin` |
| POST | `/auth/logout` | none | `204` (revokes a session token on this node and, best effort, on `cluster.peers`) |
| GET | `/auth/me` | none | `Principal` `{user, role, expires_at \| null, method}` (`expires_at` `null` and `method: "token"` for static tokens; else `password`, `exchange` or `oidc`) |

## Authentication

Three credentials, all sent as `Authorization: Bearer <token>`:

- **Static tokens** (`api.tokens`): for scripts, Grafana and peer sync. Unchanged: never expire, not
  revocable through the API, compared in constant time.
- **Local users** (`api.users`): `POST /auth/login` checks the password against an argon2id PHC hash
  (`argon2` crate, OWASP defaults m=19 MiB, t=2, p=1). Unknown users cost the same (a dummy hash is
  verified). `warren user add <name> [--role admin|read]`, `warren user passwd <name> [--role ..]`,
  `warren user remove <name>`, `warren user list` edit the config file in place (comments kept, the whole
  config is validated before writing) and read the password from the terminal without echo (asked twice)
  or with `--password-stdin` from the first line of stdin. They never print it. Apply with `warren reload`
  (or let cluster sync pick up the file). The legacy exchange (`username` = token name, `password` = token
  value) still works.
- **OIDC** (`api.oidc`): authorization code flow with PKCE (S256), `state` and `nonce`, provider discovery
  and ID token validation against the provider's JWKS (signature, `iss`, `aud`, `exp`, `nonce`) through the
  `openidconnect` crate. Groups come from `groups_claim` in the ID token, else from the userinfo endpoint.
  Role: any `admin_groups` member is `admin`, else any `read_groups` member is `read`, else
  `default_role` (`deny` by default). `allowed_users` (names or subs), when set, is checked first.

**Sessions are stateless signed tokens** (`ws1.<payload>.<HMAC-SHA256>`), payload `{user, role, method,
exp, jti}`. The key is derived (HKDF-SHA256) from `api.session_secret`. Give every node the same secret
file and a session issued by one node is accepted by the other, so the UI keeps working when the VIP
moves (and session-authenticated pause sync reaches the peer). Without `session_secret` each process uses
a random key: sessions are node-local and end on restart (the old behaviour). Password sessions carry a
fingerprint of the user's current hash, so `warren user passwd` or `remove` ends them on every node.
Sessions never gain rights: the effective role is the lower of the session's and the user's current role
(OIDC sessions keep the role from login until they expire). Logout revokes the `jti` on this node and
forwards the logout to the peers (`?from_peer=1`).

**Why bearer tokens and not a session cookie:** the SPA already sends `Authorization` on every call, the
same token works for scripts, and the API has no cookie-authenticated routes, so there is no CSRF surface
on it. Cookies are used only inside the OIDC flow, all `HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc`
(`Secure` when `redirect_url` is https): `warren_oidc` (10 min) holds the HMAC-signed `state`, `nonce` and
PKCE verifier (the `state` check in the callback is the CSRF protection of the login itself),
`warren_handoff` (2 min) carries the new session from the callback redirect to the SPA, which picks it up
once with `POST /auth/oidc/session`. That POST strictly requires `Origin` to be present and equal to the `redirect_url`'s origin (returning `403` if missing or mismatched),
and SameSite=Lax keeps the cookie off cross-site POSTs. The SPA stores the session in `localStorage` as
before.

**Login rate limiting:** failures are counted per (client IP, lowercased username). After
`login_max_failures` (5) failures, every further failure locks that pair for `login_lockout_secs` (30 s),
doubling each time up to 1 h. A locked pair gets `429 too_many_attempts` with `Retry-After`, even with the
right password. Success resets the pair. Counters are in memory per node. Behind Caddy, list Caddy in
`api.trusted_proxies` so the last `X-Forwarded-For` entry is used as the client IP.

### Pocket ID

1. In Pocket ID (https://pocket.asdf.cafe) go to **Administration → OIDC Clients → Add OIDC Client**.
   Name `warren`, callback URL `https://warren.asdf.cafe/api/v1/auth/oidc/callback`, leave **Public
   client** off (warren keeps a client secret; PKCE is used either way). Optionally set a logo.
2. Save and copy the **Client ID** and **Client secret** (the secret is shown once).
3. **Administration → User Groups**: create `warren-admins` (and optionally `warren-readers`), add users.
   Pocket ID puts the user's group names into the `groups` claim when the `groups` scope is requested
   (warren requests it by default).
4. Optionally restrict the client to those groups (**Allowed user groups** on the client), so others are
   stopped at Pocket ID already.
5. On each warren node, write the secret and a shared session key next to the config (not in git):
   `printf %s '<client secret>' > /etc/warren/oidc-client.secret` and the same
   `openssl rand -hex 32 > /etc/warren/session.key` on both nodes (copy the file, do not generate twice).
   `chmod 600` both.
6. Add to the config (shared files, synced to both nodes) and `warren reload`:

```jsonc
"api": {
  "session_secret": { "file": "session.key" },
  "trusted_proxies": ["192.168.0.229/32"],
  "oidc": {
    "issuer": "https://pocket.asdf.cafe",
    "client_id": "<client id>",
    "client_secret": { "file": "oidc-client.secret" },
    "redirect_url": "https://warren.asdf.cafe/api/v1/auth/oidc/callback",
    "admin_groups": ["warren-admins"],
    "read_groups": ["warren-readers"]
  }
}
```

Passkeys need nothing in warren: they are Pocket ID's login method. Discovery (and the JWKS) is fetched on
first use and cached for an hour, refetched once when an ID token's key is unknown (key rotation).
Troubleshooting: the browser lands on `/?oidc_error=<code>`, the server log has the detail (`oidc callback:`).

## Status

| method | path | response |
|---|---|---|
| GET | `/status` (alias `/overview`) | `{version, node, uptime_secs, vrrp_state, dns_listen, http_listen, config_hash, cache: {entries, hits, stale_hits, misses}, rewrites, lists: [{name, entries}], temp_rules, providers: {name: ProviderStatus}, plugins, querylog: bool, devices: bool, history: bool, pause: Pause \| null, cluster: {interval_secs, peers: [{url, reachable, in_sync}]}, log_spool: {plugin: {events, bytes, max_bytes, spooled, replayed, replay_attempts, replay_failed_batches, replay_failed_events, last_replay_success_ms, replay_risk_events, invalid_dropped, dropped, oldest_ms, last_error}}, commit, plugin_hashes: {plugin: sha256}, build_drift: [{peer, kind: version\|commit\|plugin, plugin?, ours, theirs}]}` (`commit` is the git sha baked in at build time, `unknown` without git; `build_drift` compares this node with each peer's `/health` `build` from the last drift check, and the UI shows it as a banner together with UI-bundle vs server mismatches; `reachable`/`in_sync` are the last drift check, `null` before the first; `vrrp_state` is the last `notify-state`, persisted in `state_dir/vrrp_state.json` across restarts) |
| GET | `/resolution-diagnostics` | [Resolution diagnostics](#resolution-diagnostics): `{upstream, cache, retry}` (read). |
| GET | `/readiness` | [Failover readiness](#failover-readiness-and-parity): `{status, ready, current, parity, incidents}` (read). |
| GET | `/cluster/parity` | [Peer snapshot](#failover-readiness-and-parity): `{health, rewrites, warm?}` (peer admin token only). |
| GET | `/stats?top=20&include_system=false` | `{cache, blocklist: {raw_total, unique, pruned, stored, ...}, upstream_coalesced, query_latency, top_names: [{name, qtype, count, client}]}`. `top_names` hides `stats.system` names / clients unless `include_system=true` (read-time filter; the counter also feeds `diff`). |
| GET | `/explain?name&qtype=A&client=127.0.0.1` | `{name, qtype, client, group, steps: [{stage, decision, rule?, detail?}], decided_by, rcode, answers}` |
| GET | `/triage?client=IP&since=5m&limit=10` | `{client, since_secs, candidates: [{domain, count, last_seen, rule, group, cname_chain, score, suggestion}]}`: ranks recent blocked domains for `client` within `since` (`limit` 1..100, default 10), filtering common telemetry/ad noise and enriching top candidates via `explain`. Uses the query-log plugin or built-in `querylog` (`404` when neither is configured). |
| GET | `/upstreams` | `{strategy, divergence_total, dnssec_check, upstreams: [{upstream, state, score, latency_ms, error_rate, timeout_rate, divergence_rate, queries, failures, consecutive_failures, ejections, divergences, dnssec: {validates: true\|false\|null, checked_at, detail, regressed}}]}`. `dnssec` comes from the background `upstream.dnssec_check` (`validates: null` = unknown / not checked yet, `regressed` = validated before, does not now). |
| GET | `/upstreams/{label}/failures` | `{upstream, failures: [{ts, qname, qtype, client, kind, message, rcode, elapsed_ms}]}`: last 50 failures of a configured upstream, newest first. `label` is the URL-encoded `upstream` from `/upstreams` (e.g. `udp%3A%2F%2F9.9.9.9%3A53`); unknown -> 404. `kind`: `error` (transport), `timeout`, `servfail`, `refused` (`rcode` set for the last two). `ts` is unix ms. In memory only, recorded on the failure path only. `client` is `null` (not tracked at the upstream layer yet). |
| GET | `/recursor` | `RecursorApiResp`: `{enabled, mode: forward\|recursive, snapshot: RecursorSnapshot \| null, cache_hit_ratio: number \| null}` (read role). `snapshot` is `null` in `forward` mode and otherwise reports lock-free `LocalRecursor` configuration and counters: `{dnssec, ipv4_only_mode: configured\|auto-detected\|off, roots, ns_cache_size, record_cache_size, validation_cache_size, queries_total, dnssec_secure, dnssec_insecure, dnssec_bogus, dnssec_ds_fallback, cname_revalidated, timeouts, errors, primed, primed_at_unix, prime_ok, prime_failed, prime_elapsed_ms}`. `cache_hit_ratio` is `hits / (hits + misses)` (`null` before any cache lookup). Prometheus: `warren_recursor_*` (emitted only in `recursive` mode). |
| GET | `/ratelimit` | `{enabled, qps, burst, action, limit_private, exempt, limited_total, tracked_clients, evicted_total, clients: [{client, limited, tokens, limiting}]}`: per-client rate limit (`ratelimit`, off by default), top 50 limited clients (most limited first). `limiting` = limited within the last 2 s. |
| GET | `/cache` | `{scope: "node", enabled, total, negative, stale, matched, entries: [{domain, record_type, variant, status, answers, answers_truncated, remaining_ttl, stale, stale_servable}], next_cursor}` (read role). |
| POST | `/cache/purge` | Body `{domain}` → `{domain, removed, scope: "node"}` (admin). Exact hostname, all cached types, classes, DNSSEC and other key variants. |
| POST | `/cache/flush` | `{flushed: true}` (admin, unchanged). Clears this node's entire cache. |
| GET | `/topology` | `Topology` (below) |

### Resolution diagnostics

`GET /resolution-diagnostics` returns a node-local snapshot without issuing DNS queries.

- `retry` is the output of `Resolver::retry_diagnostics()`: cumulative `suppressed` (repeat fetches avoided), `refresh_deferred` (background work skipped) and `fallback_deferred` (fallback attempts withheld), plus `outage` (boolean, any public tier in the current generation). Metrics: `warren_retry_suppressed_total`, `warren_retry_refresh_deferred_total`, `warren_retry_fallback_deferred_total` and gauge `warren_retry_outage`.
- `upstream.failures` counts final upstream-stage SERVFAIL decisions by reason (`returned`, `recursive`, `timeout`, `transport`, `refused`, `protocol`, `unavailable`). `upstream.recursive` counts native failures **before** forwarding fallback (`timeout`, `rate_limited`, `validation`, `limit`, `transport`, `rcode`, `other`). A recovered failure need not cause SERVFAIL.
- `upstream.efficiency` contains `{upstream, attempts, wins, win_ms}` rows. Attempts count dispatches, including cancelled racers. Only the selected clean answer wins. `win_ms` is mean winning exchange time in milliseconds, zero without wins. These process counters use redacted endpoint labels (up to 256 plus `other`).
- `cache` reports `fresh`, `stale`, `misses`, `refresh_ok`, `refresh_failed`, `predictive_prefetch`, `predictive_hits` and `predictive_unused` for the current cache generation. `stale_age` is an array of cumulative `{le_secs, count}` buckets measuring seconds past expiry on served stale answers. `le_secs: null` means +Inf; its count equals `stale`. `stale_age_sum_secs` is the sum of observed ages.
- `cache.top_stale` contains up to ten approximate `{name, count}` rows, reset on reload. Names require local query logging without client anonymization. System traffic and query-log exclusions are omitted.

[Retry policy](../crates/warren-pipeline/src/retry.rs) is bounded and in memory. Concurrent equivalent misses share one fetch. After a final transient failure or SERVFAIL, matching misses fail fast for 1, 2, 4, 8 then 10 seconds. Suppressed retries don't extend the wait. Success (including NXDOMAIN) clears it. Refusals and protocol errors defer refresh only. Routes, pools, query flags, ECS and reload generations are isolated.

Each public tier (default or named pool) signals an outage after final failures for three distinct domains in 30 seconds without an intervening success. This pauses background refresh, not eligible stale answers or new client misses. A native recursive SERVFAIL (including DNSSEC rejection) neither signals connectivity loss nor triggers fallback. Only a missing primary response permits fallback. Three consecutive fallback failures less than 30 seconds apart start a separate 1–10 second backoff. One probe is allowed after each delay; success resets it.

`/metrics` exports aggregates only, never `top_stale`. The histogram is `warren_cache_stale_age_seconds`.
Counters are `warren_cache_refresh_total{result="ok|failed"}`, `warren_cache_predictive_unused_total`,
`warren_recursive_failures_total{reason}`, `warren_servfail_total{reason}`,
`warren_upstream_attempts_total{upstream}` and `warren_upstream_wins_total{upstream}`.
The gauge `warren_upstream_win_latency_seconds{upstream}` converts `win_ms` to seconds.

### Failover readiness and parity

`GET /readiness` reads the latest passive sample (every five seconds), not a live probe.
`status` is `unknown`, `disabled`, `ready` or `degraded`; `ready` is true only for `ready`.
`current` includes the sample window, VRRP role, provider/upstream health, traffic, affected domain/client counts when available, peer counts and parity status.
`current.retry` reports average `qps`, window counts of `suppressed` retries and `coalesced` queries, `timeout_pct` (share of upstream SERVFAILs due to timeout, `null` without failures), and current `outage`. `repeated_pairs` counts distinct client/name pairs with multiple SERVFAILs; `clients` counts affected clients. Both use up to 512 local error rows and are `null` when not sampled. No names or addresses are returned.

`incidents` holds up to 64 `{kind, started_at_ms, recovered_at_ms, previous_vrrp, context}` records; an open incident has `recovered_at_ms: null`. Both of these conditions degrade readiness:

- `retry_storm`: at least five suppressions, or at least five SERVFAILs with a suppression or repeated pair in the same window. High QPS or coalescing alone doesn't qualify.
- `missing_peers`: `current.missing_peers` is true (see [config sync](#cluster-config-sync)), even if parity is disabled. An unreachable configured peer is a `peer` incident instead.

`parity` is `{checked_at_ms, status, patterns, wildcards, peers: [{index, reachable, drift, status, health}]}`.
It compares effective rewrite answers across views separately from configuration drift. Status is `match`, `ttl_only`, `mismatch`, `unknown` (no usable comparison) or `disabled` (no peers or peer credential). Only `mismatch` degrades readiness on its own. The reader report omits rewrite names and peer hints.

`GET /cluster/parity` requires the raw `cluster.peer_token_file` bearer token **and** admin authorization; an unrelated admin token gets `403`. It returns health and `rewrites: {answers, with_ttl, patterns, wildcards}` (two SHA-256 byte arrays and counts), or `rewrites: null` when the comparison exceeds its work limit. `?warm=1` may include up to ten `warm: [{name, qtype}]` popularity hints (A/AAAA) only with `cache.predictive.share_popularity` enabled. Busy checks return `503`.

### DNS cache inspection and purge

The UI **Cache** page and these endpoints act on **this node only**. They do not sync to peers,
clear browser/OS caches, change rewrites or blocking rules, or issue DNS queries. Inspect each node
separately when troubleshooting a cluster. Concurrent requests or background prefetches can refill
an entry after a purge. Purge is not a persistent block or a cancellation of in-flight DNS work.

`GET /cache` includes retained negative and expired entries. `status` is `positive`, `nxdomain`
(name does not exist), or `nodata` (empty NoError answer). `remaining_ttl` is seconds at inspection,
zero after expiry. `stale_servable` means an expired entry remains inside the configured serve-stale
window. Entries beyond that window can remain retained until looked up or evicted, but are not usable.
The `variant` distinguishes record type, optional DNS class and DNSSEC DO flag. This is cached
upstream data only, not a listing of every configured rewrite, blocked name or historical query.

Search is a case-insensitive **domain substring**, not a regex, maximum 253 ASCII bytes (letters,
digits, dot, hyphen and underscore). An optional trailing dot is ignored. `record_type` is a DNS
record type, case-insensitive. `limit` is 1–200 (default 50). Use `next_cursor` as the next request's
URL-encoded `after`, keeping filters unchanged. Rows sort by cache key. Counts cover all retained
entries (`total`, `negative`, `stale`) or all filter matches (`matched`), independent of the cursor.
Pages are live, not transactional snapshots, so concurrent cache changes can alter counts/pages.
A response retains only one bounded page in memory and previews at most 32 answer records per row,
512 characters each (`answers_truncated` reports clipping). Inspection scans the cache on a blocking
worker without touching lookup counters or adding query-path state. Refresh rather than polling rapidly.

`POST /cache/purge` accepts a DNS owner name, including underscore service labels, optional single
trailing dot and any ASCII case. It normalizes to lowercase without the final dot. Empty labels,
labels over 63 bytes, total names over 253 bytes, URLs, wildcards, escapes and malformed names
return 400. Use ASCII/Punycode for international names. The purge is **exact**, not a suffix match:
`example.com` does not remove `www.example.com` or CNAME target caches. `removed: 0` is a successful
no-op, so a hostname need not exist on the current UI page (or in the cache). All mutations require
admin authorization. Cache persistence on the normal save/shutdown cycle records the updated contents.

### Topology

`GET /topology` (read role) is one aggregate snapshot for the UI topology map, so the map needs a single
poll instead of ten. It only reads config, provider/plugin status, the upstream scoreboard and cumulative
metrics (merged like a `/metrics` scrape) and never resolves anything. Shape: `{node, version, uptime_secs,
config_hash, vrrp_state, listeners: [{proto: udp|tcp|dot|doh|doq, addr, queries}], acl: {allow, drop_any},
views: [{name, clients, providers}], groups: [{name, enabled, clients, lists, allow, block, services,
cname_inspection, block_ips, schedules, active_schedules}], temp_rules, forwarders: [{zone, servers}],
rewrites: {source: count}, providers: {name: ProviderStatus}, blocklists: [BlockList], cache: {enabled,
max_entries, entries, hits, stale_hits, misses}, upstream: <GET /upstreams body>, plugins: [{name, enabled,
provider, exports, load_error, status, breaker}], querylog_plugin, devices_plugin, decisions: [{stage, action,
count}], cluster: {interval_secs, peers: [{url, reachable, in_sync}]}}`. `listeners[].queries` and
`decisions[].count` are cumulative since start: rates are deltas between polls. Peer `reachable`/`in_sync`
are `null` until the first drift check ran.

`query_latency` is the end-to-end latency (request received to response built) of every answered query, not just
upstream round trips: `{total, by_source: {cache, local, blocked, upstream, other}, series: [{ts, ...}]}`. Each
summary is `{count, mean_ms, p50_ms, p95_ms, p99_ms}` (percentiles interpolated within the
`warren_query_duration_seconds` buckets, `null` when `count` is 0). `total`/`by_source` are since start, `series` holds
one point per 60 s window (`ts` = window end), oldest first, up to 60. `local` = rewrite/view answers, `blocked` =
blocklist, group or temp rule, `upstream` includes forwarders, `other` = ACL drops and plugin answers. Prometheus:
`warren_query_duration_seconds` (all) and `warren_query_source_duration_seconds{source}`.

## Groups

`Group` = config `blocking.groups[]` (`name, clients, enabled, lists, allow, block, services,
cname_inspection, block_ips, schedules, blocked_ttl?`; `blocked_ttl` = blocked-answer TTL override in seconds,
absent/`null` = `blocking.nxdomain_ttl`) plus read-only `active_schedules: [string]` and
`dynamic_clients: [{ip, source}]` (clients placed in the group by a plugin with `hooks.rules.groups`,
`source` is the opaque label the plugin returned, default `plugin:<name>`, e.g. `leases:iot` or
`unifi:IoT`; never written to config; both ignored on write).

| method | path | body | response |
|---|---|---|---|
| GET | `/groups` | none | `[Group]` |
| POST | `/groups` | `Group` | `201 Group` (`409` duplicate) |
| PUT | `/groups/{name}` | `Group` (rename allowed) | `Group` |
| DELETE | `/groups/{name}` | none | `204` |
| GET | `/services` | none | `[string]` service bundle names |
| POST | `/allow` | `{domain, group: string \| null}` | permanent allow (appends to `allow` of the group, or all groups). Returns `[Group]` |

## Temporary rules

| method | path | body | response |
|---|---|---|---|
| GET | `/temp-rules` | none | `[{id, domain, action: allow\|block, group, expires_at, reason?}]` |
| POST | `/temp-rules` | `{domain, action, ttl_secs, group?, reason?}` | `201` rule |
| DELETE | `/temp-rules/{id}` | none | `{removed: true}` (`404` if unknown) |

## Clients, pause and one-click rules

Built on existing state (implementation: `src/api/clients.rs`):

- **Pause** = a temp rule `allow *` (`domain: "*"` matches every name) scoped globally, to a group or to one
  client. Persisted in `state_dir/temp_rules.json`, so it survives restarts, and listed by `GET /temp-rules`.
  "Until resumed" = `ttl_secs` omitted (stored as a 100-year rule, `forever: true`).
- **Group assignment** = an exact `/32` (`/128`) entry in the group's `clients` (longest prefix wins).
- **Block client** = `acl.deny` (queries silently dropped, like `acl.allow` misses).
- **Permanent allow/block** = the group's `allow` / `block` through the comment-preserving editor.
- Temp rules may carry `client` (an IP). Precedence: client-scoped rules beat unscoped ones, then the longest
  domain; `*` is the least specific, so an explicit temp block still wins over an unscoped pause.

`Pause = {id, expires_at, forever, group, client}` (`id` is the temp rule id).
`ClientInfo = {ip, group, group_exact, group_source, view, blocked, pause: Pause | null, temp_rules: [TempRule]}`. `pause`
is the one that applies to the client (its own, else its group's, else the global one). `group_source` is
`config` (a `clients` CIDR) or the plugin-defined dynamic source string (whatever the
`hooks.rules.groups` plugin returned as `source`, default `plugin:<name>`; the devices plugin's UniFi
source uses `unifi:<network>`, `unifi:ssid:<ssid>`, `unifi:vlan:<n>`), `null` without a group. Exact config entries always win over dynamic membership.

| method | path | body | response |
|---|---|---|---|
| GET | `/pause` | none | `{pause: Pause \| null, peers: []}` |
| POST | `/pause` | `{ttl_secs?}` or empty (= until resumed) | `{pause, peers: [{peer, ok, error}]}` |
| DELETE | `/pause` | none | `{pause: null, peers}` |
| GET | `/clients/attribution` | none | `{ip: {name, kind: container\|gateway, network, containers?}}` from the docker provider (empty without it). Gateways are bridge NAT IPs: `name` is `docker (bridge <network>)`, `containers` the containers behind it |
| GET | `/clients/{ip}` | none | `ClientInfo` |
| PUT | `/clients/{ip}/group` | `{group: string \| null}` (`null` removes the exact assignment) | `ClientInfo` (`404` unknown group) |
| PUT | `/clients/{ip}/blocked` | `{blocked: bool}` | `ClientInfo` (`409` if a wider `acl.deny` network still covers it) |
| POST | `/clients/{ip}/pause` | `{ttl_secs?}` or empty | `ClientInfo` |
| DELETE | `/clients/{ip}/pause` | none | `ClientInfo` |
| POST | `/rules` | `{domain, action: allow\|block, scope: client\|group\|everyone, client?, group?, ttl_secs?, reason?}` | `201 {kind: temp\|config, rule: TempRule \| null, domain, action, groups}` |
| POST | `/rules/remove` | `{domain, action, groups}` | `{removed: true}` (undo of a `kind: config` result) |

`/rules`: with `ttl_secs` it adds a temp rule (`scope: client` needs `client`; `scope: group` takes `group` or
the group of `client`). Without `ttl_secs` it is permanent: `group` scope edits that group, `everyone` edits
every group, and the domain is also removed from the opposite list. `scope: client` cannot be permanent
(`400`; assign the client its own group). Undo: `DELETE /temp-rules/{id}` (temp) or `POST /rules/remove` with
the returned `groups` (config).

**Peer sync.** `POST`/`DELETE /pause` is mirrored to every `cluster.peers` URL as the same call with
`?from_peer=1` (which is never forwarded again) and the caller's `Authorization` header, so it works when peers
share the synced token config. Session tokens reach the peer when both nodes share `api.session_secret`
(OIDC sessions, and password sessions of users present on both). Otherwise sessions are node-local and a
session-authenticated pause reports the peer as `ok: false, error: "HTTP 401"` and does not sync; use a
static admin token or set `session_secret` (the UI shows the per-peer result). Temporary rules (including per-client pauses and one-click temp rules) are also pushed to peers via `POST /cluster/sync/temp-rules` when `cluster.sync.sync_temp_rules` is enabled (default `true`) and sync `mode != off`.

## Blocklists

`BlockList = {name, source: config|plugin, url, path, format, entries, updated_at, error, used_by: [group]}`.
`plugin` lists come from blocklist-source plugins and are read-only. `/lists` is an alias of `/blocklists`.

| method | path | body | response |
|---|---|---|---|
| GET | `/blocklists` | none | `[BlockList]` |
| POST | `/blocklists` | `{name, url \| path, format?, max_bytes?}` | `201 BlockList` |
| PUT | `/blocklists/{name}` | same (rename refused while referenced) | `BlockList` |
| DELETE | `/blocklists/{name}` | none | `204` (`409` while a group references it) |
| POST | `/blocklists/refresh` | none | `[{name, entries \| null, error \| null}]` |
| GET | `/blocklists/catalog` | none | `CatalogResp` |
| POST | `/blocklists/catalog/apply` | `{enable: [id], disable: [id], groups?: [name], hash?, refresh?: bool}` (admin) | `{enabled: [[id, list]], disabled: [[id, list]], catalog}` (`409` stale `hash`) |
| GET | `/blocklists/overlap` | none | `{generation, total, lists: [{name, entries, unique}], pairs: [[n]], compute_ms, catalog_ids}` |
| GET | `/blocklists/test?name&client?&qtype?` | none | `{name, matches: [{kind: list\|group, source, rule, action, matching, catalog_id}], explain}` |
| POST | `/blocklists/impact` | `ImpactReq` (admin) | `202 ImpactJob` (new job), `200 ImpactJob` (`cached: true` or an identical job still running) |
| GET | `/blocklists/impact` | none | `[ImpactJob]` newest first, without `result` |
| GET | `/blocklists/impact/{id}` | none | `ImpactJob` (poll until `state` is `done`, `failed` or `cancelled`) |
| DELETE | `/blocklists/impact/{id}` | none (admin) | `ImpactJob` (`state: cancelled` if it was still running) |

### Catalog

Curated, versioned list catalog embedded from `src/blocking/catalog.jsonc` (HaGeZi first, then OISD, 1Hosts,
StevenBlack, AdGuard, EasyList, URLhaus, Phishing Army, Firebog ticked, Block List Project, Perflyst), optionally
extended/overridden by id from `blocking.catalog_file`. `CatalogResp = {version, updated, hash, providers, lists:
[entry + {enabled, live: {name, url, entries, unique, updated_at, error, used_by} | null}], unmatched: [list],
bytes_per_entry}`. A configured list is "enabled" for an entry when its URL matches any of the entry's format URLs
(GitHub raw / jsDelivr / github.io mirrors fold together). `apply` adds `blocking.lists.<id>` (the entry's `url`,
plus `format` if set) and appends it to every group (or `groups`), removes disabled lists and their group/schedule
references, via the comment-preserving editor, then reloads and fetches the new lists in the background.
`includes` / `exclusive` drive the UI's redundancy warnings. Overlap is computed from the compiled table on first
request after each rebuild (off the DNS path) and cached per table generation.

### Impact preview ("what would this break?")

Replays the last `days` of real query history through the live blocklist table and a candidate table and reports
what would change. Needs the query-log plugin (`404` without one). Admin only to start or cancel (it downloads
lists and scans the history table); `read` tokens may poll.

`ImpactReq = {catalog_id | url | remove_list | rule: {domain, action: block|allow}, groups?: [name], days?: 1..90
(7), exceptions?: [domain], heavy?: n (500), fresh?: bool}`: exactly one of the four candidates. `groups` limits the
change (default: every group). `exceptions` are added as group `allow` rules in the candidate, so the UI can preview
"enable with these exceptions". `fresh` skips the result cache.

How it runs (`src/api/impact.rs`, `src/blocking/impact.rs`): the candidate is a separate `Blocker` that copies the
live compiled lists and applies the change through the normal rebuild (a URL or catalog entry is downloaded and
parsed with the same code as configured lists), so verdicts come from the real matcher (`Blocker::check`), including
group allow/block, schedules' base rules and list allow entries. History comes from pg-querylog `pairs`: distinct
`(client, qname)` in the window with total / blocked / rewrite counts, paged by keyset (10,000 per page, at most
500,000 pairs, then `truncated`). Rollups are not used because none keeps per-client per-name counts. Rewrite-only
pairs are skipped (rewrites answer before blocking). The scan runs in a background task with `spawn_blocking`
batches, never on the DNS path. Finished results are cached for 10 minutes per request + table generation + config
hash; at most 32 jobs are kept.

`ImpactJob = {id, state: queued|fetching|running|done|failed|cancelled, request, progress: {pairs_done,
pairs_total | null}, created_ms, finished_ms, cached, error, result?}`.

`result = {label, days, since_ms, list_entries | null, truncated, heavy, newly_blocked, newly_unblocked:
{queries, pairs, clients, domains}, pairs_scanned, queries_scanned, by_client: [{client, name, group,
blocked_queries, unblocked_queries, domains: [{domain, effect, queries}]}], by_domain: [{domain, effect: block|unblock,
queries, clients, names, rule, source, groups}], warnings: [{domain, effect, client, client_name, queries,
message}]}`. Domains are registrable domains (public suffix list via the `psl` crate). `name` / `client_name` come
from the devices plugin. A warning is one client + domain at or above `heavy` queries, e.g.
`perflyst-smarttv would block youtube.com on Living Room TV, 1,204 queries`.

## Rewrites

`Rewrite = {name, answer: [ip], action: answer|upstream|ptr, ttl, source, answers?: {view: [ip]}, views?: [name], covered_by?, ptr?, shadowed_by?}`.
`source` is `config` (editable) or the provider (`pangolin`, `docker`, `tailscale`, `plugin:<name>`, or a
plugin's `hooks.rules.provider`, any label such as `dhcp` or `unifi`), which is read-only. `action: ptr` rows are reverse names
(`in-addr.arpa` / `ip6.arpa`) from plugins with `hooks.rules.ptr`, `ptr` is the target name.
`shadowed_by` (`provider:pattern`) marks a provider rule that never answers because a higher-precedence
rule for the same name does (name conflict, e.g. a config rewrite beats a plugin's DHCP name).

| method | path | body | response |
|---|---|---|---|
| GET | `/rewrites` | none | `[Rewrite]` display inventory (config first, then providers), not the editable document |
| GET | `/rewrites/config` | none | `RewritesDocument = {hash, rewrites: [RewriteConfig]}` containing only editable static configuration |
| PUT | `/rewrites` | `RewritesDocument` with the hash from `/rewrites/config` | Updated `RewritesDocument`. Replaces static `rewrites` after revision checking |
| GET | `/views` | none | `[ViewConfig]`, the configured views in matching order |

`RewriteConfig = {name, answer?: ip|[ip], action?: answer|upstream, ttl?, answers?: {view: ip|[ip]}, views?: [name]}`
uses the configuration representation, preserving per-view answers and view restrictions. Fetch
`/rewrites/config` before editing and submit its `hash` with the complete static rewrite array.
Do not save the `/rewrites` display inventory: legacy bare-array PUT bodies return `400`, rather
than silently losing split-horizon fields or copying provider-derived rows. Stale hashes return
`409`. An identity-only sibling `local.jsonc` overlay is preserved. If that overlay defines
rewrites, this editable document workflow returns `409` rather than flattening its rules. Use
directory configuration or the JSONC editor for that layout. Shared configuration must also
validate independently, so views referenced by shared rewrites must be defined there.

`ViewConfig = {name, clients: [CIDR], providers?: [name]}`. Views match clients in configuration
order, with the first matching view winning. Empty `clients` is a catch-all and empty `providers`
allows all rewrite providers. Rewrite `answers` may include `default` for clients without a
matching per-view answer.

### Unused rules

Config rules with no matching queries in the last `days`, from the query-log plugin's history
(pg-querylog `rule_hits`; the DNS path keeps no per-rule counters). Checked: static `rewrites`,
group `allow` / `block`, schedule `block`, `forwarders`. Provider rewrites are not listed.
`404 not_found` when no query-log plugin is configured.

`StaleRule = {kind: rewrite|allow|block|schedule_block|forwarder, name, group?, schedule?, source: "config", file,
hits, hits_in_window, last_hit_ms, status, approximate, detail}`. `hits` counts the whole query log
(so: within retention), `hits_in_window` the last `days`. `status`: `active`, `stale` (matched, but not
in the window) or `never_matched_within_retention` (`last_hit_ms: null`; history only reaches back
`retention_days`, so this never means "never"). `approximate`: matched by name, not by the logged rule
(`allow`, `action: upstream` rewrites and forwarders only add a trace step; the row records the stage
that decided). Block rules match on the logged rule, so a list entry with the same name counts too.

| method | path | body | response |
|---|---|---|---|
| GET | `/rules/stale?days=30&all=false` | none | `{days, querylog_plugin, retention_days, history_start_ms, history_shorter_than_window, checked, rules: [StaleRule], hash}`. Default: unused only, oldest last hit first; `all=true` adds active rules |
| POST | `/rules/stale/remove` (admin) | `{rules: [{kind, name, group?, schedule?}], hash?}` | `{removed: [{kind, name, group?, schedule?, file}], config_hash}`. Removes each element in place in the file that defines it (comment-preserving), all or nothing, one reload + snapshot. `404` if a rule is not in the config, `409` on a stale `hash` |

## Authoritative zones & TSIG

Hosted `primary`, `secondary`, and `stub` DNS zones (`zones[]`) and RFC 8945 TSIG keys (`tsig_keys[]`, implementation: `src/api/zones.rs`).

- **RBAC:** `read` tokens may call the `GET` endpoints (`/zones`, `/zones/{name}`, `/zones/{name}/export`, `/zones/{name}/dnssec`, `/tsig`). Every `POST`, `PUT`, and `DELETE` endpoint requires `admin`.
- **Split-horizon scoping:** zones may set `views` (top-level `views[]` names) and/or `clients` (CIDRs), allowing multiple zones to share the same apex name. When disambiguating scoped variants on `/zones/{name}*`, pass `?key=<canonical-key>` (or a pipe selector `<apex>|<views>|<clients>`, `<apex>|<view>`, `<apex>|<cidr>`, or `<apex>|` for the unscoped default).
- **`ANAME` / `ALIAS` flattening:** primary zones accept `rtype: "ANAME"` (or `"ALIAS"`) inline, via `/records`, and in BIND import/export to synthesize `A`/`AAAA` answers at the zone apex (or any owner) by resolving the target FQDN through the pipeline.
- **Secondary / Stub primaries:** `primaries[]` accepts `ip`, `ip:port`, `tcp://ip[:port]`, or `tls://ip[:853][#sni]` for RFC 9103 XFR-over-TLS (XoT) on secondary zones.

`ZoneSummary = {name, kind: primary|secondary|stub, enabled, serial, record_count, default_ttl, file?, primaries, dnssec_enabled, dnssec_signed, sig_expiration?, last_sync_unix?, last_error?, allow_transfer_count, allow_update_count, also_notify_count, views, clients}`.
`ZoneDetailResp = {hash, config: ZoneConfig, serial, record_count, live_records: [{name, rtype, ttl, value}], dnssec: ZoneDnssecStatus | null, sync: {last_sync_unix?, last_error?, last_notify_unix?} | null}`.
`ZoneDnssecStatus = {enabled, algorithm: ecdsa-p256-sha256|ecdsa-p384-sha384|ed25519, nsec3, keys: [{key_tag, role: ksk|zsk, state: active|published|retiring, algorithm, flags, created_at_unix, dnskey_rdata}], ds_records: [{key_tag, algorithm, digest_type, digest_hex, bind_record}], sig_inception?, sig_expiration?, needs_resign}` (public metadata only; private keys are never returned).

| method | path | body / query | response |
|---|---|---|---|
| GET | `/zones` | none (read) | `ZonesListResp`: `{hash, zones: [ZoneSummary]}` |
| POST | `/zones` | `ZoneWriteReq` `{hash?, zone: ZoneConfig}` (admin) | `ZoneDetailResp` (`400` invalid records/config, `409` duplicate zone or stale `hash`) |
| GET | `/zones/{name}` | `?key?` (read) | `ZoneDetailResp` (`404` unknown zone) |
| PUT | `/zones/{name}` | `ZoneWriteReq` `{hash?, zone: ZoneConfig}`, `?key?` (admin) | `ZoneDetailResp` (`404` unknown, `409` duplicate key or stale `hash`) |
| DELETE | `/zones/{name}` | `?hash?&key?` (admin) | `ZoneOkResp`: `{ok: true, hash}` (`404` unknown, `409` stale `hash`) |
| POST | `/zones/{name}/records` | `ZoneRecordAddReq` `{record: {name, rtype, ttl?, value}}`, `?key?` (admin) | `ZoneDetailResp`. Primary zones only; supports `ANAME`/`ALIAS`, bumps SOA serial, updates file or inline config, re-signs if DNSSEC is enabled, and emits `NOTIFY` |
| DELETE | `/zones/{name}/records` | `ZoneRecordDeleteReq` `{name, rtype, value?}`, `?key?` (admin) | `ZoneDetailResp`. Primary zones only (refuses apex `SOA`); omitting `value` removes the whole RRset at `(name, rtype)` (`404` if no matching record) |
| GET | `/zones/{name}/export` | `?key?` (read) | `ZoneExportResp`: `{zone, serial, bind}` (BIND master format including `ANAME` records) |
| POST | `/zones/{name}/import` | `ZoneImportReq` `{bind, replace?: true}`, `?key?` (admin) | `ZoneDetailResp`. Primary zones only; parses BIND master text (including `ANAME`), replaces (`replace: true`, default) or merges (`replace: false`), re-signs if DNSSEC is enabled, and emits `NOTIFY` |
| POST | `/zones/{name}/transfer` | `?key?` (admin) | `ZoneTransferResp`: `{ok: true, serial}`. Secondary zones only; triggers an immediate AXFR/IXFR (including `tls://` XoT) from `primaries` (`502 transfer_failed` on error) |
| POST | `/zones/{name}/notify` | `?key?` (admin) | `ZoneNotifyResp`: `{sent: [{addr, ok, error?}]}`. Sends RFC 1996 `NOTIFY` to every configured `also_notify` target |
| POST | `/zones/{name}/replicate-peer` | `ReplicatePeerReq` `{peer?, use_tls?, primary_addr?}` (body optional), `?key?` (admin) | `ReplicatePeerResp`: `{ok, peer, tsig_key, primary_addr, secondary_created, notified}`. Primary zones only; one-click HA setup that ensures a shared `ha-zone-sync` TSIG key on both nodes, adds `allow_transfer` + `also_notify` locally, creates/updates a matching `secondary` zone on the peer (`tls://<ip>:853` when `use_tls: true`, preserving `views`/`clients`), and sends an immediate `NOTIFY` (`502 peer_error` on peer failure) |
| GET | `/zones/{name}/dnssec` | `?key?` (read) | `ZoneDnssecStatus` (`404` unknown zone) |
| POST | `/zones/{name}/dnssec/sign` | `?key?` (admin) | `ZoneDnssecStatus`. Primary zones only; forces immediate signing and emits `NOTIFY` |
| POST | `/zones/{name}/dnssec/rollover` | `DnssecRolloverReq` `{kind: "zsk"\|"ksk"}`, `?key?` (admin) | `ZoneDnssecStatus`. Primary zones only; advances a ZSK or KSK rollover, re-signs, and emits `NOTIFY` |

### TSIG keys

`TsigKeyMeta = {name, algorithm: hmac-sha256|hmac-sha384|hmac-sha512, source}` where `source` is `inline`, `env:VAR`, or `file:PATH`. **Secret material is never returned by `GET /tsig`.**

| method | path | body / query | response |
|---|---|---|---|
| GET | `/tsig` | none (read) | `TsigListResp`: `{hash, keys: [TsigKeyMeta]}` (metadata only; secrets are never returned) |
| POST | `/tsig` | `TsigCreateReq` `{hash?, name, algorithm?, secret?, secret_env?, secret_file?, generate?}` (admin) | `TsigCreateResp`: `{hash, key: TsigKeyMeta, generated_secret: string \| null}`. Set exactly one of `secret`, `secret_env`, or `secret_file`, or set `generate: true` to generate a random 32-byte base64 key returned **once** in `generated_secret` (`null` otherwise). `409` duplicate name or stale `hash` |
| DELETE | `/tsig/{name}` | `?hash?` (admin) | `ZoneOkResp`: `{ok: true, hash}` (`400` if still referenced by any zone's `primary_tsig`, `allow_transfer`, `allow_update`, or `also_notify`; `404` unknown; `409` stale `hash`) |

## Config, snapshots, history

| method | path | body | response |
|---|---|---|---|
| GET | `/config` | none | `{hash, config_hash, dir, text \| null, files: {name: text}}`. `hash` = content hash of the raw files. For `read` callers, inline secret string literals and password hashes are redacted to `"<redacted>"` (comments, structure and `{file\|env}` pointers stay intact) |
| PUT | `/config` | `{text, hash}` | `ConfigDoc` (`409` stale hash, `400` invalid, `400` for directory configs) |
| POST | `/config/apply` | `{text}` or `{files}`, `hash?`, `source?` | `ConfigDoc`. Generic validate, write and reload. `files` for directory configs |
| POST | `/config/diff` | `{text, limit?}` | `{changed, sections: [string], answers: {checked, changed, differences}}` (answers for the top queried names) |
| GET | `/snapshots` | none | `[{id, created_at, hash, reason}]` newest first |
| GET | `/snapshots/{id}` | none | `{id, created_at, hash, reason, dir, text, files}` (same secret-literal redaction as `GET /config` for `read` callers) |
| POST | `/snapshots/{id}/rollback` | none | `{rolled_back_to, config_hash}` |
| GET | `/history?n=20` | none | config-history plugin `history`: `[{rev, id, time_ms, source, hash}]` |
| GET | `/history/diff?from&to=HEAD` | none (admin) | plugin `diff`: `{from, to, changes: [{path, old?, new?}], text}` |
| GET | `/history/{rev}` | none (admin) | plugin `show`: `{rev, id, time_ms, source, hash, dir, files}` |

For `read` callers, `GET /config` and `GET /snapshots/{id}` replace inline string literals on sensitive keys (`password_hash`, `password`, `secret`, `client_secret`, `api_key`, `private_key`, `token`, `access_token`, `refresh_token`) with `"<redacted>"`; `hash` still reflects the raw files on disk. `GET /history/diff` and `GET /history/{rev}` require `admin`.
Local single-file snapshots also record whether a sibling `local.jsonc` existed and its exact contents. Rollback restores or removes it accordingly. The sibling is not returned by snapshot GET, sent to peers or included in portable backups. Older single-file snapshots leave the sibling untouched and rollback fails if the resulting config hash differs from the recorded hash.

Rolling back a history revision: `GET /history/{rev}`, then `POST /config/apply {files, source: "rollback to N"}`.

### Structured DNS settings

The Settings page retains the JSONC editor and adds forms for the supported upstream,
conditional-forwarding and listener/TLS fields. These endpoints edit selected leaves through
the comment-preserving config editor, rather than serializing the entire configuration.

| method | path | body | response |
|---|---|---|---|
| GET | `/settings/dns` | none | Current editable values, raw-files `hash`, `sync_mode`, TLS state and restart-required field names |
| POST | `/settings/dns/preview` | `{hash, changes: {"dotted.field": value}}` | Validated field changes and a `preview_hash`; no settings are applied |
| PUT | `/settings/dns` (admin) | `{hash, changes, preview_hash}` | Updated settings after validation, write, reload and snapshot |

The raw-files hash rejects stale edits with `409`; the preview hash also binds confirmation
to the exact candidate. Unselected fields and unrelated comments are preserved. Ambiguous
multi-fragment edits are refused instead of silently flattening configuration. Listener and
TLS listener configuration is saved for the next service restart, not rebound by a reload.
Shared configuration changes follow the existing cluster synchronization policy. Preview is
structural only: it sends no DNS requests and reads no certificate files. A single-file config
with a sibling `local.jsonc` overlay returns `409` for these forms; use the JSONC editor or
switch to directory configuration rather than silently changing an overridden value.

### DNS workbench

The `/tools/dns` page performs explicit, on-demand diagnostics. It never installs a forwarder,
changes upstream selection or purges a cache.

| method | path | body | response |
|---|---|---|---|
| GET | `/diagnostics/dns` | none | Configured/local targets, supported record types, timeout/concurrency limits and access requirements |
| POST | `/diagnostics/dns` (admin) | `{name, record_type, target, timeout_ms?}` | `{ok, name, record_type, target, elapsed_ms, timeout_ms, transport_note, error, rcode, flags, answer, authority, additional, edns?}` |

Custom targets use `udp://IP[:53]`, `tcp://IP[:53]` or `tls://IP[:853]#certificate-name`.
A hostname, DoH (including HTTP/3), DoQ or DNS stamp requires an exact configured target returned by GET, including the scheme, port, path and certificate identity. These targets may come from the default, fallback or conditional-forwarder list. Ports 443 and 853 do not authorize arbitrary HTTPS or QUIC probes.
Custom UDP, TCP and DoT endpoints use their transport's standard DNS port; an exact configured upstream or
local listener may use its configured nonstandard port. Destination addresses must be nonzero,
non-unspecified, non-multicast/non-broadcast addresses. Custom DoT requires a DNS certificate name. An exact configured literal DoT endpoint without a fragment verifies the IP SAN.
Only configured hostname endpoints use the configured bootstrap resolvers. There is no arbitrary hostname lookup, HTTP fetch or insecure-TLS option.

Direct upstream probes bypass Warren's resolver pipeline, cache and upstream health scoreboard.
Selecting a local listener deliberately queries its normal pipeline, so normal blocking,
caching and query logging can apply. UDP retains TCP fallback for truncated responses.
Each request has a maximum ten-second deadline; concurrency, request size, record count and
response size are bounded. A full set of diagnostic slots returns `429 diagnostics_busy`.
Timeouts and transport failures are diagnostic results, not evidence that configuration changed.

### Portable configuration backups

The `/backups` wizard exports a versioned JSON archive and previews an uploaded archive before
requiring explicit confirmation. All three endpoints require **admin**, including export.

| method | path | body | response |
|---|---|---|---|
| POST | `/backups/export` | none | `Backup` `{format: "warren-portable-config", version: 1, config, excluded}` |
| POST | `/backups/preview` | `{backup}` | `{hash, candidate_hash, changes, included, excluded, warnings}` |
| POST | `/backups/restore` | `{backup, hash, candidate_hash, confirmed: true}` | `{restored: true, config_hash}` |

Included: upstream/forwarding, cache, ACL, rebinding, rate-limit and health policy, rewrites and
views, complete group definitions (clients, schedules and service/list references), and reviewed
HTTP(S) list definitions. Portable lists merge by name. Other included arrays/settings replace
the corresponding shared configuration, not merely existing group entries. Existing file-backed
lists cannot silently become URL lists. Missing excluded dependencies fail normal validation.

Preserved/excluded: node listeners, TLS identity, API credentials/users, cluster identity/settings,
`local.jsonc`, provider/alert connections, opaque plugin configuration, modules/pins/secrets,
local list/service/catalog files, databases, cache contents and history. List URLs with userinfo,
query strings or fragments are excluded. Hostnames, addresses and URL paths can still be sensitive,
so this is **not** a secret-free archive or a full disaster recovery image. Back up excluded data
separately and inspect downloaded archives before sharing them.

Previews perform structural validation without fetching list URLs or probing upstreams. Restore
binds the exact candidate and effective config files (including local overrides) to the preview;
stale or altered candidates return `409`. Writes use the existing serialized CST edit/reload and
snapshot rollback path. Existing automatic cluster synchronization can propagate shared changes
to peers; restore does not force a push or change sync mode. Configuration-only uploads are limited
to 1 MiB, reject unknown fields/versions and have depth/entry limits. Demo-mode backup actions
are explicitly disabled and cannot fall through to the real backend.

## Cluster config sync

Peer-to-peer config sync (`cluster.sync`, see [config_sync.rs](../crates/warren-server/src/config_sync.rs)). Every config file except
`local.jsonc` is synced; `hash` values below are the *shared hash* (files without `local.jsonc`, a single-file
config keyed as `config.jsonc`), also exposed as `sync_hash` on `GET /health`.

| method | path | body | response |
|---|---|---|---|
| GET | `/cluster/sync` (alias `/sync/status`) | none | `SyncStatus`: `{mode, node, hash, pending, token_configured, missing_peers, sync_dnssec_keys, last_push, last_receive, peers: [{url, node, hash, status: unknown\|in_sync\|drift\|stale\|conflict\|error, error, observed_at, last_ok}], conflicts: [{peer, ours, theirs, direction: push\|receive, at}]}` |
| POST | `/cluster/sync` | `{force?}` (body optional) | push now: `{results: [{peer, result: applied\|in_sync\|drift\|conflict\|error, hash, error}], status}`. `force` overwrites peers that diverged. `409` if mode is `off` or no `cluster.peer_token_file` |
| POST | `/cluster/sync/pull` | `{peer?}` (default first peer) | fetch the peer's shared files and apply them here (overwrites local divergence): `{applied, hash, peer, status}` |
| PUT | `/cluster/sync/mode` (alias `/sync/mode`) | `{mode?: auto\|manual\|off, sync_dnssec_keys?: bool}` (at least one required) | updates `cluster.sync.mode` and/or `cluster.sync.sync_dnssec_keys` in this node's `local.jsonc` (comments kept), reloads, returns `SyncStatus` |
| POST | `/cluster/sync/receive` | `SyncPayload` `{node, dir, files, hash, history, force, dnssec_keys?}` | peer endpoint (admin = the peer token). `{applied, hash, node}`; `409 sync_conflict` with `error.theirs` (receiver hash) when the receiver's hash is not in `history`; `400` if the files do not validate with the receiver's `local.jsonc`. When `cluster.sync.sync_dnssec_keys` is `true`, `dnssec_keys` (`{ "<zone>/<file>": "<base64>" }`) is included in the payload and shared hash and written atomically (`0700`/`0600`) to `state_dir/dnssec/` so HA primary nodes sign with identical KSK/ZSK keys |
| POST | `/cluster/sync/temp-rules` | `TempRulesPayload` `{node, rules: [TempRule], generation?, context?}` | peer endpoint (admin = the peer token). Merges active rules: `{applied, stale, added, removed, count}`; `409` if `cluster.sync.mode == off` or `cluster.sync.sync_temp_rules` is `false` |
| GET | `/cluster/sync/export` | none (admin) | `SyncPayload` of this node (used by `pull`; includes `dnssec_keys` when `sync_dnssec_keys` is `true`) |

`observed_at` is the last comparable shared hash observation; `last_ok` is the last match (Unix seconds, nullable). `in_sync` and `drift` mean a fresh match or mismatch. A comparison becomes `stale` after `3 × max(cluster.interval_secs, 10)` seconds or if it no longer applies. `unknown` means no current comparison, `error` a failed check or operation, and `conflict` a refused divergent write. Check `conflicts` separately; drift alone isn't a conflict.

`missing_peers` means a previously peered node now has an empty `cluster.peers` with `cluster.peer_token_file` still configured. Warren remembers prior peering across restarts and can infer it from retained snapshots on upgrade. It never restores peer URLs automatically. Directory config applies preserve an omitted `local.jsonc`; explicit edits and snapshot rollback can change it.

A received change reloads with source `peer:<node>` (`peer-pull:<node>` for pulls), so
snapshots and the config-history plugin record it, and the `config-reloaded` event carries `origin: "peer"`.

Key sync manages `keys.json` and Warren-generated KSK/ZSK `.pkcs8` files only. A complete zone manifest
allows removal of retired keys. Missing key material never authorizes clearing local keys. The receiver
re-signs affected primary views and checks the resulting shared hash before acknowledging; if the hashes
cannot converge (for example, only one node syncs keys), the push fails.

Use stable, unique `cluster.node_name` values. Temp-rule ids are local handles. `context.origins` maps imported
handles to `[origin node, original id]`; `context.seen` records the highest observed id per origin. An omitted
rule means deletion only if the sender already observed its addition. Generations are ordered **per sender**;
duplicates, older pushes and unnumbered pushes following numbered ones are ignored. Legacy snapshots without
context can remove only the sender's own imports. Upgrade all peers for concurrent edits and cross-node removal;
older receivers still replace their entire set. Delivery remains best effort.

## Connect a device (onboarding)

Everything is derived from the running config: hostname = first non-wildcard `server.tls.acme.domains`
(else the first DNS SAN of `cert_file`), DoH = `https://<host>[:port]<doh_path>` from the first `doh_listen`
(port omitted when 443), DoT / DoQ = `<host>:<port>` from the first `dot_listen` / `doq_listen`, plain =
`api.advertise_addresses` or the non-wildcard `server.listen` IPs.

| method | path | body / query | response |
|---|---|---|---|
| GET | `/onboarding` | none | `Endpoints {hostname, doh_url, dot: {host, port}, doq, plain: [ip], plain_wildcard, can_sign, querylog}` (`null` fields when not configured) |
| GET | `/onboarding/apple/profile` | `?protocol=doh\|dot&on_demand=none\|always\|except_ssids&ssids=a,b&signed=true&include_addresses=true` (admin) | `.mobileconfig`: `Content-Type: application/x-apple-aspen-config`, `Content-Disposition: attachment; filename="<host>-<proto>.mobileconfig"` |
| POST | `/onboarding/apple/token` | `AppleProfileReq` `{protocol?, on_demand?, ssids?, signed?, include_addresses?}` (admin) | `{token, path, expires_at}`: one-time-setup download link valid 10 min (in memory, max 64) |
| GET | `/onboarding/apple/download/{token}` | none, **no auth** (the random token is the credential, for a phone scanning a QR code) | same as `/apple/profile`; `410 expired` for unknown or expired tokens |
| GET | `/onboarding/check?client=IP&since_secs=3600` | none | `DeviceCheck {client, encrypted: [{protocol: dot\|doh\|doq, last_seen, count}], queries: {total, last_seen} \| null, latest: dot\|doh\|doq\|plain\|null}` |
| GET | `/onboarding/check` | none | `[RecentClient {client, protocols}]` clients with an encrypted connection in the window, newest first (max 100) |

Profile: one `com.apple.dnsSettings.managed` payload (`DNSProtocol` `HTTPS` + `ServerURL`, or `TLS` +
`ServerName`; `ServerAddresses` with `include_addresses`). Stable `PayloadUUID`s per host + protocol, so
reinstalling replaces the old profile. `on_demand`: `none` = no `OnDemandRules`; `always` = `[{Action: Connect}]`;
`except_ssids` = `[{Action: Disconnect, InterfaceTypeMatch: WiFi, SSIDMatch: ssids}, {Action: Connect}]`
(needs at least one SSID, else `400`). `signed=true` wraps the plist in a CMS SignedData (attached content,
SHA-256/384 with ECDSA P-256/P-384 or RSA PKCS#1) signed by the TLS key: `cert_file` / `key_file`, or the ACME
`state_dir/acme/{cert,key}.pem`; `409` when no PKCS#8 key is usable (`can_sign` in `/onboarding`). `409` also when
TLS is not configured, when `protocol=doh` has no `doh_listen`, or `protocol=dot` is not on port 853 (Apple and
Android ignore other ports).

Device check: the DoT / DoH / DoQ listeners record the peer IP **once per connection** (not per query) in a
bounded in-memory table (4096 clients, least recently seen evicted; per node, reset on restart). `count` is
connections. The query log has no transport column, so `queries` (from the query-log plugin's
`client_summary`) counts every query from that IP; `latest = plain` means queries were logged but no
encrypted connection was seen.

## Plugins

| method | path | body | response |
|---|---|---|---|
| GET | `/plugins` | none | `[PluginInfo]` (as `warren plugin list --json`) |
| GET | `/plugins/{name}` | none | `PluginInfo` |
| POST | `/plugins/{name}/call/{method}` | JSON params (or empty) | plugin result verbatim. A read token may only call allowlisted methods (`list, stats, status, search, count, client_summary, history, name, events, trends, upstreams, new_domains, search_leaks, system_minutes, anomalies, top`, plus `insights:summary`, `insights:client`, and `api.read_methods`) |
| GET | `/plugins/store` | none | `[{sha256, size, used_by}]`: modules in `state_dir/plugins/store/` |
| POST | `/plugins/inspect` | `InspectReq {source, sha256?}` | `Inspected`. Admin. Pulls an OCI ref (registry in `api.plugin_registries`, else `403 registry_not_allowed`; `api.plugin_max_mb`, `api.plugin_pull_timeout_secs`; `502 pull_failed`) into the store, verifies the digest, compiles and inspects it offline (no capabilities, `init` not run; `422 invalid_plugin`). Nothing is configured or enabled |
| POST | `/plugins/upload` | raw `.wasm` bytes | `201 Inspected` (`source: null`, `path` = store file). Admin. Body capped by `api.plugin_max_mb` (`413`) |
| POST | `/plugins` | `PluginWrite {plugin, hash?}` | `201` plugin row. Admin. Install: `plugin` is a full `plugins[]` entry with `sha256` and an explicit `hooks.allow`; the module must be in the store (or at `path`) with that digest (`409` otherwise), `source` registry allowlisted, hooks exported, config valid for the plugin's schema, name unique (`409`) |
| PUT | `/plugins/{name}` | `PluginWrite` | plugin row. Admin. Edit / upgrade (same checks; renaming is refused) |
| POST | `/plugins/{name}/diff` | `PluginWrite` | `PluginDiff {sha256_before, sha256_after, source_before, source_after, added, removed, changed}` (permission lines + changed entry keys). Nothing written |
| POST | `/plugins/{name}/enabled` | `EnableReq {enabled, hash?}` | plugin row. Admin. Enabling re-verifies the pinned digest of the module file (`409` on mismatch) |
| DELETE | `/plugins/{name}?hash&delete_data=1` | none | `{removed, data_removed}`. Admin. The store module is kept; `delete_data` also removes `state_dir/plugins/<name>/` |
| DELETE | `/plugins/{name}/data` | none | `{name, data_removed}`. Admin. Data of a plugin that is no longer configured |

Plugin rows (`GET /plugins`, `/plugins/{name}`) are `warren plugin info` plus: `state` (`ok`,
`degraded`, `error`, `breaker_open`, `disabled`), `last_error`, `pinned_sha256`, `digest_ok`,
`config_path`, `hooks_allow`, `config`, `secrets` (`{name: {file, env}}`: sources only, never values),
`permissions` (`[Permission {level: info|warn, kind, text}]`, e.g. "can reach https://192.168.0.1",
"runs response.post on every query for zones x (DNS hot path)"), `calls` (`[PluginCallStats {hook,
calls, errors, filtered, avg_ms}]` since start), `read_methods`, `peers` (`[PeerPlugin {peer,
reachable, running, sha256, same_module}]` from the drift checker, empty without `cluster.peers`),
`kv_bytes` and `entry` (the minimal config entry). All writes go through the comment-preserving
editor with the usual `hash` / `409` flow and reload (snapshots, config-history, peer sync).
Config: `api.plugin_registries` (default `["ghcr.io"]`), `api.plugin_max_mb` (32),
`api.plugin_pull_timeout_secs` (60). UI walkthrough: PLUGINS.md "Managing plugins from the web UI".

For pg-querylog in aggregate mode, readers can call `POST /plugins/{name}/call/system_minutes`
with `{since?, until?, limit?}` (epoch ms, default last 24 hours; limit 1–10080, default 1440).
Returns `{rows: [{t, total, latency_sum_us, latency_max_us, latency_avg_us}]}` for nonempty system-traffic minutes, newest first.

### Plugin-backed routes

Thin proxies (`404 not_found` if the backing plugin is not configured). For `/querylog/*`, requests dispatch to
the configured query-log plugin (`pg-querylog`) when running, and transparently fall back to the built-in local
`querylog` ring buffer (`querylog.enabled: true`) when no query-log plugin is configured or it is not running
(`404 not_found` only when neither is available; `GET /status` reports `querylog: true` for either).

| method | path | plugin method |
|---|---|---|
| GET | `/querylog/search?since&until&client&domain&domain_match&qtype&result&group&system&limit&cursor` | `search` (numeric `limit, qtype, top, since, until` are converted). `system=include` (default) / `exclude` / `only` filters `stats.system` rows; rows carry `system: bool`. |
| GET | `/querylog/stats?since&until&bucket&top&client&group&include_system` | `stats`. `stats.system` rows are excluded unless `include_system=true` (boolean params `include_system` are converted); `totals.system_hidden` counts what was left out. |
| GET | `/querylog/clients/{ip}?since&top` | `client_summary` (`client` from the path) |
| GET | `/querylog/client?client=IP&since&top` | `client_summary` (`client` from query parameter) |
| GET | `/querylog/trends?range=7d\|30d\|90d&bucket=day\|week&clients=ip,ip&top` | `trends` (rollups) |
| GET | `/querylog/upstreams?range=24h\|7d\|30d\|90d&bucket=hour\|day` | `upstreams` (race wins, latency percentiles, failures) |
| GET | `/querylog/new-domains?client&since&until&result&domain&limit&burst` | `new_domains` (exact first-seen per client) |
| GET | `/querylog/search-leaks?since&until&client&limit` | `search_leaks`: `{total, names: [{name, count, clients, client_ips, rcode}], clients: [{client, count, names, example}]}` for queries tagged as search-domain leaks (`<public fqdn>.<search_leaks.suffixes>`, tag bit 2) |
| GET | `/insights/anomalies?client&since_ms&limit` | insights `anomalies` (recent spike / new-domain burst alerts) |
| GET | `/devices` | devices `list` |
| PUT | `/devices/{ip}/label` | devices `label {ip, name}` (admin) |
| DELETE | `/devices/{ip}` | devices `forget {ip}` (admin) |

Result shapes: PLUGINS.md (pg-querylog "Query-history API", devices contract).

## Bypass detector

Devices that skip warren (own resolver, DoH/DoT, hardcoded IPs). Two sources, both computed when the
endpoint is called and never per query: the devices plugin (`bypass` method: inventory-source presence
without queries, encrypted-DNS and Firefox canary lookups) and, when any enabled plugin sets
`hooks.flows: true`, a traffic cross-check (each such plugin's `control("flows")` for the last
`bypass.traffic.window_mins`, see PLUGINS.md "Integrating your router/controller", matched against the
A/AAAA answers warren gave each client: pg-querylog `answer_ips` over `dns_lookback_hours`, else the
answer cache, which is not per client). Analyses are cached for `bypass.traffic.cache_secs`
(`?refresh=1` bypasses it). Types: `BypassResp`, `BypassSettings`, `Toggles` in `docs/api.schema.json`.
Flow sources are read-only by contract (the devices plugin's UniFi source reads `networkconf` and
`traffic-flows`; it never creates or changes controller rules).

| method | path | body | response |
|---|---|---|---|
| GET | `/bypass?window_hours=6&refresh=1` | none | `BypassResp`: `{detector, window_hours, generated_at, source: {name, polled_at, clients, error} \| null, suspects: [Suspect], dismissed: [Suspect], traffic: TrafficState \| null, toggles}`. Without the devices plugin: `detector: null` (traffic suspects still listed when a `hooks.flows` plugin is configured). `400` for a non-numeric `window_hours`, `502 plugin_error` if the plugin fails. A flow source error lands in `traffic.error`, not the status |
| PUT | `/bypass/settings` | `{firefox_canary?: bool, groups?: {"<group>": bool}}` (admin) | `Toggles`. Writes `blocking.firefox_canary` / `blocking.groups[].block_encrypted_dns` (comments kept) and reloads. `404` unknown group |

`Suspect`: `{ip, ips, mac, name, vendor, network, vlan, online, queries, last_query, reasons: [{kind, detail, count?, last_seen}], score, evidence, traffic, excluded?}`.
`kind`: `no_queries` (the devices plugin's inventory source reports the device active with at least `bypass.min_bytes` of traffic in the
window and none of its IPs queried warren), `encrypted_dns` (looked up a hostname in `builtin:encrypted-dns`),
`firefox_canary` (Firefox probed `use-application-dns.net`, i.e. it would enable its own DoH without the
canary NXDOMAIN), and from the traffic cross-check `dot` (tcp/udp 853 to a non-warren address), `plain_dns`
(port 53 to an internet resolver), `doh_ip` (443 to a known DoH resolver IP, built-in list plus
`bypass.traffic.doh_ips`, that warren never answered for this client) and `unresolved` (web ports 80/443/8080/8443
to IPs with no matching warren answer for this client: hardcoded IPs or another resolver).

`score` (0..100) sums weighted evidence; `evidence` lists it strongest first as `+N reason` lines. Weights:
DoT 60, plain DNS 50, DoH IP 45, unresolved 35 when the device sent no queries (25 when most of its web
destinations are unresolved, else 3 per IP up to 12), encrypted-DNS lookups 30 (0, kept as an info line
"looked up X, but no encrypted-DNS traffic seen in Nm (not scored)", when a fresh (not `stale`) traffic
analysis shows no DoT/DoQ, no DoH-resolver HTTPS and no unresolved web destinations for the device; unchanged
when traffic data is off, unavailable or stale), no queries 20 (25 without
traffic data, 5 when the flow source saw no internet flows from the device in the window: quiet IoT / LAN-only),
Firefox probe 5, all destinations matched -10. DoT / port 53 only to warren's own upstream servers counts 15
(resolver host). Non-web ports without a lookup (P2P, NTP, VPN) are reported but not scored. Devices under
`bypass.traffic.min_score` (default 20) or excluded go to `dismissed`. Excluded (never suspects): warren's `server.listen` / `api.advertise_addresses`, literal
`cluster.peers` IPs, every `exclude` entry a flow source returns (the UniFi source: each network's
gateway) and `bypass.exclude` (IPs, CIDRs, MACs).

`traffic` (per device): `{mac, ips, name, network, flows, bytes, destinations, resolved, resolved_elsewhere,
unresolved: [Dest], unresolved_count, unresolved_other, dot: [Dest], plain_dns: [Dest], doh: [Dest],
last_seen_ms, upstream_only}`, `Dest = {ip, port, flows, bytes, domains?}` (`domains` from the flow's `sni` / `domains`).
`TrafficState`: `{generated_at, window_mins, flows, devices, sources: [plugin], dns_source: querylog|cache, error}`.
`Toggles`: `{firefox_canary, groups: [{name, block_encrypted_dns}], encrypted_dns_domains, list, canary}`.

## CORS

Off by default (same-origin UI). With `api.cors_origins` set, matching `Origin`s get
`Access-Control-Allow-Origin`, `-Methods: GET, POST, PUT, DELETE, OPTIONS`, `-Headers: authorization,
content-type`, `-Max-Age: 600` and `Vary: Origin`. `OPTIONS` preflights are answered `204` without auth.

## Differences from the UI draft (`ui/API.md` on `webui`)

- `GET /config` adds `config_hash`, `dir` and `files`. `text` is `null` for directory configs, which are edited
  through `POST /config/apply {files}`.
- `POST /config/diff` returns `{changed, sections, answers}`. `answers` is the existing answer diff
  (`{checked, changed, differences: [{name, qtype, client, count, current, candidate}]}`) instead of `sample`.
- `/auth/login`: local users (`api.users`) or `username` = token name, `password` = token value. The response
  adds `role` and `method`. `/auth/me` adds `role` and `method`. Added `/auth/config` and `/auth/oidc/*`.
- `BlockList` adds `source`. `/blocklists` is canonical, with `/lists` kept as an alias.
- `DELETE /temp-rules/{id}` returns `404` for unknown ids (instead of `{removed: false}`).
- `/status` is canonical, with `/overview` kept as an alias. It adds `config_hash`, `providers`, `devices`, `history`.
- Added: `/stats`, `/plugins*`, `/history*`, `POST /config/apply`, `GET /snapshots/{id}` returns `files` too.
