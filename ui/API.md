# warren web UI: assumed REST contract (`/api/v1`)

Draft written from the UI side (`ui/src/lib/api.ts`, `ui/src/lib/types.ts`). The server
implementation (`docs/API.md`) is the source of truth; when they differ, the UI follows the
server and this file gets updated.

## Conventions

- Base path `/api/v1`, JSON bodies (`Content-Type: application/json`).
- **Auth:** `POST /auth/login` returns a bearer token. Every other route requires
  `Authorization: Bearer <token>`. Missing or expired token: `401`. On 401 the UI drops the token and shows login.
- **Errors:** non-2xx with body `{"error": {"code": "<snake_case>", "message": "<human text>"}}`.
  Codes the UI branches on are `unauthorized`, `invalid_credentials`, `not_found`, `conflict` (409, stale
  hash / duplicate name) and `bad_request`. `204` has no body.
- **Times:** query-history *results* use RFC 3339 UTC strings (`ts`, `first_seen`, `last_seen`) and
  epoch **ms** for `series[].t`. Everything else (devices, temp rules, snapshots, lists) uses unix **seconds**.
  Query-history *params* accept epoch ms or RFC 3339.
- **Writes to config-backed resources** (groups, lists, rewrites, allow) edit the config, validate it,
  write a snapshot with a `reason` like `ui: group kids updated`, and hot-reload. An invalid result gives
  `400 bad_request` with the validation message, and nothing is written.

## Auth

| method | path | body | response |
|---|---|---|---|
| POST | `/auth/login` | `{username, password}` | `{token, user, expires_at}` (401 `invalid_credentials`) |
| POST | `/auth/logout` | none | `204` (revokes the token) |
| GET | `/auth/me` | none | `{user, expires_at}` |

## Status

| method | path | response |
|---|---|---|
| GET | `/overview` | `{version, uptime_secs, node, vrrp_state: string\|null, dns_listen: [string], cache: {entries, hits, stale_hits, misses}, rewrites, lists: [{name, entries}], temp_rules, querylog: bool}` (control `stats` plus a few extras. `querylog` = a pg-querylog plugin is configured) |
| GET | `/upstreams` | control `upstreams` verbatim: `{strategy, divergence_total, upstreams: [{upstream, state: closed\|open\|half_open, score, latency_ms\|null, error_rate, timeout_rate, divergence_rate, queries, failures, consecutive_failures, ejections, divergences}]}` |
| POST | `/cache/flush` | `{flushed: true}` |
| GET | `/explain?name&qtype&client` | control `explain`: `{name, qtype, client, group, steps: [{stage, decision, rule?, detail?}], decided_by, rcode, answers}` |

## Query history (proxied to the pg-querylog plugin)

These three routes are thin proxies to `plugins.call {name: <querylog plugin>, method, params}`. Query-string params
become the JSON params with numbers converted (`limit`, `qtype`, `top`, numeric `since`/`until`). The response is
the plugin result **verbatim**, so the contract is PLUGINS.md § pg-querylog "Query-history API". The plugin's
counters (`inserted`, `failed`, ...) may be present in `stats`. The UI ignores them. If no querylog plugin is
configured: `404 not_found`.

| method | path | plugin method |
|---|---|---|
| GET | `/querylog/search?since&until&client&domain&domain_match&qtype&result&group&limit&cursor` | `search` -> `{rows: [{ts, client, name, qtype, rcode, stage, action, group, upstream, duration_us, answer, result, rule}], next_cursor}` |
| GET | `/querylog/stats?since&until&bucket&top&client&group` | `stats` -> `{bucket, bucket_secs, totals, series, top_domains, top_clients, top_blocked}` |
| GET | `/querylog/clients/{ip}?since` | `client_summary` (`client` from the path) |

The UI needs the querylog plugin name from the server. Suggestion: the first plugin whose `log` hook is pg-querylog,
or a config key `api.querylog_plugin`.

## Temporary rules and allow

| method | path | body | response |
|---|---|---|---|
| GET | `/temp-rules` | none | `[{id, domain, action: allow\|block, group\|null, expires_at, reason?}]` (control `temp.list`) |
| POST | `/temp-rules` | `{domain, action, ttl_secs, group?, reason?}` | `201` + the rule (control `temp.add`) |
| DELETE | `/temp-rules/{id}` | none | `{removed: bool}` |
| POST | `/allow` | `{domain, group: string\|null}` | permanent allow: appends `domain` to `allow` of that group (all groups when null), reloads, returns `[Group]` |

The query log's "allow 1h" button is `POST /temp-rules {action: "allow", ttl_secs: 3600, group, reason: "ui: query log"}`.
"Allow forever" is `POST /allow`.

## Devices (proxied to the devices plugin)

| method | path | body | response |
|---|---|---|---|
| GET | `/devices` | none | devices plugin `list` verbatim: `[{ip, mac, name, source, first_seen, last_seen, queries}]` |
| PUT | `/devices/{ip}/label` | `{name}` (empty clears) | the device row |
| DELETE | `/devices/{ip}` | none | `{ip, forgotten}` |

## Groups and schedules

`Group` is the config `blocking.groups[]` object (`name, clients, enabled, lists, allow, block, services,
cname_inspection, block_ips, schedules: [{name, days, start, end, tz, block, services, lists, block_all}]`) plus
read-only `active_schedules: [string]` on GET (server-side evaluation in the schedule's tz). The server ignores it on write.

| method | path | body | response |
|---|---|---|---|
| GET | `/groups` | none | `[Group]` |
| POST | `/groups` | `Group` | `201 Group` (409 on duplicate name) |
| PUT | `/groups/{name}` | `Group` (rename allowed) | `Group` |
| DELETE | `/groups/{name}` | none | `204` |
| GET | `/services` | none | `[string]` built-in + `services_file` bundle names |

## Blocklists

`BlockList = {name, url|null, path|null, format, entries, updated_at|null, error|null, used_by: [group]}`
(`entries`/`updated_at`/`error` from the last fetch. `error` set when the last fetch failed and the previous copy is in use).

| method | path | body | response |
|---|---|---|---|
| GET | `/lists` | none | `[BlockList]` |
| POST | `/lists` | `{name, url?, path?, format?}` | `201 BlockList` |
| PUT | `/lists/{name}` | same | `BlockList` |
| DELETE | `/lists/{name}` | none | `204` (`409 conflict` while a group references it) |
| POST | `/lists/refresh` | none | control `lists.refresh`: `[{name, entries} \| {name, error}]` |

## Rewrites and views

`Rewrite = {name, answer: [ip], action: answer|upstream, ttl|null, source}`. `source` is `config` for editable
entries, otherwise the provider (`pangolin`, `docker`, `tailscale`, ...) and read-only.

| method | path | body | response |
|---|---|---|---|
| GET | `/rewrites` | none | `[Rewrite]` (config + provider) |
| PUT | `/rewrites` | `[Rewrite]` (config entries only, replaces `rewrites`) | `[Rewrite]` |
| GET | `/views` | none | `[{name, clients: [cidr], rewrites: [Rewrite]}]` (empty array until views land) |

## Config and history

| method | path | body | response |
|---|---|---|---|
| GET | `/config` | none | `{hash, text}` JSONC as on disk (directory configs: merged, read-only, or 400 on PUT) |
| POST | `/config/diff` | `{text}` | control `diff` result: `{changed, sections: [string], sample: [{name, before, after}]}` |
| PUT | `/config` | `{text, hash}` | `{hash, text}`. `409 conflict` when `hash` is not the current one. `400` with the validation error |
| GET | `/snapshots` | none | control `snapshots.list`: `[{id, created_at, hash, reason}]` newest first |
| GET | `/snapshots/{id}` | none | `{hash, text}` |
| POST | `/snapshots/{id}/rollback` | none | control `snapshots.rollback`: `{rolled_back_to, config_hash}` |

## Not needed yet (nice to have)

- `GET /events` (SSE) for a live query tail. For now the UI polls `search` with `since` = newest seen `ts`.
- `Cache-Control: no-store` on all API responses. The static UI (`ui/build`) can be served from `/` with an
  `index.html` fallback for unknown non-`/api` paths.
