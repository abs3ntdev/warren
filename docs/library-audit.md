# warren library audit

## Status and scope (2026-12-04)

The original 2026-12-02 audit was a point-in-time investigation, not an outstanding migration plan. Its line numbers, dependency counts, version comparisons and 54 MB binary measurement are historical and must not be treated as current measurements. This document supersedes its action table so completed changes are not proposed again.

This update is based on repository source inspection, not a fresh dependency-version survey, benchmark or build/test run. It makes no new performance or binary-size claims.

## Completed changes from the historical audit

| Historical topic | Current implementation | Source of truth |
|---|---|---|
| Release profile | Host release builds use fat LTO, one codegen unit and stripping. The host retains the default unwind panic strategy for wasmtime traps. | `Cargo.toml`, `[profile.release]` |
| HTTP server | HTTP routing uses Hyper rather than the old single-read request parser. | `src/server.rs`, `src/api/http.rs` |
| Docker HTTP | The Unix-socket Docker client uses Hyper HTTP/1 connections rather than a custom chunk decoder. | `src/providers/docker.rs` |
| DNS cache | The cache uses `quick_cache::sync::Cache`. DNS TTL, stale serving, prefetch and persistence remain resolver-owned behavior, not a request to reintroduce moka. | `src/cache.rs` |
| PostgreSQL protocol | The pg-querylog plugin uses `postgres-protocol` frontend/backend messages and its authentication helpers. The old proposal to replace custom protocol primitives is completed. | `plugins/pg-querylog/Cargo.toml`, `plugins/pg-querylog/src/pg.rs` |
| Duration parsing | Temporary-rule duration parsing delegates human-readable syntax to `humantime`, retaining support for bare seconds. | `src/temp_rules.rs` |
| zstd maintenance | The host declares `zstd = "0.14"`. | `Cargo.toml` |
| Query logging | Implemented through background query-log hooks and the pg-querylog plugin, with query-history API and UI integration. It is not an unimplemented roadmap item. | `src/plugins/bg.rs`, `plugins/pg-querylog/`, `src/api/mod.rs`, `docs/API.md` |

The former proposal to update the pg-querylog plugin's directly declared hashing/authentication dependencies is superseded by its use of `postgres-protocol`. Do not apply that obsolete dependency list as a migration recipe.

## Current decisions

- **Embedded site:** keep the embedded web UI. `build.rs` selects a built `ui/build` bundle or generates a placeholder when no bundle exists, and `src/ui.rs` embeds the selected directory. The accepted operational control is runtime `api.ui: false`, checked by the HTTP server. A build-time UI exclusion feature is not required. Disabling UI serving does not remove the bundle from the binary or disable the API, health or metrics endpoints.
- **No speculative library switches:** the historical alternatives for metrics, upstream connection management, JSON Schema validation and serialization are not approved work items. Retain current implementations unless a separately scoped change supplies current evidence and acceptance criteria. In particular, plugin configuration uses JSON Schema validation, so the original premise that `jsonschema` only checks host configuration is not a basis for removing it.
- **Blocking table:** retain the existing compiled suffix table. The old discussion of alternative hash/table crates is historical, not a migration request or a fresh benchmark result.
- **Measurements and validation:** obtain new evidence before publishing current binary sizes, dependency counts, performance comparisons or test-pass claims. The original audit's estimates are not acceptance results.

For the live architecture and operational contracts, use `AGENTS.md`, `docs/API.md` and the cited source files. This audit does not define new runtime behavior.
