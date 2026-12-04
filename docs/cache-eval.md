# DNS cache backend evaluation: moka vs quick_cache vs mini-moka

Date: 2026-12-02. Host: Ryzen 9 5900X (12C/24T), 64 GiB, Linux, `cargo bench --bench cache` (release).

## Prototype

`src/cache.rs` is now `CacheWith<B: Backend>`, where `Backend` is a small trait (get/insert/remove/clear/len/for_each).
All TTL, serve-stale (RFC 8767), prefetch, negative-TTL, clamp and persistence (`SDNSC1` cache.bin format,
unchanged) logic stays in `CacheWith` and is shared across backends, so semantics are identical by construction.
Backends: `Moka` (moka 0.12.16), `Quick` (quick_cache 0.7.0), `MiniMoka` (mini-moka 0.10.3).
`pub type Cache = CacheWith<Quick>` on this branch. The public API used by `pipeline.rs` is unchanged.

Unit tests run every backend: fresh/prefetch/stale/expired, persist round-trip, and DNSSEC `|do` keys stored
separately from non-DO keys. foyer was not evaluated (hybrid memory/disk cache, async-oriented, heavy for a
resolver's in-memory response cache).

## Results

Hit path. `full_get` is `Cache::get` (map lookup + wire decode + TTL rewrite). `backend_get` is the map lookup only.
16-thread runs share one cache, zipf(s=1) over 10k hot keys; time is wall time per op.

| Benchmark | moka | quick_cache | mini-moka | quick vs moka |
|---|---|---|---|---|
| hit 1t, full_get | 512 ns | 366 ns | 556 ns | **-28%** |
| hit 1t, backend_get | 194 ns | 46 ns | 292 ns | -76% (4.2x) |
| hit 16t, full_get | 266 ns | 82 ns | 275 ns | **-69%** (3.2x) |
| hit 16t, backend_get | 240 ns | 13.6 ns | 270 ns | -94% (17x) |
| miss + insert (cap 5k, evicting) | 1.63 us | 0.63 us | 1.39 us | -62% |
| heap per entry (100k A records) | 810 B | 618 B | 774 B | -24% |
| hit ratio, zipf 0.8, 1M names, cap 10k | 32.02% | 34.82% | 32.01% | +2.8 pp |
| hit ratio, zipf 1.0, 1M names, cap 10k | 65.85% | 67.06% | 65.89% | +1.2 pp |

Heap totals for 100k entries: moka 77.3 MiB, quick_cache 59.0 MiB, mini-moka 73.9 MiB (includes the
wire bytes and key strings, which are identical for all).

## Observations

- moka's hot path is dominated by its read-buffer/frequency-sketch bookkeeping. Under 16-thread contention it
  barely scales; quick_cache's sharded S3-FIFO-like policy (CLOCK-style, no read logging) scales nearly linearly.
- Once the map is fast, the remaining full_get cost is `Message::from_vec` + TTL rewrite (~320 ns). Caching a
  pre-decoded `Message`, or patching TTLs directly in the wire bytes, is the next big win independent of backend.
- mini-moka offers nothing over moka here.
- Semantics: no loss. Neither backend did per-entry TTL expiry before (TTL is checked in `get_at`), so quick_cache's
  lack of native TTL does not matter. Capacity is entry-count in both. Differences: quick_cache evicts synchronously
  on insert (moka is eventually consistent, `stats()` needed `run_pending_tasks`), and quick_cache `iter()` takes
  shard locks briefly during `save` (fine for a periodic snapshot). Expired entries in both linger until touched or
  evicted.
- Dependency weight: quick_cache drops moka's crossbeam/tagptr/etc. stack (moka can be removed from Cargo.toml
  if nothing else uses it; mini-moka was added only for this comparison and should be dropped before merging).

## Recommendation

Switch to quick_cache. It clears the >=15% hit-path bar comfortably (-28% single thread, 3.2x under 16-thread
contention end to end), uses ~24% less memory, has a slightly better hit ratio and keeps all semantics.
Before merging: remove the `MiniMoka`/`Moka` backends and the `mini-moka`/`moka` deps (or keep the trait only for
benches), and consider storing decoded messages to cut the remaining decode cost.

## Follow-up: quick_cache only, pre-decoded entries

moka and mini-moka backends, the `Backend` trait and both deps were removed. `Cache` wraps
`quick_cache::sync::Cache<String, Entry>` directly. Entries now hold `Arc<Message>` (decoded once on insert);
a hit clones the `Message` and clamps TTLs on the copy, so the stored entry is never mutated (covered by
`hits_do_not_mutate_stored_entry`). The ID/RD rewrite stays in `pipeline.rs` on the returned copy. Freshness, prefetch,
stale TTL and the `|do` DNSSEC keys are unchanged.

cache.bin stays `SDNSC1` with wire bytes, so it is byte-compatible both ways: entries are encoded on `save` and decoded on
`load`. A record that fails to decode is now skipped instead of failing the whole load (`loads_legacy_file_and_skips_corrupt_records`).

| Benchmark | wire bytes + decode | pre-decoded Message | change |
|---|---|---|---|
| hit 1t | 363 ns | 204 ns | -44% |
| hit 16t | 89 ns | 82 ns | ~flat (allocator-bound on the clone) |
| miss + insert | 626 ns | 283 ns | -55% (no `to_vec` on insert) |
| heap / entry (100k A) | 618 B | 594 B | -4% |
| hit ratio zipf 0.8 / 1.0 | 34.82% / 67.06% | 34.83% / 67.06% | same |

Next step, if 16-thread hits matter: store wire bytes plus precomputed TTL offsets and return bytes with the TTLs
and ID patched in place, so no allocation per record. That needs `Outcome` to carry raw bytes, which touches
server.rs, so it was left for after the rebase.

## Follow-up 2: wire-bytes hit path (rebased on main 00f36d2)

Entries keep both the decoded `Arc<Message>` and the wire bytes plus the byte offsets of every RR TTL (OPT skipped,
since its TTL field holds EDNS flags). A hit returns a `CacheHit` handle and no longer builds a `Message`. The pipeline
returns `Outcome::Cached`, and `handle_bytes` (UDP/TCP server path) calls `to_wire(id, rd)`: one memcpy, then the ID,
RD bit and TTLs (`min(ttl, remaining)`, the same clamp as before) are patched in place. Paths that need a `Message`
(hot plugins `post`, explain, snapshot diff, `resolve_for_plugin`) call `Outcome::into_message()`. Query logging reads
rcode/rdata from the shared stored message without copying. The metrics API is untouched.
`wire_matches_message` checks that the patched bytes decode to exactly the Message path's output (fresh, prefetch,
stale, negative/SOA, authority + additional, compressed names, OPT with DO). cache.bin is unchanged (`SDNSC1` wire).

Server path (lookup + response bytes). "before" is the previous `message().to_vec()` flow:

| Benchmark | before (clone + encode) | after (patched wire) | change |
|---|---|---|---|
| hit 1t | 502 ns | 125 ns | -75% (4.0x) |
| hit 16t | 304 ns | 55 ns | -82% (5.5x) |
| Message-only hit (plugins/explain), 1t / 16t | 229 / 83 ns | unchanged | |
| miss + insert | 283 ns (prev. commit) | 727 ns | +encode once at insert |
| heap / entry (100k A) | 594 B | 712 B | +118 B (wire + offsets) |

The insert and memory costs are paid once per upstream answer. Hits dominate a resolver's traffic.

## Cache management lookup regression check (2026-12-04)

The cache inspection/purge API and UI add only cold methods in `cache/management.rs`.
`Cache` and `Entry` fields, insertion, lookup, wire handling and the resolver pipeline are unchanged.
Inspection does not call `get` or increment hit/miss counters. No index, timer, lock or counter was
added to DNS resolution. Management scans still briefly acquire the cache's existing shard read locks.

Measured the existing `benches/lookup.rs` end-to-end `Resolver::handle_bytes` benchmark before
(commit `29a821549a0e`) and after this feature on the same Ryzen 9 5900X Linux host, rustc 1.99.0,
release profile (fat LTO), Valgrind 3.27.1. Separate executables were saved before editing the cache
module and after implementing it. For each executable and variant:

```sh
cargo bench --bench lookup --no-run
WARREN_LOOKUP_ITERS=10000 valgrind --tool=cachegrind <lookup-binary> default
WARREN_LOOKUP_ITERS=110000 valgrind --tool=cachegrind <lookup-binary> default
# Repeat both counts with blocking_group.
# Instructions/lookup = (I_refs(110000) - I_refs(10000)) / 100000.
```

| Variant | Before I refs (10k / 110k) | After I refs (10k / 110k) | Before instr/lookup | After instr/lookup | Change |
|---|---|---|---|---|---|
| default (local rewrite) | 163,827,038 / 1,636,993,707 | 163,827,052 / 1,636,993,697 | 14,731.66669 | 14,731.66645 | effectively zero (-0.000002%) |
| blocking_group | 247,977,446 / 2,485,382,042 | 247,977,471 / 2,484,982,440 | 22,374.04596 | 22,370.04969 | -0.01786% |

No measured lookup regression. The larger iteration counts reduce process-startup noise seen with
100/1100 samples. This checks the existing rewrite and blocking variants with management idle,
not latency under concurrent management scans or every transport/cache-hit workload. Pages are live
bounded-memory scans, not a new per-query bookkeeping system.
