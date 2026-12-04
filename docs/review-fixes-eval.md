# Review fixes evaluation (2026-12-04)

Scope: non-security correctness and maintenance fixes relative to
`3fc31eaf8b159cf953d6b10f4d2beb669cb1915a`. No live configuration, routing or deployment changes.
The UI remains embedded and runtime-disableable with `api.ui: false`.

## Regression contracts

- `tests/rewrites_api.rs`: lossless static rewrite document, scalar/list and per-view
  answers, view restrictions, TTL/order preservation, actual views, unrelated files/comments,
  revision conflicts, display-metadata rejection and identity-only sibling overlays.
  The public Rust schema and the normal TypeScript check validate the same wire fixture.
- `tests/cache_reload.rs`: unchanged reload keeps warm entries; enable/disable, capacity,
  TTL/stale/negative/prefetch changes affect live DNS; old in-flight fetches cannot populate
  a new cache generation; persistence uses the current generation. The real periodic task
  can be enabled, disabled and rescheduled by reload. All three tests fail against the
  unchanged baseline for the intended missing behavior and pass with the implementation.
- `ui/real-acceptance`: maintained Playwright workflows exercise the embedded production
  bundle, real HTTP API, JSONC persistence and counted loopback DNS upstream. There is no
  mocked API or Vite server. The five workflows cover rewrites/views, passive diagnostics,
  settings, portable backup/restore and disabling/re-enabling UI GET/HEAD while DNS/API stay
  healthy. The old binary fails the rewrite/views workflow for the missing actual view.
- `scripts/test_plugins.py`: inventory validation, distribution exclusions, real staging,
  hyphenated artifact names and fail-fast builds. The same manifest drives Just, Docker
  and CI. The real-browser CI job consumes the existing production binary artifact.

## Measured lookup work

Toolchain: rustc 1.99.0 (`b940084d7`), LLVM 23.1.1; Valgrind 3.27.1.
The release profile remains fat LTO, one codegen unit, unwind and stripped symbols.
Instruction slopes use `(Ir(110000) - Ir(10000)) / 100000`, not whole-process averages.
This removes fixed initialization cost, but does not eliminate all process/time-dependent
variation in the blocked-answer benchmark.

The baseline lookup executable is the exact previously evaluated artifact, SHA-256
`a0914e09aebf772170fd5dcdf4f5c903225d27d86f79de082941a41cf587f578`.
Its release library and all matching dependency artifacts were preserved before rebuilding.
The cache-specific checks compile identical source and compiler options against the
baseline and modified libraries. The resolver case seeds an actual cache entry, performs
`Resolver::handle_bytes`, checks the response and asserts zero misses. Its upstream is an
unused loopback port, so a false cache-hit claim fails rather than using external DNS.

Initial integrated snapshot, before the management-only stack-bounding follow-up:

| Path | Before instructions/query | After instructions/query |
|---|---:|---:|
| Rewrite answer | 14731.66623 | 14727.66656 |
| Direct `Cache::get_at` hit | 244.00101 | 244.00066 |
| Full resolver cache-hit answer | 9022.66640 | 9020.66602 |
| Blocked answer, first sample | 22370.04921 | 22372.00040 |

Repeated paired blocked-answer runs gave baseline slopes 22370.04921 and 22373.64921,
versus 22372.00035 and 22372.00040 after. The initial +1.95 instruction difference
(0.0087%) is inside observed baseline variation, not evidence of exact bit-for-bit equality.
The cache lookup implementation itself is unchanged. Cache generations are owned by the
existing runtime snapshot, with no additional query-path lock or atomic guard.

## Final acceptance

The final formatted source passed:

- `cargo build` and `cargo clippy --all-targets -- -D warnings`.
- All 323 Rust tests across 35 suites, with two pre-existing ignored tests.
- Svelte check with zero errors/warnings, production UI build, 196 desktop/mobile
  browser tests, and all five real embedded-server browser workflows.
- Five plugin helper tests, Just recipe validation, shell lint and complete workflow
  validation with actionlint and ShellCheck.
- Rust formatting and staged/unstaged whitespace checks. The 106 Rust files changed
  by the mechanical sweep were independently compared with `rustfmt` of their indexed
  versions and were identical. Behavioral and formatting changes are committed separately.

The integrated suite also exposed a normal-stack management-test overflow.
Heap-pinning the 16,192-byte cold dispatch future fixes it without increasing thread
stacks or changing DNS work. The original test now passes. Explicit empty default-only
rewrite answers still return HTTP 400, while per-view-only and upstream rules remain valid.

Final maintained lookup executable SHA-256:
`db08a404fc02b0ff7019e66a4066c9f77454acb7ed12656c3b9fd0e1b04cceb4`.
Final release library SHA-256:
`769946ca524256e7c2223513cdb7fd9ce554a930e363ab89adf689de3d740a8f`.

| Path | Before instructions/query | Final instructions/query |
|---|---:|---:|
| Rewrite answer | 14731.66623 | 14727.66820 |
| Direct `Cache::get_at` hit | 244.00101 | 244.00066 |
| Full resolver cache-hit answer | 9022.66640 | 9020.66602 |
| Blocked answer | 22370.04921 | 22372.00083 |

Final cache-specific binary SHA-256 values:

- Direct: `4201db9ccb0a17bb6e34059f9e6d662e407c22633edfcefadac880525c25987a`.
- Resolver: `fdb5482213ecbebc6d468100b37ab5a6c0d8e60d01a61c43a9d92357a082360d`.

The final blocked-answer result remains inside the observed baseline range above.
There is no distinguishable lookup slowdown in these measurements, not a claim that
all instruction counts are exactly equal. Cache paths are unchanged or slightly faster.
No full Docker build, remote CI execution or deployment was performed for this change.

## Reproduction

```sh
cargo fmt --all -- --check
just check-build
cargo build
cargo clippy --all-targets -- -D warnings
cargo test
cd ui
pnpm check
pnpm build
pnpm test:e2e
WARREN_REAL_BINARY=../target/debug/warren pnpm test:e2e:real
```

For the maintained rewrite/blocking instruction benchmark, build with
`cargo bench --bench lookup --no-run`, then run the emitted executable with
`WARREN_LOOKUP_ITERS=10000` and `110000` under `valgrind --tool=cachegrind`, passing
`default` or `blocking_group`. Preserve the baseline executable before rebuilding.
Raw initial/paired profiler output and the identical cache-specific sources are in the
session's `scratch/review-fixes` and `scratch/cache-hit{,-resolver}-bench.rs` evidence.
