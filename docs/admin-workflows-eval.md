# DNS administration workflows: validation

Baseline: `b3664cc80c5348fffc82d03b2e8eda3df7ae88fa`.
The feature adds management API modules and UI workflows only. Resolver, cache, upstream,
server lookup logic and the lookup benchmark are unchanged.

## Acceptance and security

- `cargo build`, `cargo clippy --all-targets -- -D warnings` and the complete `cargo test`
  suite passed. API schema was regenerated and its consistency test passed.
- `pnpm check` passed with zero errors/warnings, and the real production `pnpm build` passed.
- All **196 desktop/mobile browser tests** passed. Mobile checks include scrollable navigation,
  account controls, Escape/focus behavior and restore controls clear of the fixed pause button.
- Five real HTTP backup tests cover exporting and recovering an initially empty destination,
  full group/client/schedule/list/view recovery, excluded credentials and file references,
  strict versions/fields/resource limits, authorization, byte-preserved local overlays,
  stale/effective/candidate hashes, no list fetching during preview, and snapshot rollback.
- Settings tests cover real router roles, selected-leaf/comment preservation, ACME reference
  edits without replacing unrelated settings, stale/candidate guards, and zero candidate
  DNS probes or writes during structural preview.
- DNS workbench acceptance uses real local UDP/TCP listeners, timeout/failure/negative/oversize
  replies, mismatched questions, verified-TLS rejection of an untrusted certificate,
  target/port/body limits, read-role denial, bounded admission and cancellation recovery.
  DNS root `.` is supported. The demo adapter has three isolated no-network tests.
- A separate disposable real server served the embedded production UI to Chromium, without
  API interception or demo mode. The browser queried a fake local resolver and displayed its
  answer/TTL, previewed and saved a timeout leaf, downloaded an archive, uploaded and previewed
  a changed rewrite, and explicitly restored it. HTTP readback confirmed the change, three
  rollback snapshots existed, comments survived, and `local.jsonc` remained byte-identical.
  Loading the workbench and previewing settings sent no DNS queries.
- CodeRabbit review was attempted using the installed CLI and failed with organization
  membership HTTP 403. Direct integration/security/diff review was performed instead.

No live routing or configuration changes were needed to test these workflows. Restore follows
existing cluster synchronization policy and may propagate shared edits. Exports are portable
configuration only, not full recovery images or a guarantee that URLs/topology are nonsensitive.

## Lookup instructions

The baseline executable was preserved before editing or wiring the new API modules:

```text
lookup-before-b3664cc
SHA-256 c9c4aa32cc875a08f71d28e37f56da32976d60e64743578af730e6ef4cec6166
```

Both executables use the unchanged release benchmark, the same toolchain and the same
Valgrind 3.27.1 Cachegrind binary. Each variant is measured at 10,000 and 110,000 lookups.
The slope `(Irefs(110000) - Irefs(10000)) / 100000` removes fixed startup work.

```sh
cargo bench --bench lookup --no-run
# Preserve the actual emitted executable before measuring another revision.
for variant in default blocking_group; do
  for n in 10000 110000; do
    WARREN_LOOKUP_ITERS=$n valgrind --tool=cachegrind \
      --cachegrind-out-file="measurement-$variant-$n.cg" \
      ./saved-lookup-binary "$variant"
  done
done
```

Baseline totals:

| Variant | 10,000 I refs | 110,000 I refs | Instructions/lookup |
|---|---:|---:|---:|
| default | 163,826,669 | 1,636,993,413 | 14,731.66744 |
| blocking_group | 248,016,824 | 2,484,982,054 | 22,369.65230 |

Final executable SHA-256:
`a0914e09aebf772170fd5dcdf4f5c903225d27d86f79de082941a41cf587f578`.

| Variant | After 10,000 I refs | After 110,000 I refs | After instructions/lookup |
|---|---:|---:|---:|
| default | 163,826,885 | 1,636,993,642 | 14,731.66757 |
| blocking_group, initial pair | 248,016,882 | 2,485,381,879 | 22,373.64997 |

The default delta is +0.00013 instructions/lookup, effectively unchanged. The first blocking
pair appeared +3.99767 instructions (+0.01787%), so it was **not** accepted as proof by itself.
Three additional alternating before/after pairs demonstrated comparable process-to-process
variation in both executables:

| Repeat | Before instructions/lookup | After instructions/lookup |
|---|---:|---:|
| 1 | 22,370.04845 | 22,370.05013 |
| 2 | 22,369.65250 | 22,369.65398 |
| 3 | 22,374.04460 | 22,374.04628 |

Matched repeat deltas are +0.00148 to +0.00168 instructions/lookup (under 0.000008%), while
both unchanged executable files themselves vary by about 4.4 instructions across process
pairs. There is no material measured lookup regression. No per-lookup management work was
introduced and no resolver fast-path source changed. Tiny nonzero counts are reported rather
than claiming bit-identical totals or hiding the initial positive sample.

These probes measure the existing rewrite and blocking-group lookup scenarios with management
idle. They do not substitute for throughput, cache-hit, concurrent-administration or allocation
benchmarks.
