# Real-binary browser acceptance (Q6)

Run from `ui/`:

```sh
WARREN_REAL_BINARY=../target/debug/warren pnpm test:e2e:real
```

Prerequisites: installed UI dependencies, Chromium (`pnpm exec playwright install chromium` in CI, or `CHROMIUM=/path/to/chromium`), and an **already built real production UI embedded in the Rust binary**. Build the production bundle before compiling Warren, with mock mode unset. This command deliberately does not run Vite, compile Cargo, use live hosts, or reuse a running service. `WARREN_REAL_BINARY` is resolved relative to the invocation directory and defaults to `../target/debug/warren`.

The dedicated config leaves `playwright.config.ts` and the existing mocked suite untouched. Each test owns a fresh temporary directory, loopback HTTP/DNS ports, token, config, state and Rust process. The fake UDP upstream returns documentation address `192.0.2.80` with TTL 37. DNSSEC background probes are disabled. Browser requests must remain on the fixture origin. There are no real hostnames, routing changes or authentication probes.

Readiness is bounded to 15 seconds, browser operations to 10 seconds, DNS to 3 seconds, API calls to 5 seconds and each test to 90 seconds. Fixture teardown always sends SIGTERM, escalates to SIGKILL after 3 seconds, closes UDP, attaches server logs and removes disposable files, including when setup or assertions fail. Playwright retains failed screenshots and traces in the existing ignored `test-results/real/` directory. Do not kill the test runner with SIGKILL if graceful teardown is required.

## Test authoring gate and ownership

These tests guard integration gaps that the existing mocked browser suite and Rust HTTP tests cannot individually observe. No production test seams were added.

| Observable contract | Credible regression | Why this boundary is distinct |
| --- | --- | --- |
| Workbench load sends no DNS, explicit action renders real answer and TTL | Initial effect accidentally probes or browser request schema drifts from Rust | Real embedded browser to diagnostic API to fake UDP |
| Rewrite save preserves per-view/scalar/multiple answers and exposes actual configured views | Display DTO drops `answers`/`views` or views endpoint fabricates inventory | Browser edit to persisted config to live split-horizon DNS |
| Settings preview is read-only, explicit save persists leaf and keeps comments | Preview writes or browser confirmation sends incompatible hash | Browser form to real CST writer and reload |
| Backup download/upload/preview/confirmed restore keeps local overrides | Export format or browser restore payload diverges from backend | Downloaded artifact back through browser upload to live DNS |
| `api.ui` runtime false/true controls actual GET/HEAD assets without stopping DNS/API | Toggle uses startup-only state or asset routing ignores reload | Embedded production assets and running listener lifecycle |

The rewrite view assertion fails against the pre-fix binary that only displays the count of fabricated views. Mock tests continue to own exhaustive UI errors and presentation, and Rust tests own lower-level validation details.
