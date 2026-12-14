# Warren diagnostics

Operators need to tell a recovered upstream failure from a client-visible error and check a standby before handoff. The UI reads local snapshots and existing history. It does not control failover or require a change to query retention.

### ⏳ Phase 1: Trace resolution cost

**Today:** A cache hit ratio hides stale age, and a successful lookup can mask failed attempts.

**Proposed:** Open Upstreams or Cache for `GET /api/v1/resolution-diagnostics`. The handler combines process counters and cache data without sending a query.

```callstack
 GET /api/v1/resolution-diagnostics [[crates/warren-api/src/lib.rs#L803-L808]]
 ├── upstream = diagnostics() [[crates/warren-upstream/src/diagnostics.rs]]
 └── cache = cache_diagnostics() [[crates/warren-pipeline/src/cache_diagnostics.rs]]
```

Only the selected answer wins. The stale-name list counts eligible observations, not all stale hits. [[crates/warren-server/src/server/resolution_metrics.rs]] exports aggregates without that list.

```changes

```

### ⏳ Phase 2: Check the standby

**Today:** Matching config hashes don't guarantee that providers published the same rewrites.

**Proposed:** [[ui/src/routes/readiness/+page.svelte]] reads `GET /api/v1/readiness`. [[crates/warren-server/src/readiness/mod.rs]] samples every five seconds. [[crates/warren-server/src/readiness/incidents.rs]] persists bounded incident summaries, not query rows.

The cluster loop compares effective rewrite fingerprints with and without TTLs in [[crates/warren-server/src/readiness/parity.rs]]. Only the peer credential passes [[crates/warren-api/src/readiness.rs]]. With sharing enabled, BACKUP rechecks hints against local policy and resolves at most one name per exchange rather than importing answers. Views, group pools, ECS or hot hooks prevent sharing. See [[crates/warren-pipeline/src/popularity.rs]].

```changes

```

### ⏳ Phase 3: Investigate repeated blocks and conflicting names

**Today:** A busy source IP can represent several containers. A generated name can have several claimants.

**Proposed:** Devices links to two investigations. [[ui/src/lib/workloads.ts#repeatBlocks]] groups up to five pages by observed IP and name and flags partial results. [[ui/src/routes/devices/conflicts/+page.svelte]] rechecks the claim and inventory before an admin saves a static rewrite with the reviewed config hash.

History depends on raw rows. [[plugins/pg-querylog/src/system.rs]] keeps every event by default. Only tagged system events can take an opt-in path; [[plugins/pg-querylog/src/lib.rs]] exposes aggregate minutes separately through `system_minutes`.

```changes

```

## References

- API and rollout: [[docs/API.md]], [[deploy/README.md]], [[PLUGINS.md]]
- Coverage: [[ui/e2e/diagnostics.spec.ts]], [[ui/e2e/workloads.spec.ts]], [[tests/config_sync.rs]], [[tests/bg_plugins.rs]]
