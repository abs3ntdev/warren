<script lang="ts">
	import { ArrowRight, ShieldCheck, TriangleExclamationPoint } from '@lucide/svelte';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtCompact, fmtInt, fmtPct, fmtUptime } from '#lib/format.ts';
	import type { Bucket, CoreStats, RateLimitStatus, RecursorApiResp, Status, StatsResponse, Upstreams } from '#lib/types.ts';
	import Chart from '#lib/components/Chart.svelte';
	import Stat from '#lib/components/Stat.svelte';
	import TopList from '#lib/components/TopList.svelte';
	import LatencyCard from '#lib/components/LatencyCard.svelte';
	import RecursorCard from '#lib/components/RecursorCard.svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { clusterLabel } from '#lib/cluster.ts';

	const ranges: { key: string; label: string; ms: number; bucket: Bucket }[] = [
		{ key: '1h', label: '1h', ms: 3600_000, bucket: '1m' },
		{ key: '6h', label: '6h', ms: 6 * 3600_000, bucket: '5m' },
		{ key: '24h', label: '24h', ms: 86400_000, bucket: '5m' },
		{ key: '7d', label: '7d', ms: 7 * 86400_000, bucket: '1h' }
	];
	let range = $state(ranges[2]);
	let stats = $state<StatsResponse | null>(null);
	let overview = $state<Status | null>(null);
	let ups = $state<Upstreams | null>(null);
	let recursor = $state<RecursorApiResp | null>(null);
	let core = $state<CoreStats | null>(null);
	let rl = $state<RateLimitStatus | null>(null);
	let error = $state('');
	let loaded = $state(false);

	let gen = 0;

	// Each source loads independently: core endpoints (/status, /stats, /upstreams, /ratelimit) always work,
	// query history (/querylog/stats) only when a query-log plugin is configured.
	async function load() {
		const myGen = ++gen;
		const sys = app.includeSystem;
		const r = range;
		const [o, c, u, rlRes, recRes] = await Promise.allSettled([api.status(), api.coreStats(10, sys), api.upstreams(), api.ratelimit(), api.recursor()]);
		if (myGen !== gen) return;
		if (o.status === 'fulfilled') overview = o.value;
		if (c.status === 'fulfilled') core = c.value;
		if (u.status === 'fulfilled') ups = u.value;
		rl = rlRes.status === 'fulfilled' ? rlRes.value : null;
		recursor = recRes.status === 'fulfilled' ? recRes.value : null;
		const failed = [o, c, u].find((x) => x.status === 'rejected');
		error = failed ? errText((failed as PromiseRejectedResult).reason) : '';
		if (overview?.querylog) {
			try {
				const s = await api.stats({ since: Date.now() - r.ms, bucket: r.bucket, include_system: sys });
				if (myGen !== gen) return;
				stats = s;
			} catch (e) {
				if (myGen !== gen) return;
				stats = null;
				error ||= errText(e);
			}
		} else stats = null;
		loaded = true;
	}

	$effect(() => {
		void range;
		void app.includeSystem;
		load();
		const t = setInterval(() => {
			if (!document.hidden) load();
		}, 15000);
		const onVis = () => {
			if (!document.hidden) load();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});

	const t = $derived(stats?.totals);
	const noLog = $derived(loaded && overview != null && !overview.querylog);
	// Core fallbacks (counters since process start)
	const c = $derived(core?.cache ?? overview?.cache);
	const lookups = $derived(c ? c.hits + c.stale_hits + c.misses : null);
	const isRecursive = $derived(Boolean(recursor?.enabled || ups?.mode === 'recursive'));
	const recErrors = $derived(recursor?.enabled && recursor.snapshot ? recursor.snapshot.errors + recursor.snapshot.timeouts : 0);
	const recQueries = $derived(recursor?.enabled && recursor.snapshot ? recursor.snapshot.queries_total : 0);
	const upFailures = $derived(
		ups || (recursor?.enabled && recursor.snapshot)
			? (ups ? ups.upstreams.reduce((a, u) => a + u.failures, 0) : 0) + recErrors
			: null
	);
	const upQueries = $derived((ups ? ups.upstreams.reduce((a, u) => a + u.queries, 0) : 0) + recQueries);
	const blockedDomains = $derived(core?.blocklist.unique ?? overview?.lists.reduce((a, l) => a + l.entries, 0) ?? null);
	const coreTop = $derived(
		core ? [...core.top_names.reduce((m, r) => m.set(r.name, (m.get(r.name) ?? 0) + r.count), new Map<string, number>())].sort((a, b) => b[1] - a[1]).map(([key, count]) => ({ key, count })) : []
	);
	const qps = $derived(stats && stats.series.length ? stats.series.slice(-3).reduce((a, p) => a + p.total, 0) / (Math.min(3, stats.series.length) * stats.bucket_secs) : 0);
	const cacheHit = $derived(c ? fmtPct(c.hits + c.stale_hits, c.hits + c.stale_hits + c.misses) : '–');
	const recLatency = $derived(core?.query_latency?.by_source.upstream?.p50_ms ?? null);
	const avgLatency = $derived.by(() => {
		const rows = ups?.upstreams.filter((u) => u.role !== 'inactive' && u.latency_ms != null) ?? [];
		const q = rows.reduce((a, r) => a + r.queries, 0);
		return q ? rows.reduce((a, r) => a + (r.latency_ms ?? 0) * r.queries, 0) / q : null;
	});
	const allowed = $derived(stats?.series.map((p) => p.total - p.blocked - p.cached - p.error - p.rewrite) ?? []);
	const clientLabel = (k: string | null) => (k ? (app.deviceName(k) ? `${app.deviceName(k)} (${k})` : k) : '(none)');
</script>

<PageHeader title="Dashboard" sub={overview ? `${overview.node} · ${clusterLabel(overview)} · up ${fmtUptime(overview.uptime_secs)} · v${overview.version}` : ''}>
	{#snippet actions()}
		<label class="flex cursor-pointer items-center gap-1.5 text-xs text-muted transition-colors hover:text-fg" title="Health checks and the server's own lookups (stats.system)">
			<input type="checkbox" data-testid="include-system" checked={app.includeSystem} onchange={(e) => app.setIncludeSystem(e.currentTarget.checked)} />
			System traffic{#if !app.includeSystem && t?.system_hidden}<span class="font-mono tabular-nums" data-testid="system-hidden"> ({fmtCompact(t.system_hidden)} hidden)</span>{/if}
		</label>
		<div class="seg" role="group" aria-label="time range">
			{#each ranges as r (r.key)}
				<button type="button" class="seg-btn {range.key === r.key ? 'seg-btn-active' : ''}" aria-pressed={range.key === r.key} onclick={() => (range = r)}>{r.label}</button>
			{/each}
		</div>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 border-l-2 border-l-block text-sm text-block">{error}</div>{/if}
{#each Object.entries(overview?.log_spool ?? {}).filter(([, s]) => s.events || s.replay_failed_batches || s.replay_risk_events || s.invalid_dropped || s.dropped) as [plugin, s] (plugin)}
	<div class="card mb-4 flex items-start gap-2.5 border-warn/40 border-l-2 border-l-warn text-sm" data-testid="log-spool">
		<TriangleExclamationPoint size={15} strokeWidth={1.75} class="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
		<div class="min-w-0 tabular-nums">
			Query log <span class="font-mono text-xs">{plugin}</span>
			{#if s.events}
				is buffering on disk: {fmtInt(s.events)} events ({fmtCompact(s.bytes)}B of {fmtCompact(s.max_bytes)}B){#if s.oldest_ms}, oldest {fmtAgo(s.oldest_ms)}{/if}.
			{:else}
				has no events pending replay.
			{/if}
			<p class="mt-1 text-xs text-muted">
				Since start: {fmtInt(s.spooled)} spooled · {fmtInt(s.replayed)} replayed
				{#if s.replay_attempts != null} · {fmtInt(s.replay_attempts)} batch attempts{/if}
				{#if s.replay_failed_batches} · {fmtInt(s.replay_failed_batches)} failed batches ({fmtInt(s.replay_failed_events)} events){/if}
				{#if s.last_replay_success_ms != null} · last success {fmtAgo(s.last_replay_success_ms)}{/if}
				{#if s.replay_risk_events} · <span class="text-warn">{fmtInt(s.replay_risk_events)} acknowledged events at duplicate risk</span>{/if}
				{#if s.invalid_dropped} · <span class="text-block">{fmtInt(s.invalid_dropped)} invalid entries dropped</span>{/if}
				{#if s.dropped} · <span class="text-block">{fmtInt(s.dropped)} oldest events dropped (spool full)</span>{/if}
			</p>
			{#if s.last_error}<div class="mt-1 truncate font-mono text-xs text-muted" title={s.last_error}>{s.last_error}</div>{/if}
		</div>
	</div>
{/each}

<div class="kpi-strip grid-cols-2 lg:grid-cols-5">
	{#if t}
		<Stat label="Queries" value={fmtCompact(t.total)} sub={`${qps.toFixed(2)} qps now`} tone="fg" />
		<Stat label="Blocked" value={fmtPct(t.blocked, t.total)} sub={`${fmtInt(t.blocked)} queries`} tone="block" />
	{:else}
		<Stat label="Queries" value={lookups == null ? '–' : fmtCompact(lookups)} sub={overview ? `cache lookups · up ${fmtUptime(overview.uptime_secs)}` : ''} tone="fg" />
		<Stat label="Blocked" value={blockedDomains == null ? '–' : fmtCompact(blockedDomains)} sub="domains on blocklists" tone="block" />
	{/if}
	<Stat label="Cache hit" value={cacheHit} sub={c ? `${fmtCompact(c.entries)} entries` : ''} tone="cache" />
	{#if isRecursive}
		<Stat label="Recursive latency" value={recLatency == null ? '–' : `${recLatency.toFixed(1)} ms`} sub="p50 uncached" tone={recLatency != null && recLatency < 50 ? 'ok' : 'fg'} />
	{:else}
		<Stat label="Upstream latency" value={avgLatency == null ? '–' : `${avgLatency.toFixed(1)} ms`} sub="query-weighted avg" tone={avgLatency != null && avgLatency < 50 ? 'ok' : 'fg'} />
	{/if}
	{#if t}
		<Stat label="Errors" value={fmtInt(t.error)} sub={`${fmtPct(t.error, t.total, 2)} SERVFAIL/dropped`} tone={t.error ? 'warn' : 'fg'} />
	{:else}
		<Stat label="Errors" value={upFailures == null ? '–' : fmtInt(upFailures)} sub={upFailures != null ? `${fmtPct(upFailures, upQueries, 2)} ${isRecursive ? 'resolver failures' : 'upstream failures'}` : ''} tone={upFailures ? 'warn' : 'fg'} />
	{/if}
</div>

<div class="card mt-4">
	<div class="mb-2 flex items-center justify-between gap-2">
		<h3 class="label">Queries per {stats?.bucket ?? range.bucket}</h3>
		{#if stats}
			<span class="font-mono text-xs text-muted tabular-nums">{qps.toFixed(2)} qps</span>
		{/if}
	</div>
	{#if noLog}
		<p data-testid="querylog-hint" class="flex h-[120px] items-center justify-center text-sm text-muted">
			Query history needs a query-log plugin. Enable <code class="mx-1 font-mono text-xs">pg-querylog</code> for history charts and top lists.
		</p>
	{:else if stats}
		<Chart
			x={stats.series.map((p) => p.t)}
			ys={[allowed, stats.series.map((p) => p.cached), stats.series.map((p) => p.blocked), stats.series.map((p) => p.rewrite), stats.series.map((p) => p.error)]}
			series={[
				{ label: 'allowed', color: 'var(--color-ok)', fill: true },
				{ label: 'cached', color: 'var(--color-cache)', fill: true },
				{ label: 'blocked', color: 'var(--color-block)', fill: true },
				{ label: 'rewrite', color: 'var(--color-violet)' },
				{ label: 'error', color: 'var(--color-warn)' }
			]}
		/>
	{:else}
		<div class="h-[220px] animate-pulse rounded-lg bg-panel2"></div>
	{/if}
</div>

{#if core}<div class="mt-4"><LatencyCard latency={core.query_latency} /></div>{/if}

{#if noLog}
<div class="mt-4 grid gap-4 lg:grid-cols-3">
	<TopList title="Top names (since start)" items={coreTop} href={(k) => `/querylog?domain=${encodeURIComponent(k)}`} />
	<div class="card text-sm text-muted lg:col-span-2">
		<h3 class="label mb-3">Top blocked · Top clients</h3>
		Enable <code class="font-mono text-xs">pg-querylog</code> for history.
	</div>
</div>
{:else}
<div class="mt-4 grid gap-4 lg:grid-cols-3">
	<TopList title="Top domains" items={stats?.top_domains ?? []} href={(k) => `/querylog?domain=${encodeURIComponent(k)}`} />
	<TopList title="Top blocked" items={stats?.top_blocked ?? []} color="bg-block" href={(k) => `/querylog?domain=${encodeURIComponent(k)}&result=blocked`} />
	<TopList title="Top clients" items={stats?.top_clients ?? []} color="bg-cache" label={clientLabel} href={(k) => `/clients/${encodeURIComponent(k)}`} />
</div>
{/if}

{#if recursor?.enabled && recursor.snapshot}
	<div class="mt-4">
		<RecursorCard {recursor} compact />
	</div>
{/if}

{#if ups?.upstreams.length}
	<div class="card mt-4 overflow-x-auto p-0" data-testid="upstreams-card">
		<div class="flex items-center justify-between px-4 pt-4 pb-2">
			<h3 class="label">{isRecursive ? 'Fallback upstreams' : 'Upstreams'} · {ups.strategy}</h3>
			<a href="/upstreams" class="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">
				details<ArrowRight size={12} strokeWidth={1.75} aria-hidden="true" />
			</a>
		</div>
		<table class="tbl">
			<thead><tr><th>Upstream</th><th>State</th><th class="text-right">Latency</th><th class="text-right">Errors</th><th class="text-right">Queries</th></tr></thead>
			<tbody>
				{#each ups.upstreams as u (u.upstream)}
					<tr class={u.role === 'inactive' ? 'opacity-65' : ''}>
						<td class="font-mono text-xs" title={u.upstream}>
							<span class="inline-flex flex-wrap items-center gap-1.5">
								<span>{u.display_name ?? u.upstream}</span>
								{#if u.dnscrypt?.anonymized}
									<span class="inline-flex items-center gap-0.5 font-sans text-[11px] font-medium text-ok" title="Anonymized DNSCrypt">
										<ShieldCheck size={11} strokeWidth={1.75} aria-hidden="true" />anon
									</span>
								{/if}
								{#if u.role === 'inactive'}
									<span class="chip bg-panel2 font-sans text-muted">inactive</span>
								{:else if u.role === 'fallback' && !isRecursive}
									<span class="chip bg-warn/12 font-sans text-warn">fallback</span>
								{/if}
							</span>
						</td>
						<td>
							<span class="inline-flex items-center gap-1.5 text-xs font-medium {u.state === 'closed' ? 'text-ok' : u.state === 'open' ? 'text-block' : 'text-warn'}">
								<span class="led {u.state === 'closed' ? 'bg-ok' : u.state === 'open' ? 'bg-block' : 'bg-warn'}" aria-hidden="true"></span>
								{u.state === 'closed' ? 'healthy' : u.state === 'open' ? 'ejected' : 'probing'}
							</span>
						</td>
						<td class="text-right font-mono text-xs tabular-nums">{u.latency_ms == null ? '–' : `${u.latency_ms.toFixed(1)} ms`}</td>
						<td class="text-right font-mono text-xs tabular-nums">{fmtInt(u.failures)} <span class="text-muted">({(u.error_rate * 100).toFixed(1)}%)</span></td>
						<td class="text-right font-mono text-xs tabular-nums">{fmtInt(u.queries)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}

{#if rl?.clients.length}
	<div class="card mt-4 overflow-x-auto p-0" data-testid="ratelimit-card">
		<div class="px-4 pt-4 pb-2"><h3 class="label">Rate-limited clients · {rl.qps} qps, burst {rl.burst}, {rl.action}</h3></div>
		<table class="tbl">
			<thead><tr><th>Client</th><th>State</th><th class="text-right">Limited queries</th></tr></thead>
			<tbody>
				{#each rl.clients.slice(0, 10) as c (c.client)}
					<tr>
						<td><a class="font-mono text-xs hover:underline" href={`/devices/${encodeURIComponent(c.client)}`}>{clientLabel(c.client)}</a></td>
						<td>
							<span class="inline-flex items-center gap-1.5 text-xs font-medium {c.limiting ? 'text-block' : 'text-muted'}">
								<span class="led {c.limiting ? 'bg-block' : 'bg-muted'}" aria-hidden="true"></span>
								{c.limiting ? 'limiting' : 'recovered'}
							</span>
						</td>
						<td class="text-right font-mono text-xs tabular-nums">{fmtInt(c.limited)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}

{#if overview}
	<p class="mt-4 font-mono text-xs text-muted tabular-nums">
		{overview.lists.length} lists · {fmtCompact(overview.lists.reduce((a, l) => a + l.entries, 0))} rules · {overview.rewrites} rewrites · {overview.temp_rules} temporary rules
	</p>
{/if}
