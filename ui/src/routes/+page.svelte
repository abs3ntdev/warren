<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtCompact, fmtInt, fmtPct, fmtUptime } from '#lib/format.ts';
	import type { Bucket, Status, StatsResponse, Upstreams } from '#lib/types.ts';
	import Chart from '#lib/components/Chart.svelte';
	import Stat from '#lib/components/Stat.svelte';
	import TopList from '#lib/components/TopList.svelte';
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
	let error = $state('');

	async function load() {
		try {
			const [s, o, u] = await Promise.all([api.stats({ since: Date.now() - range.ms, bucket: range.bucket }), api.status(), api.upstreams()]);
			stats = s;
			overview = o;
			ups = u;
			error = '';
		} catch (e) {
			error = errText(e);
		}
	}

	$effect(() => {
		void range;
		load();
		const t = setInterval(load, 15000);
		return () => clearInterval(t);
	});

	const t = $derived(stats?.totals);
	const qps = $derived(stats && stats.series.length ? stats.series.slice(-3).reduce((a, p) => a + p.total, 0) / (Math.min(3, stats.series.length) * stats.bucket_secs) : 0);
	const cacheHit = $derived(overview ? fmtPct(overview.cache.hits + overview.cache.stale_hits, overview.cache.hits + overview.cache.stale_hits + overview.cache.misses) : '–');
	const avgLatency = $derived.by(() => {
		const rows = ups?.upstreams.filter((u) => u.latency_ms != null) ?? [];
		const q = rows.reduce((a, r) => a + r.queries, 0);
		return q ? rows.reduce((a, r) => a + (r.latency_ms ?? 0) * r.queries, 0) / q : null;
	});
	const allowed = $derived(stats?.series.map((p) => p.total - p.blocked - p.cached - p.error - p.rewrite) ?? []);
	const clientLabel = (k: string | null) => (k ? (app.deviceName(k) ? `${app.deviceName(k)} (${k})` : k) : '(none)');
</script>

<PageHeader title="Dashboard" sub={overview ? `${overview.node} · ${clusterLabel(overview)} · up ${fmtUptime(overview.uptime_secs)} · v${overview.version}` : ''}>
	{#snippet actions()}
		<div class="flex rounded-lg border border-line bg-panel2 p-0.5">
			{#each ranges as r (r.key)}
				<button class="rounded-md px-3 py-1 text-sm {range.key === r.key ? 'bg-panel font-medium text-fg shadow' : 'text-muted'}" onclick={() => (range = r)}>{r.label}</button>
			{/each}
		</div>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}

<div class="grid grid-cols-2 gap-3 lg:grid-cols-5">
	<Stat label="Queries" value={t ? fmtCompact(t.total) : '–'} sub={`${qps.toFixed(2)} qps now`} />
	<Stat label="Blocked" value={t ? fmtPct(t.blocked, t.total) : '–'} sub={t ? `${fmtInt(t.blocked)} queries` : ''} tone="text-block" />
	<Stat label="Cache hit" value={cacheHit} sub={overview ? `${fmtCompact(overview.cache.entries)} entries` : ''} tone="text-cache" />
	<Stat label="Upstream latency" value={avgLatency == null ? '–' : `${avgLatency.toFixed(1)} ms`} sub="query-weighted avg" />
	<Stat label="Errors" value={t ? fmtInt(t.error) : '–'} sub={t ? `${fmtPct(t.error, t.total, 2)} SERVFAIL/dropped` : ''} tone={t && t.error ? 'text-warn' : 'text-fg'} />
</div>

<div class="card mt-4">
	<div class="mb-2 flex items-center justify-between">
		<h3 class="label">Queries per {stats?.bucket ?? range.bucket}</h3>
	</div>
	{#if stats}
		<Chart
			x={stats.series.map((p) => p.t)}
			ys={[allowed, stats.series.map((p) => p.cached), stats.series.map((p) => p.blocked), stats.series.map((p) => p.rewrite + p.error)]}
			series={[
				{ label: 'allowed', color: '#34d399', fill: true },
				{ label: 'cached', color: '#60a5fa', fill: true },
				{ label: 'blocked', color: '#f87171', fill: true },
				{ label: 'rewrite/error', color: '#c084fc' }
			]}
		/>
	{:else}
		<div class="h-[220px] animate-pulse rounded-lg bg-panel2"></div>
	{/if}
</div>

<div class="mt-4 grid gap-4 lg:grid-cols-3">
	<TopList title="Top domains" items={stats?.top_domains ?? []} href={(k) => `/querylog?domain=${encodeURIComponent(k)}`} />
	<TopList title="Top blocked" items={stats?.top_blocked ?? []} color="bg-block" href={(k) => `/querylog?domain=${encodeURIComponent(k)}&result=blocked`} />
	<TopList title="Top clients" items={stats?.top_clients ?? []} color="bg-cache" label={clientLabel} href={(k) => `/devices/${encodeURIComponent(k)}`} />
</div>

<div class="card mt-4 overflow-x-auto p-0">
	<div class="flex items-center justify-between px-4 pt-4 pb-2">
		<h3 class="label">Upstreams {ups ? `· ${ups.strategy}` : ''}</h3>
		<a href="/upstreams" class="text-xs text-accent hover:underline">details →</a>
	</div>
	<table class="tbl">
		<thead><tr><th>Upstream</th><th>State</th><th class="text-right">Latency</th><th class="text-right">Errors</th><th class="text-right">Queries</th></tr></thead>
		<tbody>
			{#each ups?.upstreams ?? [] as u (u.upstream)}
				<tr>
					<td class="font-mono text-xs">{u.upstream}</td>
					<td><span class="chip {u.state === 'closed' ? 'bg-accent/15 text-accent' : u.state === 'open' ? 'bg-block/15 text-block' : 'bg-warn/15 text-warn'}">{u.state === 'closed' ? 'healthy' : u.state === 'open' ? 'ejected' : 'probing'}</span></td>
					<td class="text-right tabular-nums">{u.latency_ms == null ? '–' : `${u.latency_ms} ms`}</td>
					<td class="text-right tabular-nums">{(u.error_rate * 100).toFixed(1)}%</td>
					<td class="text-right tabular-nums">{fmtInt(u.queries)}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

{#if overview}
	<p class="mt-4 text-xs text-muted">
		{overview.lists.length} lists · {fmtCompact(overview.lists.reduce((a, l) => a + l.entries, 0))} rules · {overview.rewrites} rewrites · {overview.temp_rules} temporary rules
	</p>
{/if}
