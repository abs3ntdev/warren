<script lang="ts">
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Chart from '#lib/components/Chart.svelte';
	import Stat from '#lib/components/Stat.svelte';
	import { analytics, type Range, type Trends } from '#lib/analytics.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtCompact, fmtInt } from '#lib/format.ts';

	const RANGES: Range[] = ['7d', '30d', '90d'];
	const COLORS = ['#22c55e', '#3b82f6', '#f59e0b', '#ec4899', '#a855f7'];
	let range = $state<Range>('30d');
	let bucket = $state<'day' | 'week'>('day');
	let picked = $state<string[]>([]);
	let t = $state<Trends | null>(null);
	let error = $state('');

	let seq = 0;
	async function load() {
		const my = ++seq;
		try {
			const v = await analytics.trends({ range, bucket, clients: picked.length ? picked.join(',') : undefined });
			if (my !== seq) return; // a newer request superseded this one
			t = v;
			error = '';
		} catch (e) {
			if (my === seq) error = errText(e);
		}
	}
	$effect(() => {
		void [range, bucket, picked.length];
		load();
	});

	function toggle(ip: string) {
		picked = picked.includes(ip) ? picked.filter((x) => x !== ip) : picked.length < 5 ? [...picked, ip] : picked;
	}
	const label = (ip: string) => app.deviceName(ip) ?? ip;
	const x = $derived(t?.series.map((b) => b.t) ?? []);
	const clientTs = $derived([...new Set(t?.clients.flatMap((c) => c.series.map((p) => p.t)) ?? [])].sort((a, b) => a - b));
	const pct = (n: number | null) => (n == null ? 'new' : `${n > 0 ? '+' : ''}${n.toFixed(0)}%`);
</script>

<PageHeader title="Trends" sub={t ? `${fmtInt(t.totals.total)} queries over ${t.range}, by ${t.bucket}` : 'Long-term query history from pg-querylog rollups'}>
	{#snippet actions()}
		<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="range">
			{#each RANGES as r (r)}
				<button class="px-3 py-1.5 text-sm {range === r ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2'}" aria-pressed={range === r} onclick={() => (range = r)}>{r}</button>
			{/each}
		</div>
		<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="bucket">
			{#each ['day', 'week'] as b (b)}
				<button class="px-3 py-1.5 text-sm {bucket === b ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2'}" aria-pressed={bucket === b} onclick={() => (bucket = b as 'day' | 'week')}>{b === 'day' ? 'daily' : 'weekly'}</button>
			{/each}
		</div>
	{/snippet}
</PageHeader>

{#if error}
	<div class="card text-sm text-block">{error}</div>
{:else if t}
	<div class="grid grid-cols-2 gap-3 md:grid-cols-5">
		<Stat label="Queries" value={fmtCompact(t.totals.total)} />
		<Stat label="Blocked" value={`${t.totals.blocked_pct.toFixed(1)}%`} sub={fmtInt(t.totals.blocked)} tone="text-block" />
		<Stat label="Cache hit" value={`${t.totals.cache_pct.toFixed(1)}%`} sub={fmtInt(t.totals.cached)} />
		<Stat label="Unique clients" value={fmtInt(t.totals.clients)} />
		<Stat label="Unique domains" value={fmtCompact(t.totals.domains)} />
	</div>

	<div class="mt-4 grid gap-4 lg:grid-cols-2">
		<div class="card"><div class="label mb-2">Queries</div><Chart {x} ys={[t.series.map((b) => b.total), t.series.map((b) => b.blocked)]} series={[{ label: 'total', color: '#3b82f6', fill: true }, { label: 'blocked', color: '#ef4444' }]} /></div>
		<div class="card"><div class="label mb-2">Blocked % and cache hit %</div><Chart {x} ys={[t.series.map((b) => b.blocked_pct), t.series.map((b) => b.cache_pct)]} series={[{ label: 'blocked %', color: '#ef4444' }, { label: 'cache hit %', color: '#22c55e' }]} /></div>
		<div class="card"><div class="label mb-2">Unique clients</div><Chart {x} ys={[t.series.map((b) => b.clients)]} series={[{ label: 'clients', color: '#a855f7', fill: true }]} height={180} /></div>
		<div class="card"><div class="label mb-2">Unique domains</div><Chart {x} ys={[t.series.map((b) => b.domains)]} series={[{ label: 'domains', color: '#f59e0b', fill: true }]} height={180} /></div>
	</div>

	<div class="card mt-4" data-testid="client-trends">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="label">Per client {picked.length ? `(${picked.length}/5 picked)` : '(top 5)'}</div>
			<div class="flex flex-wrap gap-1.5">
				{#each t.top_clients as c (c.key)}
					<button class="chip {picked.includes(c.key ?? '') ? 'bg-accent/15 text-accent' : 'bg-panel2 text-muted'}" aria-pressed={picked.includes(c.key ?? '')} onclick={() => toggle(c.key ?? '')}>{label(c.key ?? '')}</button>
				{/each}
			</div>
		</div>
		{#key t.clients.map((c) => c.client).join()}
			<div class="mt-2">
				<Chart x={clientTs} ys={t.clients.map((c) => clientTs.map((ts) => c.series.find((p) => p.t === ts)?.total ?? 0))} series={t.clients.map((c, i) => ({ label: label(c.client), color: COLORS[i % 5] }))} />
			</div>
		{/key}
	</div>

	<div class="mt-4 grid gap-4 md:grid-cols-3">
		{#each [{ title: 'Rising vs previous ' + t.range, rows: t.rising, tone: 'text-accent' }, { title: 'Falling vs previous ' + t.range, rows: t.falling, tone: 'text-block' }] as g (g.title)}
			<div class="card overflow-x-auto">
				<div class="label mb-2">{g.title}</div>
				<table class="tbl w-full text-sm">
					<tbody>
						{#each g.rows as m (m.name)}
							<tr><td class="font-mono break-all">{m.name}</td><td class="text-right tabular-nums text-muted">{fmtCompact(m.prev)} → {fmtCompact(m.count)}</td><td class="text-right tabular-nums {g.tone}">{pct(m.change_pct)}</td></tr>
						{:else}
							<tr><td class="text-muted">nothing yet</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/each}
		<div class="card overflow-x-auto">
			<div class="label mb-2">Top domains ({t.range})</div>
			<table class="tbl w-full text-sm">
				<tbody>
					{#each t.top_domains as d (d.key)}
						<tr><td class="font-mono break-all">{d.key}</td><td class="text-right tabular-nums">{fmtCompact(d.count)}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</div>
{:else}
	<div class="card text-sm text-muted">loading…</div>
{/if}
