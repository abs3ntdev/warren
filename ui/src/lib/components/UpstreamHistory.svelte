<script lang="ts">
	// Upstream history from pg-querylog rollups: race wins (which upstream answered first),
	// latency percentiles over time, failures/timeouts from `upstream-failed` events.
	import Chart from '#lib/components/Chart.svelte';
	import { analytics, type Range, type UpstreamHistory } from '#lib/analytics.ts';
	import { errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import type { Upstreams } from '#lib/types.ts';

	let { live = null }: { live?: Upstreams | null } = $props();
	const RANGES: Range[] = ['24h', '7d', '30d', '90d'];
	const COLORS = ['#22c55e', '#3b82f6', '#f59e0b', '#ec4899', '#a855f7', '#14b8a6'];
	let range = $state<Range>('24h');
	let pq = $state<'p50_ms' | 'p95_ms' | 'p99_ms'>('p50_ms');
	let h = $state<UpstreamHistory | null>(null);
	let error = $state('');

	let seq = 0;
	$effect(() => {
		const my = ++seq;
		analytics
			.upstreamHistory({ range })
			.then((v) => my === seq && ((h = v), (error = '')))
			.catch((e) => my === seq && (error = errText(e)));
	});

	const x = $derived([...new Set(h?.upstreams.flatMap((u) => u.series.map((p) => p.t)) ?? [])].sort((a, b) => a - b));
	const at = (u: UpstreamHistory['upstreams'][number], t: number, k: 'p50_ms' | 'p95_ms' | 'p99_ms' | 'failures') => u.series.find((p) => p.t === t)?.[k] ?? null;
	const short = (u: string) => u.replace(/^\w+:\/\//, '').replace(/:\d+#/, ' ');
	const liveRow = (u: string) => live?.upstreams.find((r) => r.upstream === u);
	const ms = (v: number | null) => (v == null ? '–' : `${v.toFixed(v < 10 ? 1 : 0)}ms`);
	const totalQ = $derived(live?.upstreams.reduce((a, r) => a + r.queries, 0) ?? 0);
	const agreement = $derived(totalQ ? 1 - (live?.divergence_total ?? 0) / Math.max(1, Math.max(...(live?.upstreams.map((r) => r.queries) ?? [1]))) : null);
</script>

<section class="mt-6 space-y-4" data-testid="upstream-history">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h2 class="text-lg font-semibold">History</h2>
		<div class="flex flex-wrap gap-2">
			<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="history range">
				{#each RANGES as r (r)}
					<button class="px-3 py-1.5 text-sm {range === r ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2'}" aria-pressed={range === r} onclick={() => (range = r)}>{r}</button>
				{/each}
			</div>
			<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="percentile">
				{#each [['p50_ms', 'p50'], ['p95_ms', 'p95'], ['p99_ms', 'p99']] as [k, l] (k)}
					<button class="px-3 py-1.5 text-sm {pq === k ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2'}" aria-pressed={pq === k} onclick={() => (pq = k as typeof pq)}>{l}</button>
				{/each}
			</div>
		</div>
	</div>

	{#if error}
		<div class="card text-sm text-block">{error}</div>
	{:else if h}
		<div class="card overflow-x-auto p-0">
			<table class="tbl w-full text-sm" data-testid="race-table">
				<thead>
					<tr><th>upstream</th><th>race wins</th><th class="w-1/4">share</th><th>p50</th><th>p95</th><th>p99</th><th>failures</th><th class="hidden md:table-cell">ejections</th><th class="hidden md:table-cell">divergence</th></tr>
				</thead>
				<tbody>
					{#each [...h.upstreams].sort((a, b) => b.wins - a.wins) as u, i (u.upstream)}
						{@const l = liveRow(u.upstream)}
						<tr>
							<td class="font-mono break-all"><span class="mr-1 inline-block h-2 w-2 rounded-full" style="background: {COLORS[h.upstreams.indexOf(u) % COLORS.length]}"></span>{short(u.upstream)}{#if i === 0 && u.wins > 0}<span class="chip ml-2 bg-accent/15 text-accent">fastest</span>{/if}</td>
							<td class="tabular-nums">{fmtInt(u.wins)}</td>
							<td><div class="flex items-center gap-2"><div class="h-1.5 flex-1 rounded bg-panel2"><div class="h-1.5 rounded bg-accent" style="width: {u.win_share * 100}%"></div></div><span class="w-12 text-right tabular-nums">{(u.win_share * 100).toFixed(1)}%</span></div></td>
							<td class="tabular-nums">{ms(u.p50_ms)}</td>
							<td class="tabular-nums">{ms(u.p95_ms)}</td>
							<td class="tabular-nums">{ms(u.p99_ms)}</td>
							<td class="tabular-nums {u.failures ? 'text-block' : ''}">{fmtInt(u.failures)}{u.timeouts ? ` (${u.timeouts} timeouts)` : ''}</td>
							<td class="hidden tabular-nums md:table-cell">{l ? fmtInt(l.ejections) : '–'}</td>
							<td class="hidden tabular-nums md:table-cell">{l ? `${(l.divergence_rate * 100).toFixed(2)}%` : '–'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="text-xs text-muted">
			Race wins = queries answered by that upstream (the first successful reply under race_all) over {h.range}, {fmtInt(h.total_wins)} in total.
			{#if live && agreement != null}Agreement since start: {(Math.max(0, agreement) * 100).toFixed(2)}% ({fmtInt(live.divergence_total)} divergent answers).{/if}
			Ejections and divergence are live counters since the server started.
		</p>

		<div class="grid gap-4 lg:grid-cols-2">
			<div class="card">
				<div class="label mb-2">Latency {pq.replace('_ms', '')} per {h.bucket} (ms)</div>
				{#key pq + h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => at(u, t, pq) as number))} series={h.upstreams.map((u, i) => ({ label: short(u.upstream), color: COLORS[i % COLORS.length] }))} />
				{/key}
			</div>
			<div class="card">
				<div class="label mb-2">Race wins per {h.bucket}</div>
				{#key h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => u.series.find((p) => p.t === t)?.wins ?? 0))} series={h.upstreams.map((u, i) => ({ label: short(u.upstream), color: COLORS[i % COLORS.length] }))} />
				{/key}
			</div>
			<div class="card lg:col-span-2">
				<div class="label mb-2">Failures (errors + timeouts) per {h.bucket}</div>
				{#key h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => (at(u, t, 'failures') as number) ?? 0))} series={h.upstreams.map((u, i) => ({ label: short(u.upstream), color: COLORS[i % COLORS.length] }))} height={160} />
				{/key}
			</div>
		</div>
	{:else}
		<div class="card text-sm text-muted">loading…</div>
	{/if}
</section>
