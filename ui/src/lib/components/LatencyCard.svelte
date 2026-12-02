<script lang="ts">
	import { fmtInt } from '#lib/format.ts';
	import type { LatencySource, QueryLatency } from '#lib/types.ts';

	let { latency }: { latency: QueryLatency | undefined } = $props();

	const ms = (v: number | null | undefined) => (v == null ? '–' : v < 10 ? `${v.toFixed(2)} ms` : `${v.toFixed(0)} ms`);
	const sources: [LatencySource, string, string][] = [
		['cache', 'cache', 'bg-cache'],
		['local', 'local', 'bg-accent'],
		['blocked', 'blocked', 'bg-block'],
		['upstream', 'upstream', 'bg-warn']
	];
	const W = 160;
	const H = 32;
	const pts = $derived((latency?.series ?? []).filter((p) => p.p95_ms != null));
	const path = $derived.by(() => {
		if (pts.length < 2) return '';
		const max = Math.max(...pts.map((p) => p.p95_ms ?? 0), 0.001);
		return pts.map((p, i) => `${i ? 'L' : 'M'}${((i / (pts.length - 1)) * W).toFixed(1)},${(H - ((p.p95_ms ?? 0) / max) * (H - 2) - 1).toFixed(1)}`).join(' ');
	});
</script>

<div class="card" data-testid="latency-card">
	<div class="flex items-start justify-between gap-3">
		<div>
			<h3 class="label">Query latency (all answers)</h3>
			<div class="mt-1 flex flex-wrap gap-x-4 gap-y-1 tabular-nums">
				{#each [['p50', latency?.total.p50_ms], ['p95', latency?.total.p95_ms], ['p99', latency?.total.p99_ms]] as [k, v] (k)}
					<div><span class="text-xs text-muted">{k}</span> <span class="text-lg font-semibold" data-testid={`lat-${k}`}>{ms(v as number | null | undefined)}</span></div>
				{/each}
			</div>
			<div class="text-xs text-muted">{latency ? `${fmtInt(latency.total.count)} queries since start` : 'not reported by this server'}</div>
		</div>
		{#if path}
			<svg class="shrink-0 text-accent" width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label="p95 latency, last {pts.length} minutes" data-testid="latency-spark">
				<path d={path} fill="none" stroke="currentColor" stroke-width="1.5" />
			</svg>
		{/if}
	</div>
	{#if latency}
		<table class="mt-3 w-full text-xs tabular-nums">
			<thead class="text-muted"><tr><th class="text-left font-normal">source</th><th class="text-right font-normal">queries</th><th class="text-right font-normal">p50</th><th class="text-right font-normal">p95</th><th class="text-right font-normal">p99</th></tr></thead>
			<tbody>
				{#each sources as [k, label, dot] (k)}
					{@const s = latency.by_source[k]}
					<tr data-testid={`lat-src-${k}`}>
						<td><span class="mr-1.5 inline-block h-2 w-2 rounded-full {dot}"></span>{label}</td>
						<td class="text-right">{fmtInt(s?.count ?? 0)}</td>
						<td class="text-right">{ms(s?.p50_ms)}</td>
						<td class="text-right">{ms(s?.p95_ms)}</td>
						<td class="text-right">{ms(s?.p99_ms)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</div>
