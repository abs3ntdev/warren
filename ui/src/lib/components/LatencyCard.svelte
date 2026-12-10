<script lang="ts">
	import { fmtInt } from '#lib/format.ts';
	import type { LatencySource, QueryLatency } from '#lib/types.ts';

	let { latency }: { latency: QueryLatency | undefined } = $props();

	const ms = (v: number | null | undefined) => (v == null ? '–' : v < 10 ? `${v.toFixed(2)} ms` : `${v.toFixed(0)} ms`);
	const sources: [LatencySource, string, string][] = [
		['cache', 'cache', 'bg-cache'],
		['local', 'local', 'bg-violet'],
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
	const sourceTotal = $derived(
		latency ? sources.reduce((sum, [k]) => sum + (latency.by_source[k]?.count ?? 0), 0) : 0
	);
</script>

<div class="card overflow-hidden" data-testid="latency-card">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0">
			<h3 class="label">Query latency (all answers)</h3>
			<div class="mt-1.5 flex flex-wrap items-baseline gap-x-5 gap-y-1 font-mono tabular-nums">
				{#each [['p50', latency?.total.p50_ms], ['p95', latency?.total.p95_ms], ['p99', latency?.total.p99_ms]] as [k, v] (k)}
					<div class="flex items-baseline gap-1.5">
						<span class="font-sans text-[11px] font-medium text-muted uppercase">{k}</span>
						<span class="text-lg leading-none font-semibold tracking-tight text-fg" data-testid={`lat-${k}`}>{ms(v as number | null | undefined)}</span>
					</div>
				{/each}
			</div>
			<div class="mt-1.5 font-mono text-[11px] text-muted tabular-nums">
				{latency ? `${fmtInt(latency.total.count)} queries since start` : 'not reported by this server'}
			</div>
		</div>
		{#if path}
			<svg
				class="max-w-full shrink-0 text-accent"
				width={W}
				height={H}
				viewBox={`0 0 ${W} ${H}`}
				role="img"
				aria-label="p95 latency, last {pts.length} minutes"
				data-testid="latency-spark"
			>
				<path d={path} fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
			</svg>
		{/if}
	</div>

	{#if latency}
		{#if sourceTotal > 0}
			<div class="mt-3 flex h-1 w-full gap-px overflow-hidden rounded-full bg-panel2" aria-hidden="true">
				{#each sources as [k, , bar] (k)}
					{@const count = latency.by_source[k]?.count ?? 0}
					{#if count > 0}
						<div class="h-full {bar}" style="width: {(count / sourceTotal) * 100}%"></div>
					{/if}
				{/each}
			</div>
		{/if}

		<div class="mt-3 overflow-x-auto">
			<table class="w-full text-xs tabular-nums">
				<thead>
					<tr class="border-b border-line text-[11px] font-medium tracking-wider text-muted/90 uppercase">
						<th class="pb-1.5 text-left font-medium">source</th>
						<th class="pb-1.5 text-right font-medium">queries</th>
						<th class="pb-1.5 text-right font-medium">p50</th>
						<th class="pb-1.5 text-right font-medium">p95</th>
						<th class="pb-1.5 text-right font-medium">p99</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-line/60 font-mono text-[12px]">
					{#each sources as [k, label, dot] (k)}
						{@const s = latency.by_source[k]}
						<tr data-testid={`lat-src-${k}`}>
							<td class="py-1.5 font-sans text-xs text-fg">
								<span class="inline-flex items-center gap-2">
									<span class="led {dot}" aria-hidden="true"></span>
									{label}
								</span>
							</td>
							<td class="py-1.5 text-right text-muted">{fmtInt(s?.count ?? 0)}</td>
							<td class="py-1.5 text-right text-fg">{ms(s?.p50_ms)}</td>
							<td class="py-1.5 text-right text-fg">{ms(s?.p95_ms)}</td>
							<td class="py-1.5 text-right text-muted">{ms(s?.p99_ms)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>
