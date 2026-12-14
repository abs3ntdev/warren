<script lang="ts">
	import type { ResolutionDiagnostics } from '#lib/diagnostics.ts';
	import { fmtInt, fmtPct } from '#lib/format.ts';

	let { data }: { data: ResolutionDiagnostics['cache'] } = $props();
	const ages = $derived((data.stale_age ?? []).map(({ le_secs, count }, i, buckets) => {
		const previous = buckets[i - 1];
		const lower = previous?.le_secs;
		const label = le_secs == null ? (lower == null ? 'All ages' : `>${lower}s`)
			: lower == null ? `≤${le_secs}s` : `${lower + 1}–${le_secs}s`;
		return { label, count: count - (previous?.count ?? 0) };
	}));
	const refreshes = $derived(data.refresh_ok + data.refresh_failed);
</script>

<section class="card mb-4 text-sm tabular-nums" aria-label="Cache diagnostics">
	<div class="flex flex-wrap items-baseline justify-between gap-2">
		<h2 class="font-semibold">Cache diagnostics</h2>
		<span>{fmtInt(data.fresh)} fresh hits · {fmtInt(data.stale)} stale answers · {fmtInt(data.misses)} misses</span>
	</div>
	<div class="mt-3 grid gap-4 border-t border-line pt-3 sm:grid-cols-2 xl:grid-cols-3">
		<div>
			<h3 class="font-medium">Stale age past TTL</h3>
			{#if data.stale === 0}<p class="text-xs text-muted">No stale answers served.</p>
			{:else}
				{#if data.stale > 0 && data.stale_age_sum_secs != null}
					<p class="mb-1 text-xs text-muted">Mean {(data.stale_age_sum_secs / data.stale).toFixed(1)} seconds</p>
				{/if}
				<ul class="space-y-1 text-xs">
					{#each ages as age}
						<li class="grid grid-cols-[6rem_1fr_3rem] items-center gap-2">
							<span>{age.label}</span>
							<span class="h-1.5 overflow-hidden rounded bg-panel2"><span class="block h-full bg-cache" style:width={data.stale ? fmtPct(age.count, data.stale) : '0%'}></span></span>
							<span class="text-right">{fmtInt(age.count)}</span>
						</li>
					{:else}<li class="text-muted">Age distribution unavailable.</li>{/each}
				</ul>
			{/if}
		</div>
		<div>
			<h3 class="font-medium">Top stale names</h3>
			<ul class="mt-1 max-h-40 space-y-1 overflow-auto text-xs">
				{#each data.top_stale ?? [] as row}
					<li class="flex justify-between gap-2">
						<a class="font-mono break-all hover:underline" href="/querylog?domain={encodeURIComponent(row.name)}">{row.name}</a>
						<span>≥{fmtInt(row.count)}</span>
					</li>
				{:else}<li class="text-muted">No names reported.</li>{/each}
			</ul>
			<p class="mt-1 text-xs text-muted">Privacy-filtered lower bounds since reload.</p>
		</div>
		<div class="space-y-3 sm:col-span-2 xl:col-span-1">
			<div>
				<h3 class="font-medium">Refresh outcomes</h3>
				<p class="text-xs text-muted">{fmtInt(data.refresh_ok)} succeeded · {fmtInt(data.refresh_failed)} failed{refreshes ? ` · ${fmtPct(data.refresh_ok, refreshes)} success` : ''}</p>
			</div>
			<div>
				<h3 class="font-medium">Predictive efficiency</h3>
				<p class="text-xs text-muted">{fmtInt(data.predictive_prefetch)} prefetches · {fmtInt(data.predictive_hits)} hits · {fmtInt(data.predictive_unused)} unused</p>
				{#if data.predictive_prefetch > 0 && data.predictive_hits != null}
					<p class="mt-1">{(data.predictive_hits / data.predictive_prefetch).toFixed(2)} hits per prefetch</p>
				{/if}
			</div>
		</div>
	</div>
</section>
