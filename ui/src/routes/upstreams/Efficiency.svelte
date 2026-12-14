<script lang="ts">
	import type { ResolutionDiagnostics } from '#lib/diagnostics.ts';
	import { fmtInt, fmtPct } from '#lib/format.ts';

	let { data }: { data: ResolutionDiagnostics['upstream'] } = $props();
	const rows = $derived(data.efficiency ?? []);
	const attempts = $derived(rows.reduce((sum, r) => sum + r.attempts, 0));
	const wins = $derived(rows.reduce((sum, r) => sum + r.wins, 0));
	const labels: Record<string, string> = {
		returned: 'upstream returned SERVFAIL', validation: 'DNSSEC validation', rcode: 'authority error', limit: 'resolver limit'
	};
</script>

{#snippet reasons(title: string, counts: Record<string, number>)}
	<div>
		<h3 class="font-medium">{title}</h3>
		<ul class="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
			{#each Object.entries(counts ?? {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]) as [key, n]}
				<li>{labels[key] ?? key.replaceAll('_', ' ')} <strong class="text-fg">{fmtInt(n)}</strong></li>
			{:else}<li>{counts ? 'None recorded' : 'Unavailable'}</li>{/each}
		</ul>
	</div>
{/snippet}

<section class="card mt-6 text-sm tabular-nums" aria-label="Upstream efficiency">
	<div class="flex flex-wrap items-baseline justify-between gap-2">
		<h2 class="font-semibold">Efficiency and race cost since start</h2>
		{#if attempts}
			<span>{wins ? `${(attempts / wins).toFixed(2)} attempts per win` : 'No wins'} · {fmtInt(attempts - wins)} non-winning attempts</span>
		{/if}
	</div>
	{#if rows.length}
		<p class="mt-1 text-xs text-muted">Attempts include cancelled races and consistency checks. Only the selected answer wins.</p>
		<div class="mt-3 max-h-80 overflow-auto">
			<table class="w-full text-right text-xs">
				<thead class="sticky top-0 bg-panel text-muted">
					<tr><th class="text-left">Forwarder</th><th>Attempts</th><th>Wins</th><th>Win rate</th><th>Mean win</th></tr>
				</thead>
				<tbody class="divide-y divide-line">
					{#each rows as row}
						<tr>
							<th class="min-w-28 py-2 pr-3 text-left font-mono font-normal break-all">{row.upstream}</th>
							<td>{fmtInt(row.attempts)}</td><td>{fmtInt(row.wins)}</td>
							<td>{fmtPct(row.wins, row.attempts)}</td>
							<td class="whitespace-nowrap">{row.wins && row.win_ms != null ? `${row.win_ms.toFixed(2)} ms` : '–'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{:else}<p class="mt-2 text-muted">{data.efficiency ? 'No forwarding attempts recorded.' : 'Efficiency unavailable.'}</p>{/if}
	<div class="mt-3 grid gap-4 border-t border-line pt-3 sm:grid-cols-2">
		{@render reasons('Final SERVFAIL reasons', data.failures)}
		{@render reasons('Recursive failures before fallback', data.recursive)}
	</div>
</section>

<style>
	td, th { padding-left: 0.75rem; }
	th:first-child { padding-left: 0; }
</style>
