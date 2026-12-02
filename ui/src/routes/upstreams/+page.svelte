<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import type { Upstreams } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import UpstreamHistory from '#lib/components/UpstreamHistory.svelte';

	let u = $state<Upstreams | null>(null);
	async function load() {
		u = await api.upstreams().catch((e) => (app.notify(errText(e), 'err'), u));
	}
	$effect(() => {
		load();
		const t = setInterval(load, 5000);
		return () => clearInterval(t);
	});
	const maxScore = $derived(Math.max(0.001, ...(u?.upstreams.map((x) => x.score) ?? [])));
	const pct = (n: number) => `${(n * 100).toFixed(n < 0.01 && n > 0 ? 2 : 1)}%`;
	async function flush() {
		await api.flushCache();
		app.notify('Cache flushed');
	}
</script>

<PageHeader title="Upstreams" sub={u ? `strategy ${u.strategy} · ${fmtInt(u.divergence_total)} answer divergences seen` : ''}>
	{#snippet actions()}<button class="btn" onclick={flush}>Flush cache</button>{/snippet}
</PageHeader>

<div class="grid gap-4 md:grid-cols-2">
	{#each u?.upstreams ?? [] as r (r.upstream)}
		<div class="card">
			<div class="flex items-start justify-between gap-2">
				<div class="min-w-0 font-mono text-sm break-all">{r.upstream}</div>
				<span class="chip shrink-0 {r.state === 'closed' ? 'bg-accent/15 text-accent' : r.state === 'open' ? 'bg-block/15 text-block' : 'bg-warn/15 text-warn'}">{r.state === 'closed' ? 'healthy' : r.state === 'open' ? 'circuit open' : 'half-open probe'}</span>
			</div>
			<div class="mt-3">
				<div class="flex justify-between text-xs text-muted"><span>score</span><span class="tabular-nums">{r.score.toFixed(3)}</span></div>
				<div class="mt-1 h-1.5 rounded bg-panel2"><div class="h-1.5 rounded bg-accent" style="width: {(r.score / maxScore) * 100}%"></div></div>
			</div>
			<dl class="mt-3 grid grid-cols-3 gap-2 text-xs">
				<div><dt class="text-muted">latency</dt><dd class="text-base font-semibold tabular-nums">{r.latency_ms == null ? '–' : `${r.latency_ms}ms`}</dd></div>
				<div><dt class="text-muted">errors</dt><dd class="text-base font-semibold tabular-nums {r.error_rate > 0.05 ? 'text-block' : ''}">{pct(r.error_rate)}</dd></div>
				<div><dt class="text-muted">timeouts</dt><dd class="text-base font-semibold tabular-nums">{pct(r.timeout_rate)}</dd></div>
				<div><dt class="text-muted">queries</dt><dd class="tabular-nums">{fmtInt(r.queries)}</dd></div>
				<div><dt class="text-muted">failures</dt><dd class="tabular-nums">{fmtInt(r.failures)}{r.consecutive_failures ? ` (${r.consecutive_failures} in a row)` : ''}</dd></div>
				<div><dt class="text-muted">ejections</dt><dd class="tabular-nums">{fmtInt(r.ejections)}</dd></div>
				<div class="col-span-3"><dt class="text-muted">divergence</dt><dd class="tabular-nums">{pct(r.divergence_rate)} · {fmtInt(r.divergences)} answers differed from peers</dd></div>
			</dl>
		</div>
	{/each}
</div>

<UpstreamHistory live={u} />
