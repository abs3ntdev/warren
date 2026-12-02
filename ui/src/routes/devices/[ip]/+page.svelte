<script lang="ts">
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtDuration, fmtInt, fmtPct, qtypeName } from '#lib/format.ts';
	import type { ClientSummary, StatsResponse } from '#lib/types.ts';
	import Chart from '#lib/components/Chart.svelte';
	import Stat from '#lib/components/Stat.svelte';
	import TopList from '#lib/components/TopList.svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';

	const ip = $derived(decodeURIComponent(page.params.ip ?? ''));
	let sum = $state<ClientSummary | null>(null);
	let stats = $state<StatsResponse | null>(null);
	let error = $state('');

	$effect(() => {
		const since = Date.now() - 86400_000;
		Promise.all([api.clientSummary(ip, since), api.stats({ client: ip, since, bucket: '1h' })]).then(
			([s, st]) => ((sum = s), (stats = st)),
			(e) => (error = errText(e))
		);
	});
	const dev = $derived(app.devices.find((d) => d.ip === ip));
</script>

<PageHeader title={dev?.name ?? ip} sub={`${ip}${dev?.mac ? ` · ${dev.mac}` : ''}${sum?.groups[0]?.key ? ` · group ${sum.groups[0].key}` : ''} · last 24h`}>
	{#snippet actions()}
		<a class="btn" href={`/querylog?client=${encodeURIComponent(ip)}`}>Query log →</a>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}
{#if sum}
	<div class="grid grid-cols-2 gap-3 lg:grid-cols-5">
		<Stat label="Queries" value={fmtInt(sum.total)} sub={`${fmtInt(sum.distinct_domains)} distinct domains`} />
		<Stat label="Blocked" value={fmtPct(sum.blocked, sum.total)} sub={fmtInt(sum.blocked)} tone="text-block" />
		<Stat label="Cached" value={fmtPct(sum.cached, sum.total)} tone="text-cache" />
		<Stat label="Avg answer" value={fmtDuration(sum.avg_duration_us)} />
		<Stat label="Last seen" value={fmtAgo(sum.last_seen)} sub={sum.first_seen ? `first in window ${fmtAgo(sum.first_seen)}` : ''} />
	</div>
	{#if stats}
		<div class="card mt-4">
			<h3 class="label mb-2">Activity</h3>
			<Chart
				height={160}
				x={stats.series.map((p) => p.t)}
				ys={[stats.series.map((p) => p.total), stats.series.map((p) => p.blocked)]}
				series={[
					{ label: 'queries', color: '#34d399', fill: true },
					{ label: 'blocked', color: '#f87171', fill: true }
				]}
			/>
		</div>
	{/if}
	<div class="mt-4 grid gap-4 lg:grid-cols-3">
		<TopList title="Top domains" items={sum.top_domains} href={(k) => `/querylog?client=${encodeURIComponent(ip)}&domain=${encodeURIComponent(k)}`} />
		<TopList title="Top blocked" items={sum.top_blocked} color="bg-block" href={(k) => `/querylog?client=${encodeURIComponent(ip)}&domain=${encodeURIComponent(k)}&result=blocked`} />
		<TopList title="Query types" items={sum.qtypes} color="bg-cache" label={(k) => (k ? qtypeName(Number(k)) : '?')} />
	</div>
{:else if !error}
	<div class="h-40 animate-pulse rounded-xl bg-panel"></div>
{/if}
