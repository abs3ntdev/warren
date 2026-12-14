<script lang="ts">
	import { page } from '$app/state';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtInt, fmtTime } from '#lib/format.ts';
	import { adaptiveTtl, repeatBlocks } from '#lib/workloads.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	const client = $derived(page.url.searchParams.get('client') ?? '');
	let refresh = $state(0);
	let filter = $state('');
	const mappings = $derived(Object.entries(app.attribution).filter(([ip, a]) =>
		[ip, a.name, a.network, ...(a.containers ?? [])].some((s) => s.toLowerCase().includes(filter.trim().toLowerCase()))
	));
	let report = $state.raw<Awaited<ReturnType<typeof repeatBlocks>>>();
	let ttl = $state<Awaited<ReturnType<typeof adaptiveTtl>>>();
	let error = $state('');
	$effect(() => {
		void refresh;
		const controller = new AbortController();
		const { signal } = controller;
		report = ttl = undefined;
		error = '';
		adaptiveTtl().catch(() => null).then((value) => { if (!signal.aborted) ttl = value; });
		repeatBlocks(client, app.includeSystem, signal).then(
			(value) => { if (!signal.aborted) report = value; },
			(e) => { if (!signal.aborted) error = errText(e); }
		);
		return () => controller.abort();
	});
</script>

<PageHeader title="Workloads and blocked retries" sub="Last hour of query history, grouped by source IP and DNS name">
	{#snippet actions()}
		<a class="btn" href="/devices">Devices</a>
		<button class="btn" onclick={() => { refresh++; app.loadAttribution(); }}>Refresh</button>
	{/snippet}
</PageHeader>

<section class="card mb-5 text-sm" aria-label="Adaptive TTL">
	<strong>Adaptive TTL: {ttl === undefined ? 'checking…' : !ttl ? 'unknown' : ttl.hot === null ? 'disabled' : 'enabled'}</strong>
	{#if ttl?.hot != null}
		<span class="text-muted"> · {fmtInt(ttl.hot)} hot pairs now · {fmtInt(ttl.extended)} answers extended since startup (server-wide)</span>
	{:else if ttl === null}
		<span class="text-muted"> · TTL metrics unavailable</span>
	{/if}
	<p class="mt-1 text-muted">Only NXDOMAIN from blocking or temporary rules counts toward the hourly threshold. A longer TTL can reduce retries from clients that cache negative answers. Check <a class="underline" href="/settings">blocking.adaptive_ttl</a> and <a class="underline" href="/groups">group TTLs</a>.</p>
</section>

<section aria-label="Repeated blocks" class="mb-6 text-sm">
	<div class="mb-2 flex flex-wrap items-center justify-between gap-2">
		<h2 class="text-lg font-semibold break-all">Repeated blocks{client ? ` for ${client}` : ''}</h2>
		{#if client}<a class="btn" href="/insights/workloads">All clients</a>{/if}
	</div>
	{#if error}
		<p role="alert" class="text-warn">Query history unavailable: {error}</p>
	{:else if report}
		<p class="mb-2 text-muted">{fmtInt(report.scanned)} blocks through {fmtTime(report.until)} · system traffic {app.includeSystem ? 'included' : 'excluded'}. Rates average the full hour. Repeats can include different query types and don’t prove a retry or TTL extension.</p>
		{#if report.partial}<p class="mb-2 text-warn">Partial history: only the newest {fmtInt(report.scanned)} blocks. Rates are lower bounds. Select a client to narrow the search.</p>{/if}
		{#if report.repeated.length}
			<div class="card overflow-x-auto p-0">
				<table class="tbl">
					<thead><tr><th>Source IP</th><th>Blocked name</th><th>Blocks/h</th><th>Avg/min</th><th>TTL eligible</th><th>Last block</th></tr></thead>
					<tbody>
						{#each report.repeated.slice(0, 100) as p}
							{@const a = app.attribution[p.client]}
							<tr class="tabular-nums">
								<td><a class="font-mono underline" href={`/clients/${encodeURIComponent(p.client)}`}>{p.client}</a>
									{#if a}<div class="text-xs text-muted">{a.kind === 'gateway' ? `Shared gateway · ${a.network}` : `Direct · ${a.name}`}</div>{/if}
								</td>
								<td><a class="font-mono underline" href={`/querylog?${new URLSearchParams({ client: p.client, domain: p.name, result: 'blocked', window: '1h' })}`}>{p.name}</a></td>
								<td class="font-semibold text-block">{fmtInt(p.count)}</td><td>{(p.count / 60).toFixed(2)}</td><td>{fmtInt(p.eligible)}</td><td>{fmtTime(p.latest)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			{#if report.repeated.length > 100}<p class="text-muted">Showing the busiest 100 of {fmtInt(report.repeated.length)} pairs.</p>{/if}
		{:else}<p>No repeated client/name pairs in these records.</p>{/if}
	{:else}<p>Reading query history…</p>{/if}
</section>

<section class="text-sm" aria-label="Docker attribution">
	<div class="mb-2 flex flex-wrap items-center justify-between gap-2">
		<h2 class="text-lg font-semibold">Docker attribution</h2>
		<input class="input max-w-full" placeholder="Container, network or IP" aria-label="Filter Docker mappings" bind:value={filter} />
	</div>
	<p class="mb-3 text-muted">Current IP mappings, not historical ownership. NAT hides the originating container on a shared gateway. To isolate it, give the workload a distinct DNS source IP and verify it in the query log.</p>
	<div class="card divide-y divide-line py-0">
		{#each mappings as [ip, a] (ip)}
			<div class="flex flex-wrap items-center justify-between gap-2 py-3">
				<div class="min-w-0 break-all">
					<a class="font-mono underline" href={`/clients/${encodeURIComponent(ip)}`}>{ip}</a>
					{#if a.kind === 'gateway'}
						<span class="text-warn">Shared gateway · {a.network}</span>
						<div class="text-muted">Bridge members (source unknown): {a.containers?.join(', ') || 'not reported'}</div>
					{:else}<span class="text-cache">Direct container · {a.name}</span> on {a.network}{/if}
				</div>
				<a class="btn" href={`/insights/workloads?client=${encodeURIComponent(ip)}`}>Blocked retries</a>
			</div>
		{:else}<p class="py-3 text-muted">{filter ? 'No matching Docker mappings.' : 'No Docker mappings available. Check the Docker provider.'}</p>{/each}
	</div>
</section>
