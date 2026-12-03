<script lang="ts">
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import type { SearchLeaks } from '#lib/types.ts';

	let data = $state<SearchLeaks | null>(null);
	let error = $state('');
	const windows = { '24h': 86400_000, '7d': 7 * 86400_000 } as const;
	let win = $state<keyof typeof windows>('24h');

	$effect(() => {
		const w = windows[win];
		api.searchLeaks({ since: Date.now() - w, limit: 100 }).then(
			(v) => ((data = v), (error = '')),
			(e) => (error = errText(e))
		);
	});
	const who = (ip: string) => app.deviceName(ip) ?? ip;
</script>

<PageHeader title="Search leaks" sub="Public names with your local search suffix appended (e.g. sentry.io.lan): a client retrying a failed lookup with its DHCP search domain">
	{#snippet actions()}
		<select class="input w-auto" bind:value={win} aria-label="time window">
			{#each Object.keys(windows) as w (w)}<option value={w}>last {w}</option>{/each}
		</select>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}

{#if data}
	<div class="card mb-4 text-sm" data-testid="leaks-summary">
		{#if data.total}
			<b class="tabular-nums">{fmtInt(data.total)}</b> leaked lookups from <b>{data.clients.length}</b> devices. Set
			<code class="font-mono text-xs">search_leaks.answer: true</code> to answer them locally (NXDOMAIN, long negative TTL) without a forwarder round trip.
		{:else}
			No leaks in this window. Detection needs <code class="font-mono text-xs">search_leaks.suffixes</code> (e.g. <code class="font-mono text-xs">["lan"]</code>).
		{/if}
	</div>
	<div class="grid gap-4 lg:grid-cols-2">
		<div class="card overflow-x-auto p-0">
			<h3 class="label px-4 pt-4 pb-2">Devices</h3>
			<table class="tbl" data-testid="leak-clients">
				<thead><tr><th>Device</th><th class="text-right">Lookups</th><th class="hidden sm:table-cell">Example</th></tr></thead>
				<tbody>
					{#each data.clients as c (c.client)}
						<tr>
							<td><a class="hover:underline" href={`/clients/${encodeURIComponent(c.client)}`}>{who(c.client)}</a></td>
							<td class="text-right tabular-nums">{fmtInt(c.count)}</td>
							<td class="hidden truncate font-mono text-xs sm:table-cell">{c.example}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<div class="card overflow-x-auto p-0">
			<h3 class="label px-4 pt-4 pb-2">Leaked names</h3>
			<table class="tbl" data-testid="leak-names">
				<thead><tr><th>Name</th><th class="text-right">Lookups</th><th class="text-right">Devices</th></tr></thead>
				<tbody>
					{#each data.names as n (n.name)}
						<tr>
							<td class="max-w-[16rem] truncate font-mono text-xs"><a class="hover:underline" href={`/querylog?domain=${encodeURIComponent(n.name)}`}>{n.name}</a></td>
							<td class="text-right tabular-nums">{fmtInt(n.count)}</td>
							<td class="text-right tabular-nums" title={n.client_ips.map(who).join(', ')}>{n.clients}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</div>
{:else if !error}
	<div class="h-40 animate-pulse rounded-lg bg-panel2"></div>
{/if}
