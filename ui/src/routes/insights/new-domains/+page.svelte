<script lang="ts">
	import PageHeader from '#lib/components/PageHeader.svelte';
	import NewDomains from '#lib/components/NewDomains.svelte';
	import { app } from '#lib/stores.svelte.ts';
	import { replaceState } from '$app/navigation';
	import { page } from '$app/state';

	// Global feed, or one client via the tab bar / `?client=` (deep link from device pages).
	let client = $state<string>(page.url.searchParams.get('client') ?? '');
	$effect(() => {
		const u = new URL(page.url.href);
		if (client) u.searchParams.set('client', client);
		else u.searchParams.delete('client');
		if (u.href !== page.url.href) replaceState(u, {});
	});
</script>

<PageHeader title="New domains" sub="Names a client has never queried before, first seen from the query history" />

<div class="mb-4 flex flex-wrap items-center gap-2" role="tablist" aria-label="scope">
	<button role="tab" aria-selected={!client} class="btn {!client ? 'btn-primary' : ''}" onclick={() => (client = '')}>All clients</button>
	<select class="input w-auto" aria-label="client" bind:value={client}>
		<option value="">per client…</option>
		{#each app.devices as d (d.ip)}
			<option value={d.ip}>{d.name ?? d.ip} ({d.ip})</option>
		{/each}
		{#if client && !app.devices.some((d) => d.ip === client)}<option value={client}>{client}</option>{/if}
	</select>
</div>

{#key client}
	<NewDomains client={client || undefined} />
{/key}
