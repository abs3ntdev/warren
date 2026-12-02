<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let filter = $state('');
	let editing = $state<string | null>(null);
	let draft = $state('');
	$effect(() => {
		app.loadDevices();
	});

	const shown = $derived(
		app.devices.filter((d) => {
			const f = filter.toLowerCase();
			return !f || d.ip.includes(f) || (d.name ?? '').toLowerCase().includes(f) || (d.mac ?? '').includes(f);
		})
	);
	const online = (t: number | null) => t != null && Date.now() / 1000 - t < 600;

	async function save(ip: string) {
		try {
			await api.labelDevice(ip, draft.trim());
			await app.loadDevices();
			app.notify(draft.trim() ? `Labelled ${ip} as ${draft.trim()}` : `Cleared label for ${ip}`);
		} catch (e) {
			app.notify(errText(e), 'err');
		}
		editing = null;
	}
	async function forget(ip: string) {
		if (!confirm(`Forget ${ip}? Activity, lease, PTR and label are removed.`)) return;
		try {
			await api.forgetDevice(ip);
			await app.loadDevices();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	const sourceLabel = (s: string | null) => (s === null ? 'unknown' : s === 'label' ? 'manual' : s.startsWith('lease:') ? `DHCP (${s.slice(6)})` : s.toUpperCase());
</script>

<PageHeader title="Devices" sub={`${app.devices.length} known · ${app.devices.filter((d) => online(d.last_seen)).length} active in the last 10 minutes`}>
	{#snippet actions()}
		<input class="input w-56" placeholder="filter name, IP, MAC" bind:value={filter} />
	{/snippet}
</PageHeader>

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead><tr><th>Device</th><th>IP</th><th class="hidden md:table-cell">MAC</th><th class="hidden lg:table-cell">Name source</th><th>Last seen</th><th class="text-right">Queries</th><th></th></tr></thead>
		<tbody>
			{#each shown as d (d.ip)}
				<tr class="hover:bg-panel2/50">
					<td>
						{#if editing === d.ip}
							<form class="flex gap-1" onsubmit={(e) => (e.preventDefault(), save(d.ip))}>
								<input class="input w-40 py-1" bind:value={draft} placeholder="name (empty clears)" />
								<button class="btn py-1">Save</button>
							</form>
						{:else}
							<div class="flex items-center gap-2">
								<span class="h-2 w-2 rounded-full {online(d.last_seen) ? 'bg-accent' : 'bg-line'}" title={online(d.last_seen) ? 'active' : 'idle'}></span>
								<a class="font-medium hover:underline" href={`/clients/${encodeURIComponent(d.ip)}`}>{d.name ?? 'unnamed'}</a>
							</div>
						{/if}
					</td>
					<td class="font-mono text-xs">{d.ip}</td>
					<td class="hidden font-mono text-xs text-muted md:table-cell">{d.mac ?? '–'}</td>
					<td class="hidden text-xs text-muted lg:table-cell">{sourceLabel(d.source)}</td>
					<td class="text-xs text-muted">{fmtAgo(d.last_seen)}</td>
					<td class="text-right tabular-nums">{fmtInt(d.queries)}</td>
					<td class="text-right whitespace-nowrap">
						<button class="text-xs text-muted hover:text-fg" onclick={() => ((editing = d.ip), (draft = d.source === 'label' ? (d.name ?? '') : ''))}>rename</button>
						<button class="ml-2 text-xs text-muted hover:text-block" onclick={() => forget(d.ip)}>forget</button>
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
