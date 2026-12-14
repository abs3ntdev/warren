<script lang="ts">
	import { page } from '$app/state';
	import { replaceState } from '$app/navigation';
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

	type Col = 'name' | 'ip' | 'mac' | 'source' | 'last_seen' | 'queries';
	const cols: Col[] = ['name', 'ip', 'mac', 'source', 'last_seen', 'queries'];
	const sp = page.url.searchParams;
	const initSort: Col = cols.includes(sp.get('sort') as Col) ? (sp.get('sort') as Col) : 'queries';
	const defDir = (c: Col) => (c === 'queries' || c === 'last_seen' ? 'desc' : 'asc');
	let sort = $state<Col>(initSort);
	let dir = $state<'asc' | 'desc'>(sp.get('dir') === 'asc' ? 'asc' : sp.get('dir') === 'desc' ? 'desc' : defDir(initSort));
	function sortBy(c: Col) {
		if (sort === c) dir = dir === 'asc' ? 'desc' : 'asc';
		else [sort, dir] = [c, defDir(c)];
		replaceState(`?sort=${sort}&dir=${dir}`, {});
	}
	// Numeric IP key: IPv4 before IPv6, both zero-padded so string order is numeric order.
	const ipKey = (ip: string) => {
		if (ip.includes(':')) {
			const clean = ip.split('%')[0];
			const halves = clean.split('::');
			if (halves.length > 2) return '2' + ip;
			const a = halves[0] ? halves[0].split(':') : [];
			const b = halves[1] ? halves[1].split(':') : [];
			const pad = 8 - a.length - b.length;
			if (halves.length === 2 ? pad < 0 : a.length > 8) return '2' + ip;
			const parts = halves.length === 2 ? [...a, ...Array<string>(pad).fill('0'), ...b] : a;
			return '1' + parts.map((x) => x.padStart(4, '0')).join('');
		}
		return '0' + ip.split('.').map((x) => x.padStart(3, '0')).join('');
	};
	const key = (d: (typeof app.devices)[number], c: Col): string | number | null =>
		c === 'ip' ? ipKey(d.ip) : c === 'source' ? (d.source === null ? null : sourceLabel(d.source).toLowerCase()) : c === 'name' ? (d.name?.toLowerCase() ?? null) : d[c];
	const shown = $derived(
		app.devices
			.filter((d) => {
				const f = filter.toLowerCase();
				return !f || d.ip.toLowerCase().includes(f) || (d.name ?? '').toLowerCase().includes(f) || (d.mac ?? '').toLowerCase().includes(f);
			})
			.sort((x, y) => {
				const [a, b] = [key(x, sort), key(y, sort)];
				// null / unnamed always last, regardless of direction
				if (a === null || b === null) return a === b ? ipKey(x.ip).localeCompare(ipKey(y.ip)) : a === null ? 1 : -1;
				const r = typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b));
				return (dir === 'asc' ? r : -r) || ipKey(x.ip).localeCompare(ipKey(y.ip));
			})
	);
	const heads: [Col, string, string][] = [
		['name', 'Device', ''],
		['ip', 'IP', ''],
		['mac', 'MAC', 'hidden md:table-cell'],
		['source', 'Name source', 'hidden lg:table-cell'],
		['last_seen', 'Last seen', ''],
		['queries', 'Queries', 'text-right']
	];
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
	const sourceLabel = (s: string | null) => (s === null ? 'unknown' : s === 'label' ? 'manual' : s === 'unifi' ? 'UniFi' : s.startsWith('lease:') ? `DHCP (${s.slice(6)})` : s.toUpperCase());
</script>

<PageHeader title="Devices" sub={`${app.devices.length} known · ${app.devices.filter((d) => online(d.last_seen)).length} active in the last 10 minutes`}>
	{#snippet actions()}
		<a class="btn" href="/insights/workloads">Docker and blocked retries</a>
		<a class="btn" href="/devices/conflicts">UniFi name conflicts</a>
		<input class="input w-56" placeholder="filter name, IP, MAC" bind:value={filter} />
	{/snippet}
</PageHeader>

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead>
			<tr>
				{#each heads as [c, label, cls] (c)}
					<th class={cls} aria-sort={sort === c ? (dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
						<button class="inline-flex items-center gap-1 hover:text-fg {sort === c ? 'text-fg' : ''}" onclick={() => sortBy(c)}>
							{label}<span aria-hidden="true" class="w-2 text-[10px]">{sort === c ? (dir === 'asc' ? '▲' : '▼') : ''}</span>
						</button>
					</th>
				{/each}
				<th></th>
			</tr>
		</thead>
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
								<span class="led {online(d.last_seen) ? 'bg-ok' : 'bg-line-strong'}" title={online(d.last_seen) ? 'active' : 'idle'}></span>
								<a class="font-medium hover:underline" href={`/clients/${encodeURIComponent(d.ip)}`}>{d.name ?? 'unnamed'}</a>
							</div>
						{/if}
					</td>
					<td class="font-mono text-xs">{d.ip}</td>
					<td class="hidden font-mono text-xs text-muted md:table-cell">
						{d.mac ?? '–'}
						{#if d.vendor || d.network}<div class="font-sans">{[d.vendor, d.network && (d.vlan ? `${d.network} (VLAN ${d.vlan})` : d.network)].filter(Boolean).join(' · ')}</div>{/if}
					</td>
					<td class="hidden text-xs text-muted lg:table-cell">{sourceLabel(d.source)}</td>
					<td class="text-xs text-muted">{fmtAgo(d.last_seen)}</td>
					<td class="text-right tabular-nums">{fmtInt(d.queries)}</td>
					<td class="text-right whitespace-nowrap">
						{#if app.isAdmin}
							<button class="text-xs text-muted hover:text-fg" onclick={() => ((editing = d.ip), (draft = d.source === 'label' ? (d.name ?? '') : ''))}>rename</button>
							<button class="ml-2 text-xs text-muted hover:text-block" onclick={() => forget(d.ip)}>forget</button>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
