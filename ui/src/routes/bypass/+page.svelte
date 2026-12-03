<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import type { BypassKind, BypassResp } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let data = $state<BypassResp | null>(null);
	let error = $state<string | null>(null);
	let windowHours = $state(6);
	let saving = $state(false);
	let kind = $state<BypassKind | 'all'>('all');

	async function load() {
		try {
			data = await api.bypass(windowHours);
			error = null;
		} catch (e) {
			error = errText(e);
		}
	}
	$effect(() => {
		void windowHours;
		load();
	});

	const labels: Record<BypassKind, string> = {
		no_queries: 'No queries here',
		encrypted_dns: 'Encrypted DNS lookup',
		firefox_canary: 'Firefox DoH probe'
	};
	const tone: Record<BypassKind, string> = {
		no_queries: 'border-block/40 text-block',
		encrypted_dns: 'border-amber-500/40 text-amber-600 dark:text-amber-400',
		firefox_canary: 'border-line text-muted'
	};
	const shown = $derived((data?.suspects ?? []).filter((s) => kind === 'all' || s.reasons.some((r) => r.kind === kind)));
	const count = (k: BypassKind) => (data?.suspects ?? []).filter((s) => s.reasons.some((r) => r.kind === k)).length;

	async function save(s: Parameters<typeof api.saveBypass>[0], msg: string) {
		saving = true;
		try {
			const t = await api.saveBypass(s);
			if (data) data.toggles = t;
			app.notify(msg);
		} catch (e) {
			app.notify(errText(e), 'err');
		}
		saving = false;
	}
</script>

<PageHeader
	title="Bypass"
	sub={data?.detector ? `${data.suspects.length} suspect device${data.suspects.length === 1 ? '' : 's'} in the last ${data.window_hours}h` : 'Devices that may skip warren'}
>
	{#snippet actions()}
		<label class="flex items-center gap-2 text-sm text-muted">
			Window
			<select class="input py-1" aria-label="window" bind:value={windowHours}>
				{#each [1, 6, 24, 72, 168] as h (h)}<option value={h}>{h < 24 ? `${h}h` : `${h / 24}d`}</option>{/each}
			</select>
		</label>
		<button class="btn" onclick={load}>Refresh</button>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 text-sm text-block" role="alert">{error}</div>{/if}

<div class="grid gap-4 lg:grid-cols-3">
	<section class="card space-y-3 text-sm lg:col-span-1" aria-label="encrypted DNS settings">
		<h2 class="font-semibold">Encrypted DNS</h2>
		{#if data}
			<label class="flex items-start justify-between gap-3">
				<span>
					<span class="block">Firefox canary</span>
					<span class="text-xs text-muted">Answer NXDOMAIN for <code>{data.toggles.canary}</code> so Firefox keeps its own DoH off (all groups).</span>
				</span>
				<input
					type="checkbox"
					aria-label="firefox canary"
					disabled={saving}
					checked={data.toggles.firefox_canary}
					onchange={(e) => save({ firefox_canary: e.currentTarget.checked }, e.currentTarget.checked ? 'Firefox canary on' : 'Firefox canary off')}
				/>
			</label>
			<div>
				<span class="block">Block DoH / DoT providers</span>
				<span class="text-xs text-muted">Built-in list <code>{data.toggles.list}</code> ({fmtInt(data.toggles.encrypted_dns_domains)} hostnames), per group.</span>
				<ul class="mt-2 space-y-1">
					{#each data.toggles.groups as g (g.name)}
						<li>
							<label class="flex items-center justify-between">
								<span class="font-mono text-xs">{g.name}</span>
								<input
									type="checkbox"
									aria-label={`block encrypted dns for ${g.name}`}
									disabled={saving}
									checked={g.block_encrypted_dns}
									onchange={(e) =>
										save({ groups: { [g.name]: e.currentTarget.checked } }, `${e.currentTarget.checked ? 'Blocking' : 'Allowing'} encrypted DNS for ${g.name}`)}
								/>
							</label>
						</li>
					{:else}
						<li class="text-xs text-muted">No groups configured.</li>
					{/each}
				</ul>
			</div>
		{/if}
	</section>

	<section class="card space-y-2 text-sm lg:col-span-2" aria-label="detector">
		<h2 class="font-semibold">Detector</h2>
		{#if data && !data.detector}
			<p class="text-muted">No devices plugin configured, so there is nothing to analyse. Add the <code>devices</code> plugin (optionally with its <code>unifi</code> source) to find devices that skip warren.</p>
		{:else if data}
			<p class="text-muted" data-testid="unifi-status">
				{#if data.unifi}
					UniFi: {fmtInt(data.unifi.clients)} clients, polled {fmtAgo(data.unifi.polled_at)}{#if data.unifi.error}<span class="text-block"> · {data.unifi.error}</span>{/if}
				{:else}
					UniFi source not configured: only encrypted-DNS and Firefox signals are available.
				{/if}
			</p>
			<div class="flex flex-wrap gap-2" role="group" aria-label="filter reasons">
				<button class="btn py-1 {kind === 'all' ? 'ring-1 ring-accent' : ''}" onclick={() => (kind = 'all')}>All {data.suspects.length}</button>
				{#each Object.keys(labels) as k (k)}
					<button class="btn py-1 {kind === k ? 'ring-1 ring-accent' : ''}" onclick={() => (kind = k as BypassKind)}>{labels[k as BypassKind]} {count(k as BypassKind)}</button>
				{/each}
			</div>
		{/if}
	</section>
</div>

{#if data?.detector}
	<div class="card mt-4 overflow-x-auto p-0">
		<table class="tbl" aria-label="suspects">
			<thead>
				<tr><th>Device</th><th>IP</th><th class="hidden md:table-cell">Network</th><th>Reason</th><th class="text-right">Queries</th></tr>
			</thead>
			<tbody>
				{#each shown as s (s.mac ?? s.ip)}
					<tr class="align-top hover:bg-panel2/50">
						<td>
							<a class="font-medium hover:underline" href={`/clients/${encodeURIComponent(s.ip)}`}>{s.name ?? 'unnamed'}</a>
							<div class="font-mono text-xs text-muted">{s.mac ?? ''}{s.vendor ? ` · ${s.vendor}` : ''}</div>
						</td>
						<td class="font-mono text-xs">{s.ips.join(', ') || s.ip}</td>
						<td class="hidden text-xs text-muted md:table-cell">{s.network ?? '–'}{s.vlan ? ` (VLAN ${s.vlan})` : ''}</td>
						<td class="space-y-1">
							{#each s.reasons as r (r.kind)}
								<div>
									<span class="rounded border px-1.5 py-0.5 text-xs {tone[r.kind]}">{labels[r.kind] ?? r.kind}</span>
									<span class="ml-1 text-xs text-muted">{r.detail}{r.last_seen ? ` · ${fmtAgo(r.last_seen)}` : ''}</span>
								</div>
							{/each}
						</td>
						<td class="text-right tabular-nums">{fmtInt(s.queries)}</td>
					</tr>
				{:else}
					<tr><td colspan="5" class="py-6 text-center text-muted">No suspects in this window.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}
