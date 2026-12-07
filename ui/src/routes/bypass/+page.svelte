<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import type { BypassKind, BypassResp, BypassSuspect } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let data = $state<BypassResp | null>(null);
	let error = $state<string | null>(null);
	let windowHours = $state(6);
	let saving = $state(false);
	let kind = $state<BypassKind | 'all'>('all');

	let showDismissed = $state(false);

	async function load(refresh = false) {
		try {
			data = await api.bypass(windowHours, refresh);
			error = null;
		} catch (e) {
			error = errText(e);
		}
	}
	const fmtScore = (s: BypassSuspect) => (s.score >= 70 ? 'text-block' : s.score >= 40 ? 'text-amber-600 dark:text-amber-400' : 'text-muted');
	$effect(() => {
		void windowHours;
		load();
	});

	const labels: Record<BypassKind, string> = {
		dot: 'DoT/DoQ traffic',
		plain_dns: 'Other DNS server',
		doh_ip: 'DoH resolver IP',
		unresolved: 'Traffic without lookup',
		encrypted_dns: 'Encrypted DNS lookup',
		no_queries: 'No queries here',
		firefox_canary: 'Firefox DoH probe'
	};
	const tone: Record<BypassKind, string> = {
		dot: 'border-block/40 text-block',
		plain_dns: 'border-block/40 text-block',
		doh_ip: 'border-block/40 text-block',
		unresolved: 'border-amber-500/40 text-amber-600 dark:text-amber-400',
		no_queries: 'border-line text-muted',
		encrypted_dns: 'border-amber-500/40 text-amber-600 dark:text-amber-400',
		firefox_canary: 'border-line text-muted'
	};
	const shown = $derived((data?.suspects ?? []).filter((s) => kind === 'all' || s.reasons.some((r) => r.kind === kind)));
	const count = (k: BypassKind) => (data?.suspects ?? []).filter((s) => s.reasons.some((r) => r.kind === k)).length;

	async function save(s: Parameters<typeof api.saveBypass>[0], msg: string) {
		if (!app.isAdmin) return;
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
		<button class="btn" onclick={() => load(true)}>Refresh</button>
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
					disabled={saving || !app.isAdmin}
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
									disabled={saving || !app.isAdmin}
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
		{#if data && !data.detector && !data.traffic}
			<p class="text-muted">No devices plugin configured, so there is nothing to analyse. Add the <code>devices</code> plugin, or any plugin with <code>hooks.flows</code> (router / controller traffic), to find devices that skip warren.</p>
		{:else if data}
			<p class="text-muted" data-testid="source-status">
				{#if !data.detector}
					No devices plugin: only the traffic cross-check is available.
				{:else if data.source}
					Inventory source {data.source.name ?? data.detector}: {fmtInt(data.source.clients)} clients, polled {fmtAgo(data.source.polled_at)}{#if data.source.error}<span class="text-block"> · {data.source.error}</span>{/if}
				{:else}
					No inventory source configured: only encrypted-DNS and Firefox signals are available.
				{/if}
			</p>
			{#if data.traffic && data.traffic.available === false}
				<div class="card text-sm text-block" role="alert" data-testid="traffic-unavailable">
					Traffic cross-check unavailable: {data.traffic.error ?? 'the flow source failed'}. Scores below use DNS signals only (traffic evidence not counted). Retry with Refresh.
				</div>
			{:else if data.traffic?.stale}
				<div class="card text-sm text-block" role="alert" data-testid="traffic-stale">
					Flow source failing ({data.traffic.error}). Showing the last good traffic analysis from {fmtAgo(data.traffic.generated_at)}.
				</div>
			{/if}
			{#if data.traffic && data.traffic.available !== false}
				<p class="text-muted" data-testid="traffic-status">
					Traffic source: {data.traffic.sources?.length ? data.traffic.sources.join(', ') : 'plugin'} · {fmtInt(data.traffic.flows)} internet flows from {fmtInt(data.traffic.devices)} devices in {data.traffic.window_mins}m, matched against
					{data.traffic.dns_source === 'querylog' ? "each client's warren answers (query log)" : "warren's answer cache (not per client)"}{#if data.traffic.flows_cached_at}, flows fetched {fmtAgo(data.traffic.flows_cached_at)}{/if}{#if data.traffic.truncated}<span class="text-block"> · partial window: flows complete only from {data.traffic.complete_since_ms ? fmtAgo(Math.floor(data.traffic.complete_since_ms / 1000)) : 'recently'}</span>{/if}{#if data.traffic.error && !data.traffic.stale}<span class="text-block"> · {data.traffic.error}</span>{/if}
				</p>
			{:else if !data.traffic}
				<p class="text-xs text-muted">Enable <code>hooks.flows</code> on a plugin that reads your router or controller (e.g. the devices plugin's UniFi source) to cross-check traffic against warren's answers (hardcoded IPs, DoT, DoH resolver IPs).</p>
			{/if}
			<div class="flex flex-wrap gap-2" role="group" aria-label="filter reasons">
				<button class="btn py-1 {kind === 'all' ? 'ring-1 ring-accent' : ''}" onclick={() => (kind = 'all')}>All {data.suspects.length}</button>
				{#each Object.keys(labels).filter((k) => count(k as BypassKind) > 0) as k (k)}
					<button class="btn py-1 {kind === k ? 'ring-1 ring-accent' : ''}" onclick={() => (kind = k as BypassKind)}>{labels[k as BypassKind]} {count(k as BypassKind)}</button>
				{/each}
			</div>
		{/if}
	</section>
</div>

{#snippet row(s: BypassSuspect)}
	<tr class="align-top hover:bg-panel2/50" data-testid="suspect-row">
		<td>
			<a class="font-medium hover:underline" href={`/clients/${encodeURIComponent(s.ip)}`}>{s.name ?? 'unnamed'}</a>
			<div class="font-mono text-xs text-muted">{s.mac ?? ''}{s.vendor ? ` · ${s.vendor}` : ''}</div>
			<div class="font-mono text-xs text-muted md:hidden">{s.ip}{s.network ? ` · ${s.network}` : ''}{s.vlan ? ` (VLAN ${s.vlan})` : ''}</div>
		</td>
		<td class="text-right"><span class="text-lg font-semibold tabular-nums {fmtScore(s)}" aria-label="score">{s.score}</span></td>
		<td class="hidden font-mono text-xs md:table-cell">{s.ips.join(', ') || s.ip}</td>
		<td class="hidden text-xs text-muted md:table-cell">{s.network ?? '–'}{s.vlan ? ` (VLAN ${s.vlan})` : ''}</td>
		<td class="space-y-1">
			<div class="flex flex-wrap gap-1">
				{#each s.reasons as r (r.kind)}
					<span class="rounded border px-1.5 py-0.5 text-xs {tone[r.kind] ?? 'border-line text-muted'}" title={r.detail}>{labels[r.kind] ?? r.kind}</span>
				{/each}
				{#if s.excluded}<span class="rounded border border-line px-1.5 py-0.5 text-xs text-muted">excluded: {s.excluded}</span>{/if}
			</div>
			<details class="text-xs text-muted">
				<summary class="cursor-pointer select-none">Evidence</summary>
				<ul class="mt-1 list-disc space-y-0.5 pl-4 break-words" aria-label="evidence">
					{#each s.evidence as e, i (i)}<li>{e}</li>{/each}
				</ul>
			</details>
		</td>
		<td class="text-right tabular-nums">{fmtInt(s.queries)}</td>
	</tr>
{/snippet}

{#if data?.detector || data?.traffic}
	<div class="card mt-4 overflow-x-auto p-0">
		<table class="tbl" aria-label="suspects">
			<thead>
				<tr>
					<th>Device</th><th class="text-right">Score</th><th class="hidden md:table-cell">IP</th><th class="hidden md:table-cell">Network</th><th>Evidence</th><th class="text-right">Queries</th>
				</tr>
			</thead>
			<tbody>
				{#each shown as s (s.mac ?? s.ip)}
					{@render row(s)}
				{:else}
					<tr><td colspan="6" class="py-6 text-center text-muted">No suspects in this window.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
	{#if data.dismissed?.length}
		<div class="mt-2">
			<button class="btn py-1 text-sm" aria-expanded={showDismissed} onclick={() => (showDismissed = !showDismissed)}>
				{showDismissed ? 'Hide' : 'Show'} {data.dismissed.length} dismissed (low score or excluded)
			</button>
		</div>
		{#if showDismissed}
			<div class="card mt-2 overflow-x-auto p-0">
				<table class="tbl" aria-label="dismissed">
					<tbody>
						{#each data.dismissed as s (s.mac ?? s.ip)}{@render row(s)}{/each}
					</tbody>
				</table>
			</div>
		{/if}
	{/if}
{/if}
