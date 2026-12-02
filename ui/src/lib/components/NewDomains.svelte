<script lang="ts">
	// New-domain feed: names a client queried for the first time ever (pg-querylog first-seen
	// table), with the first query's result and a burst flag. Embeddable: pass `client` to scope
	// it to one device (e.g. on /clients/[ip]); without it the feed is global.
	import { analytics, type Anomaly, type NewDomains } from '#lib/analytics.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo } from '#lib/format.ts';
	import ResultChip from '#lib/components/ResultChip.svelte';

	let { client = undefined, limit = 100, filters = true }: { client?: string; limit?: number; filters?: boolean } = $props();

	const WINDOWS = { '1h': 36e5, '24h': 864e5, '7d': 7 * 864e5, '30d': 30 * 864e5 } as const;
	let win = $state<keyof typeof WINDOWS>('24h');
	let result = $state('');
	let domain = $state('');
	let burstOnly = $state(false);
	let data = $state<NewDomains | null>(null);
	let alerts = $state<Anomaly[]>([]);
	let error = $state('');
	let loading = $state(false);

	const name = (ip: string) => app.deviceName(ip);

	let seq = 0;
	async function load() {
		const my = ++seq;
		loading = true;
		const since = Date.now() - WINDOWS[win];
		const [nd, an] = await Promise.allSettled([
			analytics.newDomains({ client, since, limit, result: result || undefined, domain: domain.trim() || undefined }),
			// IoT-style bursts that the insights plugin alerted on (optional plugin).
			analytics.anomalies({ client, since_ms: since })
		]);
		if (my !== seq) return; // superseded by a newer filter change
		if (nd.status === 'fulfilled') [data, error] = [nd.value, ''];
		else error = errText(nd.reason);
		alerts = an.status === 'fulfilled' ? an.value.anomalies.filter((a) => a.kind === 'new_domains') : [];
		loading = false;
	}

	$effect(() => {
		void [client, win, result, domain, limit];
		const t = setTimeout(load, 200);
		return () => clearTimeout(t);
	});

	const rows = $derived((data?.rows ?? []).filter((r) => !burstOnly || r.burst));
</script>

<div class="space-y-3" data-testid="new-domains">
	{#if filters}
		<div class="flex flex-wrap items-center gap-2">
			<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="window">
				{#each Object.keys(WINDOWS) as w (w)}
					<button class="px-3 py-1.5 text-sm {win === w ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2'}" aria-pressed={win === w} onclick={() => (win = w as keyof typeof WINDOWS)}>{w}</button>
				{/each}
			</div>
			<select class="input w-auto" bind:value={result} aria-label="result">
				<option value="">any result</option>
				<option value="allowed">allowed</option>
				<option value="blocked">blocked</option>
				<option value="cached">cached</option>
				<option value="rewrite">rewrite</option>
				<option value="error">error</option>
			</select>
			<input class="input w-48 min-w-0 flex-1 sm:flex-none" placeholder="filter domain" aria-label="domain filter" bind:value={domain} />
			<label class="flex items-center gap-1.5 text-sm text-muted"><input type="checkbox" bind:checked={burstOnly} /> bursts only</label>
		</div>
	{/if}

	{#each alerts as a (a.ts_ms + a.client)}
		{#if a.kind === 'new_domains'}
			<div class="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-sm" data-testid="burst-alert">
				<span class="font-medium text-warn">Burst:</span>
				{a.name ?? a.client}{a.name ? ` (${a.client})` : ''} queried {a.count} never-seen names in one minute, {fmtAgo(a.ts_ms)}.
				<span class="text-muted">e.g. {a.examples.slice(0, 3).join(', ')}</span>
			</div>
		{/if}
	{/each}

	{#if error}
		<div class="card text-sm text-block">{error}</div>
	{:else}
		<div class="card overflow-x-auto p-0">
			<table class="tbl w-full text-sm">
				<thead>
					<tr><th>first seen</th>{#if !client}<th>client</th>{/if}<th>domain</th><th>result</th><th class="hidden sm:table-cell">same minute</th></tr>
				</thead>
				<tbody>
					{#each rows as r (r.client + r.name)}
						<tr class={r.burst ? 'bg-warn/5' : ''}>
							<td class="whitespace-nowrap text-muted" title={r.first_seen}>{fmtAgo(r.first_seen_ms)}</td>
							{#if !client}
								<td class="whitespace-nowrap"><a class="hover:text-accent" href="/clients/{r.client}">{name(r.client) ?? r.client}</a></td>
							{/if}
							<td class="font-mono break-all">{r.name}{#if r.burst}<span class="chip ml-2 bg-warn/15 text-warn">burst</span>{/if}</td>
							<td>{#if r.result}<ResultChip result={r.result} />{/if}</td>
							<td class="hidden tabular-nums sm:table-cell">{r.minute_count}</td>
						</tr>
					{:else}
						<tr><td colspan="5" class="py-6 text-center text-muted">{loading ? 'loading…' : 'No new domains in this window.'}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if data}
			<p class="text-xs text-muted">
				{data.total} new {data.total === 1 ? 'name' : 'names'}{data.total > data.rows.length ? `, showing ${data.rows.length}` : ''}. Burst = {data.burst_threshold}+ new names from one client in a minute.
				{#if data.history_start}First-seen history starts {data.history_start.slice(0, 10)}.{/if}
			</p>
		{/if}
	{/if}
</div>
