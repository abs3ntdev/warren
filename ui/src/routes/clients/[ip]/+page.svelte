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
	import { clientsApi, fmtCountdown, PAUSE_OPTIONS, type ClientInfo } from '#lib/clients/api.ts';
	import { pauseStore } from '#lib/clients/state.svelte.ts';

	const ip = $derived(decodeURIComponent(page.params.ip ?? ''));
	let info = $state<ClientInfo | null>(null);
	let sum = $state<ClientSummary | null>(null);
	let stats = $state<StatsResponse | null>(null);
	let groups = $state<string[]>([]);
	let error = $state('');
	let statsError = $state('');
	let busy = $state(false);
	let range = $state<'1h' | '24h' | '7d'>('24h');
	const ranges = { '1h': [3600_000, '1m'], '24h': [86400_000, '1h'], '7d': [7 * 86400_000, '1h'] } as const;

	$effect(() => {
		const addr = ip;
		clientsApi.client(addr).then(
			(i) => (info = i),
			(e) => (error = errText(e))
		);
		api.groups().then((g) => (groups = g.map((x) => x.name)), () => {});
	});
	$effect(() => {
		const [ms, bucket] = ranges[range];
		const since = Date.now() - ms;
		statsError = '';
		Promise.all([api.clientSummary(ip, since), api.stats({ client: ip, since, bucket })]).then(
			([s, st]) => ((sum = s), (stats = st)),
			(e) => (statsError = errText(e))
		);
	});
	const dev = $derived(app.devices.find((d) => d.ip === ip));
	// Locally administered MACs (randomized / private Wi-Fi addresses) have bit 1 of the first octet set.
	const macNote = $derived(dev?.mac ? (parseInt(dev.mac.slice(0, 2), 16) & 2 ? 'randomized (private) address' : `OUI ${dev.mac.slice(0, 8).toUpperCase()}`) : null);

	async function act(f: () => Promise<ClientInfo>, ok: string) {
		busy = true;
		try {
			info = await f();
			app.notify(ok);
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
	const ownPause = $derived(info?.pause && info.pause.client === ip ? info.pause : null);
</script>

<PageHeader title={dev?.name ?? app.attribution[ip]?.name ?? ip} sub={`${ip}${info?.group ? ` · group ${info.group}` : ''}`}>
	{#snippet actions()}
		<a class="btn" href={`/insights/workloads?client=${encodeURIComponent(ip)}`}>Blocked retries</a>
		<a class="btn" href={`/broken?client=${encodeURIComponent(ip)}`}>Site broken?</a>
		<a class="btn" href={`/querylog?client=${encodeURIComponent(ip)}`}>Query log →</a>
	{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}
{#if app.attribution[ip]?.kind === 'gateway'}
	{@const a = app.attribution[ip]}
	<div class="card mb-4 text-sm" aria-label="docker gateway">
		<strong class="text-warn">Shared Docker gateway · {a.network}</strong>
		<p>NAT hides the originating container. Counts and client settings apply to this IP, not an individual container.</p>
		{#if a.containers?.length}<div class="mt-1 text-muted">Bridge members, not confirmed sources: {a.containers.join(', ')}</div>{/if}
		<a class="underline" href="/insights/workloads">Compare Docker sources</a>
	</div>
{:else if app.attribution[ip]?.kind === 'container'}
	{@const a = app.attribution[ip]}
	<div class="card mb-4 text-sm" aria-label="docker container">
		<strong class="text-cache">Direct Docker container · {a.name}</strong> on {a.network}. This is the current IP mapping, not proof of past ownership.
		<a class="underline" href="/insights/workloads">Compare Docker sources</a>
	</div>
{/if}

<div class="grid gap-4 lg:grid-cols-[1fr_1.2fr]">
	<section class="card" aria-label="identity">
		<h3 class="label mb-3">Identity</h3>
		<dl class="grid grid-cols-[7rem_1fr] gap-y-1.5 text-sm">
			<dt class="text-muted">Name</dt><dd>{dev?.name ?? '–'}{dev?.source ? ` (${dev.source})` : ''}</dd>
			<dt class="text-muted">IP</dt><dd class="font-mono">{ip}</dd>
			<dt class="text-muted">MAC</dt><dd class="font-mono">{dev?.mac ?? 'unknown'}{#if macNote}<span class="ml-2 font-sans text-xs text-muted">{macNote}</span>{/if}</dd>
			<dt class="text-muted">Group</dt><dd data-testid="group-source">{info?.group ?? 'none (not filtered)'}{info?.group_exact ? ' · assigned' : info?.group_source && info.group_source !== 'config' ? ` · ${info.group_source}` : info?.group ? ' · by network' : ''}</dd>
			<dt class="text-muted">View</dt><dd>{info?.view ?? '–'}</dd>
			<dt class="text-muted">First seen</dt><dd>{fmtAgo(dev?.first_seen)}</dd>
			<dt class="text-muted">Last seen</dt><dd>{fmtAgo(dev?.last_seen)}</dd>
		</dl>
	</section>

	<section class="card" aria-label="settings">
		<h3 class="label mb-3">Settings</h3>
		{#if info}
			{#if info.blocked}
				<div class="mb-3 rounded-lg bg-block/15 px-3 py-2 text-sm text-block" data-testid="client-blocked">This client is blocked: every query is dropped.</div>
			{/if}
			{#if info.pause}
				<div class="mb-3 rounded-lg bg-warn/15 px-3 py-2 text-sm text-warn" data-testid="client-paused">
					Blocking paused {info.pause.client ? 'for this client' : info.pause.group ? `for group ${info.pause.group}` : 'globally'}
					· {info.pause.forever ? 'until resumed' : `${fmtCountdown(info.pause.expires_at, pauseStore.now)} left`}
				</div>
			{/if}
			<div class="space-y-4 text-sm">
				<label class="flex flex-wrap items-center gap-2">
					<span class="w-32 text-muted">Group</span>
					<select
						class="input min-w-40"
						aria-label="assign group"
						disabled={app.readOnly || busy}
						value={info.group_exact ? info.group : ''}
						onchange={(e) => {
							const g = (e.currentTarget as HTMLSelectElement).value || null;
							act(() => clientsApi.setGroup(ip, g), g ? `Assigned ${ip} to ${g}` : `${ip} follows network groups again`);
						}}
					>
						<option value="">by network{info.group && !info.group_exact ? ` (${info.group})` : ''}</option>
						{#each groups as g (g)}<option value={g}>{g}</option>{/each}
					</select>
				</label>
				<div class="flex flex-wrap items-center gap-2">
					<span class="w-32 text-muted">Pause blocking</span>
					{#if ownPause}
						<button class="btn" disabled={app.readOnly || busy} onclick={() => act(() => clientsApi.resumeClient(ip), 'Blocking resumed for this client')}>Resume</button>
					{:else}
						{#each PAUSE_OPTIONS as o (o.label)}
							<button class="btn" disabled={app.readOnly || busy} onclick={() => act(() => clientsApi.pauseClient(ip, o.secs), `Blocking paused for ${ip}`)}>{o.label}</button>
						{/each}
					{/if}
				</div>
				<div class="flex flex-wrap items-center gap-2">
					<span class="w-32 text-muted">Access</span>
					{#if info.blocked}
						<button class="btn" disabled={app.readOnly || busy} onclick={() => act(() => clientsApi.setBlocked(ip, false), `${ip} unblocked`)}>Unblock client</button>
					{:else}
						<button class="btn-danger" disabled={app.readOnly || busy} onclick={() => confirm(`Drop every DNS query from ${ip}?`) && act(() => clientsApi.setBlocked(ip, true), `${ip} blocked`)}>Block client entirely</button>
					{/if}
				</div>
				{#if app.readOnly}<p class="text-xs text-muted">Read-only token: settings cannot be changed.</p>{/if}
				{#if info.temp_rules.filter((t) => t.domain !== '*').length}
					<div>
						<div class="mb-1 text-muted">Client rules</div>
						<ul class="space-y-1">
							{#each info.temp_rules.filter((t) => t.domain !== '*') as t (t.id)}
								<li class="flex items-center gap-2 text-xs">
									<span class="chip {t.action === 'allow' ? 'bg-ok/12 text-ok' : 'bg-block/12 text-block'}">{t.action}</span>
									<span class="font-mono">{t.domain}</span>
									<span class="text-muted">{fmtAgo(t.expires_at)}</span>
								</li>
							{/each}
						</ul>
					</div>
				{/if}
			</div>
		{:else if !error}
			<div class="h-24 animate-pulse rounded-lg bg-panel2"></div>
		{/if}
	</section>
</div>

<div class="mt-6 mb-2 flex items-center justify-between">
	<h2 class="text-lg font-semibold">Activity</h2>
	<div class="seg" role="group" aria-label="range">
		{#each Object.keys(ranges) as r (r)}
			<button class="seg-btn {range === r ? 'seg-btn-active' : ''}" onclick={() => (range = r as typeof range)}>{r}</button>
		{/each}
	</div>
</div>
{#if statsError}<div class="card mb-4 text-sm text-muted">Query history unavailable: {statsError}</div>{/if}
{#if sum}
	<div class="grid grid-cols-2 gap-3 lg:grid-cols-5">
		<Stat label="Queries" value={fmtInt(sum.total)} sub={`${fmtInt(sum.distinct_domains)} distinct domains`} />
		<Stat label="Blocked" value={fmtPct(sum.blocked, sum.total)} sub={fmtInt(sum.blocked)} tone="text-block" />
		<Stat label="Cached" value={fmtPct(sum.cached, sum.total)} tone="text-cache" />
		<Stat label="Avg answer" value={fmtDuration(sum.avg_duration_us)} />
		<Stat label="Last seen" value={fmtAgo(sum.last_seen)} />
	</div>
	{#if stats}
		<div class="card mt-4">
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
{:else if !statsError}
	<div class="h-40 animate-pulse rounded-xl bg-panel"></div>
{/if}
