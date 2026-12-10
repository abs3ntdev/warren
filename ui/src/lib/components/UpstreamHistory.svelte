<script lang="ts">
	// Upstream history from pg-querylog rollups: answers per upstream/resolver,
	// latency percentiles over time, failures/timeouts from `upstream-failed` events.
	import { ShieldCheck } from '@lucide/svelte';
	import Chart from '#lib/components/Chart.svelte';
	import { analytics, type Range, type UpstreamHistory } from '#lib/analytics.ts';
	import { errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import { isStamp, shortStamp } from '#lib/dnscrypt.ts';
	import type { RecursorStatus, Upstreams } from '#lib/types.ts';

	let { live = null, recursor = null }: { live?: Upstreams | null; recursor?: RecursorStatus | null } = $props();
	const RANGES: Range[] = ['24h', '7d', '30d', '90d'];
	const COLORS = ['var(--color-ok)', 'var(--color-cache)', 'var(--color-accent)', 'var(--color-violet)', 'var(--color-warn)', 'var(--color-block)'];
	let range = $state<Range>('24h');
	let pq = $state<'p50_ms' | 'p95_ms' | 'p99_ms'>('p50_ms');
	let h = $state<UpstreamHistory | null>(null);
	let error = $state('');

	let seq = 0;
	$effect(() => {
		const my = ++seq;
		analytics
			.upstreamHistory({ range })
			.then((v) => my === seq && ((h = v), (error = '')))
			.catch((e) => my === seq && (error = errText(e)));
	});

	type HistoryRole = 'recursor' | 'primary' | 'fallback' | 'inactive' | 'forwarder' | 'pool';
	const isRecursive = $derived(Boolean(recursor?.enabled || live?.mode === 'recursive'));
	const isRacing = $derived(!isRecursive && (live?.strategy === 'race_all' || live?.strategy === 'fastest_n'));

	const x = $derived([...new Set(h?.upstreams.flatMap((u) => u.series.map((p) => p.t)) ?? [])].sort((a, b) => a - b));
	const at = (u: UpstreamHistory['upstreams'][number], t: number, k: 'p50_ms' | 'p95_ms' | 'p99_ms' | 'failures') => u.series.find((p) => p.t === t)?.[k] ?? null;
	const short = (u: string) => (isStamp(u) ? shortStamp(u) : u.replace(/^\w+:\/\//, '').replace(/:\d+#/, ' '));
	const norm = (s: string) =>
		s
			.trim()
			.toLowerCase()
			.replace(/^[a-z0-9+.-]+:\/\//, '')
			.replace(/:\d+#/, ' ')
			.replace(/#/, ' ')
			.replace(/:53(?=$|\s|\/)/, '');
	const sameUpstream = (a: string, b: string) => a === b || norm(a) === norm(b);
	const liveRow = (u: string) => live?.upstreams.find((r) => sameUpstream(r.upstream, u));
	const displayName = (u: string) => {
		if (u === 'recursive') return 'Built-in recursor';
		const l = liveRow(u);
		if (l?.display_name) return l.display_name;
		return short(u);
	};
	function roleOf(u: string): HistoryRole | null {
		if (u === 'recursive') return 'recursor';
		const l = liveRow(u);
		if (l) return l.role ?? (isRecursive ? null : 'primary');
		if (live?.forwarder_servers?.some((s) => sameUpstream(s, u))) return 'forwarder';
		if (live?.pool_servers?.some((s) => sameUpstream(s, u))) return 'pool';
		return null;
	}
	const roleBadge: Record<Exclude<HistoryRole, 'primary'>, { label: string; cls: string }> = {
		recursor: { label: 'recursor', cls: 'bg-ok/12 text-ok' },
		fallback: { label: 'fallback', cls: 'bg-warn/12 text-warn' },
		forwarder: { label: 'forwarder', cls: 'bg-cache/12 text-cache' },
		pool: { label: 'pool', cls: 'bg-panel2 text-muted' },
		inactive: { label: 'inactive', cls: 'bg-panel2 text-muted' }
	};

	const fastestUpstream = $derived.by(() => {
		if (!isRacing || !h) return null;
		const racing = h.upstreams.filter((u) => roleOf(u.upstream) === 'primary' && u.wins > 0 && u.p50_ms != null);
		if (racing.length < 2) return null;
		return [...racing].sort((a, b) => (a.p50_ms as number) - (b.p50_ms as number))[0].upstream;
	});

	const ms = (v: number | null) => (v == null ? '–' : `${v.toFixed(v < 10 ? 1 : 0)}ms`);
	const primaryUpstreams = $derived(live?.upstreams.filter((r) => !r.role || r.role === 'primary') ?? []);
	const totalQ = $derived(primaryUpstreams.reduce((a, r) => a + r.queries, 0));
	const agreement = $derived(
		isRacing && totalQ > 0 ? 1 - (live?.divergence_total ?? 0) / Math.max(1, Math.max(...primaryUpstreams.map((r) => r.queries), 1)) : null
	);
</script>

<section class="mt-6 space-y-4" data-testid="upstream-history">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h2 class="text-[15px] font-semibold tracking-tight text-fg">History</h2>
		<div class="flex flex-wrap items-center gap-2">
			<div class="seg" role="group" aria-label="history range">
				{#each RANGES as r (r)}
					<button
						type="button"
						class="seg-btn {range === r ? 'seg-btn-active' : ''}"
						aria-pressed={range === r}
						onclick={() => (range = r)}
					>{r}</button>
				{/each}
			</div>
			<div class="seg" role="group" aria-label="percentile">
				{#each [['p50_ms', 'p50'], ['p95_ms', 'p95'], ['p99_ms', 'p99']] as [k, l] (k)}
					<button
						type="button"
						class="seg-btn {pq === k ? 'seg-btn-active' : ''}"
						aria-pressed={pq === k}
						onclick={() => (pq = k as typeof pq)}
					>{l}</button>
				{/each}
			</div>
		</div>
	</div>

	{#if error}
		<div class="card border-block/40 border-l-2 border-l-block text-sm text-block">{error}</div>
	{:else if h}
		<div class="card overflow-x-auto p-0">
			<table class="tbl w-full" data-testid="race-table">
				<thead>
					<tr>
						<th>upstream</th>
						<th class="text-right">{isRacing ? 'race wins' : 'queries'}</th>
						<th class="w-1/4">share</th>
						<th class="text-right">p50</th>
						<th class="text-right">p95</th>
						<th class="text-right">p99</th>
						<th class="text-right">failures</th>
						<th class="hidden text-right md:table-cell">ejections</th>
						<th class="hidden text-right md:table-cell">divergence</th>
					</tr>
				</thead>
				<tbody>
					{#each [...h.upstreams].sort((a, b) => b.wins - a.wins) as u (u.upstream)}
						{@const l = liveRow(u.upstream)}
						{@const role = roleOf(u.upstream)}
						{@const seriesColor = COLORS[h.upstreams.indexOf(u) % COLORS.length]}
						<tr>
							<td class="break-all {role === 'recursor' ? 'font-medium' : 'font-mono text-xs'}" title={u.upstream}>
								<span class="inline-flex flex-wrap items-center gap-1.5">
									<span class="led" style="background: {seriesColor}" aria-hidden="true"></span>
									<span>{displayName(u.upstream)}</span>
									{#if l?.dnscrypt?.anonymized}
										<span class="inline-flex items-center gap-0.5 font-sans text-[11px] font-medium text-ok" title="Anonymized DNSCrypt">
											<ShieldCheck size={11} strokeWidth={1.75} aria-hidden="true" />anon
										</span>
									{/if}
									{#if role && role !== 'primary'}
										<span class="chip font-sans {roleBadge[role].cls}">{roleBadge[role].label}</span>
									{/if}
									{#if fastestUpstream === u.upstream}
										<span class="chip bg-ok/12 font-sans text-ok">fastest</span>
									{/if}
								</span>
							</td>
							<td class="text-right font-mono text-xs tabular-nums">{fmtInt(u.wins)}</td>
							<td>
								<div class="flex items-center gap-2">
									<div class="h-1 flex-1 overflow-hidden rounded-full bg-panel2">
										<div class="h-full rounded-full" style="width: {u.win_share * 100}%; background: {seriesColor}"></div>
									</div>
									<span class="w-12 text-right font-mono text-xs text-muted tabular-nums">{(u.win_share * 100).toFixed(1)}%</span>
								</div>
							</td>
							<td class="text-right font-mono text-xs tabular-nums">{ms(u.p50_ms)}</td>
							<td class="text-right font-mono text-xs tabular-nums">{ms(u.p95_ms)}</td>
							<td class="text-right font-mono text-xs text-muted tabular-nums">{ms(u.p99_ms)}</td>
							{#if role === 'recursor' && u.failures === 0 && u.timeouts === 0}
								<td class="text-right font-mono text-xs text-muted tabular-nums" title="Recursor timeouts and errors are tracked in the Built-in recursor card above">–</td>
							{:else}
								<td class="text-right font-mono text-xs tabular-nums {u.failures ? 'text-block' : 'text-muted'}">{fmtInt(u.failures)}{u.timeouts ? ` (${u.timeouts} timeouts)` : ''}</td>
							{/if}
							<td class="hidden text-right font-mono text-xs text-muted tabular-nums md:table-cell">{l ? fmtInt(l.ejections) : '–'}</td>
							<td class="hidden text-right font-mono text-xs text-muted tabular-nums md:table-cell">{l && (isRacing || l.divergences > 0) ? `${(l.divergence_rate * 100).toFixed(2)}%` : '–'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="text-xs text-muted">
			{#if isRecursive}
				Queries = uncached answers per resolver over {h.range}, {fmtInt(h.total_wins)} in total.
			{:else if isRacing}
				Race wins = queries answered by that upstream (first successful reply under {live?.strategy ?? 'race_all'}) over {h.range}, {fmtInt(h.total_wins)} in total.
				{#if live && totalQ > 0 && agreement != null}Agreement since start: {(Math.max(0, agreement) * 100).toFixed(2)}% ({fmtInt(live.divergence_total)} divergent answers).{/if}
				Ejections and divergence are live counters since the server started.
			{:else}
				Queries = uncached answers per upstream ({live?.strategy ?? 'strict_order'}) over {h.range}, {fmtInt(h.total_wins)} in total.
				Ejections are live counters since the server started.
			{/if}
		</p>

		<div class="grid gap-4 lg:grid-cols-2">
			<div class="card">
				<div class="label mb-2">Latency {pq.replace('_ms', '')} per {h.bucket} (ms)</div>
				{#key pq + h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => at(u, t, pq) as number))} series={h.upstreams.map((u, i) => ({ label: displayName(u.upstream), color: COLORS[i % COLORS.length] }))} />
				{/key}
			</div>
			<div class="card">
				<div class="label mb-2">{isRacing ? `Race wins per ${h.bucket}` : `Queries answered per ${h.bucket}`}</div>
				{#key h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => u.series.find((p) => p.t === t)?.wins ?? 0))} series={h.upstreams.map((u, i) => ({ label: displayName(u.upstream), color: COLORS[i % COLORS.length] }))} />
				{/key}
			</div>
			<div class="card lg:col-span-2">
				<div class="label mb-2">Failures (errors + timeouts) per {h.bucket}</div>
				{#key h.range}
					<Chart {x} ys={h.upstreams.map((u) => x.map((t) => (at(u, t, 'failures') as number) ?? 0))} series={h.upstreams.map((u, i) => ({ label: displayName(u.upstream), color: COLORS[i % COLORS.length] }))} height={160} />
				{/key}
			</div>
		</div>
	{:else}
		<div class="card text-sm text-muted">loading…</div>
	{/if}
</section>
