<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import type { RecursorApiResp, UpstreamFailures, Upstreams } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import RecursorCard from '#lib/components/RecursorCard.svelte';
	import UpstreamHistory from '#lib/components/UpstreamHistory.svelte';
	import Modal from '#lib/components/Modal.svelte';

	let drawer = $state(false);
	let fails = $state<UpstreamFailures | null>(null);
	let failsFor = $state('');
	async function openFailures(label: string) {
		[failsFor, fails, drawer] = [label, null, true];
		try {
			const r = await api.upstreamFailures(label);
			if (failsFor === label) fails = r;
		} catch (e) {
			app.notify(errText(e), 'err');
			drawer = false;
		}
	}
	const kindTone: Record<string, string> = { timeout: 'bg-warn/15 text-warn', error: 'bg-block/15 text-block', servfail: 'bg-block/15 text-block', refused: 'bg-panel2 text-muted' };
	const qlogHref = (f: { qname: string }) => `/querylog?domain=${encodeURIComponent(f.qname.replace(/\.$/, ''))}`;

	let u = $state<Upstreams | null>(null);
	let recursor = $state<RecursorApiResp | null>(null);
	async function load() {
		const [uRes, rRes] = await Promise.allSettled([api.upstreams(), api.recursor()]);
		if (uRes.status === 'fulfilled') u = uRes.value;
		else app.notify(errText(uRes.reason), 'err');
		if (rRes.status === 'fulfilled') recursor = rRes.value;
	}
	$effect(() => {
		load();
		const t = setInterval(() => {
			if (!document.hidden) load();
		}, 5000);
		const onVis = () => {
			if (!document.hidden) load();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});
	// score = latency_ms x (1 + 5*errors + 5*timeouts + 3*divergence); lower is better.
	const ranked = $derived([...(u?.upstreams ?? [])].sort((a, b) => a.score - b.score));
	const best = $derived(ranked[0]?.score ?? 0);
	const ms = (n: number) => (n >= 100 ? n.toFixed(0) : n.toFixed(1));
	const penalty = (r: { score: number; latency_ms: number | null }) => (r.latency_ms ? r.score - r.latency_ms : 0);
	const pct = (n: number) => `${(n * 100).toFixed(n < 0.01 && n > 0 ? 2 : 1)}%`;
	const pageSub = $derived.by(() => {
		if (recursor?.enabled && !ranked.length) {
			return 'recursive mode · built-in iterative resolver with DNSSEC validation';
		}
		if (u) {
			const prefix = recursor?.enabled ? 'recursive mode · ' : '';
			return `${prefix}strategy ${u.strategy} · ${fmtInt(u.divergence_total)} answer divergences seen · ranked by effective latency (lower is better)`;
		}
		return '';
	});
</script>

<PageHeader title="Upstreams" sub={pageSub}>
	{#snippet actions()}<a class="btn" href="/cache">Manage cache</a>{/snippet}
</PageHeader>

{#if recursor?.enabled && recursor.snapshot}
	<div class="mb-4">
		<RecursorCard {recursor} />
	</div>
{/if}

{#if ranked.length}
<div class="grid gap-4 md:grid-cols-2">
	{#each ranked as r, i (r.upstream)}
		<div class="card">
			<div class="flex items-start justify-between gap-2">
				<div class="min-w-0 font-mono text-sm break-all"><span class="mr-1 text-muted">#{i + 1}</span>{r.upstream}</div>
				{#if r.dnssec}<span class="chip shrink-0 {r.dnssec.validates ? 'bg-accent/15 text-accent' : r.dnssec.validates === false ? 'bg-block/15 text-block' : 'bg-panel2 text-muted'}" title={r.dnssec.detail}>{r.dnssec.validates ? 'DNSSEC ✓' : r.dnssec.validates === false ? (r.dnssec.regressed ? 'DNSSEC lost' : 'no DNSSEC') : 'DNSSEC ?'}</span>{/if}
				<span class="chip shrink-0 {r.state === 'closed' ? 'bg-accent/15 text-accent' : r.state === 'open' ? 'bg-block/15 text-block' : 'bg-warn/15 text-warn'}">{r.state === 'closed' ? 'healthy' : r.state === 'open' ? 'circuit open' : 'half-open probe'}</span>
			</div>
			<div class="mt-3">
				<div class="flex justify-between text-xs text-muted">
					<span title="Average latency, inflated by error, timeout and divergence rates. Lower is better; race_all prefers the lowest.">effective latency ⓘ</span>
					<span class="tabular-nums">{ms(r.score)}ms{penalty(r) >= 0.05 ? ` (+${ms(penalty(r))}ms penalty)` : ''}</span>
				</div>
				<div class="mt-1 h-1.5 rounded bg-panel2"><div class="h-1.5 rounded {i === 0 ? 'bg-accent' : 'bg-accent/50'}" style="width: {r.score > 0 ? Math.max(4, (best / r.score) * 100) : 0}%"></div></div>
			</div>
			<dl class="mt-3 grid grid-cols-3 gap-2 text-xs">
				<div><dt class="text-muted">latency</dt><dd class="text-base font-semibold tabular-nums">{r.latency_ms == null ? '–' : `${ms(r.latency_ms)}ms`}</dd></div>
				<div><dt class="text-muted">errors</dt><dd><button class="text-base font-semibold tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg {r.error_rate > 0.05 ? 'text-block' : ''}" title="Show recent failures" onclick={() => openFailures(r.upstream)}>{pct(r.error_rate)}</button></dd></div>
				<div><dt class="text-muted">timeouts</dt><dd><button class="text-base font-semibold tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg" title="Show recent failures" onclick={() => openFailures(r.upstream)}>{pct(r.timeout_rate)}</button></dd></div>
				<div><dt class="text-muted">queries</dt><dd class="tabular-nums">{fmtInt(r.queries)}</dd></div>
				<div><dt class="text-muted">failures</dt><dd><button class="tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg" data-testid="failures-btn" title="Show recent failures" onclick={() => openFailures(r.upstream)}>{fmtInt(r.failures)}{r.consecutive_failures ? ` (${r.consecutive_failures} in a row)` : ''}</button></dd></div>
				<div><dt class="text-muted">ejections</dt><dd class="tabular-nums">{fmtInt(r.ejections)}</dd></div>
				<div class="col-span-3"><dt class="text-muted">divergence</dt><dd class="tabular-nums">{pct(r.divergence_rate)} · {fmtInt(r.divergences)} answers differed from peers</dd></div>
			</dl>
		</div>
	{/each}
</div>
{:else if !recursor?.enabled && u}
	<div class="card text-sm text-muted">No upstream forwarders configured.</div>
{/if}

<UpstreamHistory live={u} />

<Modal bind:open={drawer} title={`Recent failures · ${failsFor}`} wide>
	{#if !fails}
		<div class="h-24 animate-pulse rounded-lg bg-panel2"></div>
	{:else if fails.failures.length === 0}
		<p class="text-sm text-muted" data-testid="failures-empty">No failures recorded since start.</p>
	{:else}
		<p class="mb-2 text-xs text-muted">Last {fails.failures.length} (max 50, newest first, kept in memory since start)</p>
		<ul class="divide-y divide-line text-sm" data-testid="failures-list">
			{#each fails.failures as f, i (i)}
				<li class="py-2">
					<div class="flex flex-wrap items-center gap-2">
						<span class="chip {kindTone[f.kind] ?? ''}">{f.kind}</span>
						<a class="min-w-0 font-mono text-xs break-all hover:underline" href={qlogHref(f)}>{f.qname} <span class="text-muted">{f.qtype}</span></a>
						<span class="ml-auto text-xs whitespace-nowrap text-muted tabular-nums">{new Date(f.ts).toLocaleTimeString()} · {f.elapsed_ms.toFixed(0)} ms</span>
					</div>
					<div class="mt-0.5 text-xs break-words text-muted">{f.message}{f.client ? ` · client ${f.client}` : ''}</div>
				</li>
			{/each}
		</ul>
	{/if}
</Modal>
