<script lang="ts">
	import { ArrowRight, Check, Copy, Info, ShieldCheck } from '@lucide/svelte';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtDateTime, fmtInt } from '#lib/format.ts';
	import { fmtCertExpiry, isStamp, protocolBadgeClass, protocolBadgeLabel, shortStamp } from '#lib/dnscrypt.ts';
	import type { RecursorApiResp, UpstreamFailures, UpstreamRow, Upstreams } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import RecursorCard from '#lib/components/RecursorCard.svelte';
	import UpstreamHistory from '#lib/components/UpstreamHistory.svelte';
	import { ResolutionSnapshot } from '#lib/resolution.svelte.ts';
	import Efficiency from './Efficiency.svelte';
	import Modal from '#lib/components/Modal.svelte';

	let drawer = $state(false);
	let fails = $state<UpstreamFailures | null>(null);
	let failsFor = $state('');
	let failsTitle = $state('');
	let copiedKey = $state<string | null>(null);
	let copyTimer: ReturnType<typeof setTimeout> | undefined;

	async function copyStamp(value: string) {
		try {
			await navigator.clipboard.writeText(value);
			copiedKey = value;
			clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				if (copiedKey === value) copiedKey = null;
			}, 1600);
		} catch {
			app.notify('Could not copy to clipboard', 'err');
		}
	}

	async function openFailures(label: string, displayName?: string) {
		[failsFor, failsTitle, fails, drawer] = [label, displayName || label, null, true];
		try {
			const r = await api.upstreamFailures(label);
			if (failsFor === label) fails = r;
		} catch (e) {
			app.notify(errText(e), 'err');
			drawer = false;
		}
	}
	const kindTone: Record<string, string> = { timeout: 'bg-warn/12 text-warn', error: 'bg-block/12 text-block', servfail: 'bg-block/12 text-block', refused: 'bg-panel2 text-muted' };
	const qlogHref = (f: { qname: string }) => `/querylog?domain=${encodeURIComponent(f.qname.replace(/\.$/, ''))}`;

	let u = $state<Upstreams | null>(null);
	let recursor = $state<RecursorApiResp | null>(null);
	const diagnostics = new ResolutionSnapshot();
	async function load() {
		void diagnostics.refresh();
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

	const isRecursive = $derived(Boolean(recursor?.enabled || u?.mode === 'recursive'));
	const isRacing = $derived(!isRecursive && (u?.strategy === 'race_all' || u?.strategy === 'fastest_n'));
	const isQueried = (r: UpstreamRow) => r.latency_ms != null && r.queries > 0;
	// score = latency_ms x (1 + 5*errors + 5*timeouts + 3*divergence); lower is better.
	// Queried servers sort before unqueried ones so UNKNOWN_MS (1.0ms) does not outrank measured peers.
	const sortRows = (rows: UpstreamRow[]) =>
		[...rows].sort((a, b) => {
			const aq = isQueried(a) ? 0 : 1;
			const bq = isQueried(b) ? 0 : 1;
			if (aq !== bq) return aq - bq;
			return a.score - b.score;
		});

	const primaryRows = $derived(
		sortRows((u?.upstreams ?? []).filter((r) => (isRecursive ? r.role === 'primary' : !r.role || r.role === 'primary')))
	);
	const fallbackRows = $derived(
		sortRows((u?.upstreams ?? []).filter((r) => r.role === 'fallback' || (isRecursive && !r.role)))
	);
	const inactiveRows = $derived(sortRows((u?.upstreams ?? []).filter((r) => r.role === 'inactive')));
	const bestOf = (rows: UpstreamRow[]) => {
		const q = rows.filter(isQueried);
		return q.length ? Math.min(...q.map((r) => r.score)) : 0;
	};
	const primaryBest = $derived(bestOf(primaryRows));
	const fallbackBest = $derived(bestOf(fallbackRows));

	const ms = (n: number) => (n >= 100 ? n.toFixed(0) : n.toFixed(1));
	const penalty = (r: { score: number; latency_ms: number | null }) => (r.latency_ms ? r.score - r.latency_ms : 0);
	const pct = (n: number) => `${(n * 100).toFixed(n < 0.01 && n > 0 ? 2 : 1)}%`;
	function latencyBarTone(r: UpstreamRow): string {
		if (r.state === 'open' || r.score >= 150) return 'bg-block';
		if (r.state === 'half_open' || r.score >= 50) return 'bg-warn';
		return 'bg-ok';
	}
	function stampProps(r: UpstreamRow): string[] {
		const out: string[] = [];
		if (r.stamp_info?.no_log) out.push('No-Log');
		if (r.stamp_info?.no_filter) out.push('No-Filter');
		if (r.stamp_info?.dnssec) out.push('DNSSEC');
		if (r.stamp_info?.has_pins) out.push(r.stamp_info.pin_count > 1 ? `Pinned (${r.stamp_info.pin_count})` : 'Pinned');
		return out;
	}
	const pageSub = $derived.by(() => {
		if (isRecursive) {
			const base = 'recursive mode · built-in iterative resolver with DNSSEC';
			return fallbackRows.length && u ? `${base} · fallback strategy ${u.strategy}` : base;
		}
		if (u) {
			if (u.strategy === 'strict_order') {
				return 'strict order · configured priority';
			}
			return `strategy ${u.strategy} · ${fmtInt(u.divergence_total)} answer divergences seen · ranked by effective latency (lower is better)`;
		}
		return '';
	});
	const relayCount = $derived(u?.dnscrypt?.relays.length ?? 0);
</script>

<PageHeader title="Upstreams" sub={pageSub}>
	{#snippet actions()}<a class="btn" href="/cache">Manage cache</a>{/snippet}
</PageHeader>

{#if relayCount > 0}
	<div class="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ok/30 bg-ok/5 px-3.5 py-2 text-xs">
		<div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
			<span class="inline-flex items-center gap-1.5 font-medium text-ok">
				<ShieldCheck size={14} strokeWidth={1.75} class="shrink-0" aria-hidden="true" />
				Anonymized relays active ({relayCount})
			</span>
			{#if u?.dnscrypt?.require_anonymized}
				<span class="font-mono text-[11px] text-ok" title="Fail-closed: DNSCrypt upstreams will not fall back to direct connections">· fail-closed</span>
			{/if}
			{#if u?.dnscrypt?.cert_refresh_secs}
				<span class="font-mono text-[11px] text-muted">· cert refresh {Math.round(u.dnscrypt.cert_refresh_secs / 60)}m</span>
			{/if}
		</div>
		<a href="/settings" class="inline-flex items-center gap-1 font-medium text-accent hover:underline">
			Configure relays<ArrowRight size={12} strokeWidth={1.75} aria-hidden="true" />
		</a>
	</div>
{/if}

{#if recursor?.enabled && recursor.snapshot}
	<div class="mb-4">
		<RecursorCard {recursor} />
	</div>
{/if}

{#snippet upstreamCard(r: UpstreamRow, i: number, opts: { best: number; showRank: boolean; roleChip?: { label: string; cls: string }; dimmed?: boolean; showDivergence: boolean })}
	{@const queried = isQueried(r)}
	{@const titleText = r.display_name || (isStamp(r.upstream) ? shortStamp(r.upstream) : r.upstream)}
	{@const stampRow = isStamp(r.upstream) || Boolean(r.stamp_info) || Boolean(r.dnscrypt)}
	{@const subtitleAddr = r.dnscrypt?.resolver_addr || r.stamp_info?.addr || null}
	{@const certExpiry = r.dnscrypt ? fmtCertExpiry(r.dnscrypt.cert_ts_end) : null}
	{@const props = stampProps(r)}
	{@const hasSpecLine = Boolean(r.dnscrypt?.cipher_suite || r.dnscrypt?.active_relay || r.dnscrypt?.configured_relays.length || r.dnscrypt?.cert_serial != null || certExpiry || props.length || r.dnssec)}
	<div class="card {opts.dimmed ? 'opacity-70' : ''}">
		<div class="flex items-start justify-between gap-3">
			<div class="min-w-0 flex-1">
				<div class="flex items-center gap-2">
					<span
						class="led {r.state === 'closed' ? 'bg-ok' : r.state === 'open' ? 'bg-block' : 'bg-warn'}"
						title={r.state === 'closed' ? 'healthy' : r.state === 'open' ? 'circuit open' : 'half-open probe'}
						aria-hidden="true"
					></span>
					<div class="min-w-0 font-mono text-[13.5px] leading-snug font-medium break-all text-fg" title={r.upstream}>
						{#if opts.showRank && queried}<span class="mr-1.5 text-xs font-normal text-muted">#{i + 1}</span>{/if}{titleText}
					</div>
				</div>
				{#if stampRow && ((subtitleAddr && subtitleAddr !== titleText) || isStamp(r.upstream))}
					<div class="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-3.5 font-mono text-[11px] text-muted">
						{#if subtitleAddr && subtitleAddr !== titleText}
							<span>{subtitleAddr}</span>
						{/if}
						{#if isStamp(r.upstream)}
							<span class="truncate" title={r.upstream}>{shortStamp(r.upstream, 14, 6)}</span>
							<button
								type="button"
								class="inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 font-sans text-[11px] text-muted transition-colors hover:bg-panel2 hover:text-fg"
								title="Copy full DNS stamp"
								aria-label="Copy full DNS stamp"
								onclick={() => copyStamp(r.upstream)}
							>
								{#if copiedKey === r.upstream}
									<Check size={12} strokeWidth={1.75} class="text-ok" aria-hidden="true" />
									<span class="text-ok">Copied</span>
								{:else}
									<Copy size={12} strokeWidth={1.75} aria-hidden="true" />
								{/if}
							</button>
						{/if}
					</div>
				{/if}
			</div>

			<div class="flex shrink-0 flex-wrap items-center justify-end gap-2">
				{#if opts.roleChip}<span class="chip {opts.roleChip.cls}">{opts.roleChip.label}</span>{/if}
				{#if r.dnscrypt?.anonymized}
					<span
						class="inline-flex items-center gap-1 text-xs font-medium text-ok"
						title={r.dnscrypt.configured_relays.length ? `Configured relays: ${r.dnscrypt.configured_relays.length}` : 'Anonymized DNSCrypt routing active'}
					>
						<ShieldCheck size={13} strokeWidth={1.75} aria-hidden="true" />
						Anonymized
					</span>
				{:else if r.dnscrypt}
					<span class="chip bg-cache/12 text-cache">DNSCrypt</span>
				{:else if r.stamp_info}
					<span class="chip {protocolBadgeClass(r.stamp_info.protocol)}">
						{protocolBadgeLabel(r.stamp_info.protocol, true)}
					</span>
				{/if}
				{#if r.state !== 'closed'}
					<span class="chip {r.state === 'open' ? 'bg-block/12 text-block' : 'bg-warn/12 text-warn'}">
						{r.state === 'open' ? 'circuit open' : 'half-open probe'}
					</span>
				{/if}
			</div>
		</div>

		{#if hasSpecLine}
			<div class="mt-2 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 font-mono text-[11px] text-muted">
				{#if r.dnscrypt && !r.dnscrypt.last_error}
					{#if r.dnscrypt.cipher_suite}
						<span class="text-fg/90">{r.dnscrypt.cipher_suite}</span>
					{/if}
					{#if r.dnscrypt.anonymized && r.dnscrypt.active_relay}
						<span aria-hidden="true">·</span>
						<span>via {r.dnscrypt.active_relay}</span>
					{:else if r.dnscrypt.anonymized && r.dnscrypt.configured_relays.length}
						<span aria-hidden="true">·</span>
						<span>{r.dnscrypt.configured_relays.length} {r.dnscrypt.configured_relays.length === 1 ? 'relay' : 'relays'}</span>
					{/if}
					{#if r.dnscrypt.cert_serial != null}
						<span aria-hidden="true">·</span>
						<span class="tabular-nums" title="Active DNSCrypt resolver certificate serial">cert #{r.dnscrypt.cert_serial}</span>
					{/if}
					{#if certExpiry}
						<span aria-hidden="true">·</span>
						<span
							class="tabular-nums {certExpiry.expired ? 'font-medium text-block' : certExpiry.soon ? 'text-warn' : ''}"
							title={r.dnscrypt.cert_ts_end ? `Expires ${fmtDateTime(r.dnscrypt.cert_ts_end)}` : undefined}
						>
							{certExpiry.text}
						</span>
					{/if}
					{#if r.dnscrypt.require_anonymized}
						<span aria-hidden="true">·</span>
						<span class="text-ok">fail-closed</span>
					{/if}
				{/if}

				{#each props as prop, idx (prop)}
					{#if idx > 0 || (r.dnscrypt && !r.dnscrypt.last_error && (r.dnscrypt.cipher_suite || r.dnscrypt.active_relay || r.dnscrypt.configured_relays.length || r.dnscrypt.cert_serial != null || certExpiry))}
						<span aria-hidden="true">·</span>
					{/if}
					<span>{prop}</span>
				{/each}

				{#if r.dnssec}
					{#if props.length > 0 || (r.dnscrypt && !r.dnscrypt.last_error && (r.dnscrypt.cipher_suite || r.dnscrypt.active_relay || r.dnscrypt.configured_relays.length || r.dnscrypt.cert_serial != null || certExpiry))}
						<span aria-hidden="true">·</span>
					{/if}
					<span
						class={r.dnssec.validates ? 'text-ok' : r.dnssec.validates === false ? 'font-medium text-block' : 'text-muted'}
						title={r.dnssec.detail}
					>
						{r.dnssec.validates ? 'DNSSEC ok' : r.dnssec.validates === false ? (r.dnssec.regressed ? 'DNSSEC lost' : 'no DNSSEC') : 'DNSSEC ?'}
					</span>
				{/if}
			</div>
		{/if}

		{#if r.dnscrypt?.last_error}
			<div class="mt-2 rounded-md border border-warn/35 border-l-2 border-l-warn bg-warn/8 px-2.5 py-1.5 text-xs text-warn">
				<span class="font-medium">Handshake error:</span> {r.dnscrypt.last_error}
			</div>
		{/if}

		<div class="mt-3">
			<div class="flex items-center justify-between text-xs text-muted">
				<span class="inline-flex items-center gap-1" title="EWMA latency inflated by error, timeout and divergence rates. Lower is better; fastest_n prefers the lowest.">
					effective latency <Info size={11} strokeWidth={1.75} class="text-muted/80" aria-hidden="true" />
				</span>
				<span class="font-mono text-[11.5px] text-fg tabular-nums">{queried ? `${ms(r.score)}ms${penalty(r) >= 0.05 ? ` (+${ms(penalty(r))}ms)` : ''}` : '–'}</span>
			</div>
			<div class="mt-1.5 h-[3px] w-full overflow-hidden rounded-full bg-panel2">
				<div
					class="h-full rounded-full {latencyBarTone(r)}"
					style="width: {queried && r.score > 0 && opts.best > 0 ? Math.max(4, Math.min(100, (opts.best / r.score) * 100)) : 0}%"
				></div>
			</div>
		</div>

		<dl class="mt-3 grid grid-cols-3 gap-x-4 gap-y-2.5 border-t border-line pt-3 text-xs">
			<div>
				<dt class="text-muted">latency</dt>
				<dd class="mt-0.5 font-mono text-[15px] leading-tight font-semibold text-fg tabular-nums">{r.latency_ms == null ? '–' : `${ms(r.latency_ms)}ms`}</dd>
			</div>
			<div>
				<dt class="text-muted">errors</dt>
				<dd class="mt-0.5">
					<button
						type="button"
						class="cursor-pointer font-mono text-[15px] leading-tight font-semibold tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg {r.error_rate > 0.05 ? 'text-block' : 'text-fg'}"
						title="Show recent failures"
						onclick={() => openFailures(r.upstream, r.display_name)}
					>{pct(r.error_rate)}</button>
				</dd>
			</div>
			<div>
				<dt class="text-muted">timeouts</dt>
				<dd class="mt-0.5">
					<button
						type="button"
						class="cursor-pointer font-mono text-[15px] leading-tight font-semibold text-fg tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg"
						title="Show recent failures"
						onclick={() => openFailures(r.upstream, r.display_name)}
					>{pct(r.timeout_rate)}</button>
				</dd>
			</div>
			<div>
				<dt class="text-muted">queries</dt>
				<dd class="mt-0.5 font-mono text-[12.5px] text-fg tabular-nums">{fmtInt(r.queries)}</dd>
			</div>
			<div>
				<dt class="text-muted">failures</dt>
				<dd class="mt-0.5">
					<button
						type="button"
						class="cursor-pointer font-mono text-[12.5px] text-fg tabular-nums underline decoration-dotted underline-offset-4 hover:text-fg"
						data-testid="failures-btn"
						title="Show recent failures"
						onclick={() => openFailures(r.upstream, r.display_name)}
					>{fmtInt(r.failures)}{r.consecutive_failures ? ` (${r.consecutive_failures} in a row)` : ''}</button>
				</dd>
			</div>
			<div>
				<dt class="text-muted">ejections</dt>
				<dd class="mt-0.5 font-mono text-[12.5px] text-fg tabular-nums">{fmtInt(r.ejections)}</dd>
			</div>
			{#if opts.showDivergence}
				<div class="col-span-3 border-t border-line/60 pt-2">
					<dt class="text-muted">divergence</dt>
					<dd class="mt-0.5 font-mono text-[12px] text-fg tabular-nums">{pct(r.divergence_rate)} · {fmtInt(r.divergences)} answers differed from peers</dd>
				</div>
			{:else if r.divergences > 0}
				<div class="col-span-3 border-t border-line/60 pt-2 text-muted">
					<dt>divergence</dt>
					<dd class="mt-0.5 font-mono text-[12px] tabular-nums">{pct(r.divergence_rate)} · {fmtInt(r.divergences)} answers differed from peers</dd>
				</div>
			{/if}
		</dl>
	</div>
{/snippet}

{#if primaryRows.length}
	<div class="grid gap-4 md:grid-cols-2">
		{#each primaryRows as r, i (r.upstream)}
			{@render upstreamCard(r, i, { best: primaryBest, showRank: true, showDivergence: isRacing })}
		{/each}
	</div>
{/if}

{#if fallbackRows.length}
	<section class={primaryRows.length ? 'mt-6' : ''}>
		<div class="mb-3">
			<h2 class="text-[15px] font-semibold tracking-tight text-fg">Fallback upstreams</h2>
			<p class="text-xs text-muted">
				{isRecursive ? 'Only used if recursive resolution fails.' : 'Only used if all primary upstreams fail.'}
			</p>
		</div>
		<div class="grid gap-4 md:grid-cols-2">
			{#each fallbackRows as r, i (r.upstream)}
				{@render upstreamCard(r, i, {
					best: fallbackBest,
					showRank: false,
					roleChip: { label: 'fallback', cls: 'bg-warn/12 text-warn' },
					showDivergence: false
				})}
			{/each}
		</div>
	</section>
{/if}

{#if inactiveRows.length}
	<section class={primaryRows.length || fallbackRows.length ? 'mt-6' : ''}>
		<div class="mb-3">
			<h2 class="text-[15px] font-semibold tracking-tight text-fg">Configured upstream servers</h2>
			<p class="text-xs text-muted">Unused for default traffic while recursive mode is active.</p>
		</div>
		<div class="grid gap-4 md:grid-cols-2">
			{#each inactiveRows as r, i (r.upstream)}
				{@render upstreamCard(r, i, {
					best: 0,
					showRank: false,
					roleChip: { label: 'inactive in recursive mode', cls: 'bg-panel2 text-muted' },
					dimmed: true,
					showDivergence: false
				})}
			{/each}
		</div>
	</section>
{/if}

{#if !primaryRows.length && !fallbackRows.length && !inactiveRows.length && !isRecursive && u}
	<div class="card text-sm text-muted">No upstream forwarders configured.</div>
{/if}

{#if diagnostics.data?.upstream}
	<Efficiency data={diagnostics.data.upstream} />
{:else if diagnostics.data !== undefined}
	<p class="mt-4 text-xs text-muted">Upstream diagnostics unavailable on this node.</p>
{/if}

<UpstreamHistory live={u} {recursor} />

<Modal bind:open={drawer} title={`Recent failures · ${failsTitle}`} wide>
	{#if !fails}
		<div class="h-24 animate-pulse rounded-lg bg-panel2"></div>
	{:else if fails.failures.length === 0}
		<p class="text-sm text-muted" data-testid="failures-empty">No failures recorded since start.</p>
	{:else}
		<p class="mb-2 font-mono text-xs text-muted">Last {fails.failures.length} (max 50, newest first, kept in memory since start)</p>
		<ul class="divide-y divide-line text-sm" data-testid="failures-list">
			{#each fails.failures as f, i (i)}
				<li class="py-2">
					<div class="flex flex-wrap items-center gap-2">
						<span class="chip {kindTone[f.kind] ?? ''}">{f.kind}</span>
						<a class="min-w-0 font-mono text-xs break-all hover:underline" href={qlogHref(f)}>{f.qname} <span class="text-muted">{f.qtype}</span></a>
						<span class="ml-auto font-mono text-xs whitespace-nowrap text-muted tabular-nums">{new Date(f.ts).toLocaleTimeString()} · {f.elapsed_ms.toFixed(0)} ms</span>
					</div>
					<div class="mt-0.5 text-xs break-words text-muted">{f.message}{f.client ? ` · client ${f.client}` : ''}</div>
				</li>
			{/each}
		</ul>
	{/if}
</Modal>
