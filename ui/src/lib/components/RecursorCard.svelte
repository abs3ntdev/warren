<script lang="ts">
	import { fmtAgo, fmtCompact, fmtDateTime, fmtInt } from '#lib/format.ts';
	import type { RecursorApiResp } from '#lib/types.ts';

	let {
		recursor,
		compact = false
	}: {
		recursor: RecursorApiResp | null;
		compact?: boolean;
	} = $props();

	const snap = $derived(recursor?.enabled ? recursor.snapshot : null);
	const hitPct = $derived(
		recursor?.cache_hit_ratio != null ? `${(recursor.cache_hit_ratio * 100).toFixed(1)}%` : '–'
	);
	const primeTotal = $derived(snap ? snap.prime_ok + snap.prime_failed || snap.roots : 0);
	const ipv4OnlyActive = $derived(
		snap != null && Boolean(snap.ipv4_only_mode) && snap.ipv4_only_mode !== 'off'
	);
	const lastPrimed = $derived(snap ? (snap.last_primed_unix ?? snap.primed_at_unix) : null);
	const showOutboundLimit = $derived(
		snap != null && ((snap.max_outbound_qps ?? 0) > 0 || (snap.outbound_rate_limited ?? 0) > 0)
	);
	const showReprimes = $derived(snap != null && (snap.reprime_count ?? 0) > 0);
</script>

{#if recursor?.enabled && snap}
	<div class="card space-y-3" data-testid="recursor-card">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex flex-wrap items-center gap-1.5">
				<h3 class="label mr-1">Built-in Recursor</h3>
				<span class="chip bg-accent/15 text-accent">Recursive</span>
				<span class="chip {snap.dnssec ? 'bg-accent/15 text-accent' : 'bg-panel2 text-muted'}">
					{snap.dnssec ? 'DNSSEC on' : 'DNSSEC off'}
				</span>
				{#if snap.opportunistic_encryption}
					<span
						class="chip bg-accent/15 text-accent tabular-nums"
						title="Opportunistic encryption (ADoT/ADoQ, RFC 9539) enabled for authoritative nameservers"
					>
						ADoT/ADoQ{(snap.encrypted_nameservers ?? 0) > 0 ? ` · ${fmtInt(snap.encrypted_nameservers)} NS` : ''}
					</span>
				{/if}
				{#if snap.case_randomization}
					<span class="chip bg-cache/15 text-cache" title="0x20 bit case randomization active on UDP queries">
						0x20
					</span>
				{/if}
				{#if snap.qname_minimization}
					<span class="chip bg-panel2 text-muted" title="QNAME minimization mode">
						QNAME: {snap.qname_minimization}
					</span>
				{/if}
				{#if ipv4OnlyActive}
					<span class="chip bg-warn/15 text-warn" title="Recursor IPv4-only transport mode">
						IPv4-only ({snap.ipv4_only_mode})
					</span>
				{/if}
				{#if snap.primed}
					<span
						class="chip bg-cache/15 text-cache tabular-nums"
						title={lastPrimed ? `Primed ${fmtAgo(lastPrimed)} (${fmtDateTime(lastPrimed)})` : 'Root servers primed'}
					>
						Primed ({snap.prime_ok}/{primeTotal} in {snap.prime_elapsed_ms}ms)
					</span>
				{:else}
					<span class="chip bg-warn/15 text-warn">Priming…</span>
				{/if}
			</div>
			{#if compact}
				<a href="/upstreams" class="text-xs text-accent hover:underline">details →</a>
			{/if}
		</div>

		{#if compact}
			<dl class="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4 lg:grid-cols-6">
				<div>
					<dt class="text-muted">Recursive queries</dt>
					<dd class="mt-0.5 text-base font-semibold tabular-nums" title={fmtInt(snap.queries_total)}>
						{fmtCompact(snap.queries_total)}
					</dd>
				</div>
				<div>
					<dt class="text-muted" title="Share of DNS queries served from Warren's front-end response cache">Resolver cache hit ⓘ</dt>
					<dd class="mt-0.5 text-base font-semibold text-cache tabular-nums">{hitPct}</dd>
				</div>
				<div>
					<dt class="text-muted">DNSSEC secure</dt>
					<dd class="mt-0.5 text-base font-semibold text-accent tabular-nums">{fmtInt(snap.dnssec_secure)}</dd>
				</div>
				<div>
					<dt class="text-muted">DNSSEC insecure</dt>
					<dd class="mt-0.5 text-base font-semibold tabular-nums">{fmtInt(snap.dnssec_insecure)}</dd>
				</div>
				<div>
					<dt class="text-muted">Bogus rejected</dt>
					<dd class="mt-0.5 text-base font-semibold tabular-nums {snap.dnssec_bogus > 0 ? 'text-block' : 'text-muted'}">
						{fmtInt(snap.dnssec_bogus)}
					</dd>
				</div>
				<div>
					<dt class="text-muted">Timeouts / Errors</dt>
					<dd class="mt-0.5 text-base font-semibold tabular-nums">
						<span class={snap.timeouts > 0 ? 'text-warn' : 'text-muted'}>{fmtInt(snap.timeouts)}</span>
						<span class="text-muted"> / </span>
						<span class={snap.errors > 0 ? 'text-block' : 'text-muted'}>{fmtInt(snap.errors)}</span>
					</dd>
				</div>
			</dl>
		{:else}
			<dl class="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3 lg:grid-cols-5">
				<div class="rounded-lg border border-line bg-panel2/40 p-2.5">
					<dt class="text-muted">Recursive queries</dt>
					<dd class="mt-1 text-lg font-semibold tabular-nums">{fmtInt(snap.queries_total)}</dd>
				</div>
				<div class="rounded-lg border border-line bg-panel2/40 p-2.5">
					<dt class="text-muted" title="Share of DNS queries served from Warren's front-end response cache">Resolver cache hit ⓘ</dt>
					<dd class="mt-1 text-lg font-semibold text-cache tabular-nums">{hitPct}</dd>
				</div>
				<div class="rounded-lg border border-line bg-panel2/40 p-2.5">
					<dt class="text-muted">DNSSEC secure</dt>
					<dd class="mt-1 text-lg font-semibold text-accent tabular-nums">{fmtInt(snap.dnssec_secure)}</dd>
				</div>
				<div class="rounded-lg border border-line bg-panel2/40 p-2.5">
					<dt class="text-muted">DNSSEC insecure</dt>
					<dd class="mt-1 text-lg font-semibold tabular-nums">{fmtInt(snap.dnssec_insecure)}</dd>
				</div>
				<div class="rounded-lg border border-line bg-panel2/40 p-2.5">
					<dt class="text-muted">Bogus rejected</dt>
					<dd class="mt-1 text-lg font-semibold tabular-nums {snap.dnssec_bogus > 0 ? 'text-block' : 'text-muted'}">
						{fmtInt(snap.dnssec_bogus)}
					</dd>
				</div>
			</dl>

			<div class="grid gap-3 border-t border-line pt-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
				<div class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5">
					<span class="text-muted">DS fallback</span>
					<span class="font-mono font-medium tabular-nums">{fmtInt(snap.dnssec_ds_fallback)}</span>
				</div>
				<div class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5">
					<span class="text-muted">CNAME revalidated</span>
					<span class="font-mono font-medium tabular-nums">{fmtInt(snap.cname_revalidated)}</span>
				</div>
				<div class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5">
					<span class="text-muted">Timeouts</span>
					<span class="font-mono font-medium tabular-nums {snap.timeouts > 0 ? 'text-warn' : 'text-muted'}">
						{fmtInt(snap.timeouts)}
					</span>
				</div>
				<div class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5">
					<span class="text-muted">Errors</span>
					<span class="font-mono font-medium tabular-nums {snap.errors > 0 ? 'text-block' : 'text-muted'}">
						{fmtInt(snap.errors)}
					</span>
				</div>
				{#if showOutboundLimit}
					<div
						class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5"
						title={snap.max_outbound_qps > 0 ? `Outbound query cap: ${fmtInt(snap.max_outbound_qps)} qps` : 'Outbound recursive queries rate-limited'}
					>
						<span class="text-muted">Outbound limited</span>
						<span class="font-mono font-medium tabular-nums {snap.outbound_rate_limited > 0 ? 'text-warn' : 'text-muted'}">
							{fmtInt(snap.outbound_rate_limited)}
						</span>
					</div>
				{/if}
				{#if showReprimes}
					<div
						class="flex items-center justify-between rounded-lg bg-panel2/30 px-2.5 py-1.5"
						title={snap.reprime_interval_secs > 0 ? `Periodic root re-priming every ${fmtInt(snap.reprime_interval_secs)}s` : 'Root re-prime count'}
					>
						<span class="text-muted">Re-primes</span>
						<span class="font-mono font-medium tabular-nums">{fmtInt(snap.reprime_count)}</span>
					</div>
				{/if}
			</div>

			<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
				<div class="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
					<span>Caches:</span>
					<span>NS <span class="font-mono text-fg">{fmtInt(snap.ns_cache_size)}</span></span>
					<span>Records <span class="font-mono text-fg">{fmtInt(snap.record_cache_size)}</span></span>
					<span>Validation <span class="font-mono text-fg">{fmtInt(snap.validation_cache_size)}</span></span>
					<span>Roots <span class="font-mono text-fg">{fmtInt(snap.roots)}</span></span>
				</div>
				{#if lastPrimed}
					<span title={fmtDateTime(lastPrimed)}>Primed {fmtAgo(lastPrimed)}</span>
				{/if}
			</div>
		{/if}
	</div>
{/if}
