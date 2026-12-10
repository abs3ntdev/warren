<script lang="ts">
	import { ArrowRight, Info } from '@lucide/svelte';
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
	<div class="card overflow-hidden p-0" data-testid="recursor-card">
		<div class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3">
			<div class="flex flex-wrap items-center gap-2">
				<span class="led {snap.primed ? 'bg-ok' : 'bg-warn'}" aria-hidden="true"></span>
				<h3 class="text-[13px] font-semibold tracking-tight text-fg">Built-in recursor</h3>
				<span class="text-line-strong" aria-hidden="true">·</span>
				{#if snap.primed}
					<span
						class="font-mono text-xs text-muted tabular-nums"
						title={lastPrimed ? `Primed ${fmtAgo(lastPrimed)} (${fmtDateTime(lastPrimed)})` : 'Root servers primed'}
					>
						Primed · {snap.prime_ok}/{primeTotal} in {snap.prime_elapsed_ms}ms
					</span>
				{:else}
					<span class="font-mono text-xs text-warn">Priming…</span>
				{/if}
			</div>

			<div class="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px] text-muted">
				<span class={snap.dnssec ? 'text-ok' : 'text-muted'}>
					{snap.dnssec ? 'DNSSEC on' : 'DNSSEC off'}
				</span>
				{#if snap.opportunistic_encryption}
					<span aria-hidden="true">·</span>
					<span
						class="text-ok tabular-nums"
						title="Opportunistic encryption (ADoT/ADoQ, RFC 9539) enabled for authoritative nameservers"
					>
						ADoT{(snap.encrypted_nameservers ?? 0) > 0 ? ` ${fmtInt(snap.encrypted_nameservers)} NS` : ' on'}
					</span>
				{/if}
				{#if snap.qname_minimization}
					<span aria-hidden="true">·</span>
					<span title="QNAME minimization mode">QNAME {snap.qname_minimization}</span>
				{/if}
				<span aria-hidden="true">·</span>
				<span
					class={snap.case_randomization ? 'text-ok' : 'text-muted'}
					title="0x20 bit case randomization on UDP queries"
				>
					0x20 {snap.case_randomization ? 'on' : 'off'}
				</span>
				{#if ipv4OnlyActive}
					<span aria-hidden="true">·</span>
					<span class="text-warn" title="Recursor IPv4-only transport mode">IPv4-only ({snap.ipv4_only_mode})</span>
				{/if}
				{#if compact}
					<span aria-hidden="true">·</span>
					<a href="/upstreams" class="inline-flex items-center gap-1 font-sans text-xs font-medium text-accent hover:underline">
						details<ArrowRight size={12} strokeWidth={1.75} aria-hidden="true" />
					</a>
				{/if}
			</div>
		</div>

		{#if compact}
			<dl class="grid grid-cols-2 divide-y divide-line border-t border-line text-xs sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0">
				<div class="px-4 py-3">
					<dt class="label">Recursive queries</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight tabular-nums" title={fmtInt(snap.queries_total)}>
						{fmtCompact(snap.queries_total)}
					</dd>
				</div>
				<div class="px-4 py-3">
					<dt class="label inline-flex items-center gap-1" title="Share of DNS queries served from Warren's front-end response cache">
						Resolver cache hit <Info size={12} strokeWidth={1.75} class="text-muted/80" aria-hidden="true" />
					</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight text-cache tabular-nums">{hitPct}</dd>
				</div>
				<div class="px-4 py-3">
					<dt class="label">DNSSEC secure</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight text-ok tabular-nums">{fmtInt(snap.dnssec_secure)}</dd>
				</div>
				<div class="px-4 py-3">
					<dt class="label">DNSSEC insecure</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight tabular-nums">{fmtInt(snap.dnssec_insecure)}</dd>
				</div>
				<div class="px-4 py-3">
					<dt class="label">Bogus rejected</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight tabular-nums {snap.dnssec_bogus > 0 ? 'text-block' : 'text-muted'}">
						{fmtInt(snap.dnssec_bogus)}
					</dd>
				</div>
				<div class="px-4 py-3">
					<dt class="label">Timeouts / Errors</dt>
					<dd class="mt-1 font-mono text-lg leading-none font-semibold tracking-tight tabular-nums">
						<span class={snap.timeouts > 0 ? 'text-warn' : 'text-muted'}>{fmtInt(snap.timeouts)}</span>
						<span class="text-muted"> / </span>
						<span class={snap.errors > 0 ? 'text-block' : 'text-muted'}>{fmtInt(snap.errors)}</span>
					</dd>
				</div>
			</dl>
		{:else}
			<dl class="grid grid-cols-2 divide-y divide-line border-y border-line text-xs sm:grid-cols-3 lg:grid-cols-5 lg:divide-x lg:divide-y-0">
				<div class="px-4 py-3.5">
					<dt class="label">Recursive queries</dt>
					<dd class="mt-1.5 font-mono text-xl leading-none font-semibold tracking-tight tabular-nums">{fmtInt(snap.queries_total)}</dd>
				</div>
				<div class="px-4 py-3.5">
					<dt class="label inline-flex items-center gap-1" title="Share of DNS queries served from Warren's front-end response cache">
						Resolver cache hit <Info size={12} strokeWidth={1.75} class="text-muted/80" aria-hidden="true" />
					</dt>
					<dd class="mt-1.5 font-mono text-xl leading-none font-semibold tracking-tight text-cache tabular-nums">{hitPct}</dd>
				</div>
				<div class="px-4 py-3.5">
					<dt class="label">DNSSEC secure</dt>
					<dd class="mt-1.5 font-mono text-xl leading-none font-semibold tracking-tight text-ok tabular-nums">{fmtInt(snap.dnssec_secure)}</dd>
				</div>
				<div class="px-4 py-3.5">
					<dt class="label">DNSSEC insecure</dt>
					<dd class="mt-1.5 font-mono text-xl leading-none font-semibold tracking-tight tabular-nums">{fmtInt(snap.dnssec_insecure)}</dd>
				</div>
				<div class="px-4 py-3.5">
					<dt class="label">Bogus rejected</dt>
					<dd class="mt-1.5 font-mono text-xl leading-none font-semibold tracking-tight tabular-nums {snap.dnssec_bogus > 0 ? 'text-block' : 'text-muted'}">
						{fmtInt(snap.dnssec_bogus)}
					</dd>
				</div>
			</dl>

			<div class="flex flex-wrap items-center justify-between gap-x-6 gap-y-1.5 px-4 py-2.5 font-mono text-[12px] text-muted tabular-nums">
				<div class="flex flex-wrap items-center gap-x-4 gap-y-1">
					<span>DS fallback <span class="text-fg">{fmtInt(snap.dnssec_ds_fallback)}</span></span>
					<span>CNAME reval <span class="text-fg">{fmtInt(snap.cname_revalidated)}</span></span>
					<span>Timeouts <span class={snap.timeouts > 0 ? 'text-warn' : 'text-fg'}>{fmtInt(snap.timeouts)}</span></span>
					<span>Errors <span class={snap.errors > 0 ? 'text-block' : 'text-fg'}>{fmtInt(snap.errors)}</span></span>
					{#if showOutboundLimit}
						<span title={snap.max_outbound_qps > 0 ? `Outbound query cap: ${fmtInt(snap.max_outbound_qps)} qps` : 'Outbound recursive queries rate-limited'}>
							Outbound limited <span class={snap.outbound_rate_limited > 0 ? 'text-warn' : 'text-fg'}>{fmtInt(snap.outbound_rate_limited)}</span>
						</span>
					{/if}
					{#if showReprimes}
						<span title={snap.reprime_interval_secs > 0 ? `Periodic root re-priming every ${fmtInt(snap.reprime_interval_secs)}s` : 'Root re-prime count'}>
							Re-primes <span class="text-fg">{fmtInt(snap.reprime_count)}</span>
						</span>
					{/if}
				</div>

				<div class="flex flex-wrap items-center gap-x-3 gap-y-1">
					<span>NS cache <span class="text-fg">{fmtInt(snap.ns_cache_size)}</span></span>
					<span>Records <span class="text-fg">{fmtInt(snap.record_cache_size)}</span></span>
					<span>Validation <span class="text-fg">{fmtInt(snap.validation_cache_size)}</span></span>
					<span>Roots <span class="text-fg">{fmtInt(snap.roots)}</span></span>
					{#if lastPrimed}
						<span class="text-muted/80" title={fmtDateTime(lastPrimed)}>· Primed {fmtAgo(lastPrimed)}</span>
					{/if}
				</div>
			</div>
		{/if}
	</div>
{/if}
