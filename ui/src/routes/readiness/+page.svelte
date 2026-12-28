<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import type { Health, Incident, Parity, Readiness } from '#lib/diagnostics.ts';
	import { fmtInt, fmtPct, fmtTime } from '#lib/format.ts';

	let report = $state.raw<Readiness | null>(null);
	let loading = $state(false);
	async function refresh() {
		if (loading || document.hidden) return;
		loading = true;
		try { report = await api.readiness(); }
		catch { report = null; }
		finally { loading = false; }
	}
	onMount(() => {
		void refresh();
		const timer = setInterval(refresh, 5000);
		document.addEventListener('visibilitychange', refresh);
		return () => {
			clearInterval(timer);
			document.removeEventListener('visibilitychange', refresh);
		};
	});

	const verdict = { ready: 'Ready', degraded: 'Degraded', disabled: 'Disabled', unknown: 'Unknown' };
	const parityLabel: Record<Parity, string> = {
		match: 'Match', ttl_only: 'TTL only', mismatch: 'Answer mismatch', unknown: 'Unknown', disabled: 'Disabled'
	};
	const titles: Record<Incident['kind'], string> = {
		retry_storm: 'Retry storm', missing_peers: 'Missing peers',
		vrrp_transition: 'VRRP transition', servfail_burst: 'SERVFAIL burst', upstream_error: 'Upstream errors',
		upstream_latency: 'High upstream latency', provider: 'Provider unhealthy', peer: 'Peer health',
		drift: 'Configuration drift', rewrite_mismatch: 'Rewrite mismatch'
	};
	const timestamp = (ms: number) => new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
	const latency = (h: Health) => h.max_latency_ms == null ? '–' : `${h.max_latency_ms.toFixed(1)} ms`;
	const errors = (h: Health) => h.max_error_rate == null ? '–' : fmtPct(h.max_error_rate, 1);

	function detail({ kind, context: c, previous_vrrp }: Incident) {
		const h = c.health;
		switch (kind) {
			case 'vrrp_transition': return `${previous_vrrp ?? 'Unknown'} → ${c.vrrp ?? 'Unknown'}`;
			case 'retry_storm':
			case 'servfail_burst': return `${fmtInt(c.traffic.servfail)} SERVFAIL at onset`;
			case 'missing_peers': return 'Previously configured peer list was empty';
			case 'upstream_error': return `${h.all_down ? 'All down' : h.outage ? 'Upstream outage' : `${h.upstreams_failing} of ${h.upstreams} failing`} · peak error rate ${errors(h)}`;
			case 'upstream_latency': return `Peak latency ${latency(h)}`;
			case 'provider': return `${h.providers_unhealthy} of ${h.providers} unhealthy`;
			case 'peer': return `${c.peers_down} down · ${c.peers_unhealthy} unhealthy`;
			case 'drift': return `${c.peers_drifted} of ${c.peers_checked} peers out of sync`;
			case 'rewrite_mismatch': return 'Local answers differ across peers';
		}
	}
</script>

<PageHeader title="Readiness" sub="Passive failover checks · updates every 5 seconds">
	{#snippet actions()}
		<a class="btn" href="/upstreams">Upstreams</a>
		<a class="btn" href="/querylog?result=error">Query errors</a>
		<button class="btn" disabled={loading} onclick={refresh}>Refresh</button>
	{/snippet}
</PageHeader>

{#snippet parityBadge(status: Parity)}
	<span class="chip {status === 'match' ? 'bg-ok/12 text-ok' : status === 'mismatch' ? 'bg-block/12 text-block' : status === 'ttl_only' ? 'bg-warn/12 text-warn' : 'bg-panel2 text-muted'}">
		{parityLabel[status] ?? 'Unknown'}
	</span>
{/snippet}

{#snippet health(h: Health)}
	<span class:text-block={h.all_down}>{h.all_down ? 'All upstreams down' : h.upstreams ? `${fmtInt(h.upstreams_failing)}/${fmtInt(h.upstreams)} upstreams failing` : 'No upstreams reported'}</span>
	<span>{h.providers ? `${fmtInt(h.providers_unhealthy)}/${fmtInt(h.providers)} providers unhealthy` : 'No providers reported'}</span>
	<span>Peak latency {latency(h)}</span><span>Peak error rate {errors(h)}</span>
{/snippet}

{#snippet retryEvidence(c: Readiness['current'])}
	{@const r = c.retry}
	{#if r}
		<p class="mt-1 text-xs text-muted">
			{r.qps.toFixed(1)} QPS · {fmtInt(r.suppressed)} suppressed retries · {fmtInt(r.coalesced)} coalesced queries
			{#if r.timeout_pct != null} · {r.timeout_pct.toFixed(1)}% of upstream failures were timeouts{/if}
			{#if r.repeated_pairs != null} · {fmtInt(r.repeated_pairs)} repeated client/domain pairs{/if}
			{#if r.clients != null} · {fmtInt(r.clients)} clients{/if}
			{#if c.affected?.truncated} (partial log sample){/if}
			{#if r.outage} · <span class="text-block">Upstream outage</span>{/if}
		</p>
	{/if}
{/snippet}

{#if !report?.current}
	<p class="card text-sm text-muted" role="status">{loading ? 'Loading readiness…' : 'Readiness unavailable on this node. Check the server version or retry.'}</p>
{:else}
	{@const { current, parity, incidents, status } = report}
	<div class="grid gap-4 text-sm tabular-nums lg:grid-cols-2">
		<section class="card" aria-label="Current health">
			<div class="flex flex-wrap items-center gap-2">
				<h2 class="font-semibold">Current health</h2>
				<span class="chip {report.ready ? 'bg-ok/12 text-ok' : status === 'degraded' ? 'bg-block/12 text-block' : 'bg-panel2 text-muted'}">{verdict[status] ?? 'Unknown'}</span>
				<span class="ml-auto font-mono text-xs">VRRP {current.vrrp ?? 'unknown'}</span>
			</div>
			{#if current.sampled_at_ms}
				<p class="mt-1 text-xs text-muted">Sampled {timestamp(current.sampled_at_ms)}</p>
				<div class="my-3 grid gap-2 sm:grid-cols-2">{@render health(current.health)}</div>
				<p class="border-t border-line pt-3 text-xs text-muted">Traffic since {fmtTime(current.since_ms)}</p>
				<p class="mt-1">{fmtInt(current.traffic.servfail)} SERVFAIL · {fmtInt(current.traffic.local_success)} local successes · {fmtInt(current.traffic.external_success)} external successes</p>
				{@render retryEvidence(current)}
			{:else}<p class="mt-3 text-muted">Waiting for the first sample.</p>{/if}
		</section>
		<section class="card" aria-label="Peer parity">
			<div class="flex flex-wrap items-center gap-2"><h2 class="font-semibold">Peer parity</h2>{@render parityBadge(parity?.status ?? 'unknown')}</div>
			{#if parity?.checked_at_ms}
				<p class="mt-1 text-xs text-muted">Checked {timestamp(parity.checked_at_ms)} · {fmtInt(parity.patterns)} rewrite patterns · {fmtInt(parity.wildcards)} wildcards</p>
			{/if}
			{#if current.missing_peers}
				<p class="mt-2 text-warn">Missing peers. Check <code>cluster.peers</code> in <code>local.jsonc</code>.</p>
			{:else if current.peers_checked > 0}
				<p class="mt-2 text-xs">{current.peers_checked} checked · {current.peers_down} down · {current.peers_drifted} drifted · {current.peers_unhealthy} reported unhealthy</p>
			{/if}
			<ul class="mt-2 divide-y divide-line">
				{#each parity?.peers ?? [] as peer}
					<li class="py-2">
						<div class="flex flex-wrap items-center gap-2">
							<strong>Peer {peer.index + 1}</strong> {@render parityBadge(peer.status)}
							<span class:text-warn={peer.drift || !peer.reachable}>{peer.reachable ? 'Reachable' : 'Unreachable'} · {peer.drift == null ? 'Drift unknown' : peer.drift ? 'Config drift' : 'Config in sync'}</span>
						</div>
						<div class="mt-1 flex flex-wrap gap-x-3 text-xs text-muted">
							{#if peer.health?.outage}<span class="text-block">Upstream outage</span>{/if}
							{#if peer.health}{@render health(peer.health)}{:else}Health unknown{/if}
						</div>
					</li>
				{:else}<li class="text-muted">{parity?.status === 'disabled' ? 'Peer comparison is disabled.' : 'No peer checks reported.'}</li>{/each}
			</ul>
		</section>
	</div>
	<section class="card mt-4" aria-label="Incident timeline">
		<h2 class="text-sm font-semibold">Incident timeline</h2>
		<ol class="mt-3 divide-y divide-line text-sm tabular-nums">
			{#each incidents ?? [] as incident}
				{@const transition = incident.kind === 'vrrp_transition'}
				{@const affected = incident.context.affected}
				<li class="grid items-baseline gap-1 py-3 md:grid-cols-[10rem_1fr_auto] md:gap-3">
					<span class="text-xs text-muted">{timestamp(incident.started_at_ms)}</span>
					<div>
						<strong>{titles[incident.kind] ?? incident.kind}</strong> · {detail(incident)}
						{#if incident.kind === 'retry_storm'}
							{@render retryEvidence(incident.context)}
						{:else if incident.kind === 'servfail_burst'}
							<p class="mt-1 text-xs text-muted">
								{#if affected}Affected: {fmtInt(affected.domains)} domains · {fmtInt(affected.clients)} clients{affected.truncated ? ' (partial log sample)' : ''}
								{:else}Affected counts unavailable{/if}
							</p>
						{/if}
					</div>
					{#if !transition}
						{#if incident.recovered_at_ms != null}<span class="text-xs text-muted">Recovered {timestamp(incident.recovered_at_ms)}</span>
						{:else}<span class="text-xs font-medium text-warn">Open</span>{/if}
					{/if}
				</li>
			{:else}<li class="text-muted">{incidents ? 'No incidents recorded.' : 'Incident history unavailable.'}</li>{/each}
		</ol>
	</section>
{/if}
