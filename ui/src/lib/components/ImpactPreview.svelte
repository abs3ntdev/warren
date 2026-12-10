<script lang="ts">
	// "What would this break?": runs an impact job for `req`, shows progress (cancel), then the
	// result with per-domain and per-device tables. "Allow" on a newly blocked domain adds it as an
	// exception and re-runs the preview; `onapply` hands the final exceptions to the caller.
	import { X } from '@lucide/svelte';
	import { app, errText } from '../stores.svelte';
	import { fmtInt } from '../format';
	import { describe, finished, impactApi, type ImpactJob, type ImpactReq } from '../impact';
	import Modal from './Modal.svelte';

	let {
		open = $bindable(false),
		req,
		applyLabel = 'Enable',
		onapply
	}: { open: boolean; req: ImpactReq | null; applyLabel?: string; onapply?: (exceptions: string[]) => void | Promise<void> } = $props();

	let job = $state<ImpactJob | null>(null);
	let exceptions = $state<string[]>([]);
	let days = $state(7);
	let tab = $state<'domains' | 'devices'>('domains');
	let applying = $state(false);
	let gen = 0;
	let activeJobId: string | null = null;

	function cancelInFlight() {
		if (!activeJobId) return;
		const id = activeJobId;
		activeJobId = null;
		impactApi.cancel(id).catch(() => {});
	}

	async function run(fresh = false) {
		if (!req) return;
		cancelInFlight();
		const my = ++gen;
		job = null;
		try {
			let j = await impactApi.start({ ...req, days, exceptions, fresh });
			if (my !== gen || !open) {
				if (!finished(j.state)) impactApi.cancel(j.id).catch(() => {});
				return;
			}
			job = j;
			activeJobId = finished(j.state) ? null : j.id;
			while (!finished(j.state) && my === gen && open) {
				await new Promise((r) => setTimeout(r, 400));
				if (my !== gen || !open) {
					cancelInFlight();
					return;
				}
				j = await impactApi.get(j.id);
				if (my !== gen || !open) {
					if (!finished(j.state)) impactApi.cancel(j.id).catch(() => {});
					return;
				}
				job = j;
				activeJobId = finished(j.state) ? null : j.id;
			}
		} catch (e) {
			if (my === gen) app.notify(errText(e), 'err');
		}
	}

	let last = '';
	$effect(() => {
		const key = open && req ? JSON.stringify(req) : '';
		if (key && key !== last) {
			exceptions = [...(req?.exceptions ?? [])];
			run();
		}
		if (!open) {
			gen++;
			cancelInFlight();
		}
		last = key;
	});

	$effect(() => () => {
		gen++;
		cancelInFlight();
	});

	async function cancel() {
		if (!job) return;
		const id = job.id;
		activeJobId = null;
		gen++;
		job = await impactApi.cancel(id).catch(() => job);
	}
	function allow(domain: string) {
		if (!exceptions.includes(domain)) exceptions = [...exceptions, domain];
		run();
	}
	function unallow(domain: string) {
		exceptions = exceptions.filter((d) => d !== domain);
		run();
	}
	async function apply() {
		applying = true;
		try {
			await onapply?.(exceptions);
			open = false;
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			applying = false;
		}
	}

	const r = $derived(job?.state === 'done' ? job.result : undefined);
	const pct = $derived(job?.progress.pairs_total ? Math.min(100, Math.round((100 * job.progress.pairs_done) / job.progress.pairs_total)) : null);
	const who = (ip: string, name: string | null) => name ?? app.deviceName(ip) ?? ip;
</script>

<Modal bind:open title={req ? `Preview impact: ${describe(req)}` : 'Preview impact'} wide>
	<div class="space-y-4" data-testid="impact">
		<div class="flex flex-wrap items-center gap-2 text-sm">
			<label class="flex items-center gap-1.5">
				Replay last
				<select class="input py-1" bind:value={days} onchange={() => run()} aria-label="History window">
					{#each [1, 7, 14, 30] as d (d)}<option value={d}>{d} day{d > 1 ? 's' : ''}</option>{/each}
				</select>
			</label>
			{#if job?.cached}<span class="chip bg-panel2" title="Same request on an unchanged table: cached result">cached</span>{/if}
			<button class="btn ml-auto py-1 text-xs" disabled={!!job && !finished(job.state)} onclick={() => run(true)}>↻ Re-run</button>
		</div>

		{#if !job || !finished(job.state)}
			<div class="card" data-testid="impact-progress">
				<p class="mb-2 text-sm">
					{#if !job || job.state === 'queued'}Starting…{:else if job.state === 'fetching'}Downloading and compiling the list…{:else}Replaying history… {fmtInt(job.progress.pairs_done)}{#if job.progress.pairs_total} / {fmtInt(job.progress.pairs_total)}{/if} client/name pairs{/if}
				</p>
				<div class="h-1.5 overflow-hidden rounded bg-panel2"><div class="h-full bg-accent transition-all {pct == null ? 'w-1/3 animate-pulse' : ''}" style={pct == null ? '' : `width: ${pct}%`}></div></div>
				{#if job}<button class="btn mt-3 py-1 text-xs" onclick={cancel}>Cancel</button>{/if}
			</div>
		{:else if job.state === 'failed'}
			<p class="text-sm text-block" data-testid="impact-error">⚠ {job.error}</p>
		{:else if job.state === 'cancelled'}
			<p class="text-sm text-muted">Cancelled.</p>
		{:else if r}
			<div class="grid gap-2 sm:grid-cols-3">
				<div class="card p-3">
					<div class="text-xs text-muted uppercase">Newly blocked</div>
					<div class="text-xl font-semibold text-block tabular-nums" data-testid="impact-blocked">{fmtInt(r.newly_blocked.queries)}</div>
					<div class="text-xs text-muted">queries · {fmtInt(r.newly_blocked.domains)} domains · {fmtInt(r.newly_blocked.clients)} devices</div>
				</div>
				<div class="card p-3">
					<div class="text-xs text-muted uppercase">Newly unblocked</div>
					<div class="text-xl font-semibold text-ok tabular-nums" data-testid="impact-unblocked">{fmtInt(r.newly_unblocked.queries)}</div>
					<div class="text-xs text-muted">queries · {fmtInt(r.newly_unblocked.domains)} domains · {fmtInt(r.newly_unblocked.clients)} devices</div>
				</div>
				<div class="card p-3">
					<div class="text-xs text-muted uppercase">Replayed</div>
					<div class="text-xl font-semibold tabular-nums">{fmtInt(r.queries_scanned)}</div>
					<div class="text-xs text-muted">queries · {fmtInt(r.pairs_scanned)} pairs · {r.days}d{#if r.list_entries != null} · list {fmtInt(r.list_entries)} entries{/if}</div>
				</div>
			</div>
			{#if r.truncated}<p class="text-xs text-warn">History was truncated: only the first client/name pairs were replayed.</p>{/if}

			{#each r.warnings.slice(0, 8) as w (w.client + w.domain + w.effect)}
				<div class="flex flex-wrap items-center gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-2 text-sm" data-testid="impact-warning">
					<span>⚠ {w.message}</span>
					{#if w.effect === 'block' && onapply}<button class="ml-auto text-xs text-accent hover:underline" onclick={() => allow(w.domain)}>allow {w.domain}</button>{/if}
				</div>
			{/each}

			{#if exceptions.length}
				<div class="flex flex-wrap items-center gap-1.5 text-xs" data-testid="impact-exceptions">
					<span class="text-muted">Exceptions (allowed when enabling):</span>
					{#each exceptions as d (d)}<span class="chip bg-ok/12 text-ok">{d}<button class="ml-1 inline-flex cursor-pointer items-center" aria-label={`remove exception ${d}`} onclick={() => unallow(d)}><X size={11} strokeWidth={2} aria-hidden="true" /></button></span>{/each}
				</div>
			{/if}

			<div class="flex gap-1 border-b border-line" role="tablist">
				{#each [['domains', `Domains (${r.by_domain.length})`], ['devices', `Devices (${r.by_client.length})`]] as [t, label] (t)}
					<button role="tab" aria-selected={tab === t} class="-mb-px border-b-2 px-3 py-1.5 text-sm {tab === t ? 'border-accent font-medium' : 'border-transparent text-muted hover:text-fg'}" onclick={() => (tab = t as typeof tab)}>{label}</button>
				{/each}
			</div>

			{#if tab === 'domains'}
				<div class="max-h-[45vh] overflow-auto">
					<table class="tbl" data-testid="impact-domains">
						<thead><tr><th>Domain</th><th>Effect</th><th class="text-right">Queries</th><th class="text-right">Devices</th><th class="hidden md:table-cell">Rule</th><th></th></tr></thead>
						<tbody>
							{#each r.by_domain as d (d.domain + d.effect)}
								<tr>
									<td class="font-mono text-xs"><div>{d.domain}</div>{#if d.names.length > 1 || d.names[0] !== d.domain}<div class="max-w-xs truncate text-muted" title={d.names.join(', ')}>{d.names.join(', ')}</div>{/if}</td>
									<td><span class="chip {d.effect === 'block' ? 'bg-block/12 text-block' : 'bg-ok/12 text-ok'}">{d.effect === 'block' ? 'blocked' : 'unblocked'}</span></td>
									<td class="text-right tabular-nums">{fmtInt(d.queries)}</td>
									<td class="text-right tabular-nums">{fmtInt(d.clients)}</td>
									<td class="hidden max-w-56 truncate font-mono text-xs text-muted md:table-cell" title={`${d.rule ?? ''} (${d.source ?? ''})`}>{d.rule ?? ''}<div class="truncate">{d.source ?? ''}</div></td>
									<td class="text-right whitespace-nowrap">{#if d.effect === 'block' && onapply}<button class="text-xs text-accent hover:underline" onclick={() => allow(d.domain)}>allow</button>{/if}</td>
								</tr>
							{:else}
								<tr><td colspan="6" class="text-sm text-muted">Nothing in the last {r.days} days would change.</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<div class="max-h-[45vh] overflow-auto">
					<table class="tbl" data-testid="impact-devices">
						<thead><tr><th>Device</th><th>Group</th><th class="text-right">Blocked</th><th class="text-right">Unblocked</th><th>Top domains</th></tr></thead>
						<tbody>
							{#each r.by_client as c (c.client)}
								<tr>
									<td><div class="font-medium">{who(c.client, c.name)}</div>{#if who(c.client, c.name) !== c.client}<div class="font-mono text-xs text-muted">{c.client}</div>{/if}</td>
									<td class="text-xs">{c.group ?? '–'}</td>
									<td class="text-right text-block tabular-nums">{fmtInt(c.blocked_queries)}</td>
									<td class="text-right text-ok tabular-nums">{fmtInt(c.unblocked_queries)}</td>
									<td class="text-xs">{#each c.domains.slice(0, 4) as d (d.domain + d.effect)}<span class="mr-2 font-mono {d.effect === 'block' ? 'text-block' : 'text-ok'}">{d.domain} <span class="text-muted">{fmtInt(d.queries)}</span></span>{/each}</td>
								</tr>
							{:else}
								<tr><td colspan="5" class="text-sm text-muted">No device affected.</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/if}

		<div class="flex justify-end gap-2 border-t border-line pt-3">
			<button class="btn" data-testid="impact-close" onclick={() => (open = false)}>Close</button>
			{#if onapply && app.isAdmin}
				<button class="btn-primary" disabled={applying || job?.state !== 'done'} onclick={apply}>{applying ? 'Applying…' : exceptions.length ? `${applyLabel} with ${exceptions.length} exception${exceptions.length > 1 ? 's' : ''}` : applyLabel}</button>
			{/if}
		</div>
	</div>
</Modal>
