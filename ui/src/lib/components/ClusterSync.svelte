<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo } from '#lib/format.ts';
	import type { SyncMode, SyncPeer } from '#lib/types.ts';

	const s = $derived(app.sync);
	let busy = $state(false);

	async function run(f: () => Promise<unknown>, okMsg: string) {
		busy = true;
		try {
			await f();
			app.notify(okMsg);
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			await app.loadSync();
			busy = false;
		}
	}
	const push = (force = false) =>
		run(async () => {
			const r = await api.syncPush(force);
			const bad = r.results.filter((x) => x.result === 'conflict' || x.result === 'error' || x.result === 'drift');
			if (bad.length) throw new Error(bad.map((b) => `${b.peer}: ${b.error ?? b.result}`).join(', '));
		}, force ? 'Pushed (forced) to peers' : 'Pushed to peers');
	const pull = (peer?: string) => run(() => api.syncPull(peer), 'Pulled config from peer');
	const setMode = (m: SyncMode) => run(() => api.setSyncMode(m), `Sync mode: ${m}`);
	const setSyncDnssecKeys = (checked: boolean) =>
		run(
			() => api.setSyncMode(s!.mode, checked),
			checked ? 'DNSSEC signing key sync enabled' : 'DNSSEC signing key sync disabled'
		);
	const dot: Record<SyncPeer['status'], string> = {
		in_sync: 'bg-ok', drift: 'bg-warn', stale: 'bg-warn', conflict: 'bg-block', error: 'bg-warn', unknown: 'bg-muted'
	};
</script>

{#if s}
	<div class="card space-y-2 text-sm" data-testid="cluster-sync">
		<div class="flex items-center justify-between">
			<h3 class="label">Cluster sync</h3>
			<select class="input w-auto py-0.5 text-xs" aria-label="sync mode" value={s.mode} disabled={busy || app.readOnly} onchange={(e) => setMode(e.currentTarget.value as SyncMode)}>
				<option value="auto">auto</option>
				<option value="manual">manual</option>
				<option value="off">off</option>
			</select>
		</div>
		{#if s.conflicts.length}
			<div class="rounded-lg border border-block/50 p-2 text-xs text-block" role="alert">
				<b>Config conflict.</b>
				{#each s.conflicts as c (c.peer)}
					<div>{c.peer}: ours <code>{c.ours.slice(0, 8)}</code>, theirs <code>{c.theirs.slice(0, 8)}</code></div>
				{/each}
				Nothing was overwritten. Keep this node's version (force push) or take the peer's (pull).
				<div class="mt-1 flex gap-2">
					<button class="btn" disabled={busy || app.readOnly} onclick={() => push(true)}>Keep ours</button>
					<button class="btn" disabled={busy || app.readOnly} onclick={() => pull()}>Take theirs</button>
				</div>
			</div>
		{/if}
		<p class="text-xs text-muted">
			{s.node} · <code>{s.hash.slice(0, 8)}</code>{s.pending ? ' · push pending' : ''} · pushed {fmtAgo(s.last_push)} · received {fmtAgo(s.last_receive)}
		</p>
		<div class="rounded-lg border border-line bg-panel2/40 px-2.5 py-2 space-y-1">
			<label class="flex items-center gap-2 text-xs font-medium text-fg">
				<input
					type="checkbox"
					checked={!!s.sync_dnssec_keys}
					disabled={busy || app.readOnly}
					onchange={(e) => setSyncDnssecKeys(e.currentTarget.checked)}
					data-testid="sync-dnssec-keys"
				/>
				<span>Sync DNSSEC signing keys</span>
			</label>
			<p class="text-[11px] text-muted">
				Syncs <code class="font-mono">state_dir/dnssec/</code> KSK/ZSK keys to peers over authenticated cluster sync.
			</p>
		</div>
		{#if !s.token_configured}<p class="text-xs text-warn">Peer token unavailable: sync is inactive.</p>{/if}
		{#each s.peers as p (p.url)}
			<div class="flex items-center justify-between gap-2 text-xs">
				<div class="min-w-0">
					<div class="flex items-center gap-2" title={p.error ?? ''}>
						<span class="led {dot[p.status]}"></span><span class="truncate">{p.node ?? p.url}</span>
						<span class="shrink-0 text-muted">{p.status.replace('_', ' ')}</span>
					</div>
					{#if p.observed_at != null || p.last_ok != null}
						<p class="mt-1 text-muted">
							{#if p.observed_at != null}Observed {fmtAgo(p.observed_at)}{/if}
							{#if p.last_ok != null && (p.status !== 'in_sync' || p.observed_at == null)}{p.observed_at != null ? ' · ' : ''}Last agreed {fmtAgo(p.last_ok)}{/if}
						</p>
					{/if}
				</div>
				<button class="btn py-0.5 text-xs" disabled={busy || app.readOnly || s.mode === 'off'} onclick={() => pull(p.url)}>Pull</button>
			</div>
		{:else}
			{#if s.missing_peers}
				<p class="text-xs text-block" role="alert"><b>Missing peers.</b> This node previously had peers. Check <code>cluster.peers</code> in <code>local.jsonc</code>.</p>
			{:else}
				<p class="text-xs text-muted">No cluster.peers configured.</p>
			{/if}
		{/each}
		<button class="btn w-full justify-center" disabled={busy || app.readOnly || s.mode === 'off' || !s.peers.length} onclick={() => push()}>Push to peers</button>
	</div>
{/if}
