<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import type { HistoryDiff, HistoryEntry } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';

	let entries = $state<HistoryEntry[]>([]);
	let unavailable = $state(false);
	let selected = $state<HistoryEntry | null>(null);
	let diff = $state<HistoryDiff | null>(null);
	let diffErr = $state('');
	let confirmOpen = $state(false);
	let target = $state<HistoryEntry | null>(null);
	let busy = $state(false);
	/** Rollback refused with 409: the config changed after we read its hash. */
	let stale = $state(false);

	async function load() {
		try {
			entries = await api.history(50);
			unavailable = false;
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) unavailable = true;
			else app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});

	async function select(h: HistoryEntry) {
		selected = h;
		diff = null;
		diffErr = '';
		try {
			diff = await api.historyDiff(h.rev, 'HEAD');
		} catch (e) {
			diffErr = errText(e);
		}
	}

	/** Config `hash` read when the dialog opens; the apply is refused (409) if the config changes meanwhile. */
	let baseHash = '';
	async function askRollback(h: HistoryEntry) {
		try {
			baseHash = (await api.config()).hash;
		} catch (e) {
			app.notify(errText(e), 'err');
			return;
		}
		target = h;
		stale = false;
		confirmOpen = true;
	}
	async function rollback() {
		if (!target) return;
		busy = true;
		try {
			await api.rollbackToRev(target.rev, baseHash);
			app.notify(`Rolled back to revision ${target.rev}`);
			confirmOpen = false;
			selected = null;
			diff = null;
			await load();
		} catch (e) {
			if (e instanceof ApiError && e.conflict) stale = true;
			else app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
</script>

<PageHeader title="History" sub="Config revisions recorded by the config-history plugin" />

{#if unavailable}
	<div class="card text-sm text-muted">Config history is not available. Configure the config-history plugin (<span class="font-mono">api.history_plugin</span>) to record revisions.</div>
{:else}
	<div class="grid gap-4 xl:grid-cols-[24rem_1fr]">
		<div class="card min-w-0 p-0">
			{#each entries as h, i (h.rev)}
				<div class="flex items-center justify-between gap-2 border-b border-line/60 px-4 py-2.5 last:border-0 {selected?.rev === h.rev ? 'bg-panel2' : ''}">
					<button class="min-w-0 flex-1 text-left" onclick={() => select(h)}>
						<div class="truncate text-sm"><span class="font-mono text-muted">#{h.rev}</span> {h.source}</div>
						<div class="text-xs text-muted" title={fmtDateTime(h.time_ms)}>{fmtAgo(h.time_ms)} · <span class="font-mono">{h.hash}</span>{i === 0 ? ' · current' : ''}</div>
					</button>
					{#if i > 0 && !app.readOnly}<button class="btn shrink-0 py-1 text-xs" onclick={() => askRollback(h)}>Roll back</button>{/if}
				</div>
			{:else}
				<p class="p-4 text-sm text-muted">No revisions recorded yet.</p>
			{/each}
		</div>
		<div class="card min-w-0">
			{#if !selected}
				<p class="text-sm text-muted">Select a revision to compare it with the current config.</p>
			{:else}
				<h3 class="label mb-2">Revision #{selected.rev} → current</h3>
				{#if diffErr}<p class="text-sm text-block">{diffErr}</p>
				{:else if !diff}<p class="text-sm text-muted">Loading…</p>
				{:else if !diff.changes.length}<p class="text-sm text-muted">Identical to the current config.</p>
				{:else}
					<p class="mb-2 text-sm">{diff.changes.length} change(s)</p>
					<pre class="input max-h-[32rem] overflow-auto font-mono text-xs leading-relaxed break-all whitespace-pre-wrap" aria-label="revision diff">{diff.text}</pre>
				{/if}
			{/if}
		</div>
	</div>
{/if}

<Modal bind:open={confirmOpen} title="Roll back config">
	{#if target}
		<p class="text-sm">Roll back to revision <b>#{target.rev}</b> ({target.source}, {fmtDateTime(target.time_ms)})? The files are written, validated and hot-reloaded.</p>
	{/if}
	{#if stale}
		<p class="mt-3 rounded-lg border border-warn/50 p-3 text-sm text-warn" role="alert">The config changed while you were deciding. Review the latest history, then try again.</p>
	{/if}
	<div class="flex justify-end gap-2 pt-4">
		<button class="btn" onclick={() => (confirmOpen = false)}>Cancel</button>
		{#if stale}
			<button class="btn-primary" onclick={async () => ((confirmOpen = false), await load())}>Reload history</button>
		{:else}
			<button class="btn-primary" disabled={busy} onclick={rollback}>{busy ? 'Rolling back…' : 'Roll back'}</button>
		{/if}
	</div>
</Modal>
