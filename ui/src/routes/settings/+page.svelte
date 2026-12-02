<script lang="ts">
	import { api, ApiError, mockEnabled } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import type { ConfigDiff, ConfigDoc, Snapshot } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let doc = $state<ConfigDoc | null>(null);
	let text = $state('');
	let snaps = $state<Snapshot[]>([]);
	let diff = $state<ConfigDiff | null>(null);
	let busy = $state(false);
	/** Set when PUT /config answered 409 (someone else changed the config since we loaded it). */
	let stale = $state(false);

	async function load() {
		try {
			[doc, snaps] = await Promise.all([api.config(), api.snapshots()]);
			text = doc.text ?? '';
			diff = null;
			stale = false;
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});
	const dirty = $derived(doc !== null && !doc.dir && text !== doc.text);

	async function preview() {
		busy = true;
		try {
			diff = await api.diffConfig(text);
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
	async function apply() {
		if (!doc) return;
		busy = true;
		try {
			await api.saveConfig(text, doc.hash);
			app.notify('Config saved, validated and reloaded');
			await load();
		} catch (e) {
			if (e instanceof ApiError && e.conflict) stale = true;
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
	/** Reload the on-disk config, discarding local edits (after a 409). */
	async function reloadFromDisk() {
		await load();
	}
	async function rollback(s: Snapshot) {
		if (!confirm(`Roll back to ${s.id} (${s.reason})?`)) return;
		try {
			const r = await api.rollback(s.id);
			app.notify(`Rolled back to ${r.rolled_back_to}`);
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	function setMock(on: boolean) {
		localStorage.setItem('warren.mock', on ? '1' : '0');
		location.reload();
	}
</script>

<PageHeader title="Settings" sub={doc ? `config ${doc.hash}` : ''} />

<div class="grid gap-4 xl:grid-cols-[1fr_22rem]">
	<div class="card flex flex-col">
		<div class="mb-2 flex flex-wrap items-center justify-between gap-2">
			<h3 class="label">Configuration (JSONC)</h3>
			<div class="flex gap-2">
				<button class="btn" disabled={!dirty || busy} onclick={() => doc && (text = doc.text ?? '')}>Revert</button>
				<button class="btn" disabled={!dirty || busy} onclick={preview}>Preview impact</button>
				<button class="btn-primary" disabled={!dirty || busy || stale || app.readOnly} onclick={apply}>Validate & apply</button>
			</div>
		</div>
		{#if stale}
			<div class="mb-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/50 p-3 text-sm text-warn" role="alert">
				<span>The config changed on disk since it was loaded. Copy your edits, then reload to continue.</span>
				<button class="btn" onclick={reloadFromDisk}>Reload from disk</button>
			</div>
		{/if}
		{#if doc?.dir}
			<p class="mb-2 text-sm text-muted">Directory config ({Object.keys(doc.files).length} fragments). Shown read-only; edit the fragments on disk.</p>
			{#each Object.entries(doc.files) as [name, body] (name)}
				<h4 class="mt-2 font-mono text-xs text-muted">{name}</h4>
				<pre class="input max-h-96 overflow-auto font-mono text-xs leading-relaxed">{body}</pre>
			{/each}
		{:else}
			<textarea class="input min-h-[28rem] flex-1 resize-y font-mono text-xs leading-relaxed" spellcheck="false" bind:value={text} aria-label="config text" readonly={app.readOnly}></textarea>
		{/if}
		{#if diff}
			<div class="mt-3 rounded-lg border border-line p-3 text-sm">
				{#if diff.changed}Sections changed: <b>{diff.sections.join(', ')}</b>{:else}No effective change{/if}
				· <b>{diff.answers.changed}</b> of {diff.answers.checked} top names would answer differently
				{#each diff.answers.differences as d (`${d.name} ${d.qtype} ${d.client}`)}
					<div class="mt-1 font-mono text-xs">{d.name} {d.qtype} <span class="text-muted">({d.client}, {d.count}×)</span>: <span class="text-muted">{d.current.rcode} {d.current.answers.join(' ')}</span> → {d.candidate.rcode} {d.candidate.answers.join(' ')}{d.candidate.decided_by ? ` (${d.candidate.decided_by})` : ''}</div>
				{/each}
			</div>
		{/if}
	</div>

	<div class="space-y-4">
		<div class="card p-0">
			<h3 class="label px-4 pt-4 pb-2">History</h3>
			{#each snaps as s, i (s.id)}
				<div class="flex items-center justify-between gap-2 border-t border-line/60 px-4 py-2.5">
					<div class="min-w-0">
						<div class="truncate text-sm">{s.reason}</div>
						<div class="text-xs text-muted" title={fmtDateTime(s.created_at)}>{fmtAgo(s.created_at)} · <span class="font-mono">{s.hash}</span>{i === 0 ? ' · current' : ''}</div>
					</div>
					{#if s.hash !== doc?.hash && !app.readOnly}<button class="btn shrink-0 py-1 text-xs" onclick={() => rollback(s)}>Restore</button>{/if}
				</div>
			{/each}
		</div>
		<div class="card space-y-2 text-sm">
			<h3 class="label">This browser</h3>
			<label class="flex items-center justify-between"><span>Use demo data (mock API)</span><input type="checkbox" checked={mockEnabled()} onchange={(e) => setMock(e.currentTarget.checked)} /></label>
			<button class="btn w-full justify-center" onclick={() => app.logout()}>Sign out</button>
		</div>
	</div>
</div>
