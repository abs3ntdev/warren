<script lang="ts">
	import { api, ApiError, MOCK_AVAILABLE, mockEnabled } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
		import type { ConfigDiff, ConfigDoc } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import ClusterSync from '#lib/components/ClusterSync.svelte';
	import DnsSettings from '#lib/components/DnsSettings.svelte';
	let dnsRefresh = $state(0);
	let dnsDirty = $state(false);

	let doc = $state<ConfigDoc | null>(null);
	let text = $state('');
	/** Directory configs: one editable buffer per fragment. */
	let files = $state<Record<string, string>>({});
	let diff = $state<ConfigDiff | null>(null);
	let busy = $state(false);
	/** Set when PUT /config answered 409 (someone else changed the config since we loaded it). */
	let stale = $state(false);

	async function load() {
		try {
			doc = await api.config();
			text = doc.text ?? '';
			files = { ...doc.files };
			diff = null;
			stale = false;
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});
	const dirty = $derived(
		doc !== null && (doc.dir ? Object.entries(files).some(([n, b]) => b !== doc!.files[n]) : text !== doc.text)
	);
	/** Text for the impact preview: the single file, or the only fragment of a 1-fragment dir. */
	const previewText = $derived(doc?.dir ? (Object.keys(files).length === 1 ? Object.values(files)[0] : null) : text);

	async function preview() {
		if (previewText == null) return;
		busy = true;
		try {
			diff = await api.diffConfig(previewText);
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
			if (doc.dir) await api.applyConfig({ files, hash: doc.hash, source: 'web ui edit' });
			else await api.saveConfig(text, doc.hash);
			app.notify('Config saved, validated and reloaded');
			dnsRefresh += 1;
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
	function setMock(on: boolean) {
		localStorage.setItem('warren.mock', on ? '1' : '0');
		location.reload();
	}
</script>

<PageHeader title="Settings" sub={doc ? `config ${doc.hash}` : ''} />

<DnsSettings refreshKey={dnsRefresh} externalDirty={!doc || dirty} ondirty={(value) => dnsDirty = value} onchange={load} />

<div class="grid min-w-0 gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
	<div class="card flex min-w-0 flex-col p-0">
		<div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3.5">
			<h3 class="text-[13px] font-semibold text-fg">Configuration (JSONC)</h3>
			<div class="flex flex-wrap gap-2">
				<button class="btn" disabled={!dirty || busy} onclick={() => doc && ((text = doc.text ?? ''), (files = { ...doc.files }))}>Revert</button>
				<button class="btn" disabled={!dirty || busy || previewText == null} title={previewText == null ? 'preview needs a single-file config' : ''} onclick={preview}>Preview impact</button>
				<button class="btn-primary" disabled={!dirty || busy || stale || app.readOnly || dnsDirty} onclick={apply}>Validate & apply</button>
			</div>
		</div>
		<div class="flex flex-1 flex-col p-5">
			{#if dnsDirty}<p class="mb-2.5 text-xs text-muted">Save or discard structured DNS changes before editing JSONC.</p>{/if}
			{#if stale}
				<div class="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
					<span>The config changed on disk since it was loaded. Copy your edits, then reload to continue.</span>
					<button class="btn py-1 text-xs" onclick={reloadFromDisk}>Reload from disk</button>
				</div>
			{/if}
			{#if doc?.dir}
				{#if Object.keys(files).length > 1}<p class="mb-2 text-xs text-muted">Directory config ({Object.keys(files).length} fragments). All fragments are validated and applied together.</p>{/if}
				{#each Object.keys(files) as name (name)}
					<h4 class="mt-2 font-mono text-xs text-muted">{name}</h4>
					<textarea class="input min-h-[28rem] w-full max-w-full resize-y font-mono text-xs leading-relaxed" spellcheck="false" bind:value={files[name]} aria-label={`config fragment ${name}`} readonly={!doc || app.readOnly || dnsDirty}></textarea>
				{/each}
			{:else}
				<textarea class="input min-h-[28rem] w-full max-w-full flex-1 resize-y font-mono text-xs leading-relaxed" spellcheck="false" bind:value={text} aria-label="config text" readonly={!doc || app.readOnly || dnsDirty}></textarea>
			{/if}
			{#if diff}
				<div class="mt-3 rounded-md border border-line bg-bg p-3 text-xs">
					{#if diff.changed}Sections changed: <b class="text-fg">{diff.sections.join(', ')}</b>{:else}No effective change{/if}
					· <b class="text-fg">{diff.answers.changed}</b> of {diff.answers.checked} top names would answer differently
					{#each diff.answers.differences as d (`${d.name} ${d.qtype} ${d.client}`)}
						<div class="mt-1 font-mono text-xs">{d.name} {d.qtype} <span class="text-muted">({d.client}, {d.count}×)</span>: <span class="text-muted">{d.current.rcode} {d.current.answers.join(' ')}</span> → {d.candidate.rcode} {d.candidate.answers.join(' ')}{d.candidate.decided_by ? ` (${d.candidate.decided_by})` : ''}</div>
					{/each}
				</div>
			{/if}
		</div>
	</div>

	<div class="space-y-4">
		<ClusterSync />
		<div class="card space-y-2 text-sm">
			<h3 class="label">History</h3>
			<p class="text-muted">Every config change is recorded as a revision you can compare and roll back.</p>
			<a class="btn w-full justify-center" href="/history">Open config history →</a>
		</div>
		<div class="card space-y-2 text-sm">
			<h3 class="label">This browser</h3>
			{#if MOCK_AVAILABLE}<label class="flex items-center justify-between"><span>Use demo data (mock API)</span><input type="checkbox" checked={mockEnabled()} onchange={(e) => setMock(e.currentTarget.checked)} /></label>{/if}
			<button class="btn w-full justify-center" onclick={() => app.logout()}>Sign out</button>
		</div>
	</div>
</div>
