<script lang="ts">
	import { api, mockEnabled } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import type { ConfigDiff, ConfigDoc, Snapshot } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let doc = $state<ConfigDoc | null>(null);
	let text = $state('');
	let snaps = $state<Snapshot[]>([]);
	let diff = $state<ConfigDiff | null>(null);
	let busy = $state(false);

	async function load() {
		try {
			[doc, snaps] = await Promise.all([api.config(), api.snapshots()]);
			text = doc.text;
			diff = null;
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});
	const dirty = $derived(doc !== null && text !== doc.text);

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
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
	async function rollback(s: Snapshot) {
		if (!confirm(`Roll back to ${s.id} (${s.reason})?`)) return;
		try {
			await api.rollback(s.id);
			app.notify(`Rolled back to ${s.hash}`);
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
				<button class="btn" disabled={!dirty || busy} onclick={() => doc && (text = doc.text)}>Revert</button>
				<button class="btn" disabled={!dirty || busy} onclick={preview}>Preview impact</button>
				<button class="btn-primary" disabled={!dirty || busy} onclick={apply}>Validate & apply</button>
			</div>
		</div>
		<textarea class="input min-h-[28rem] flex-1 resize-y font-mono text-xs leading-relaxed" spellcheck="false" bind:value={text} aria-label="config text"></textarea>
		{#if diff}
			<div class="mt-3 rounded-lg border border-line p-3 text-sm">
				<b>{diff.changed}</b> names would change decision{diff.sections.length ? ` · sections: ${diff.sections.join(', ')}` : ''}
				{#each diff.sample as d (d.name)}<div class="mt-1 font-mono text-xs">{d.name}: <span class="text-muted">{d.before}</span> → {d.after}</div>{/each}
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
					{#if s.hash !== doc?.hash}<button class="btn shrink-0 py-1 text-xs" onclick={() => rollback(s)}>Restore</button>{/if}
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
