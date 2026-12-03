<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { Rewrite, View } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import StaleRules from '#lib/components/StaleRules.svelte';
	import { page } from '$app/state';

	let rewrites = $state<Rewrite[]>([]);
	let views = $state<View[]>([]);
	let filter = $state(page.url.searchParams.get('source') ?? page.url.searchParams.get('q') ?? '');
	let dirty = $state(false);
	let draft = $state({ name: '', answer: '', ttl: '' });

	async function load() {
		try {
			[rewrites, views] = await Promise.all([api.rewrites(), api.views()]);
			dirty = false;
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});

	const shown = $derived(rewrites.filter((r) => !filter || r.source === filter || r.name.includes(filter.toLowerCase()) || r.answer.some((a) => a.includes(filter))));

	function add(e: SubmitEvent) {
		e.preventDefault();
		const answer = draft.answer.split(/[\s,]+/).filter(Boolean);
		rewrites = [{ name: draft.name.trim().toLowerCase(), answer, action: answer.length ? 'answer' : 'upstream', ttl: draft.ttl ? Number(draft.ttl) : null, source: 'config' }, ...rewrites];
		draft = { name: '', answer: '', ttl: '' };
		dirty = true;
	}
	function remove(r: Rewrite) {
		rewrites = rewrites.filter((x) => x !== r);
		dirty = true;
	}
	async function save() {
		try {
			rewrites = await api.saveRewrites(rewrites);
			dirty = false;
			app.notify('Rewrites saved and reloaded');
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
</script>

<PageHeader title="Rewrites & views" sub="Local answers. Provider entries (pangolin, docker, tailscale) are read-only.">
	{#snippet actions()}
		<input class="input w-48" placeholder="filter" bind:value={filter} />
		{#if dirty}<button class="btn" onclick={load}>Discard</button><button class="btn-primary" onclick={save}>Save & reload</button>{/if}
	{/snippet}
</PageHeader>

<form class="card mb-4 grid gap-2 sm:grid-cols-[1.4fr_1.4fr_6rem_auto]" onsubmit={add}>
	<input class="input" placeholder="host.lan or *.example.com" bind:value={draft.name} required />
	<input class="input" placeholder="IPs (blank = resolve upstream)" bind:value={draft.answer} />
	<input class="input" placeholder="TTL" inputmode="numeric" bind:value={draft.ttl} />
	<button class="btn-primary justify-center">Add</button>
</form>

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead><tr><th>Name</th><th>Answer</th><th class="text-right">TTL</th><th>Source</th><th></th></tr></thead>
		<tbody>
			{#each shown as r (r.source + r.name)}
				<tr>
					<td class="font-mono text-xs">{r.name}{#if r.covered_by}<span class="ml-2 text-muted" title="Redundant: suppressed, answered identically by {r.covered_by}">covered by {r.covered_by.replace(/^[^:]*:/, '')}</span>{/if}{#if r.shadowed_by}<span class="ml-2 text-amber-500" title="Conflict: {r.shadowed_by} answers this name">conflict · {r.shadowed_by.split(':')[0]} wins</span>{/if}</td>
					<td class="font-mono text-xs">{#if r.action === 'upstream'}<span class="text-muted">→ upstream (exception)</span>{:else if r.action === 'ptr'}<span class="text-muted">PTR</span> {r.ptr}{:else}{r.answer.join(', ')}{/if}</td>
					<td class="text-right text-xs tabular-nums">{r.ttl ?? 'default'}</td>
					<td><span class="chip {r.source === 'config' ? 'bg-panel2' : 'bg-purple-500/15 text-purple-400'}">{r.source}</span></td>
					<td class="text-right">{#if r.source === 'config'}<button class="text-xs text-muted hover:text-block" onclick={() => remove(r)}>remove</button>{/if}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<StaleRules onchange={load} />

<h2 class="mt-8 mb-3 text-lg font-semibold">Views</h2>
{#if views.length}
	<p class="text-sm text-muted">{views.length} view(s) configured (details not exposed by the API yet).</p>
{:else}
	<p class="text-sm text-muted">No views configured.</p>
{/if}
