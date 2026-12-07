<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { displayRewrite, type RewritesDocument } from '#lib/rewrites.ts';
	import type { Rewrite, View } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import StaleRules from '#lib/components/StaleRules.svelte';
	import { page } from '$app/state';

	let rewrites = $state<Rewrite[]>([]);
	let document = $state<RewritesDocument>({ hash: '', rewrites: [] });
	let loaded = $state(false);
	let saving = $state(false);
	let loading = $state(true);
	let loadError = $state('');
	let views = $state<View[]>([]);
	let filter = $state(page.url.searchParams.get('source') ?? page.url.searchParams.get('q') ?? '');
	let dirty = $state(false);
	let draft = $state({ name: '', answer: '', ttl: '' });

	async function load() {
		loading = true;
		loadError = '';
		try {
			const [rules, configured, configuredViews] = await Promise.all([api.rewrites(), api.rewriteConfig(), api.views()]);
			rewrites = rules;
			document = configured;
			views = configuredViews;
			loaded = true;
			dirty = false;
		} catch (e) {
			loadError = errText(e);
			app.notify(loadError, 'err');
		} finally {
			loading = false;
		}
	}
	$effect(() => {
		load();
	});

	const rows = $derived([...document.rewrites.map((r, index) => ({ rule: { ...displayRewrite(r), covered_by: rewrites.find((metadata) => metadata.source === 'config' && metadata.name === r.name)?.covered_by }, index })), ...rewrites.filter((r) => r.source !== 'config').map((rule) => ({ rule, index: -1 }))]);
	const shown = $derived(rows.filter(({ rule: r }) => !filter || r.source === filter || r.name.includes(filter.toLowerCase()) || r.answer.some((a) => a.includes(filter))));

	function add(e: SubmitEvent) {
		e.preventDefault();
		const answer = draft.answer.split(/[\s,]+/).filter(Boolean);
		document.rewrites = [...document.rewrites, { name: draft.name.trim().toLowerCase(), answer, action: answer.length ? 'answer' : 'upstream', ttl: draft.ttl ? Number(draft.ttl) : null }];
		draft = { name: '', answer: '', ttl: '' };
		dirty = true;
	}
	function remove(index: number) {
		document.rewrites = document.rewrites.filter((_, i) => i !== index);
		dirty = true;
	}
	async function save() {
		saving = true;
		try {
			document = await api.saveRewrites(document);
			dirty = false;
			app.notify('Rewrites saved and reloaded');
			try {
				rewrites = await api.rewrites();
			} catch (e) {
				app.notify(`Rewrites saved, but provider metadata could not refresh: ${errText(e)}`, 'err');
			}
		} catch (e) {
			app.notify(`${errText(e)}. Your edits are retained. Discard to load the current configuration before retrying.`, 'err');
		} finally {
			saving = false;
		}
	}
</script>

<PageHeader title="Rewrites & views" sub="Local answers. Provider entries (pangolin, docker, tailscale) are read-only.">
	{#snippet actions()}
		<input class="input w-48" placeholder="filter" bind:value={filter} />
		{#if dirty && app.isAdmin}<button class="btn" onclick={load} disabled={saving || loading}>Discard</button><button class="btn-primary" onclick={save} disabled={saving || loading}>Save & reload</button>{/if}
	{/snippet}
</PageHeader>

{#if app.isAdmin}
<form class="card mb-4 grid gap-2 sm:grid-cols-[1.4fr_1.4fr_6rem_auto]" onsubmit={add}>
	<input class="input" placeholder="host.lan or *.example.com" bind:value={draft.name} required />
	<input class="input" placeholder="IPs (blank = resolve upstream)" bind:value={draft.answer} />
	<input class="input" placeholder="TTL" inputmode="numeric" bind:value={draft.ttl} />
	<button class="btn-primary justify-center" disabled={!loaded || saving || loading}>Add</button>
</form>
{/if}

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead><tr><th>Name</th><th>Answer</th><th class="text-right">TTL</th><th>Source</th><th></th></tr></thead>
		<tbody>
			{#each shown as { rule: r, index }}
				<tr>
					<td class="font-mono text-xs">{r.name}{#if r.covered_by}<span class="ml-2 text-muted" title="Redundant: suppressed, answered identically by {r.covered_by}">covered by {r.covered_by.replace(/^[^:]*:/, '')}</span>{/if}{#if r.shadowed_by}<span class="ml-2 text-amber-500" title="Conflict: {r.shadowed_by} answers this name">conflict · {r.shadowed_by.split(':')[0]} wins</span>{/if}</td>
					<td class="font-mono text-xs">{#if r.action === 'upstream'}<span class="text-muted">→ upstream (exception)</span>{:else if r.action === 'ptr'}<span class="text-muted">PTR</span> {r.ptr}{:else}{r.answer.join(', ')}{#each Object.entries(r.answers ?? {}) as [view, ips]}<div class="text-muted">{view}: {ips.join(', ')}</div>{/each}{/if}{#if r.views?.length}<div class="text-muted">Only views: {r.views.join(', ')}</div>{/if}</td>
					<td class="text-right text-xs tabular-nums">{r.ttl ?? 'default'}</td>
					<td><span class="chip {r.source === 'config' ? 'bg-panel2' : 'bg-purple-500/15 text-purple-400'}">{r.source}</span></td>
					<td class="text-right">{#if r.source === 'config' && app.isAdmin}<button class="text-xs text-muted hover:text-block" onclick={() => remove(index)} disabled={saving || loading}>remove</button>{/if}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<StaleRules onchange={() => { if (!dirty) load(); }} />

<h2 class="mt-8 mb-3 text-lg font-semibold">Views</h2>
{#if loading}
	<p class="text-sm text-muted">Loading views…</p>
{:else if loadError}
	<p class="text-sm text-block">Could not load configuration: {loadError}</p>
{:else if views.length}
	{#each views as view}
		<div class="card mb-2"><h3 class="font-semibold">{view.name}</h3><p class="text-sm text-muted">Clients: {view.clients.length ? view.clients.join(', ') : 'all clients'} · Providers: {view.providers?.length ? view.providers.join(', ') : 'all providers'}</p></div>
	{/each}
{:else}
	<p class="text-sm text-muted">No views configured.</p>
{/if}
