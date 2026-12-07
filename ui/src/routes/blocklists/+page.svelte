<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import type { BlockList, ListFormat, TempRule } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import BlocklistCatalog from '#lib/components/BlocklistCatalog.svelte';
	import ImpactPreview from '#lib/components/ImpactPreview.svelte';
	import { applyExceptions, type ImpactReq } from '#lib/impact.ts';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';

	const tab = $derived(page.url.searchParams.get('tab') === 'catalog' ? 'catalog' : 'lists');
	const setTab = (t: string) => goto(t === 'catalog' ? '?tab=catalog' : '?', { replaceState: true });

	let lists = $state<BlockList[]>([]);
	let temp = $state<TempRule[]>([]);
	let refreshing = $state(false);
	let open = $state(false);
	let form = $state<{ name: string; url: string; path: string; format: ListFormat }>({ name: '', url: '', path: '', format: 'auto' });
	let orig = $state<string | undefined>();
	let tform = $state({ domain: '', action: 'block' as 'allow' | 'block', hours: 1, group: '' });
	let groups = $state<string[]>([]);

	async function load() {
		try {
			[lists, temp] = await Promise.all([api.lists(), api.tempRules()]);
			groups = (await api.groups()).map((g) => g.name);
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});

	async function refresh() {
		refreshing = true;
		try {
			const r = await api.refreshLists();
			const bad = r.filter((x) => x.error);
			app.notify(bad.length ? `${bad.length} list(s) failed: ${bad.map((b) => b.name).join(', ')}` : `Refreshed ${r.length} lists`, bad.length ? 'err' : 'ok');
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			refreshing = false;
		}
	}
	function edit(l?: BlockList) {
		form = { name: l?.name ?? '', url: l?.url ?? '', path: l?.path ?? '', format: (l?.format as ListFormat | null | undefined) ?? 'auto' };
		orig = l?.name;
		open = true;
	}
	async function save() {
		try {
			await api.saveList({ name: form.name, url: form.url || null, path: form.path || null, format: form.format }, orig);
			open = false;
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	async function del(l: BlockList) {
		if (!confirm(`Delete list ${l.name}?`)) return;
		try {
			await api.deleteList(l.name);
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	async function addTemp(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.addTempRule({ domain: tform.domain.trim(), action: tform.action, ttl_secs: Math.round(tform.hours * 3600), group: tform.group || null, reason: 'ui' });
			tform.domain = '';
			await load();
		} catch (err) {
			app.notify(errText(err), 'err');
		}
	}
	async function delTemp(id: number) {
		await api.removeTempRule(id).catch((e) => app.notify(errText(e), 'err'));
		await load();
	}
	// "Preview impact" (what would this break?) for removing a list, adding a URL, or a rule.
	let impactOpen = $state(false);
	let impactReq = $state<ImpactReq | null>(null);
	let impactApply = $state<((exc: string[]) => Promise<void>) | undefined>();
	let impactLabel = $state('Enable');
	function previewImpact(req: ImpactReq, label: string, apply?: (exc: string[]) => Promise<void>) {
		impactReq = req;
		impactLabel = label;
		impactApply = apply;
		impactOpen = true;
	}
	function previewTemp() {
		const domain = tform.domain.trim();
		if (!domain) return app.notify('Enter a domain first', 'err');
		previewImpact({ rule: { domain, action: tform.action }, groups: tform.group ? [tform.group] : null }, tform.action === 'allow' ? 'Allow' : 'Block', async (exc) => {
			await api.addTempRule({ domain, action: tform.action, ttl_secs: Math.round(tform.hours * 3600), group: tform.group || null, reason: 'ui' });
			await applyExceptions(exc);
			tform.domain = '';
			await load();
		});
	}
	function previewList() {
		if (!form.url) return;
		const f = { ...form };
		previewImpact({ url: f.url }, 'Save', async (exc) => {
			await api.saveList({ name: f.name, url: f.url || null, path: f.path || null, format: f.format }, orig);
			await applyExceptions(exc);
			open = false;
			await load();
		});
	}
	const formats: ListFormat[] = ['auto', 'domains', 'wildcard', 'hosts', 'hosts_exact', 'adblock', 'dnsmasq', 'rpz', 'unbound', 'clash', 'regex', 'ips'];
</script>

<PageHeader title="Blocklists" sub={`${lists.length} lists · ${fmtInt(lists.reduce((a, l) => a + l.entries, 0))} rules`}>
	{#snippet actions()}
		{#if app.isAdmin}
			<button class="btn" disabled={refreshing} onclick={refresh}>{refreshing ? 'Refreshing…' : '↻ Refresh all'}</button>
			<button class="btn-primary" onclick={() => edit()}>+ Add list</button>
		{/if}
	{/snippet}
</PageHeader>

<div class="mb-4 flex gap-1 border-b border-line" role="tablist">
	{#each [['lists', 'Lists'], ['catalog', 'Catalog']] as [t, label] (t)}
		<button role="tab" aria-selected={tab === t} class="-mb-px border-b-2 px-3 py-1.5 text-sm {tab === t ? 'border-accent font-medium' : 'border-transparent text-muted hover:text-fg'}" onclick={() => setTab(t)}>{label}</button>
	{/each}
</div>

{#if tab === 'catalog'}
	<BlocklistCatalog onchange={load} onpreview={(id, apply) => previewImpact({ catalog_id: id }, 'Enable', apply)} />
{:else}

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead><tr><th>Name</th><th class="hidden md:table-cell">Source</th><th>Format</th><th class="text-right">Rules</th><th>Updated</th><th class="hidden sm:table-cell">Used by</th><th></th></tr></thead>
		<tbody>
			{#each lists as l (l.name)}
				<tr>
					<td class="font-medium">{l.name}{#if l.error}<div class="max-w-xs truncate text-xs font-normal text-warn" title={l.error}>⚠ {l.error}</div>{/if}</td>
					<td class="hidden max-w-sm truncate font-mono text-xs text-muted md:table-cell" title={l.url ?? l.path ?? ''}>{l.source === 'config' ? (l.url ?? l.path) : l.source}</td>
					<td class="text-xs">{l.format ?? 'auto'}</td>
					<td class="text-right tabular-nums">{fmtInt(l.entries)}</td>
					<td class="text-xs text-muted">{fmtAgo(l.updated_at)}</td>
					<td class="hidden sm:table-cell">{#each l.used_by as g (g)}<span class="chip mr-1 bg-panel2">{g}</span>{:else}<span class="text-xs text-muted">unused</span>{/each}</td>
					<td class="text-right whitespace-nowrap">{#if l.used_by.length}<button class="mr-2 text-xs text-muted hover:text-fg" title="What would removing this list unblock?" onclick={() => previewImpact({ remove_list: l.name }, 'Remove from groups')}>preview removal</button>{/if}{#if l.source === 'config'}{#if app.isAdmin}<button class="text-xs text-muted hover:text-fg" onclick={() => edit(l)}>edit</button><button class="ml-2 text-xs text-muted hover:text-block" onclick={() => del(l)}>delete</button>{/if}{:else}<span class="text-xs text-muted" title="from a blocklist-source plugin">read-only</span>{/if}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<h2 class="mt-8 mb-3 text-lg font-semibold">Temporary rules</h2>
{#if app.isAdmin}
<form class="card mb-3 grid gap-2 sm:grid-cols-[1fr_auto_auto_auto_auto]" onsubmit={addTemp}>
	<input class="input" placeholder="domain (suffix match)" bind:value={tform.domain} required />
	<select class="input" bind:value={tform.action}><option value="block">block</option><option value="allow">allow</option></select>
	<select class="input" bind:value={tform.hours}>{#each [0.25, 1, 4, 12, 24, 168] as h (h)}<option value={h}>{h < 1 ? `${h * 60}m` : h < 24 ? `${h}h` : `${h / 24}d`}</option>{/each}</select>
	<select class="input" bind:value={tform.group}><option value="">all groups</option>{#each groups as g (g)}<option value={g}>{g}</option>{/each}</select>
	<button class="btn-primary justify-center">Add</button>
	<button type="button" class="btn justify-center sm:col-span-5 sm:justify-self-end" onclick={previewTemp}>Preview impact</button>
</form>
{/if}
<div class="card p-0">
	{#each temp as t (t.id)}
		<div class="flex items-center justify-between gap-3 border-b border-line/60 px-4 py-2 text-sm last:border-0">
			<div class="min-w-0">
				<span class="chip mr-2 {t.action === 'allow' ? 'bg-accent/15 text-accent' : 'bg-block/15 text-block'}">{t.action}</span>
				<span class="font-mono">{t.domain}</span>
				<span class="ml-2 text-xs text-muted">{t.group ?? 'all groups'} · expires {fmtAgo(t.expires_at)}{t.reason ? ` · ${t.reason}` : ''}</span>
			</div>
			{#if app.isAdmin}<button class="text-xs text-muted hover:text-block" onclick={() => delTemp(t.id)}>remove</button>{/if}
		</div>
	{:else}
		<p class="px-4 py-3 text-sm text-muted">No temporary rules.</p>
	{/each}
</div>

{/if}

<Modal bind:open title={orig ? `Edit ${orig}` : 'Add blocklist'}>
	<form class="space-y-3" onsubmit={(e) => (e.preventDefault(), save())}>
		<label class="block space-y-1"><span class="label">Name</span><input class="input w-full" bind:value={form.name} required /></label>
		<label class="block space-y-1"><span class="label">URL</span><input class="input w-full" type="url" placeholder="https://…" bind:value={form.url} /></label>
		<label class="block space-y-1"><span class="label">or local path</span><input class="input w-full" placeholder="/etc/warren/lists/mine.txt" bind:value={form.path} /></label>
		<label class="block space-y-1"><span class="label">Format</span><select class="input w-full" bind:value={form.format}>{#each formats as f (f)}<option>{f}</option>{/each}</select></label>
		<div class="flex justify-end gap-2 pt-2"><button type="button" class="btn mr-auto" disabled={!form.url} title="Replay recent history against this list" onclick={previewList}>Preview impact</button><button type="button" class="btn" onclick={() => (open = false)}>Cancel</button><button class="btn-primary" disabled={!app.isAdmin || (!form.url && !form.path)}>Save</button></div>
	</form>
</Modal>

<ImpactPreview bind:open={impactOpen} req={impactReq} applyLabel={impactLabel} onapply={impactApply} />
