<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { CachePage } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { ResolutionSnapshot } from '#lib/resolution.svelte.ts';
	import CacheDiagnostics from './CacheDiagnostics.svelte';

	let data = $state<CachePage | null>(null);
	let search = $state('');
	let recordType = $state('');
	let hostname = $state('');
	let applied = $state({ search: '', record_type: '' });
	let cursor = $state<string | undefined>(undefined);
	let history = $state<(string | undefined)[]>([]);
	let loading = $state(false);
	let mutating = $state(false);
	let error = $state('');
	let loadedAt = $state('');
	const busy = $derived(loading || mutating);
	const diagnostics = new ResolutionSnapshot();

	async function load() {
		void diagnostics.refresh();
		loading = true;
		error = '';
		try {
			data = await api.cache({ ...applied, after: cursor, limit: 50 });
			loadedAt = new Date().toLocaleTimeString();
		} catch (e) { error = errText(e); }
		finally { loading = false; }
	}
	function filter(event: SubmitEvent) {
		event.preventDefault();
		applied = { search: search.trim(), record_type: recordType };
		cursor = undefined;
		history = [];
		data = null;
		void load();
	}
	async function purge(domain: string) {
		if (busy || app.role !== 'admin') return;
		mutating = true;
		error = '';
		try {
			const result = await api.purgeCache(domain.trim());
			app.notify(`${result.domain}: purged ${result.removed} cache ${result.removed === 1 ? 'entry' : 'entries'} on this node`);
			cursor = undefined;
			history = [];
			data = null;
			await load();
		} catch (e) { error = errText(e); }
		finally { mutating = false; }
	}
	async function clearAll() {
		if (busy || app.role !== 'admin' || !confirm('Clear every DNS cache entry on this node? Other nodes and client DNS caches are unchanged.')) return;
		mutating = true;
		error = '';
		try {
			await api.flushCache();
			app.notify('Cache cleared on this node');
			cursor = undefined;
			history = [];
			data = null;
			await load();
		} catch (e) { error = errText(e); }
		finally { mutating = false; }
	}
	function next() {
		if (!data?.next_cursor || busy) return;
		history = [...history, cursor];
		cursor = data.next_cursor;
		data = null;
		void load();
	}
	function previous() {
		cursor = history.at(-1);
		history = history.slice(0, -1);
		data = null;
		void load();
	}
	onMount(() => { void load(); });
</script>

<PageHeader title="Cache" sub="Inspect stored DNS answers and remove outdated results. No DNS lookups are made by this page.">
	{#snippet actions()}
		<button class="btn" disabled={busy} onclick={load}>{loading ? 'Refreshing…' : 'Refresh'}</button>
		{#if app.role === 'admin'}<button class="btn-danger" disabled={busy} onclick={clearAll}>Clear all</button>{/if}
	{/snippet}
</PageHeader>

{#if diagnostics.data?.cache}
	<CacheDiagnostics data={diagnostics.data.cache} />
{:else if diagnostics.data !== undefined}
	<p class="mb-4 text-xs text-muted">Cache diagnostics unavailable on this node.</p>
{/if}

<section class="card mb-4 border-l-4 border-l-cache" aria-label="Purge a hostname">
	<div class="mb-3 flex flex-wrap items-center gap-2"><span class="chip bg-cache/15 text-cache">This node only</span><p class="text-sm text-muted">Other nodes, browsers and client DNS caches are unchanged.</p></div>
	{#if app.role === 'admin'}
		<form class="flex flex-wrap items-end gap-2" onsubmit={(e) => { e.preventDefault(); void purge(hostname); }}>
			<label class="min-w-0 flex-1"><span class="mb-1 block text-sm font-medium">Hostname to purge</span><input class="input w-full font-mono" bind:value={hostname} placeholder="app.example.com" required maxlength="254" autocomplete="off" autocapitalize="none" spellcheck="false" /></label>
			<button class="btn" disabled={busy || !hostname.trim()}>Purge hostname</button>
		</form>
		<p class="mt-2 text-xs text-muted">Exact name only, all record types and variants. You can purge a name even if it is not shown below. Subdomains are not removed.</p>
	{:else}<p class="text-sm text-muted">Read-only access. An administrator can purge a hostname or clear the cache.</p>{/if}
</section>

<form class="mb-4 flex flex-wrap items-end gap-2" onsubmit={filter}>
	<label class="min-w-0 flex-1"><span class="mb-1 block text-sm">Search domain</span><input class="input w-full font-mono" bind:value={search} placeholder="Domain contains…" maxlength="253" autocomplete="off" autocapitalize="none" spellcheck="false" /></label>
	<div><label for="cache-record-type" class="mb-1 block text-sm">Record type</label><select id="cache-record-type" class="input" bind:value={recordType}><option value="">All types</option>{#each ['A', 'AAAA', 'CNAME', 'HTTPS', 'SVCB', 'TXT', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'DNSKEY', 'DS'] as t}<option value={t}>{t}</option>{/each}</select></div>
	<button class="btn" disabled={busy}>Search</button>
</form>

{#if error}<div class="card mb-4 border-block text-block" role="alert">{error} <button class="underline" disabled={busy} onclick={load}>Retry refresh</button></div>{/if}
<div aria-live="polite" class="mb-2 text-sm text-muted">
	{#if mutating}Updating cache… {/if}
	{#if data}{data.total} stored entries · {data.matched} match · {data.negative} negative · {data.stale} expired TTL{data.enabled ? '' : ' · cache disabled'}{loadedAt ? ` · refreshed ${loadedAt}` : ''}{:else if loading}Loading cache…{/if}
</div>
<section class="card !p-0 overflow-hidden" aria-label="Cached DNS records" aria-busy={loading}>
	{#if data?.entries.length}
		<div class="hidden grid-cols-[minmax(0,2fr)_5rem_minmax(0,3fr)_7rem_5rem] gap-3 border-b border-line bg-panel2 px-4 py-2 text-xs text-muted md:grid" aria-hidden="true"><span>Domain / variant</span><span>Type</span><span>Stored answer</span><span>Remaining TTL</span><span></span></div>
		<ul class="divide-y divide-line">
			{#each data.entries as row (row.domain + '|' + row.variant)}
				<li class="grid min-w-0 gap-3 p-4 md:grid-cols-[minmax(0,2fr)_5rem_minmax(0,3fr)_7rem_5rem] md:items-start">
					<div class="min-w-0"><div class="break-all font-mono text-sm font-medium">{row.domain}</div><div class="mt-1 text-xs text-muted">{row.variant}</div></div>
					<div><span class="chip bg-cache/15 text-cache">{row.record_type}</span></div>
					<div class="min-w-0 text-sm">
						{#if row.status !== 'positive'}<span class="chip bg-warn/15 text-warn">{row.status === 'nxdomain' ? 'NXDOMAIN' : 'NODATA'}</span><p class="mt-1 text-xs text-muted">{row.status === 'nxdomain' ? 'Name does not exist' : 'No records of this type'}</p>{/if}
						{#each row.answers as answer}<p class="break-all font-mono text-xs">{answer}</p>{/each}
						{#if row.answers_truncated}<p class="text-xs text-muted">Answer preview truncated</p>{/if}
					</div>
					<div class="text-sm tabular-nums"><span class:text-warn={row.stale}>{row.remaining_ttl}s</span>{#if row.stale}<p class="text-xs text-warn">Expired TTL</p><p class="text-xs text-muted">{row.stale_servable ? 'Serve-stale eligible' : 'Retained, not usable'}</p>{/if}</div>
					{#if app.role === 'admin'}<button class="btn justify-center" disabled={busy} aria-label={`Purge ${row.domain}`} title="Purge this exact hostname, all record types and variants" onclick={() => purge(row.domain)}>Purge</button>{/if}
				</li>
			{/each}
		</ul>
	{:else if !loading && data}<p class="p-8 text-center text-sm text-muted">{data.total === 0 ? 'The cache is empty. DNS answers will appear here as clients make queries.' : 'No cached records match. Change the filters, or purge a hostname above.'}</p>
	{:else if loading}<p class="p-8 text-center text-sm text-muted">Loading cache…</p>
	{:else if error}<p class="p-8 text-center text-sm text-muted">Cache records could not be loaded. Retry refresh above.</p>{/if}
</section>
<div class="mt-3 mb-20 flex flex-wrap items-center justify-between gap-2 text-xs text-muted md:mb-0"><p>Live view, TTLs measured at refresh. Negative and expired retained entries are included.</p><div class="flex items-center gap-2"><button class="btn" disabled={busy || !history.length} onclick={previous}>Previous</button><span>Page {history.length + 1}</span><button class="btn" disabled={busy || !data?.next_cursor} onclick={next}>Next</button></div></div>
