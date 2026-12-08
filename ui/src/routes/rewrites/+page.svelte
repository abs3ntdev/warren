<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { displayRewrite, type RewritesDocument, type StaticRewrite } from '#lib/rewrites.ts';
	import type { CaaRecord, MxRecord, Rewrite, SrvRecord, View } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import StaleRules from '#lib/components/StaleRules.svelte';
	import TagInput from '#lib/components/TagInput.svelte';
	import { page } from '$app/state';

	type RecordType = 'ip' | 'cname' | 'txt' | 'mx' | 'srv' | 'ptr' | 'caa' | 'upstream';
	type CaaTag = 'issue' | 'issuewild' | 'iodef';

	interface DraftState {
		type: RecordType;
		name: string;
		answer: string;
		cname: string;
		txt: string;
		mx: MxRecord[];
		srv: SrvRecord[];
		ptr: string;
		caa: CaaRecord[];
		ttl: string;
		views: string[];
		answers?: Record<string, string | string[]> | null;
	}

	const blankDraft = (): DraftState => ({
		type: 'ip',
		name: '',
		answer: '',
		cname: '',
		txt: '',
		mx: [{ preference: 10, exchange: '' }],
		srv: [{ priority: 10, weight: 5, port: 443, target: '' }],
		ptr: '',
		caa: [{ flags: 0, tag: 'issue', value: '' }],
		ttl: '',
		views: [],
		answers: undefined
	});

	let rewrites = $state<Rewrite[]>([]);
	let document = $state<RewritesDocument>({ hash: '', rewrites: [] });
	let loaded = $state(false);
	let saving = $state(false);
	let loading = $state(true);
	let loadError = $state('');
	let formError = $state('');
	let views = $state<View[]>([]);
	let filter = $state(page.url.searchParams.get('source') ?? page.url.searchParams.get('q') ?? '');
	let dirty = $state(false);
	let editIndex = $state<number | null>(null);
	let draft = $state<DraftState>(blankDraft());

	function detectType(r: StaticRewrite): RecordType {
		if (r.action === 'upstream') return 'upstream';
		if (r.cname) return 'cname';
		if (r.txt?.length) return 'txt';
		if (r.mx?.length) return 'mx';
		if (r.srv?.length) return 'srv';
		if (r.ptr) return 'ptr';
		if (r.caa?.length) return 'caa';
		return 'ip';
	}

	function resetForm() {
		draft = blankDraft();
		editIndex = null;
		formError = '';
	}

	function startEdit(index: number) {
		const rule = document.rewrites[index];
		if (!rule) return;
		const type = detectType(rule);
		const ans = rule.answer == null ? [] : typeof rule.answer === 'string' ? [rule.answer] : rule.answer;
		draft = {
			type,
			name: rule.name,
			answer: ans.join(', '),
			cname: rule.cname ?? '',
			txt: (rule.txt ?? []).join('\n'),
			mx: rule.mx?.length ? rule.mx.map((m) => ({ ...m })) : [{ preference: 10, exchange: '' }],
			srv: rule.srv?.length ? rule.srv.map((s) => ({ ...s })) : [{ priority: 10, weight: 5, port: 443, target: '' }],
			ptr: rule.ptr ?? '',
			caa: rule.caa?.length ? rule.caa.map((c) => ({ ...c })) : [{ flags: 0, tag: 'issue', value: '' }],
			ttl: rule.ttl != null ? String(rule.ttl) : '',
			views: [...(rule.views ?? [])],
			answers: rule.answers ? structuredClone($state.snapshot(rule.answers)) : undefined
		};
		editIndex = index;
		formError = '';
	}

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
			resetForm();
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

	function matchesFilter(r: Rewrite, raw: string): boolean {
		const q = raw.trim().toLowerCase();
		if (!q) return true;
		if (r.source.toLowerCase() === q || r.name.toLowerCase().includes(q)) return true;
		if (r.action.toLowerCase().includes(q)) return true;
		if (r.answer.some((a) => a.toLowerCase().includes(q))) return true;
		if (r.answers && Object.entries(r.answers).some(([k, ips]) => k.toLowerCase().includes(q) || ips.some((ip) => ip.toLowerCase().includes(q)))) return true;
		if (r.views?.some((v) => v.toLowerCase().includes(q))) return true;
		if (r.cname && (`cname ${r.cname}`).toLowerCase().includes(q)) return true;
		if (r.ptr && (`ptr ${r.ptr}`).toLowerCase().includes(q)) return true;
		if (r.txt?.length && (q === 'txt' || r.txt.some((t) => t.toLowerCase().includes(q)))) return true;
		if (r.mx?.length && (q === 'mx' || r.mx.some((m) => `${m.preference} ${m.exchange}`.toLowerCase().includes(q)))) return true;
		if (r.srv?.length && (q === 'srv' || r.srv.some((s) => `${s.priority} ${s.weight} ${s.port} ${s.target}`.toLowerCase().includes(q)))) return true;
		if (r.caa?.length && (q === 'caa' || r.caa.some((c) => `${c.flags} ${c.tag} ${c.value}`.toLowerCase().includes(q)))) return true;
		return false;
	}

	const rows = $derived([
		...document.rewrites.map((r, index) => ({
			rule: { ...displayRewrite(r), covered_by: rewrites.find((metadata) => metadata.source === 'config' && metadata.name === r.name)?.covered_by },
			index
		})),
		...rewrites.filter((r) => r.source !== 'config').map((rule) => ({ rule, index: -1 }))
	]);
	const shown = $derived(rows.filter(({ rule: r }) => matchesFilter(r, filter)));

	const namePlaceholder = $derived(
		draft.type === 'ptr' ? '10.0.168.192.in-addr.arpa' : draft.type === 'srv' ? '_service._tcp.example.lan' : 'host.lan or *.example.com'
	);

	function buildRule(): StaticRewrite | null {
		formError = '';
		const name = draft.name.trim().toLowerCase();
		if (!name) {
			formError = 'Name is required.';
			return null;
		}
		let ttl: number | null = null;
		if (draft.ttl.trim() !== '') {
			const parsed = Number(draft.ttl.trim());
			if (!Number.isInteger(parsed) || parsed < 0) {
				formError = 'TTL must be a non-negative integer.';
				return null;
			}
			ttl = parsed;
		}
		const cleanViews = draft.views.map((v) => v.trim()).filter(Boolean);
		const base: StaticRewrite = {
			name,
			ttl,
			...(cleanViews.length ? { views: cleanViews } : {})
		};

		switch (draft.type) {
			case 'ip': {
				const answer = draft.answer.split(/[\s,]+/).filter(Boolean);
				const hasPerView = !!(draft.answers && Object.keys(draft.answers).length);
				if (!answer.length && !hasPerView) {
					return { ...base, action: 'upstream' };
				}
				return {
					...base,
					action: 'answer',
					...(answer.length ? { answer } : {}),
					...(hasPerView ? { answers: draft.answers } : {})
				};
			}
			case 'upstream':
				return { ...base, action: 'upstream' };
			case 'cname': {
				const target = draft.cname.trim();
				if (!target) {
					formError = 'CNAME target hostname is required.';
					return null;
				}
				return { ...base, action: 'answer', cname: target };
			}
			case 'ptr': {
				const target = draft.ptr.trim();
				if (!target) {
					formError = 'PTR target hostname is required.';
					return null;
				}
				return { ...base, action: 'answer', ptr: target };
			}
			case 'txt': {
				const txt = draft.txt
					.split('\n')
					.map((line) => line.trim())
					.filter(Boolean);
				if (!txt.length) {
					formError = 'Enter at least one TXT record value.';
					return null;
				}
				return { ...base, action: 'answer', txt };
			}
			case 'mx': {
				const mx = draft.mx
					.map((m) => ({ preference: Number(m.preference), exchange: m.exchange.trim() }))
					.filter((m) => m.exchange);
				if (!mx.length) {
					formError = 'Enter at least one MX record exchange.';
					return null;
				}
				if (mx.some((m) => !Number.isInteger(m.preference) || m.preference < 0 || m.preference > 65535)) {
					formError = 'MX preference must be an integer between 0 and 65535.';
					return null;
				}
				return { ...base, action: 'answer', mx };
			}
			case 'srv': {
				const srv = draft.srv
					.map((s) => ({ priority: Number(s.priority), weight: Number(s.weight), port: Number(s.port), target: s.target.trim() }))
					.filter((s) => s.target);
				if (!srv.length) {
					formError = 'Enter at least one SRV record target.';
					return null;
				}
				if (srv.some((s) => [s.priority, s.weight, s.port].some((n) => !Number.isInteger(n) || n < 0 || n > 65535))) {
					formError = 'SRV priority, weight, and port must be integers between 0 and 65535.';
					return null;
				}
				return { ...base, action: 'answer', srv };
			}
			case 'caa': {
				const caa = draft.caa
					.map((c) => ({ flags: Number(c.flags), tag: c.tag.trim(), value: c.value.trim() }))
					.filter((c) => c.tag && c.value);
				if (!caa.length) {
					formError = 'Enter at least one CAA record with a tag and value.';
					return null;
				}
				if (caa.some((c) => !Number.isInteger(c.flags) || c.flags < 0 || c.flags > 255)) {
					formError = 'CAA flags must be an integer between 0 and 255.';
					return null;
				}
				return { ...base, action: 'answer', caa };
			}
		}
	}

	function submit(e: SubmitEvent) {
		e.preventDefault();
		const rule = buildRule();
		if (!rule) return;
		if (editIndex !== null) {
			document.rewrites = document.rewrites.map((existing, i) => (i === editIndex ? rule : existing));
		} else {
			document.rewrites = [...document.rewrites, rule];
		}
		resetForm();
		dirty = true;
	}

	function remove(index: number) {
		document.rewrites = document.rewrites.filter((_, i) => i !== index);
		if (editIndex === index) resetForm();
		else if (editIndex !== null && index < editIndex) editIndex--;
		dirty = true;
	}

	async function save() {
		saving = true;
		try {
			document = await api.saveRewrites(document);
			dirty = false;
			resetForm();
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

	const caaTags: CaaTag[] = ['issue', 'issuewild', 'iodef'];
</script>

<PageHeader title="Rewrites & views" sub="Local answers and typed DNS records. Provider entries (pangolin, docker, tailscale) are read-only.">
	{#snippet actions()}
		<input class="input w-48" placeholder="filter" bind:value={filter} />
		{#if dirty && app.isAdmin}<button class="btn" onclick={load} disabled={saving || loading}>Discard</button><button class="btn-primary" onclick={save} disabled={saving || loading}>Save & reload</button>{/if}
	{/snippet}
</PageHeader>

{#if app.isAdmin}
	<div class="card mb-4 space-y-3" data-testid="rewrite-form">
		{#if editIndex !== null}
			<div class="flex items-center justify-between text-xs text-muted">
				<span>Editing static rewrite <span class="font-mono text-fg">{document.rewrites[editIndex]?.name}</span></span>
				<button type="button" class="text-accent hover:underline" onclick={resetForm}>Cancel edit</button>
			</div>
		{/if}
		<form class="space-y-3" onsubmit={submit}>
			<div class="grid gap-2 sm:grid-cols-[8rem_1.3fr_1.4fr_5.5rem_auto]">
				<select class="input" aria-label="Record type" bind:value={draft.type}>
					<option value="ip">A / AAAA</option>
					<option value="cname">CNAME</option>
					<option value="txt">TXT</option>
					<option value="mx">MX</option>
					<option value="srv">SRV</option>
					<option value="ptr">PTR</option>
					<option value="caa">CAA</option>
					<option value="upstream">Upstream</option>
				</select>
				<input class="input font-mono" placeholder={namePlaceholder} aria-label="Rewrite name" bind:value={draft.name} required />
				{#if draft.type === 'ip'}
					<input class="input font-mono" placeholder="IPs (blank = resolve upstream)" aria-label="IP addresses" bind:value={draft.answer} />
				{:else if draft.type === 'cname'}
					<input class="input font-mono" placeholder="target.example.com" aria-label="CNAME target" bind:value={draft.cname} required />
				{:else if draft.type === 'ptr'}
					<input class="input font-mono" placeholder="host.lan" aria-label="PTR target" bind:value={draft.ptr} required />
				{:else if draft.type === 'upstream'}
					<div class="flex items-center rounded-lg border border-line bg-panel2 px-3 text-xs text-muted">Bypass wildcards and resolve upstream</div>
				{:else}
					<div class="flex items-center rounded-lg border border-line bg-panel2 px-3 text-xs text-muted">Configure {draft.type.toUpperCase()} record{draft.type === 'txt' ? 's' : ' rows'} below</div>
				{/if}
				<input class="input" placeholder="TTL" aria-label="TTL" inputmode="numeric" bind:value={draft.ttl} />
				<div class="flex gap-1.5">
					<button class="btn-primary flex-1 justify-center" type="submit" disabled={!loaded || saving || loading}>{editIndex !== null ? 'Update' : 'Add'}</button>
					{#if editIndex !== null}
						<button class="btn" type="button" onclick={resetForm}>Cancel</button>
					{/if}
				</div>
			</div>

			{#if draft.type === 'txt'}
				<label class="block space-y-1">
					<span class="label">TXT values (one per line)</span>
					<textarea class="input w-full font-mono text-xs" rows="2" placeholder="v=spf1 -all" aria-label="TXT values" bind:value={draft.txt} required></textarea>
				</label>
			{:else if draft.type === 'mx'}
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<span class="label">MX records</span>
						<button type="button" class="btn py-1 text-xs" onclick={() => (draft.mx = [...draft.mx, { preference: 20, exchange: '' }])}>+ Add MX</button>
					</div>
					{#each draft.mx as row, i (i)}
						<div class="grid grid-cols-[6rem_1fr_auto] gap-2">
							<input class="input font-mono text-xs" type="number" min="0" max="65535" placeholder="Pref" aria-label="MX preference" bind:value={row.preference} required />
							<input class="input font-mono text-xs" placeholder="mail.example.com" aria-label="MX exchange" bind:value={row.exchange} required />
							{#if draft.mx.length > 1}
								<button type="button" class="btn px-2 text-xs text-muted hover:text-block" aria-label="remove MX row" onclick={() => (draft.mx = draft.mx.filter((_, idx) => idx !== i))}>×</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else if draft.type === 'srv'}
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<span class="label">SRV records</span>
						<button type="button" class="btn py-1 text-xs" onclick={() => (draft.srv = [...draft.srv, { priority: 10, weight: 5, port: 443, target: '' }])}>+ Add SRV</button>
					</div>
					{#each draft.srv as row, i (i)}
						<div class="grid grid-cols-[5rem_5rem_5.5rem_1fr_auto] gap-2">
							<input class="input font-mono text-xs" type="number" min="0" max="65535" placeholder="Pri" aria-label="SRV priority" bind:value={row.priority} required />
							<input class="input font-mono text-xs" type="number" min="0" max="65535" placeholder="Wt" aria-label="SRV weight" bind:value={row.weight} required />
							<input class="input font-mono text-xs" type="number" min="0" max="65535" placeholder="Port" aria-label="SRV port" bind:value={row.port} required />
							<input class="input font-mono text-xs" placeholder="target.example.lan" aria-label="SRV target" bind:value={row.target} required />
							{#if draft.srv.length > 1}
								<button type="button" class="btn px-2 text-xs text-muted hover:text-block" aria-label="remove SRV row" onclick={() => (draft.srv = draft.srv.filter((_, idx) => idx !== i))}>×</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else if draft.type === 'caa'}
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<span class="label">CAA records</span>
						<button type="button" class="btn py-1 text-xs" onclick={() => (draft.caa = [...draft.caa, { flags: 0, tag: 'issue', value: '' }])}>+ Add CAA</button>
					</div>
					{#each draft.caa as row, i (i)}
						<div class="grid grid-cols-[5rem_7.5rem_1fr_auto] gap-2">
							<input class="input font-mono text-xs" type="number" min="0" max="255" placeholder="Flags" aria-label="CAA flags" bind:value={row.flags} required />
							<select class="input font-mono text-xs" aria-label="CAA tag" bind:value={row.tag}>
								{#each caaTags as t (t)}<option value={t}>{t}</option>{/each}
								{#if !caaTags.includes(row.tag as CaaTag)}<option value={row.tag}>{row.tag}</option>{/if}
							</select>
							<input class="input font-mono text-xs" placeholder="letsencrypt.org" aria-label="CAA value" bind:value={row.value} required />
							{#if draft.caa.length > 1}
								<button type="button" class="btn px-2 text-xs text-muted hover:text-block" aria-label="remove CAA row" onclick={() => (draft.caa = draft.caa.filter((_, idx) => idx !== i))}>×</button>
							{/if}
						</div>
					{/each}
				</div>
			{/if}

			{#if formError}<p class="text-xs text-block">{formError}</p>{/if}
		</form>

		<div class="space-y-1">
			<span class="label">Views (optional, blank = all views)</span>
			<TagInput bind:values={draft.views} placeholder="lan, tailnet…" suggestions={views.map((v) => v.name)} />
		</div>
	</div>
{/if}

<div class="card overflow-x-auto p-0">
	<table class="tbl">
		<thead><tr><th>Name</th><th>Answer</th><th class="text-right">TTL</th><th>Source</th><th></th></tr></thead>
		<tbody>
			{#each shown as { rule: r, index }}
				<tr class={editIndex === index && index >= 0 ? 'bg-panel2/70' : ''}>
					<td class="font-mono text-xs">{r.name}{#if r.covered_by}<span class="ml-2 text-muted" title="Redundant: suppressed, answered identically by {r.covered_by}">covered by {r.covered_by.replace(/^[^:]*:/, '')}</span>{/if}{#if r.shadowed_by}<span class="ml-2 text-amber-500" title="Conflict: {r.shadowed_by} answers this name">conflict · {r.shadowed_by.split(':')[0]} wins</span>{/if}</td>
					<td class="font-mono text-xs">
						{#if r.action === 'upstream'}
							<span class="chip bg-panel2 text-muted">upstream</span> <span class="text-muted">→ upstream (exception)</span>
						{:else if r.action === 'ptr'}
							<span class="text-muted">PTR</span> {r.ptr}
						{:else}
							{#if r.answer.length}<div>{r.answer.join(', ')}</div>{/if}
							{#each Object.entries(r.answers ?? {}) as [view, ips]}<div class="text-muted">{view}: {ips.join(', ')}</div>{/each}
							{#if r.cname}<div><span class="chip bg-panel2 text-muted">CNAME</span> {r.cname}</div>{/if}
							{#each r.txt ?? [] as t}<div><span class="chip bg-panel2 text-muted">TXT</span> "{t}"</div>{/each}
							{#each r.mx ?? [] as m}<div><span class="chip bg-panel2 text-muted">MX</span> {m.preference} {m.exchange}</div>{/each}
							{#each r.srv ?? [] as s}<div><span class="chip bg-panel2 text-muted">SRV</span> {s.priority} {s.weight} {s.port} {s.target}</div>{/each}
							{#if r.ptr}<div><span class="chip bg-panel2 text-muted">PTR</span> {r.ptr}</div>{/if}
							{#each r.caa ?? [] as c}<div><span class="chip bg-panel2 text-muted">CAA</span> {c.flags} {c.tag} "{c.value}"</div>{/each}
						{/if}
						{#if r.views?.length}<div class="text-muted">Only views: {r.views.join(', ')}</div>{/if}
					</td>
					<td class="text-right text-xs tabular-nums">{r.ttl ?? 'default'}</td>
					<td><span class="chip {r.source === 'config' ? 'bg-panel2' : 'bg-purple-500/15 text-purple-400'}">{r.source}</span></td>
					<td class="text-right whitespace-nowrap">
						{#if r.source === 'config' && app.isAdmin}
							<button class="mr-3 text-xs text-muted hover:text-accent" onclick={() => startEdit(index)} disabled={saving || loading}>edit</button>
							<button class="text-xs text-muted hover:text-block" onclick={() => remove(index)} disabled={saving || loading}>remove</button>
						{/if}
					</td>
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
