<script lang="ts">
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import { analyze, catalogApi, fmtMB, includedBy, type Catalog, type CatalogList, type DomainTest, type Overlap } from '#lib/catalog.ts';
	import { ApiError } from '#lib/api.ts';
	import { applyExceptions } from '#lib/impact.ts';

	let { onchange, onpreview }: { onchange?: () => void; onpreview?: (id: string, apply: (exceptions: string[]) => Promise<void>) => void } = $props();

	// Enable one list (after an impact preview), then add the chosen exceptions as allow rules.
	async function enableOne(id: string, exceptions: string[]) {
		if (!cat) return;
		const r = await catalogApi.apply({ enable: [id], disable: [], hash: cat.hash });
		await applyExceptions(exceptions);
		app.notify(`Enabled ${id}${exceptions.length ? ` with ${exceptions.length} exception(s)` : ''}`, 'ok');
		cat = r.catalog;
		selected = new Set(cat.lists.filter((l) => l.enabled).map((l) => l.id));
		onchange?.();
	}

	let cat = $state<Catalog | null>(null);
	let overlap = $state<Overlap | null>(null);
	let selected = $state<Set<string>>(new Set());
	let q = $state('');
	let onlyRec = $state(false);
	let applying = $state(false);
	let preview = $state(false);
	let testName = $state('');
	let testing = $state(false);
	let test = $state<DomainTest | null>(null);

	async function load() {
		try {
			cat = await catalogApi.get();
			selected = new Set(cat.lists.filter((l) => l.enabled).map((l) => l.id));
			overlap = await catalogApi.overlap().catch(() => null);
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	$effect(() => {
		load();
	});

	const byId = $derived(new Map((cat?.lists ?? []).map((l) => [l.id, l])));
	const enabled = $derived(new Set((cat?.lists ?? []).filter((l) => l.enabled).map((l) => l.id)));
	const toEnable = $derived([...selected].filter((id) => !enabled.has(id)));
	const toDisable = $derived([...enabled].filter((id) => !selected.has(id)));
	const dirty = $derived(toEnable.length + toDisable.length > 0);
	const est = $derived(cat ? analyze(cat.lists, selected, cat.bytes_per_entry) : null);
	const current = $derived(cat ? analyze(cat.lists, enabled, cat.bytes_per_entry) : null);
	const redundantIds = $derived(new Set((est?.warnings ?? []).filter((w) => w.kind !== 'heavy').flatMap((w) => w.ids)));

	function visible(l: CatalogList): boolean {
		if (onlyRec && !l.recommended && !l.enabled) return false;
		const s = q.trim().toLowerCase();
		if (!s) return true;
		return [l.name, l.id, l.description, l.group, l.provider].some((x) => x.toLowerCase().includes(s));
	}
	const sections = $derived(
		(cat?.providers ?? [])
			.map((p) => {
				const ls = (cat?.lists ?? []).filter((l) => l.provider === p.id && visible(l));
				const groups = [...new Set(ls.map((l) => l.group))].map((g) => ({ name: g, lists: ls.filter((l) => l.group === g) }));
				return { p, groups, count: ls.length };
			})
			.filter((s) => s.count > 0)
	);

	function toggle(id: string, on: boolean) {
		if (!app.isAdmin) return;
		const s = new Set(selected);
		if (on) s.add(id);
		else s.delete(id);
		selected = s;
	}
	function coveredBy(id: string): CatalogList | undefined {
		for (const s of selected) if (s !== id && includedBy(byId, s).has(id)) return byId.get(s);
	}
	function overlapOf(name: string) {
		return overlap?.lists.find((l) => l.name === name);
	}

	async function apply() {
		if (!cat) return;
		applying = true;
		try {
			const r = await catalogApi.apply({ enable: toEnable, disable: toDisable, hash: cat.hash });
			app.notify(`Catalog applied: +${r.enabled.length} −${r.disabled.length}`, 'ok');
			cat = r.catalog;
			selected = new Set(cat.lists.filter((l) => l.enabled).map((l) => l.id));
			preview = false;
			overlap = await catalogApi.overlap().catch(() => null);
			onchange?.();
		} catch (e) {
			if (e instanceof ApiError && e.conflict) {
				app.notify('Config changed elsewhere since this page loaded. Reloaded; review and apply again.', 'err');
				const keep = selected;
				await load();
				selected = keep;
			} else app.notify(errText(e), 'err');
		} finally {
			applying = false;
		}
	}

	async function runTest(e: SubmitEvent) {
		e.preventDefault();
		if (!testName.trim()) return;
		testing = true;
		try {
			test = await catalogApi.test(testName.trim());
		} catch (err) {
			test = null;
			app.notify(errText(err), 'err');
		} finally {
			testing = false;
		}
	}
</script>

{#if !cat}
	<p class="text-sm text-muted">Loading catalog…</p>
{:else}
	<div class="mb-4 grid gap-3 lg:grid-cols-[1fr_22rem]">
		<div class="card flex flex-wrap items-center gap-3">
			<input class="input min-w-0 flex-1" type="search" placeholder="Filter lists (name, category, description)…" aria-label="Filter catalog" bind:value={q} />
			<label class="flex items-center gap-1.5 text-sm"><input type="checkbox" bind:checked={onlyRec} /> recommended only</label>
			<span class="text-xs text-muted">catalog v{cat.version} · {cat.updated} · {fmtInt(current?.domains)} domains enabled{#if cat.bytes_per_entry} · {cat.bytes_per_entry.toFixed(1)} B/entry{/if}</span>
		</div>
		<form class="card flex gap-2" onsubmit={runTest} aria-label="Test a domain">
			<input class="input min-w-0 flex-1" placeholder="Test a domain, e.g. ads.example.com" aria-label="Domain to test" bind:value={testName} />
			<button class="btn" disabled={testing}>{testing ? '…' : 'Test'}</button>
		</form>
	</div>

	{#if test}
		<div class="card mb-4 text-sm" data-testid="test-result">
			<div class="mb-2 flex flex-wrap items-center gap-2">
				<span class="font-mono">{test.name}</span>
				<span class="chip {test.explain.decided_by === 'blocking' ? 'bg-block/15 text-block' : 'bg-accent/15 text-accent'}">{test.explain.decided_by === 'blocking' ? 'blocked' : 'not blocked'}</span>
				<span class="text-xs text-muted">for {test.explain.client}{test.explain.group ? ` (group ${test.explain.group})` : ''} · decided by {test.explain.decided_by ?? '–'}</span>
				<button class="ml-auto text-xs text-muted hover:text-fg" onclick={() => (test = null)}>close</button>
			</div>
			{#each test.matches as m, i (i)}
				<div class="flex flex-wrap gap-2 border-t border-line/60 py-1">
					<span class="chip {m.action === 'allow' ? 'bg-accent/15 text-accent' : 'bg-block/15 text-block'}">{m.action}</span>
					<span class="font-medium">{m.kind === 'list' ? (m.catalog_id ? (byId.get(m.catalog_id)?.name ?? m.source) : m.source) : `group ${m.source}`}</span>
					<span class="font-mono text-xs text-muted">{m.rule} ({m.matching})</span>
				</div>
			{:else}
				<p class="text-muted">No enabled list or group rule matches.</p>
			{/each}
		</div>
	{/if}

	{#if cat.unmatched.length}
		<p class="mb-3 text-xs text-muted">Not in the catalog (managed on the Lists tab): {cat.unmatched.join(', ')}</p>
	{/if}

	{#each sections as s (s.p.id)}
		<section class="mb-6" aria-label={s.p.name}>
			<div class="mb-2 flex flex-wrap items-baseline gap-2">
				<h2 class="text-lg font-semibold">{s.p.name}</h2>
				<a class="text-xs text-muted hover:text-fg" href={s.p.homepage} target="_blank" rel="noreferrer">{s.p.homepage.replace('https://', '')}</a>
				<span class="text-xs text-muted">· {s.p.license}</span>
			</div>
			<p class="mb-3 text-sm text-muted">{s.p.description}</p>
			{#each s.groups as g (g.name)}
				<h3 class="mb-2 text-xs font-semibold tracking-wide text-muted uppercase">{g.name}</h3>
				<div class="mb-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
					{#each g.lists as l (l.id)}
						{@const on = selected.has(l.id)}
						{@const cov = coveredBy(l.id)}
						{@const ov = l.live ? overlapOf(l.live.name) : undefined}
						{@const tot = ov?.entries ?? l.live?.entries ?? 0}
						{@const uniq = ov?.unique ?? l.live?.unique ?? 0}
						<label
							class="card flex gap-3 p-3 {app.isAdmin ? 'cursor-pointer' : ''} {on ? 'border-accent/70' : ''} {on && redundantIds.has(l.id) ? 'border-warn' : ''}"
							data-testid="cat-{l.id}"
							title={l.description}
						>
							<input type="checkbox" class="mt-1" checked={on} disabled={!app.isAdmin} onchange={(e) => toggle(l.id, e.currentTarget.checked)} aria-label={`${s.p.name} ${l.name}`} />
							<div class="min-w-0 flex-1">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-medium">{l.name}</span>
									{#if l.recommended}<span class="chip bg-accent/15 text-accent">recommended</span>{/if}
									{#if l.enabled}<span class="chip bg-cache/15 text-cache">enabled</span>{/if}
									{#if l.format === 'ips'}<span class="chip bg-panel2">IPs</span>{/if}
								</div>
								<p class="mt-1 text-xs text-muted">{l.description}</p>
								{#if l.caveat}<p class="mt-1 text-xs text-warn">{l.caveat}</p>{/if}
								<p class="mt-1 text-xs text-muted">~{fmtInt(l.entries)} entries{#if l.includes.length} · includes {l.includes.map((i) => byId.get(i)?.name ?? i).join(', ')}{/if}</p>
								{#if cov}<p class="mt-1 text-xs text-warn">Already covered by {cov.name}</p>{/if}
								{#if onpreview && !l.enabled && l.format !== 'ips'}
									<button
										class="mt-2 rounded-md border border-line px-2 py-0.5 text-xs text-muted hover:text-fg"
										data-testid="preview-{l.id}"
										onclick={(e) => (e.preventDefault(), onpreview(l.id, (exc) => enableOne(l.id, exc)))}>Preview impact</button
									>
								{/if}
								{#if l.live}
									<div class="mt-2 text-xs">
										<span class="tabular-nums">{fmtInt(l.live.entries)} live</span>
										<span class="text-muted"> · {l.live.name} · refreshed {fmtAgo(l.live.updated_at)}</span>
										{#if l.live.error}<div class="text-warn">⚠ {l.live.error}</div>{/if}
										{#if tot > 0}
											<div class="mt-1 flex h-1.5 overflow-hidden rounded bg-panel2" title="{fmtInt(uniq)} unique, {fmtInt(tot - uniq)} also in other lists">
												<div class="bg-accent" style="width: {(100 * uniq) / tot}%"></div>
												<div class="bg-muted/40" style="width: {100 - (100 * uniq) / tot}%"></div>
											</div>
											<div class="text-muted">{Math.round((100 * uniq) / tot)}% unique · {fmtInt(tot - uniq)} overlap</div>
										{/if}
									</div>
								{/if}
							</div>
						</label>
					{/each}
				</div>
			{/each}
		</section>
	{:else}
		<p class="text-sm text-muted">No lists match the filter.</p>
	{/each}

	{#if dirty || (est?.warnings.length ?? 0) > 0}
		<div class="sticky bottom-0 z-30 -mx-1 mt-4 rounded-t-xl border border-line bg-panel p-3 shadow-lg" data-testid="pending-bar">
			{#each est?.warnings ?? [] as w, i (i)}
				<p class="mb-1 text-sm text-warn" data-testid="warning-{w.kind}">⚠ {w.text}</p>
			{/each}
			{#if dirty}
				<div class="flex flex-wrap items-center gap-3">
					<span class="text-sm">
						<b>+{toEnable.length}</b> / <b>−{toDisable.length}</b> lists · est. <b data-testid="est-domains">{fmtInt(est?.domains)}</b> domains (~{fmtMB(est?.bytes ?? 0)}, now {fmtInt(current?.domains)})
					</span>
					<button class="btn ml-auto" onclick={() => (preview = !preview)}>{preview ? 'Hide' : 'Preview'} diff</button>
					<button class="btn" onclick={() => (selected = new Set(enabled))}>Reset</button>
					<button class="btn-primary" disabled={applying || !app.isAdmin} onclick={apply}>{applying ? 'Applying…' : 'Apply'}</button>
				</div>
				{#if preview}
					<pre class="mt-2 max-h-60 overflow-auto rounded bg-panel2 p-2 font-mono text-xs" data-testid="preview">{[
							...toEnable.map((id) => `+ "${id}": { "url": "${byId.get(id)?.url}" }  (all groups)`),
							...toDisable.map((id) => `- "${byId.get(id)?.live?.name ?? id}"  (list + group references)`)
						].join('\n')}</pre>
				{/if}
			{/if}
		</div>
	{/if}
{/if}
