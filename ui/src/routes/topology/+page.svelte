<script lang="ts">
	import { X } from '@lucide/svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import TopoMap from '#lib/topology/TopoMap.svelte';
	import { buildGraph, fmtRate, groupFor, tracePath, type Sample, type TracePath } from '#lib/topology/graph.ts';
	import { explain, fetchDevices, fetchTopology } from '#lib/topology/client.ts';
	import { collapse, mapTrace } from '#lib/topology/collapse.ts';
	import type { Device, Explain } from '#lib/types.ts';
	import { errText } from '#lib/stores.svelte.ts';

	const BASE_MS = 5000,
		MAX_MS = 60000;

	let cur = $state<Sample | null>(null);
	let prev = $state<Sample | null>(null);
	let devices = $state<Device[]>([]);
	let error = $state('');
	let paused = $state(false);
	let delay = $state(BASE_MS);
	let selected = $state<string | null>(null);
	let map = $state<ReturnType<typeof TopoMap>>();

	// ---- polling with exponential backoff, paused while the tab is hidden
	let timer: ReturnType<typeof setTimeout> | undefined;
	let devAt = 0;
	async function poll() {
		clearTimeout(timer);
		try {
			const [t, d] = await Promise.all([fetchTopology(), Date.now() - devAt > 30000 ? fetchDevices() : null]);
			if (d) [devices, devAt] = [d, Date.now()];
			prev = cur;
			cur = { at: Date.now(), t };
			error = '';
			delay = BASE_MS;
		} catch (e) {
			error = errText(e);
			delay = Math.min(MAX_MS, delay * 2);
		}
		schedule();
	}
	function schedule() {
		clearTimeout(timer);
		if (!paused && !document.hidden) timer = setTimeout(poll, delay);
	}
	$effect(() => {
		poll();
		const vis = () => (document.hidden ? clearTimeout(timer) : poll());
		document.addEventListener('visibilitychange', vis);
		return () => {
			clearTimeout(timer);
			document.removeEventListener('visibilitychange', vis);
		};
	});
	function togglePause() {
		paused = !paused;
		if (paused) clearTimeout(timer);
		else poll();
	}

	const full = $derived(cur ? buildGraph(cur, prev, devices) : null);
	// Families with more than 6 members (sources, lists, upstreams ...) show as one expandable node.
	let expanded = $state<Set<string>>(new Set());
	const col = $derived(full ? collapse(full, expanded) : null);
	const graph = $derived(col?.graph ?? null);
	const node = $derived(graph && selected ? graph.nodes.find((n) => n.id === selected) : null);
	function pick(id: string) {
		if (id.startsWith('grp:') && col?.owner.size && !expanded.has(id)) {
			expanded = new Set([...expanded, id]);
			selected = null;
			return;
		}
		selected = selected === id ? null : id;
	}
	function collapseFamily(id: string) {
		expanded = new Set([...expanded].filter((x) => x !== id));
		selected = null;
	}
	const familyOf = (id: string) => [...(col?.groups.keys() ?? [])].find((g) => id.startsWith(`${g.slice(4)}:`));
	const t = $derived(cur?.t);

	// ---- trace a query
	let tName = $state('');
	let tClient = $state('');
	let tType = $state('A');
	let tRes = $state<Explain | null>(null);
	let trace = $state<TracePath | null>(null);
	const shown = $derived(col ? mapTrace(trace, col) : trace);
	let tErr = $state('');
	let tBusy = $state(false);
	const clients = $derived(
		[...devices]
			.sort((a, b) => b.queries - a.queries)
			.slice(0, 60)
			.map((d) => ({ ip: d.ip, label: `${d.name ?? d.ip}${d.name ? ` (${d.ip})` : ''}${t ? ` · ${groupFor(d.ip, t.groups) ?? 'no group'}` : ''}` }))
	);
	$effect(() => {
		if (!tClient && clients.length) tClient = clients[0].ip;
	});
	async function runTrace(e: SubmitEvent) {
		e.preventDefault();
		if (!tName.trim() || !full) return;
		tBusy = true;
		tErr = '';
		try {
			tRes = await explain(tName.trim().toLowerCase(), tType, tClient || '127.0.0.1');
			trace = tracePath(full!, tRes);
			selected = trace.decidedBy ? (col?.owner.get(trace.decidedBy) ?? trace.decidedBy) : null;
			if (selected && !graph?.nodes.some((n) => n.id === selected)) selected = null;
		} catch (err) {
			tErr = errText(err);
			trace = null;
		} finally {
			tBusy = false;
		}
	}
	function clearTrace() {
		trace = null;
		tRes = null;
	}
	// Re-map the trace when the graph shape changes under it.
	$effect(() => {
		if (tRes && full) trace = tracePath(full, tRes);
	});

	const peerName = (u: string) => u.replace(/^https?:\/\//, '').replace(/:\d+\/?$/, '');
	const HC: Record<string, string> = { ok: 'bg-ok', warn: 'bg-warn', error: 'bg-block', idle: 'bg-muted', off: 'bg-line' };
	const snippet = (v: unknown) => JSON.stringify(v, null, 2);
</script>

<PageHeader title="Topology" sub={t?.recursor?.enabled || t?.upstream.mode === 'recursive' ? 'How a query is answered: listeners → pipeline → recursor, with every source feeding each stage.' : 'How a query is answered: listeners → pipeline → upstreams, with every source feeding each stage.'}>
	{#snippet actions()}
		<button class="btn" onclick={() => map?.fit()} aria-label="Fit to screen">⤢ Fit</button>
		<button class="btn" onclick={() => map?.zoom(1.25)} aria-label="Zoom in">＋</button>
		<button class="btn" onclick={() => map?.zoom(0.8)} aria-label="Zoom out">－</button>
		<button class="btn" onclick={togglePause} aria-pressed={paused}>{paused ? '▶ Resume' : '❚❚ Pause'}</button>
	{/snippet}
</PageHeader>

<!-- cluster + live strip -->
{#if t}
	<div class="mb-3 flex flex-wrap items-stretch gap-2 text-xs" data-testid="cluster">
		<div class="card flex items-center gap-2 !px-3 !py-2">
			<span class="led bg-ok"></span>
			<b class="font-mono">{t.node}</b>
			<span class="text-muted">v{t.version}</span>
			{#if t.vrrp_state}
				<span class="chip {t.vrrp_state === 'MASTER' ? 'bg-ok/12 text-ok' : t.vrrp_state === 'BACKUP' ? 'bg-cache/12 text-cache' : 'bg-block/12 text-block'}" title="keepalived VRRP state">VIP {t.vrrp_state}</span>
			{:else if t.cluster.peers.length}
				<span class="chip bg-panel2 text-muted" title="no notify-state received since the last restart">VIP role unknown</span>
			{/if}
			<span class="font-mono text-muted" title="config hash">#{t.config_hash.slice(0, 8)}</span>
		</div>
		{#each t.cluster.peers as p (p.url)}
			{@const h = p.reachable === null ? 'idle' : !p.reachable ? 'error' : p.in_sync ? 'ok' : 'warn'}
			<div class="card flex items-center gap-2 !px-3 !py-2" data-peer={peerName(p.url)} data-health={h}>
				<span class="h-2 w-2 rounded-full {HC[h]}"></span>
				<b class="font-mono">{peerName(p.url)}</b>
				<span class="text-muted">{p.reachable === null ? 'not checked yet' : !p.reachable ? 'unreachable' : p.in_sync ? 'config in sync' : 'config drift'}</span>
			</div>
		{:else}
			<div class="card !px-3 !py-2 text-muted">no cluster peers configured</div>
		{/each}
		<div class="ml-auto flex items-center gap-3 rounded-xl border border-line bg-panel px-3 py-2 tabular-nums">
			{#if graph?.rates}
				<span><b>{fmtRate(graph.rates.qps)}</b> <span class="text-muted">in</span></span>
				{#if graph.rates.hitPct !== null}<span><b class="text-cache">{graph.rates.hitPct.toFixed(0)}%</b> <span class="text-muted">cache</span></span>{/if}
				{#if graph.rates.blockedPct !== null}<span><b class="text-block">{graph.rates.blockedPct.toFixed(1)}%</b> <span class="text-muted">blocked</span></span>{/if}
			{:else}
				<span class="text-muted">measuring rates…</span>
			{/if}
			<span class="text-muted" title="refresh interval (backs off on errors, pauses in background tabs)">{paused ? 'paused' : `every ${delay / 1000}s`}</span>
		</div>
	</div>
	{#if t.partial}
		<p class="mb-2 text-xs text-warn">This server has no <code>/api/v1/topology</code>; built from older endpoints without {t.partial.join(', ')}.</p>
	{/if}
{/if}
{#if error}<p class="mb-2 text-sm text-block" role="alert">{error}{cur ? ' (showing last data)' : ''}</p>{/if}

<!-- trace box -->
<form class="card mb-3 flex flex-wrap items-center gap-2 !py-2.5" onsubmit={runTrace} data-testid="trace-form">
	<span class="label">Trace a query</span>
	<input class="input min-w-0 flex-1 font-mono sm:max-w-xs" placeholder="name, e.g. doubleclick.net" bind:value={tName} aria-label="Query name" />
	<select class="input max-w-full sm:max-w-64" bind:value={tClient} aria-label="Client">
		<option value="127.0.0.1">127.0.0.1 (localhost)</option>
		{#each clients as c (c.ip)}<option value={c.ip}>{c.label}</option>{/each}
	</select>
	<select class="input" bind:value={tType} aria-label="Type">
		{#each ['A', 'AAAA', 'HTTPS', 'CNAME', 'MX', 'TXT', 'PTR'] as q (q)}<option>{q}</option>{/each}
	</select>
	<button class="btn-primary" disabled={tBusy || !tName.trim()}>{tBusy ? 'Tracing…' : 'Trace'}</button>
	{#if trace}<button type="button" class="btn" onclick={clearTrace}>Clear</button>{/if}
	{#if tErr}<span class="w-full text-xs text-block">{tErr}</span>{/if}
	{#if tRes && trace}
		<div class="w-full text-xs" data-testid="trace-result">
			<span class="font-mono">{tRes.name}</span> from <span class="font-mono">{tRes.client}</span>
			{#if tRes.group}(group <b>{tRes.group}</b>){/if}:
			<b class="text-accent">{trace.summary}</b>
			{#if trace.rule}· rule <code class="rounded bg-panel2 px-1">{trace.rule}</code>{/if}
			<ol class="mt-1 flex flex-wrap gap-1">
				{#each tRes.steps as s, i (i)}
					<li class="chip {s.stage === tRes.decided_by ? 'bg-accent/15 text-accent' : 'bg-panel2 text-muted'}" title={s.detail ?? ''}>{s.stage}: {s.decision}{s.rule ? ` (${s.rule})` : ''}</li>
				{/each}
			</ol>
		</div>
	{/if}
</form>

<div class="relative flex flex-col gap-3 lg:flex-row">
	<div class="card relative flex h-[62vh] min-h-[420px] flex-1 flex-col overflow-hidden !p-0 lg:h-[calc(100vh-17rem)] lg:min-h-[480px]">
		{#if graph}
			<div class="relative min-h-0 flex-1">
				<TopoMap bind:this={map} {graph} {selected} trace={shown} onselect={pick} />
			</div>
			<div class="flex shrink-0 flex-wrap gap-2 border-t border-line bg-panel px-3 py-1.5 text-[10px] text-muted" data-testid="topo-legend">
				{#each [['ok', 'ok'], ['warn', 'degraded'], ['error', 'error'], ['idle', 'idle'], ['off', 'off']] as [h, l] (h)}
					<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-full {HC[h]}"></span>{l}</span>
				{/each}
				<span>· hover or select a node to see its edges and short-circuit answers · drag to pan, wheel/pinch to zoom</span>
			</div>
		{:else if !error}
			<div class="grid h-full place-items-center text-sm text-muted">Loading topology…</div>
		{/if}
	</div>

	{#if node}
		<aside class="card w-full shrink-0 self-start lg:sticky lg:top-4 lg:w-80" data-testid="topo-panel" aria-label="{node.title} details">
			<div class="flex items-start justify-between gap-2">
				<div class="min-w-0">
					<div class="label">{node.kind}</div>
					<h2 class="truncate text-base font-semibold" title={node.title}>{node.title}</h2>
					<p class="text-xs break-words text-muted">{node.sub}</p>
				</div>
				<button class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded text-muted transition-colors hover:bg-panel2 hover:text-fg" onclick={() => (selected = null)} aria-label="Close panel"><X size={14} strokeWidth={1.75} aria-hidden="true" /></button>
			</div>
			<div class="mt-2 flex items-center gap-2 text-xs">
				<span class="h-2 w-2 rounded-full {HC[node.health]}"></span>
				<span>{node.health}{node.status ? ` · ${node.status}` : ''}</span>
			</div>
			{#if node.error}<p class="mt-2 rounded-md bg-block/10 px-2 py-1 text-xs break-words text-block">last error: {node.error}</p>{/if}
			<dl class="mt-3 space-y-1.5 text-xs">
				{#each node.stats as [k, v] (k)}
					<div class="flex justify-between gap-3"><dt class="shrink-0 text-muted">{k}</dt><dd class="text-right break-all tabular-nums">{v}</dd></div>
				{/each}
			</dl>
			{#if node.snippet}
				<details class="mt-3">
					<summary class="cursor-pointer text-xs text-muted">config / raw</summary>
					<pre class="mt-1 max-h-56 overflow-auto rounded-md bg-panel2 p-2 font-mono text-[10px]">{snippet(node.snippet)}</pre>
				</details>
			{/if}
			{#if familyOf(node.id)}
				{@const fam = familyOf(node.id)!}
				<button class="btn mt-3 !px-2 !py-1 !text-xs" onclick={() => collapseFamily(fam)}>Collapse {col?.groups.get(fam)} into a group</button>
			{/if}
			<div class="mt-3 flex flex-wrap gap-1.5" data-testid="topo-links">
				{#each node.links as l (l.href + l.label)}<a class="btn !px-2 !py-1 !text-xs" href={l.href}>{l.label} →</a>{/each}
			</div>
		</aside>
	{/if}
</div>
