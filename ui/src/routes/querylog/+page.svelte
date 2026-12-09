<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, mockEnabled } from '#lib/api.ts';
	import { connectEvents } from '#lib/sse.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { QTYPE_OPTIONS, fmtDuration, fmtTime, qtypeName, rcodeName } from '#lib/format.ts';
	import type { Explain, QueryResult, QueryRow, SearchParams } from '#lib/types.ts';
	import ResultChip from '#lib/components/ResultChip.svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import RuleActions from '#lib/clients/RuleActions.svelte';
	import QuickRule from '#lib/clients/QuickRule.svelte';

	const sp = page.url.searchParams;
	let domain = $state(sp.get('domain') ?? '');
	let client = $state(sp.get('client') ?? '');
	let result = $state<QueryResult | ''>((sp.get('result') as QueryResult) ?? '');
	let qtype = $state(sp.get('qtype') ?? '');
	let group = $state(sp.get('group') ?? '');
	let window_ = $state(sp.get('window') ?? '24h');
	let live = $state(true);
	let sseConnected = $state(false);

	const MAX_LIVE_ROWS = 1000;
	const MAX_EXPLAIN_CACHE = 200;

	let rows = $state<(QueryRow & { _k: string; _c: string })[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(false);
	let error = $state('');
	let expanded = $state<string | null>(null);
	let explain = $state<Record<string, Explain | 'loading' | string>>({});
	let sentinel: HTMLDivElement;
	let gen = 0;
	let polling = false;

	const windows: Record<string, number | null> = { '15m': 900_000, '1h': 3600_000, '24h': 86400_000, '7d': 7 * 86400_000, all: null };
	// Content key for dedup in live tail; not unique (identical queries in the same ms
	// happen), so each-block keys get a per-row sequence via `tag`.
	const key = (r: QueryRow) => `${r.ts}|${r.client}|${r.name}|${r.qtype}|${r.action}|${r.stage}`;
	let seq = 0;
	const tag = (x: QueryRow) => ({ ...x, _k: `${key(x)}#${++seq}`, _c: key(x) });

	function params(): SearchParams {
		const w = windows[window_];
		return {
			domain: domain.trim() || undefined,
			client: client.trim() || undefined,
			result: result || undefined,
			qtype: qtype ? Number(qtype) : undefined,
			group: group || undefined,
			system: app.includeSystem ? undefined : 'exclude',
			since: w ? Date.now() - w : undefined,
			limit: 100
		};
	}

	function syncUrl() {
		const q = new URLSearchParams();
		if (domain) q.set('domain', domain);
		if (client) q.set('client', client);
		if (result) q.set('result', result);
		if (qtype) q.set('qtype', qtype);
		if (group) q.set('group', group);
		if (window_ !== '24h') q.set('window', window_);
		goto(`?${q}`, { replace: true, shallow: true });
	}

	async function reset() {
		const g = ++gen;
		loading = true;
		error = '';
		expanded = null;
		explain = {};
		syncUrl();
		try {
			const r = await api.search(params());
			if (g !== gen) return;
			rows = r.rows.map(tag);
			cursor = r.next_cursor;
		} catch (e) {
			if (g === gen) error = errText(e);
		} finally {
			if (g === gen) loading = false;
		}
	}

	async function more() {
		if (!cursor || loading) return;
		const g = gen;
		loading = true;
		try {
			const r = await api.search({ ...params(), cursor });
			if (g !== gen) return;
			rows = [...rows, ...r.rows.map(tag)];
			cursor = r.next_cursor;
		} catch (e) {
			error = errText(e);
		} finally {
			loading = false;
		}
	}

	function matchesFilters(r: QueryRow): boolean {
		if (!app.includeSystem && r.system) return false;
		const cf = client.trim();
		if (cf && r.client !== cf) return false;
		if (result && r.result !== result) return false;
		if (qtype && r.qtype !== Number(qtype)) return false;
		if (group && r.group !== group) return false;
		const df = domain.trim().toLowerCase().replace(/\.$/, '');
		if (df) {
			const name = r.name.toLowerCase().replace(/\.$/, '');
			if (df.startsWith('*.') || df.startsWith('.')) {
				const suffix = df.replace(/^\*?\./, '');
				if (suffix && name !== suffix && !name.endsWith(`.${suffix}`)) return false;
			} else if (!name.includes(df)) {
				return false;
			}
		}
		return true;
	}

	function pushLiveRow(r: QueryRow) {
		if (!live || !matchesFilters(r)) return;
		const c = key(r);
		if (rows.slice(0, 50).some((x) => x._c === c)) return;
		const next = [tag(r), ...rows];
		rows = next.length > MAX_LIVE_ROWS ? next.slice(0, MAX_LIVE_ROWS) : next;
	}

	/** Live tail: fetch rows newer than the newest one shown and prepend them. */
	async function poll() {
		if (!live || sseConnected || loading || polling || document.hidden) return;
		polling = true;
		const g = gen;
		try {
			const base = params();
			const newest = rows[0]?.ts;
			const r = await api.search({ ...base, since: newest ?? base.since, limit: 200 });
			if (g !== gen) return;
			const seen = new Set(rows.slice(0, 300).map((x) => x._c));
			const fresh = r.rows.filter((x) => !seen.has(key(x))).map(tag);
			if (fresh.length) {
				const next = [...fresh, ...rows];
				rows = next.length > MAX_LIVE_ROWS ? next.slice(0, MAX_LIVE_ROWS) : next;
				if (!cursor && r.next_cursor && rows.length <= fresh.length) cursor = r.next_cursor;
			}
		} catch {
			/* transient; next tick retries */
		} finally {
			polling = false;
		}
	}

	$effect(() => {
		void [domain, client, result, qtype, group, window_, app.includeSystem];
		const debounce = setTimeout(reset, 250);
		return () => clearTimeout(debounce);
	});

	$effect(() => {
		if (!live || mockEnabled()) {
			sseConnected = false;
			return;
		}
		return connectEvents({
			onQuery: pushLiveRow,
			onState: (connected) => {
				sseConnected = connected;
			}
		});
	});

	$effect(() => {
		const t = setInterval(poll, 3000);
		const onVis = () => {
			if (!document.hidden && !sseConnected) poll();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});

	$effect(() => {
		const io = new IntersectionObserver((e) => e[0].isIntersecting && more(), { rootMargin: '400px' });
		io.observe(sentinel);
		return () => io.disconnect();
	});

	async function toggle(r: QueryRow & { _k: string }) {
		expanded = expanded === r._k ? null : r._k;
		if (expanded && !explain[r._k]) {
			const keys = Object.keys(explain);
			if (keys.length >= MAX_EXPLAIN_CACHE) {
				for (const old of keys.slice(0, keys.length - MAX_EXPLAIN_CACHE + 1)) delete explain[old];
			}
			const g = gen;
			explain[r._k] = 'loading';
			try {
				const res = await api.explain(r.name, qtypeName(r.qtype), r.client);
				if (g === gen) explain[r._k] = res;
			} catch (e) {
				if (g === gen) explain[r._k] = errText(e);
			}
		}
	}

	const stageTone: Record<string, string> = { pass: 'text-muted', miss: 'text-muted', allow: 'text-accent', nxdomain: 'text-block', drop: 'text-block', refused: 'text-block', hit: 'text-cache', answer: 'text-purple-400', servfail: 'text-warn' };
	let groups = $state<string[]>([]);
	api.groups().then((g) => (groups = g.map((x) => x.name)), () => {});
</script>

<PageHeader title="Query log" sub="Newest first. Click a row for the resolution chain.">
	{#snippet actions()}
		<label class="flex items-center gap-2 text-sm text-muted" title="Health checks and the server's own lookups (stats.system)"><input type="checkbox" data-testid="include-system" checked={app.includeSystem} onchange={(e) => app.setIncludeSystem(e.currentTarget.checked)} class="accent-[var(--color-accent)]" /> system</label>
		<label class="flex items-center gap-2 text-sm text-muted"><input type="checkbox" bind:checked={live} class="accent-[var(--color-accent)]" /> live{#if live && sseConnected}<span class="text-xs text-accent">· SSE</span>{/if}</label>
	{/snippet}
</PageHeader>

<div class="card mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-[minmax(14rem,2fr)_minmax(9rem,1fr)_repeat(3,minmax(8.5rem,auto))_minmax(7.5rem,auto)]">
	<input class="input col-span-2 min-w-0 sm:col-span-4 xl:col-span-1" placeholder="domain (substring, or *.example.com)" bind:value={domain} aria-label="domain filter" />
	<input class="input min-w-0" placeholder="client IP" bind:value={client} aria-label="client filter" list="clients" />
	<datalist id="clients">{#each app.devices as d (d.ip)}<option value={d.ip}>{d.name ?? ''}</option>{/each}</datalist>
	<select class="input min-w-0" bind:value={result} aria-label="result filter">
		<option value="">all results</option>
		{#each ['allowed', 'blocked', 'cached', 'rewrite', 'error'] as r (r)}<option value={r}>{r}</option>{/each}
	</select>
	<select class="input min-w-0" bind:value={qtype} aria-label="type filter">
		<option value="">all types</option>
		{#each QTYPE_OPTIONS as q (q)}<option value={String(q)}>{qtypeName(q)}</option>{/each}
	</select>
	<select class="input min-w-0" bind:value={group} aria-label="group filter">
		<option value="">all groups</option>
		{#each groups as g (g)}<option value={g}>{g}</option>{/each}
	</select>
	<select class="input col-span-2 min-w-0 sm:col-span-1" bind:value={window_} aria-label="time window">
		{#each Object.keys(windows) as w (w)}<option value={w}>{w === 'all' ? 'all time' : `last ${w}`}</option>{/each}
	</select>
</div>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}

<div class="card overflow-hidden p-0">
	<div class="hidden grid-cols-[6.5rem_minmax(0,1fr)_10rem_4rem_6rem_5.5rem] gap-3 border-b border-line px-4 py-2 text-xs font-medium text-muted uppercase md:grid">
		<span>Time</span><span>Domain</span><span>Client</span><span>Type</span><span>Result</span><span class="text-right">Took</span>
	</div>
	{#each rows as r (r._k)}
		<div class="relative border-b border-line/60">
			<QuickRule row={r} />
			<button
				class="grid w-full pr-20 md:pr-24 grid-cols-[1fr_auto] gap-x-3 gap-y-0.5 px-4 py-2 text-left text-sm hover:bg-panel2 md:grid-cols-[6.5rem_minmax(0,1fr)_10rem_4rem_6rem_5.5rem] md:items-center {expanded === r._k ? 'bg-panel2' : ''}"
				onclick={() => toggle(r)}
			>
				<span class="order-3 text-xs text-muted tabular-nums md:order-none">{fmtTime(r.ts)}</span>
				<span class="order-1 truncate font-mono text-[13px] md:order-none {r.result === 'blocked' ? 'text-block' : ''}">{r.name}{#if r.system}<span class="chip ml-1.5 bg-panel2 align-middle font-sans text-[10px] text-muted" data-testid="system-chip">system</span>{/if}</span>
				<span class="order-4 truncate text-xs text-muted md:order-none md:text-sm md:text-fg" title={r.client}>{app.deviceName(r.client) ?? r.client}</span>
				<span class="hidden text-xs text-muted md:inline">{qtypeName(r.qtype)}</span>
				<span class="order-2 md:order-none"><ResultChip result={r.result} /></span>
				<span class="hidden text-right text-xs text-muted tabular-nums md:inline">{fmtDuration(r.duration_us)}</span>
			</button>
			{#if expanded === r._k}
				<div class="grid gap-4 bg-panel2/50 px-4 py-4 text-sm md:grid-cols-[1fr_1.4fr]">
					<dl class="grid grid-cols-[7rem_1fr] gap-y-1 text-xs">
						<dt class="text-muted">Client</dt><dd class="font-mono">{r.client}{app.deviceName(r.client) ? ` (${app.deviceName(r.client)})` : ''}</dd>
						<dt class="text-muted">Group</dt><dd>{r.group ?? '–'}</dd>
						<dt class="text-muted">Type / rcode</dt><dd>{qtypeName(r.qtype)} · {rcodeName(r.rcode)}</dd>
						<dt class="text-muted">Decided by</dt><dd class="font-mono">{r.stage}:{r.action}</dd>
						<dt class="text-muted">Rule</dt><dd class="font-mono break-all">{r.rule ?? '–'}</dd>
						<dt class="text-muted">{r.upstream === 'recursive' ? 'Resolver' : 'Upstream'}</dt><dd class="break-all {r.upstream === 'recursive' ? '' : 'font-mono'}">{#if r.upstream === 'recursive'}Built-in recursor <span class="chip ml-1 bg-accent/15 text-accent">recursor</span>{:else}{r.upstream ?? '–'}{/if}</dd>
						<dt class="text-muted">Answer</dt><dd class="font-mono break-all">{r.answer.length ? r.answer.join(', ') : '–'}</dd>
						<dt class="text-muted">Took</dt><dd>{fmtDuration(r.duration_us)}</dd>
					</dl>
					<div>
						<div class="label mb-2">Resolution chain (now)</div>
						{#if explain[r._k] === 'loading'}
							<p class="text-xs text-muted">explaining…</p>
						{:else if typeof explain[r._k] === 'string'}
							<p class="text-xs text-block">{explain[r._k]}</p>
						{:else if explain[r._k]}
							{@const ex = explain[r._k] as Explain}
							<ol class="space-y-1">
								{#each ex.steps as s, i (i)}
									<li class="flex items-start gap-2 text-xs">
										<span class="mt-1 h-2 w-2 shrink-0 rounded-full {ex.decided_by === s.stage && i === ex.steps.findLastIndex((x) => x.stage === s.stage) ? 'bg-accent ring-2 ring-accent/30' : 'bg-line'}"></span>
										<span class="w-20 shrink-0 font-mono text-muted">{s.stage}</span>
										<span class="font-medium {stageTone[s.decision] ?? ''}">{s.decision}</span>
										{#if s.rule}<span class="truncate font-mono text-muted">{s.rule}</span>{/if}
										{#if s.detail}<span class="truncate text-muted">· {s.detail}</span>{/if}
									</li>
								{/each}
							</ol>
							<p class="mt-2 text-xs text-muted">→ {ex.rcode}{ex.answers.length ? ` · ${ex.answers.join(', ')}` : ''}</p>
						{/if}
						<div class="mt-3 flex flex-wrap gap-2">
							<RuleActions domain={r.name} client={r.client} group={r.group} />
							<a class="btn" href={`/clients/${encodeURIComponent(r.client)}`}>Client</a>
							<a class="btn" href={`/broken?client=${encodeURIComponent(r.client)}`}>Triage client</a>
							<button class="btn" onclick={() => (domain = r.name)}>Only this domain</button>
						</div>
					</div>
				</div>
			{/if}
		</div>
	{/each}
	<div bind:this={sentinel} class="px-4 py-4 text-center text-xs text-muted">
		{#if loading}loading…{:else if cursor}<button class="hover:text-fg" onclick={more}>load more</button>{:else if rows.length}end of history{:else}no queries match{/if}
	</div>
</div>
