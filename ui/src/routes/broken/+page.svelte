<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, rcodeName } from '#lib/format.ts';
	import type { Explain, QueryRow } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { clientsApi, registrable } from '#lib/clients/api.ts';
	import { describeRule, undoToast } from '#lib/clients/state.svelte.ts';

	// "Why is this site broken?": live blocked + failed queries of one client, grouped by registrable domain.
	let client = $state(page.url.searchParams.get('client') ?? '');
	let picked = $state(page.url.searchParams.get('client') ?? '');
	let rows = $state<QueryRow[]>([]);
	let error = $state('');
	let live = $state(true);
	let windowMin = $state(10);
	let ttl = $state(3600);
	let explainFor = $state<string | null>(null);
	let explained = $state<Record<string, Explain | string>>({});
	let allowed = $state<Record<string, boolean>>({});

	const failed = (r: QueryRow) => r.result === 'blocked' || r.result === 'error' || (r.rcode !== null && r.rcode !== 0 && r.rcode !== 3) || r.rcode === null;
	const key = (r: QueryRow) => `${r.ts}|${r.name}|${r.qtype}|${r.stage}`;

	async function load() {
		if (!picked) return;
		try {
			const [b, e] = await Promise.all([
				api.search({ client: picked, result: 'blocked', since: Date.now() - windowMin * 60_000, limit: 500 }),
				api.search({ client: picked, result: 'error', since: Date.now() - windowMin * 60_000, limit: 500 })
			]);
			const seen = new Set(rows.map(key));
			const fresh = [...b.rows, ...e.rows].filter((r) => failed(r) && !seen.has(key(r)));
			if (fresh.length) rows = [...fresh, ...rows].sort((a, z) => z.ts.localeCompare(a.ts)).slice(0, 2000);
			error = '';
		} catch (x) {
			error = errText(x);
		}
	}

	function start() {
		picked = client.trim();
		rows = [];
		explained = {};
		allowed = {};
		goto(picked ? `?client=${encodeURIComponent(picked)}` : '?', { replace: true, shallow: true });
		load();
	}
	$effect(() => {
		if (picked) load();
		const t = setInterval(() => live && !document.hidden && load(), 2500);
		return () => clearInterval(t);
	});

	interface Group_ {
		domain: string;
		names: Map<string, { n: number; last: string; result: string; rcode: number | null; rule: string | null }>;
		count: number;
		last: string;
		blocked: number;
		errors: number;
	}
	const groups = $derived.by(() => {
		const m = new Map<string, Group_>();
		for (const r of rows) {
			const d = registrable(r.name);
			const g = m.get(d) ?? { domain: d, names: new Map(), count: 0, last: r.ts, blocked: 0, errors: 0 };
			g.count++;
			if (r.ts > g.last) g.last = r.ts;
			if (r.result === 'blocked') g.blocked++;
			else g.errors++;
			const n = g.names.get(r.name) ?? { n: 0, last: r.ts, result: r.result, rcode: r.rcode, rule: r.rule };
			n.n++;
			g.names.set(r.name, n);
			m.set(d, g);
		}
		return [...m.values()].sort((a, b) => b.last.localeCompare(a.last));
	});

	async function explain(name: string) {
		explainFor = explainFor === name ? null : name;
		if (explainFor && !explained[name]) {
			try {
				explained[name] = await api.explain(name, 'A', picked);
			} catch (e) {
				explained[name] = errText(e);
			}
		}
	}
	async function allow(g: Group_) {
		try {
			// Registrable domain covers every subdomain that failed (suffix match).
			const r = await clientsApi.addRule({ domain: g.domain, action: 'allow', scope: 'client', client: picked, ttl_secs: ttl, reason: 'ui: site broken' });
			allowed[g.domain] = true;
			undoToast.show(describeRule(r, `for ${app.deviceName(picked) ?? picked}`, ttl), async () => {
				await clientsApi.undoRule(r);
				allowed[g.domain] = false;
			});
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	const blockStep = (e: Explain) => e.steps.find((s) => ['nxdomain', 'drop', 'refused', 'servfail', 'cname', 'ip'].includes(s.decision));
</script>

<PageHeader title="Why is this site broken?" sub="Pick a device, reproduce the problem, and watch what gets blocked or fails." />

<form
	class="card mb-4 flex flex-wrap items-center gap-2"
	onsubmit={(e) => {
		e.preventDefault();
		start();
	}}
>
	<input class="input min-w-0 flex-1" placeholder="client IP" bind:value={client} aria-label="client" list="broken-clients" />
	<datalist id="broken-clients">{#each app.devices as d (d.ip)}<option value={d.ip}>{d.name ?? ''}</option>{/each}</datalist>
	<select class="input" bind:value={windowMin} aria-label="since" onchange={() => ((rows = []), load())}>
		<option value={2}>last 2 min</option>
		<option value={10}>last 10 min</option>
		<option value={60}>last hour</option>
	</select>
	<button class="btn-primary" type="submit">Watch</button>
	<label class="flex items-center gap-2 text-sm text-muted"><input type="checkbox" bind:checked={live} /> live</label>
</form>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}

{#if picked}
	<div class="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm">
		<span class="text-muted">
			Watching <a class="font-medium text-fg hover:underline" href={`/clients/${encodeURIComponent(picked)}`}>{app.deviceName(picked) ?? picked}</a>
			{#if live}<span class="ml-2 inline-block h-2 w-2 animate-pulse rounded-full bg-accent"></span>{/if}
		</span>
		{#if !app.readOnly}
			<label class="flex items-center gap-2 text-muted">
				Allow for
				<select class="input py-1 text-xs" bind:value={ttl} aria-label="allow duration">
					<option value={900}>15 min</option>
					<option value={3600}>1 hour</option>
					<option value={86400}>24 hours</option>
				</select>
			</label>
		{/if}
	</div>
	{#if groups.length === 0}
		<div class="card text-sm text-muted">Nothing blocked or failing yet. Reproduce the problem on the device; new failures show up here within a few seconds.</div>
	{/if}
	<ul class="space-y-2" data-testid="broken-groups">
		{#each groups as g (g.domain)}
			<li class="card p-3" data-testid="broken-group">
				<div class="flex flex-wrap items-center gap-2">
					<span class="font-mono font-medium">{g.domain}</span>
					{#if g.blocked}<span class="chip bg-block/15 text-block">{g.blocked} blocked</span>{/if}
					{#if g.errors}<span class="chip bg-warn/15 text-warn">{g.errors} failed</span>{/if}
					<span class="text-xs text-muted">{fmtAgo(g.last)}</span>
					<span class="flex-1"></span>
					{#if app.readOnly}
						<span class="text-xs text-muted">read-only</span>
					{:else if allowed[g.domain]}
						<span class="chip bg-accent/15 text-accent">allowed</span>
					{:else if g.blocked}
						<button class="btn-primary py-1 text-xs" onclick={() => allow(g)}>Allow</button>
					{/if}
				</div>
				<ul class="mt-2 space-y-1">
					{#each [...g.names] as [name, n] (name)}
						<li class="relative flex flex-wrap items-center gap-2 text-xs">
							<span class="font-mono text-muted">{name}</span>
							<span class="text-muted">×{n.n}</span>
							<span class={n.result === 'blocked' ? 'text-block' : 'text-warn'}>{n.result === 'blocked' ? 'blocked' : rcodeName(n.rcode)}</span>
							<button class="text-accent hover:underline" aria-expanded={explainFor === name} onclick={() => explain(name)}>why?</button>
							{#if explainFor === name}
								<div class="w-full rounded-lg border border-line bg-panel2 p-2" role="dialog" aria-label={`explain ${name}`}>
									{#if !explained[name]}
										explaining…
									{:else if typeof explained[name] === 'string'}
										<span class="text-block">{explained[name]}</span>
									{:else}
										{@const ex = explained[name] as Explain}
										{@const s = blockStep(ex)}
										{#if s}
											<div><span class="text-muted">stage</span> <span class="font-mono">{s.stage}:{s.decision}</span></div>
											<div><span class="text-muted">rule</span> <span class="font-mono">{s.rule ?? '–'}</span></div>
											<div><span class="text-muted">list</span> <span class="font-mono">{s.detail ?? '–'}</span></div>
										{:else}
											<div>Not blocked right now ({ex.rcode}, decided by {ex.decided_by}). {n.rule ? `At the time: ${n.rule}` : ''}</div>
										{/if}
									{/if}
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			</li>
		{/each}
	</ul>
{/if}
