<script lang="ts">
	// Permission review: the user grants hooks and capabilities explicitly. Nothing is ticked
	// unless the user ticks it (edits start from the current entry). Secrets are file paths
	// (or env names) only: secret values are never typed into the browser.
	import { X } from '@lucide/svelte';
	import { untrack } from 'svelte';
	import { HOT_HOOKS, broadNet, permissionsFor, type Inspected, type PluginEntry, type PluginView } from '#lib/plugins.ts';

	let {
		module,
		base = null,
		existing,
		busy = false,
		onsubmit,
		oncancel
	}: {
		module: Inspected;
		/** Edit / upgrade: the current entry (pre-fills what is already granted). */
		base?: PluginView | null;
		existing: string[];
		busy?: boolean;
		onsubmit: (e: PluginEntry) => void;
		oncancel: () => void;
	} = $props();

	// Initial values only: the form is re-created for each module / plugin.
	const init = untrack(() => ({ base, module }));
	const prev = init.base?.entry ?? null;
	const guess = (init.module.source ?? '').split('/').pop()?.split(':')[0]?.replace(/^warren-plugin-/, '') ?? '';
	let name = $state(init.base?.name ?? guess.replace(/[^a-z0-9_-]/g, ''));
	// Nothing pre-granted on install; edits start from what is granted today.
	let hooks = $state<string[]>((init.base ? (prev?.hooks?.allow ?? init.base.exports) : []).filter((h) => init.module.exports.includes(h)));
	let allowHttp = $state((prev?.capabilities?.allow_http ?? []).join('\n'));
	let allowNet = $state((prev?.capabilities?.allow_net ?? []).join('\n'));
	let kv = $state(!!prev?.capabilities?.kv);
	let dns = $state(!!prev?.capabilities?.dns_resolve);
	let calls = $state(
		Object.entries(prev?.capabilities?.call_plugins ?? {})
			.flatMap(([t, ms]) => ms.map((m) => `${t}.${m}`))
			.join('\n')
	);
	let secrets = $state<{ key: string; kind: 'file' | 'env'; value: string }[]>(
		Object.entries(prev?.secrets ?? {}).map(([key, s]) => ({ key, kind: s.file ? 'file' : 'env', value: (s.file ?? s.env ?? '') as string }))
	);
	let configText = $state(JSON.stringify(prev?.config ?? {}, null, 2));
	let memory = $state(prev?.limits?.memory_mb ?? 64);
	let fuel = $state<number | null>(prev?.limits?.fuel ?? null);
	let bgTimeout = $state(prev?.limits?.bg_timeout_ms ?? 10000);
	let hotTimeout = $state(prev?.limits?.hot_timeout_us ?? 2000);
	let failure = $state(prev?.failure ?? 'fail_open');
	let enabled = $state(prev ? prev.enabled !== false : true);

	const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
	const configErr = $derived.by(() => {
		try {
			const v = JSON.parse(configText || '{}');
			return v && typeof v === 'object' && !Array.isArray(v) ? '' : 'config must be a JSON object';
		} catch (e) {
			return (e as Error).message;
		}
	});
	const nameErr = $derived(!/^[a-z0-9_-]+$/.test(name) ? 'name must be [a-z0-9_-]' : !base && existing.includes(name) ? `a plugin named ${name} already exists` : '');
	const netErr = $derived(lines(allowNet).find((a) => !/^.+:\d+$/.test(a)) ? 'allow_net entries must be host:port' : '');
	const callErr = $derived(lines(calls).find((c) => !/^[a-z0-9_-]+\.[A-Za-z0-9_*-]+$/.test(c)) ? 'plugin calls are target.method (or target.*)' : '');
	const secretErr = $derived(secrets.find((s) => !s.key || !s.value) ? 'every secret needs a name and a file path / env var' : '');

	function entry(): PluginEntry {
		const cp: Record<string, string[]> = {};
		for (const c of lines(calls)) {
			const [t, m] = [c.slice(0, c.indexOf('.')), c.slice(c.indexOf('.') + 1)];
			(cp[t] ??= []).push(m);
		}
		const keepHooks = Object.fromEntries(Object.entries(prev?.hooks ?? {}).filter(([k]) => k !== 'allow'));
		const e: PluginEntry = {
			name,
			...(module.source ? { source: module.source } : { path: module.path }),
			sha256: module.sha256,
			...(enabled ? {} : { enabled: false }),
			hooks: { ...keepHooks, allow: hooks },
			capabilities: { allow_http: lines(allowHttp), allow_net: lines(allowNet), kv, dns_resolve: dns, call_plugins: cp, ...(prev?.capabilities?.tls_pins ? { tls_pins: prev.capabilities.tls_pins } : {}), ...(prev?.capabilities?.insecure_tls ? { insecure_tls: prev.capabilities.insecure_tls } : {}) },
			secrets: Object.fromEntries(secrets.map((s) => [s.key, s.kind === 'file' ? { file: s.value } : { env: s.value }])),
			limits: { memory_mb: memory, bg_timeout_ms: bgTimeout, hot_timeout_us: hotTimeout, ...(fuel ? { fuel } : {}) },
			failure,
			config: configErr ? {} : JSON.parse(configText || '{}')
		};
		return e;
	}
	const preview = $derived(permissionsFor(entry(), module.exports, base?.filters?.zones ?? []));
	const imports = (s: string) => module.imports.some((i) => i.includes(s));
	const blurb: Record<string, string> = {
		'rules.refresh': 'Publishes DNS rules on a timer',
		'log.batch': 'Receives batches of the query log (off the DNS path)',
		'events.on': 'Receives server events (reloads, failures)',
		'control.call': 'Answers API / CLI method calls',
		'blocklist.fetch': 'Feeds a blocklist',
		'request.filter': 'Runs before resolution on every matching query',
		'request.resolve': 'May answer queries itself',
		'request.block': 'May block queries',
		'response.post': 'Rewrites every matching answer'
	};
	const invalid = $derived(!!(nameErr || configErr || netErr || callErr || secretErr));
</script>

<form
	class="space-y-5"
	data-testid="plugin-review"
	onsubmit={(e) => {
		e.preventDefault();
		if (!invalid) onsubmit(entry());
	}}
>
	<section class="rounded-lg border border-line bg-panel2/40 p-3 text-xs">
		<div class="grid gap-1 sm:grid-cols-2">
			<div class="min-w-0"><span class="text-muted">source</span> <span class="font-mono break-all">{module.source ?? `upload (${module.path})`}</span></div>
			<div class="min-w-0"><span class="text-muted">sha256</span> <span class="font-mono break-all" data-testid="review-sha">{module.sha256}</span></div>
			<div><span class="text-muted">size</span> {(module.size / 1024).toFixed(0)} KiB · API {module.api}</div>
			<div><span class="text-muted">digest</span> <span class="text-ok">verified, pinned on install</span></div>
		</div>
		{#if module.used_by.length}<p class="mt-1 text-muted">already used by {module.used_by.join(', ')}</p>{/if}
	</section>

	<label class="block text-sm">
		<span class="text-muted">Name</span>
		<input class="input mt-1 w-full font-mono" bind:value={name} disabled={!!base} data-testid="review-name" />
		{#if nameErr}<span class="text-xs text-block">{nameErr}</span>{/if}
	</label>

	<fieldset>
		<legend class="mb-1 text-sm font-medium">Hooks <span class="text-xs font-normal text-muted">(only ticked hooks run; others cost nothing)</span></legend>
		<div class="grid gap-1 sm:grid-cols-2">
			{#each module.exports as h (h)}
				<label class="flex items-start gap-2 rounded border border-line p-2 text-sm {HOT_HOOKS.includes(h) ? 'border-warn/40' : ''}">
					<input type="checkbox" value={h} bind:group={hooks} data-testid="hook-{h}" class="mt-1" />
					<span>
						<span class="font-mono">{h}</span>
						{#if HOT_HOOKS.includes(h)}<span class="chip ml-1 bg-warn/15 text-warn">hot path</span>{/if}
						<span class="block text-xs text-muted">{blurb[h] ?? ''}</span>
					</span>
				</label>
			{/each}
		</div>
		{#if hooks.some((h) => HOT_HOOKS.includes(h))}
			<p class="mt-2 rounded bg-warn/10 p-2 text-xs text-warn" data-testid="hot-warning">
				Hot-path hooks run inside every DNS query they match (limit {hotTimeout} µs each, breaker after failures). A slow or broken plugin adds latency to all clients; failure policy decides whether errors pass ({failure}).
			</p>
		{/if}
	</fieldset>

	<fieldset class="space-y-3">
		<legend class="mb-1 text-sm font-medium">Capabilities <span class="text-xs font-normal text-muted">(nothing is granted unless listed here)</span></legend>
		<label class="block text-sm">
			<span class="text-muted">HTTP hosts (<code>host</code> or <code>host:port</code>, one per line){imports('wasi:http') ? '' : ' · module does not import wasi:http'}</span>
			<textarea class="input mt-1 h-16 w-full font-mono text-xs" bind:value={allowHttp} data-testid="cap-http"></textarea>
		</label>
		<label class="block text-sm">
			<span class="text-muted">TCP/UDP sockets (<code>host:port</code>){imports('wasi:sockets') ? '' : ' · module does not import wasi:sockets'}</span>
			<textarea class="input mt-1 h-16 w-full font-mono text-xs" bind:value={allowNet} data-testid="cap-net"></textarea>
			{#if netErr}<span class="text-xs text-block">{netErr}</span>{/if}
			{#if lines(allowNet).some(broadNet)}<span class="block text-xs text-warn" data-testid="net-warning">Wildcard socket access: the plugin can reach any host on that port.</span>{/if}
		</label>
		<div class="flex flex-wrap gap-4 text-sm">
			<label class="flex items-center gap-2"><input type="checkbox" bind:checked={kv} data-testid="cap-kv" /> own storage (kv)</label>
			<label class="flex items-center gap-2"><input type="checkbox" bind:checked={dns} data-testid="cap-dns" /> resolve names through warren</label>
		</div>
		<label class="block text-sm">
			<span class="text-muted">Call other plugins (<code>plugin.method</code>, one per line)</span>
			<textarea class="input mt-1 h-14 w-full font-mono text-xs" bind:value={calls} data-testid="cap-calls"></textarea>
			{#if callErr}<span class="text-xs text-block">{callErr}</span>{/if}
		</label>
	</fieldset>

	<fieldset>
		<legend class="mb-1 text-sm font-medium">Secrets <span class="text-xs font-normal text-muted">(file path relative to the config dir, or an env var: never the value)</span></legend>
		{#each secrets as s, i (i)}
			<div class="mb-1 flex gap-2">
				<input class="input w-32 font-mono text-xs" placeholder="name" bind:value={s.key} data-testid="secret-key-{i}" />
				<select class="input text-xs" bind:value={s.kind}><option value="file">file</option><option value="env">env</option></select>
				<input class="input min-w-0 flex-1 font-mono text-xs" placeholder={s.kind === 'file' ? 'secrets/name.key' : 'ENV_VAR'} bind:value={s.value} data-testid="secret-val-{i}" autocomplete="off" />
				<button type="button" class="btn px-2" aria-label="Remove secret" onclick={() => (secrets = secrets.filter((_, j) => j !== i))}><X size={13} strokeWidth={1.75} aria-hidden="true" /></button>
			</div>
		{/each}
		<button type="button" class="btn text-xs" onclick={() => (secrets = [...secrets, { key: '', kind: 'file', value: '' }])} data-testid="add-secret">+ secret reference</button>
		{#if secretErr}<span class="block text-xs text-block">{secretErr}</span>{/if}
	</fieldset>

	<label class="block text-sm">
		<span class="text-muted">Plugin config (JSON, validated against the plugin's schema on install)</span>
		<textarea class="input mt-1 h-28 w-full font-mono text-xs" bind:value={configText} data-testid="review-config"></textarea>
		{#if configErr}<span class="text-xs text-block">{configErr}</span>{/if}
	</label>

	<details class="text-sm">
		<summary class="cursor-pointer text-muted">Limits and failure policy</summary>
		<div class="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
			<label class="text-xs"><span class="text-muted">memory MiB</span><input class="input mt-1 w-full" type="number" min="1" bind:value={memory} /></label>
			<label class="text-xs"><span class="text-muted">fuel (blank = unlimited)</span><input class="input mt-1 w-full" type="number" min="0" bind:value={fuel} /></label>
			<label class="text-xs"><span class="text-muted">bg timeout ms</span><input class="input mt-1 w-full" type="number" min="1" bind:value={bgTimeout} /></label>
			<label class="text-xs"><span class="text-muted">hot timeout µs</span><input class="input mt-1 w-full" type="number" min="1" bind:value={hotTimeout} /></label>
			<label class="col-span-2 text-xs"><span class="text-muted">on hot-hook failure</span>
				<select class="input mt-1 w-full" bind:value={failure}><option value="fail_open">fail open (continue)</option><option value="fail_closed">fail closed (SERVFAIL)</option></select>
			</label>
			<label class="col-span-2 flex items-center gap-2 text-xs"><input type="checkbox" bind:checked={enabled} /> enabled after saving</label>
		</div>
	</details>

	<section>
		<h3 class="mb-1 text-sm font-medium">This plugin will be able to</h3>
		<ul class="space-y-1 text-sm" data-testid="review-permissions">
			{#each preview as p (p.text)}
				<li class="flex gap-2 {p.level === 'warn' ? 'text-warn' : ''}"><span aria-hidden="true">{p.level === 'warn' ? '⚠' : '•'}</span>{p.text}</li>
			{:else}
				<li class="text-muted">nothing (no hooks or capabilities granted)</li>
			{/each}
		</ul>
	</section>

	<div class="flex justify-end gap-2">
		<button type="button" class="btn" onclick={oncancel}>Cancel</button>
		<button class="btn-primary btn" disabled={invalid || busy} data-testid="review-submit">{busy ? 'Saving…' : base ? 'Save changes' : 'Install'}</button>
	</div>
</form>
