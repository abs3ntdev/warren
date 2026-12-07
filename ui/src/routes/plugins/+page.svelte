<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtInt } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import PluginReview from '#lib/components/PluginReview.svelte';
	import { pluginsApi, stateLabel, stateTone, uploadWasm, type Inspected, type PluginDiff, type PluginEntry, type PluginView } from '#lib/plugins.ts';

	let rows = $state<PluginView[] | null>(null);
	let loadErr = $state('');
	async function load() {
		try {
			rows = await pluginsApi.list();
			loadErr = '';
		} catch (e) {
			loadErr = errText(e);
		}
	}
	$effect(() => {
		load();
		const t = setInterval(() => {
			if (!document.hidden) load();
		}, 10_000);
		const onVis = () => {
			if (!document.hidden) load();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});
	const legacy = $derived((rows ?? []).some((r) => r.legacy));
	// Writes need a server with plugin management (older servers only list).
	const admin = $derived(app.isAdmin && !legacy);
	const hasPeers = $derived((rows ?? []).some((r) => r.peers.length));
	const hooksOf = (r: PluginView) => (r.exports.length ? r.exports : (r.hooks_allow ?? []));
	const short = (s: string | null | undefined) => (s ? s.slice(0, 12) : '–');
	const totalCalls = (r: PluginView) => r.calls.reduce((a, c) => a + c.calls, 0);
	const totalErrors = (r: PluginView) => r.calls.reduce((a, c) => a + c.errors, 0);
	const bytes = (n: number) => (n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MiB` : `${Math.max(1, Math.round(n / 1024))} KiB`);
	async function configHash() {
		return (await api.config()).hash;
	}

	// ---------------------------------------------------------------- drawer
	let sel = $state<PluginView | null>(null);
	let drawer = $state(false);
	function open(r: PluginView) {
		sel = r;
		drawer = true;
		method = r.read_methods.includes('stats') ? 'stats' : '';
		params = '{}';
		callOut = '';
	}
	$effect(() => {
		if (sel && rows) sel = rows.find((r) => r.name === sel!.name) ?? sel;
	});
	let method = $state('');
	let params = $state('{}');
	let callOut = $state('');
	let calling = $state(false);
	const methodAllowed = $derived(app.isAdmin || (sel?.read_methods ?? []).includes(method));
	async function callMethod() {
		if (!sel) return;
		let p: unknown;
		try {
			p = JSON.parse(params || 'null');
		} catch (e) {
			callOut = `params: ${(e as Error).message}`;
			return;
		}
		calling = true;
		try {
			callOut = JSON.stringify(await pluginsApi.call(sel.name, method, p), null, 2);
		} catch (e) {
			callOut = errText(e);
		} finally {
			calling = false;
		}
	}

	async function toggle(r: PluginView) {
		try {
			const v = await pluginsApi.setEnabled(r.name, !r.enabled, await configHash());
			app.notify(`${r.name} ${v.enabled ? 'enabled' : 'disabled'}`);
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}

	// ---------------------------------------------------------------- remove
	let rmOpen = $state(false);
	let rmTarget = $state<PluginView | null>(null);
	let rmData = $state(false);
	let rmConfirm = $state('');
	function askRemove(r: PluginView) {
		[rmTarget, rmData, rmConfirm, rmOpen] = [r, false, '', true];
	}
	async function doRemove() {
		if (!rmTarget) return;
		try {
			const r = await pluginsApi.remove(rmTarget.name, rmData, await configHash());
			app.notify(`${r.removed} removed${r.data_removed ? ' (data deleted)' : ''}`);
			rmOpen = drawer = false;
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}

	// ---------------------------------------------------------------- install / edit / upgrade
	type Mode = { kind: 'install' } | { kind: 'edit'; base: PluginView } | { kind: 'upgrade'; base: PluginView };
	let wiz = $state(false);
	let mode = $state<Mode>({ kind: 'install' });
	let step = $state<'source' | 'review' | 'diff'>('source');
	let ref = $state('');
	let pin = $state('');
	let fetching = $state(false);
	let fetchErr = $state('');
	let inspected = $state<Inspected | null>(null);
	let saving = $state(false);
	let pending = $state<PluginEntry | null>(null);
	let diff = $state<PluginDiff | null>(null);
	function startInstall() {
		[mode, step, ref, pin, fetchErr, inspected, diff, wiz] = [{ kind: 'install' }, 'source', '', '', '', null, null, true];
	}
	function startUpgrade(b: PluginView) {
		[mode, step, ref, pin, fetchErr, inspected, diff, wiz] = [{ kind: 'upgrade', base: b }, 'source', b.source ?? '', '', '', null, null, true];
	}
	function startEdit(b: PluginView) {
		// Same review screen on the module that is already pinned (no pull).
		const m: Inspected = { source: b.source ?? null, path: b.config_path ?? b.path, sha256: b.pinned_sha256 ?? b.sha256 ?? '', size: 0, api: b.api ?? '?', exports: b.exports.length ? b.exports : (b.hooks_allow ?? []), hot: false, imports: ['wasi:http', 'wasi:sockets'], config_schema: b.config_schema ?? {}, used_by: [b.name] };
		[mode, inspected, step, diff, wiz] = [{ kind: 'edit', base: b }, m, 'review', null, true];
	}
	async function fetchModule() {
		fetching = true;
		fetchErr = '';
		try {
			inspected = await pluginsApi.inspect(ref.trim(), pin.trim() || undefined);
			step = 'review';
		} catch (e) {
			fetchErr = errText(e);
		} finally {
			fetching = false;
		}
	}
	async function onFile(ev: Event) {
		const f = (ev.target as HTMLInputElement).files?.[0];
		if (!f) return;
		fetching = true;
		fetchErr = '';
		try {
			inspected = await uploadWasm(f);
			step = 'review';
		} catch (e) {
			fetchErr = errText(e);
		} finally {
			fetching = false;
		}
	}
	async function submit(e: PluginEntry) {
		if (mode.kind === 'install') return save(e);
		// Edit / upgrade: show the permission + module diff first.
		saving = true;
		try {
			diff = await pluginsApi.diff(mode.base.name, e);
			pending = e;
			step = 'diff';
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			saving = false;
		}
	}
	async function save(e: PluginEntry) {
		saving = true;
		try {
			const hash = await configHash();
			const v = mode.kind === 'install' ? await pluginsApi.install(e, hash) : await pluginsApi.update(mode.base.name, e, hash);
			app.notify(`${v.name} ${mode.kind === 'install' ? 'installed' : 'saved'} (${v.state})`);
			wiz = false;
			await load();
			if (v.state === 'error' && v.last_error) app.notify(`${v.name}: ${v.last_error}`, 'err');
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			saving = false;
		}
	}
	const wizTitle = $derived(mode.kind === 'install' ? 'Install plugin' : mode.kind === 'upgrade' ? `Upgrade ${mode.base.name}` : `Edit ${mode.base.name}`);
</script>

<PageHeader title="Plugins" sub={rows ? `${rows.length} configured · ${rows.filter((r) => r.state === 'ok').length} healthy${hasPeers ? '' : ' · this node only'}` : ''}>
	{#snippet actions()}
		{#if admin}<button class="btn-primary btn" onclick={startInstall} data-testid="install-btn">Install plugin</button>{/if}
	{/snippet}
</PageHeader>

{#if loadErr}<div class="card mb-4 text-sm text-block">{loadErr}</div>{/if}
{#if legacy}<p class="mb-3 rounded bg-warn/10 p-2 text-xs text-warn" data-testid="legacy-note">This server predates plugin management: read-only view (permissions derived from capabilities, no config / call counters / peer status). Upgrade warren to install and manage plugins here.</p>{/if}
{#if !hasPeers && rows}<p class="mb-3 text-xs text-muted" data-testid="peer-note">Showing this node only (no peer plugin status from this server). Config changes still sync to peers when configured.</p>{/if}

<div class="grid grid-cols-1 gap-3 lg:grid-cols-2" data-testid="plugin-list">
	{#each rows ?? [] as r (r.name)}
		<div
			class="card min-w-0 cursor-pointer hover:border-accent/50"
			role="button"
			tabindex="0"
			data-testid="plugin-{r.name}"
			onclick={() => open(r)}
			onkeydown={(e) => {
				if (e.key === 'Enter' || e.key === ' ') {
					e.preventDefault();
					open(r);
				}
			}}
		>
			<div class="flex items-start justify-between gap-2">
				<div class="min-w-0">
					<div class="font-semibold">{r.name}</div>
					<div class="truncate font-mono text-xs text-muted" title={r.source ?? r.path}>{r.source ?? r.path}</div>
				</div>
				<span class="chip shrink-0 {stateTone[r.state]}" data-testid="state-{r.name}">{stateLabel[r.state]}</span>
			</div>
			<div class="mt-2 flex flex-wrap gap-1">
				{#each hooksOf(r) as h (h)}<span class="chip bg-panel2 font-mono text-[11px] {h.startsWith('request.') || h === 'response.post' ? 'text-warn' : 'text-muted'}">{h}</span>{/each}
			</div>
			<dl class="mt-3 grid grid-cols-3 gap-2 text-xs [&>div]:min-w-0">
				<div><dt class="text-muted">sha256</dt><dd class="font-mono" title={r.sha256 ?? r.pinned_sha256 ?? ''}>{short(r.sha256 ?? r.pinned_sha256)}</dd></div>
				<div><dt class="text-muted">limits</dt><dd class="tabular-nums">{r.limits.memory_mb} MiB · {r.limits.fuel ? `${fmtInt(r.limits.fuel)} fuel` : 'no fuel cap'}</dd></div>
				<div><dt class="text-muted">calls</dt><dd class="tabular-nums">{r.legacy ? '–' : fmtInt(totalCalls(r))}{#if totalErrors(r)}<span class="text-block"> · {fmtInt(totalErrors(r))} err</span>{/if}</dd></div>
			</dl>
			{#if r.peers.length}
				<div class="mt-2 flex flex-wrap gap-2 text-xs" data-testid="peers-{r.name}">
					{#each r.peers as p (p.peer)}
						<span class="text-muted">{p.peer.replace(/^https?:\/\//, '')}:</span>
						<span class={p.reachable === null ? 'text-muted' : !p.running ? (r.enabled ? 'text-warn' : 'text-muted') : p.same_module ? 'text-accent' : 'text-warn'}>
							{p.reachable === null ? 'unknown' : !p.running ? 'not running' : p.same_module ? 'same module' : `different module ${short(p.sha256)}`}
						</span>
					{/each}
				</div>
			{/if}
			{#if r.last_error}<p class="mt-2 truncate text-xs text-block" title={r.last_error}>{r.last_error}</p>{/if}
		</div>
	{:else}
		{#if rows}<div class="card text-sm text-muted">No plugins configured.</div>{/if}
	{/each}
</div>

<!-- Detail drawer -->
<Modal bind:open={drawer} title={sel?.name ?? ''} wide>
	{#if sel}
		<div class="min-w-0 space-y-5 text-sm" data-testid="plugin-drawer">
			<div class="flex flex-wrap items-center gap-2">
				<span class="chip {stateTone[sel.state]}">{stateLabel[sel.state]}</span>
				<span class="text-xs text-muted">API {sel.api ?? '–'} · provider {sel.provider} · {sel.failure.replace('_', ' ')}</span>
				{#if !sel.digest_ok}<span class="chip bg-block/15 text-block">digest mismatch</span>{/if}
			</div>
			{#if sel.last_error}<pre class="rounded bg-block/10 p-2 text-xs whitespace-pre-wrap text-block">{sel.last_error}</pre>{/if}
			{#if sel.breaker?.open}<p class="text-xs text-block">Breaker open after {sel.breaker.consecutive_failures} failures ({sel.breaker.trips} trips); hot hooks skipped until {new Date((sel.breaker.open_until_unix ?? 0) * 1000).toLocaleTimeString()}.</p>{/if}

			<section>
				<h3 class="mb-1 font-medium">Permissions</h3>
				<ul class="space-y-1" data-testid="drawer-permissions">
					{#each sel.permissions as p (p.text)}
						<li class="flex gap-2 {p.level === 'warn' ? 'text-warn' : ''}"><span aria-hidden="true">{p.level === 'warn' ? '⚠' : '•'}</span>{p.text}</li>
					{:else}
						<li class="text-muted">none</li>
					{/each}
				</ul>
			</section>

			<section class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div class="min-w-0">
					<h3 class="mb-1 font-medium">Module</h3>
					<dl class="space-y-1 text-xs">
						<div><dt class="inline text-muted">source </dt><dd class="inline font-mono break-all">{sel.source ?? sel.path}</dd></div>
						<div><dt class="inline text-muted">running sha256 </dt><dd class="inline font-mono break-all">{sel.sha256 ?? 'not loaded'}</dd></div>
						{#if sel.pinned_sha256}<div><dt class="inline text-muted">pinned </dt><dd class="inline font-mono break-all">{sel.pinned_sha256}</dd></div>{/if}
						<div><dt class="inline text-muted">exports </dt><dd class="inline font-mono">{sel.exports.join(', ') || '–'}</dd></div>
						{#if sel.hooks_allow}<div><dt class="inline text-muted">hooks.allow </dt><dd class="inline font-mono">{sel.hooks_allow.join(', ') || 'none'}</dd></div>{/if}
						{#if sel.filters?.zones.length}<div><dt class="inline text-muted">zones </dt><dd class="inline font-mono">{sel.filters.zones.join(', ')}</dd></div>{/if}
						{#if sel.kv_bytes !== null}<div><dt class="inline text-muted">kv data </dt><dd class="inline">{bytes(sel.kv_bytes)}</dd></div>{/if}
						{#if sel.status}<div><dt class="inline text-muted">rules </dt><dd class="inline">{fmtInt(sel.status.rules)} ({sel.status.state})</dd></div>{/if}
					</dl>
				</div>
				<div class="min-w-0">
					<h3 class="mb-1 font-medium">Limits</h3>
					<dl class="grid grid-cols-2 gap-x-3 text-xs">
						<dt class="text-muted">memory</dt><dd>{sel.limits.memory_mb} MiB</dd>
						<dt class="text-muted">fuel</dt><dd>{sel.limits.fuel ? fmtInt(sel.limits.fuel) : 'unlimited'}</dd>
						<dt class="text-muted">bg timeout</dt><dd>{sel.limits.bg_timeout_ms} ms</dd>
						<dt class="text-muted">hot timeout</dt><dd>{sel.limits.hot_timeout_us} µs</dd>
						<dt class="text-muted">instances</dt><dd>{sel.limits.instances}</dd>
						<dt class="text-muted">breaker</dt><dd>{sel.limits.breaker_failures} fails / {sel.limits.breaker_secs}s</dd>
					</dl>
				</div>
			</section>

			{#if sel.calls.length}
				<section>
					<h3 class="mb-1 font-medium">Calls since start</h3>
					<div class="overflow-x-auto">
						<table class="w-full text-xs" data-testid="drawer-calls">
							<thead class="text-left text-muted"><tr><th class="py-1 pr-2">hook</th><th class="pr-2 text-right">calls</th><th class="pr-2 text-right">errors</th><th class="pr-2 text-right">filtered</th><th class="text-right">avg</th></tr></thead>
							<tbody>
								{#each sel.calls as c (c.hook)}
									<tr class="border-t border-line"><td class="py-1 pr-2 font-mono">{c.hook}</td><td class="pr-2 text-right tabular-nums">{fmtInt(c.calls)}</td><td class="pr-2 text-right tabular-nums {c.errors ? 'text-block' : ''}">{fmtInt(c.errors)}</td><td class="pr-2 text-right tabular-nums">{fmtInt(c.filtered)}</td><td class="text-right tabular-nums">{c.avg_ms < 1 ? `${(c.avg_ms * 1000).toFixed(0)} µs` : `${c.avg_ms.toFixed(1)} ms`}</td></tr>
								{/each}
							</tbody>
						</table>
					</div>
				</section>
			{/if}

			{#if !sel.legacy}<section>
				<h3 class="mb-1 font-medium">Config</h3>
				<pre class="max-h-48 overflow-auto rounded bg-panel2 p-2 text-xs" data-testid="drawer-config">{JSON.stringify(sel.config, null, 2)}</pre>
				{#if Object.keys(sel.secrets).length}
					<p class="mt-2 text-xs text-muted">Secrets (values never leave the server):</p>
					<ul class="text-xs" data-testid="drawer-secrets">
						{#each Object.entries(sel.secrets) as [k, s] (k)}<li><span class="font-mono">{k}</span> <span class="text-muted">from {s.file ? `file ${s.file}` : `env ${s.env}`}</span></li>{/each}
					</ul>
				{/if}
			</section>{/if}

			{#if sel.exports.includes('control.call')}
				<section data-testid="call-console">
					<h3 class="mb-1 font-medium">Call method</h3>
					{#if app.readOnly}<p class="mb-1 text-xs text-muted">Read role: only {sel.read_methods.slice(0, 6).join(', ')}… are allowed.</p>{/if}
					<div class="flex flex-wrap gap-2">
						{#if app.isAdmin}
							<input class="input w-40 font-mono text-xs" placeholder="method" bind:value={method} data-testid="call-method" />
						{:else}
							<select class="input font-mono text-xs" bind:value={method} data-testid="call-method">{#each sel.read_methods as m (m)}<option>{m}</option>{/each}</select>
						{/if}
						<button class="btn" disabled={!method || !methodAllowed || calling} onclick={callMethod} data-testid="call-run">{calling ? 'Calling…' : 'Call'}</button>
					</div>
					<textarea class="input mt-2 h-16 w-full font-mono text-xs" bind:value={params} aria-label="JSON params" data-testid="call-params"></textarea>
					{#if callOut}<pre class="mt-2 max-h-56 overflow-auto rounded bg-panel2 p-2 text-xs" data-testid="call-out">{callOut}</pre>{/if}
				</section>
			{/if}

			{#if admin}
				<div class="flex flex-wrap gap-2 border-t border-line pt-4">
					<button class="btn" onclick={() => toggle(sel!)} data-testid="toggle-btn">{sel.enabled ? 'Disable' : 'Enable'}</button>
					<button class="btn" onclick={() => startEdit(sel!)} data-testid="edit-btn">Edit permissions</button>
					{#if sel.source}<button class="btn" onclick={() => startUpgrade(sel!)} data-testid="upgrade-btn">Upgrade</button>{/if}
					<button class="btn-danger btn ml-auto" onclick={() => askRemove(sel!)} data-testid="remove-btn">Remove</button>
				</div>
			{/if}
		</div>
	{/if}
</Modal>

<!-- Install / edit / upgrade wizard -->
<Modal bind:open={wiz} title={wizTitle} wide>
	{#if step === 'source'}
		<div class="space-y-4 text-sm" data-testid="install-source">
			<label class="block">
				<span class="text-muted">OCI reference {mode.kind === 'upgrade' ? '(new tag)' : ''}</span>
				<input class="input mt-1 w-full font-mono" placeholder="ghcr.io/owner/warren-plugin-name:1.0.0" bind:value={ref} data-testid="oci-ref" />
			</label>
			<label class="block">
				<span class="text-muted">Expected sha256 (optional)</span>
				<input class="input mt-1 w-full font-mono text-xs" bind:value={pin} />
			</label>
			<p class="text-xs text-muted">The server pulls the module into its store, verifies the digest and loads it offline with no permissions. Nothing is enabled until you review and install.</p>
			{#if mode.kind === 'install'}
				<label class="block text-xs text-muted">Or upload a <code>.wasm</code> file (offline): <input type="file" accept=".wasm,application/wasm" class="mt-1 block text-xs" onchange={onFile} data-testid="wasm-file" /></label>
			{/if}
			{#if fetchErr}<p class="rounded bg-block/10 p-2 text-xs text-block" data-testid="fetch-err">{fetchErr}</p>{/if}
			<div class="flex justify-end gap-2">
				<button class="btn" onclick={() => (wiz = false)}>Cancel</button>
				<button class="btn-primary btn" disabled={!ref.trim() || fetching} onclick={fetchModule} data-testid="fetch-btn">{fetching ? 'Pulling…' : 'Pull and inspect'}</button>
			</div>
		</div>
	{:else if step === 'review' && inspected}
		<PluginReview module={inspected} base={mode.kind === 'install' ? null : mode.base} existing={(rows ?? []).map((r) => r.name)} busy={saving} onsubmit={submit} oncancel={() => (wiz = false)} />
	{:else if step === 'diff' && diff && pending}
		<div class="space-y-4 text-sm" data-testid="plugin-diff">
			{#if diff.sha256_before !== diff.sha256_after}
				<div class="rounded border border-line p-2 text-xs">
					<div><span class="text-muted">module</span> <span class="font-mono">{short(diff.sha256_before)}</span> → <span class="font-mono text-accent" data-testid="diff-new-sha">{diff.sha256_after}</span></div>
					{#if diff.source_before !== diff.source_after}<div class="font-mono break-all text-muted">{diff.source_before} → {diff.source_after}</div>{/if}
				</div>
			{/if}
			<div>
				<h3 class="mb-1 font-medium">New permissions</h3>
				<ul data-testid="diff-added">{#each diff.added as p (p.text)}<li class={p.level === 'warn' ? 'text-warn' : 'text-accent'}>+ {p.text}</li>{:else}<li class="text-muted">none</li>{/each}</ul>
			</div>
			<div>
				<h3 class="mb-1 font-medium">Removed permissions</h3>
				<ul data-testid="diff-removed">{#each diff.removed as p (p.text)}<li class="text-muted">− {p.text}</li>{:else}<li class="text-muted">none</li>{/each}</ul>
			</div>
			{#if diff.changed.length}<p class="text-xs text-muted">Changed: {diff.changed.join(', ')}</p>{/if}
			<div class="flex justify-end gap-2">
				<button class="btn" onclick={() => (step = 'review')}>Back</button>
				<button class="btn-primary btn" disabled={saving} onclick={() => save(pending!)} data-testid="diff-confirm">{saving ? 'Saving…' : 'Apply'}</button>
			</div>
		</div>
	{/if}
</Modal>

<!-- Remove confirm -->
<Modal bind:open={rmOpen} title="Remove {rmTarget?.name ?? ''}?">
	{#if rmTarget}
		<div class="space-y-3 text-sm" data-testid="remove-confirm">
			<p>The <code>plugins[]</code> entry is removed and the server reloads. The module stays in the store (rollback via config history works).</p>
			<label class="flex items-center gap-2"><input type="checkbox" bind:checked={rmData} data-testid="remove-data" /> also delete its data (kv, caches{rmTarget.kv_bytes ? `, ${bytes(rmTarget.kv_bytes)}` : ''})</label>
			<label class="block"><span class="text-xs text-muted">Type <code>{rmTarget.name}</code> to confirm</span><input class="input mt-1 w-full font-mono" bind:value={rmConfirm} data-testid="remove-name" /></label>
			<div class="flex justify-end gap-2">
				<button class="btn" onclick={() => (rmOpen = false)}>Cancel</button>
				<button class="btn-danger btn" disabled={rmConfirm !== rmTarget.name} onclick={doRemove} data-testid="remove-confirm-btn">Remove</button>
			</div>
		</div>
	{/if}
</Modal>
