<script lang="ts">
	import { ApiError } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { dnsSettings, type DnsSettingsDoc, type DnsSettingsPreview, type DnsValue, type Forwarder } from '#lib/dns-settings.ts';

	let { refreshKey = 0, externalDirty = false, onchange = () => {}, ondirty = (_dirty: boolean) => {} }: {
		refreshKey?: number; externalDirty?: boolean; onchange?: () => void; ondirty?: (dirty: boolean) => void;
	} = $props();
	let doc = $state<DnsSettingsDoc | null>(null);
	let values = $state<Record<string, DnsValue>>({});
	let preview = $state<DnsSettingsPreview | null>(null);
	let busy = $state(false);
	let error = $state('');
	let stale = $state(false);
	let confirmed = $state(false);
	let savedRestart = $state(false);
	let tlsEnabled = $state(false);
	let certificateMode = $state('files');
	const disabled = $derived(busy || app.readOnly || externalDirty || stale);
	const lines = (value: DnsValue | undefined) => Array.isArray(value) ? value.join('\n') : '';
	const split = (text: string) => text.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
	const forwarders = $derived((values.forwarders ?? []) as Forwarder[]);
	const changes = $derived.by(() => {
		if (!doc) return {};
		const out: Record<string, DnsValue> = {};
		for (const [key, value] of Object.entries(values)) {
			if (key.startsWith('server.tls.') && !tlsEnabled) continue;
			if (key.startsWith('server.tls.acme.') && certificateMode !== 'acme') continue;
			if (key.startsWith('server.tls.') && !doc.tls_enabled && (value === null || (Array.isArray(value) && !value.length))) continue;
			if (JSON.stringify(value) !== JSON.stringify(doc.values[key])) out[key] = value;
		}
		if (doc.tls_enabled && !tlsEnabled) out['server.tls'] = null;
		return out;
	});
	const dirty = $derived(Object.keys(changes).length > 0);
	$effect(() => { ondirty(dirty); });
	$effect(() => { refreshKey; void load(); });
	$effect(() => { JSON.stringify(changes); preview = null; confirmed = false; });

	async function load() {
		busy = true;
		error = '';
		try {
			const fresh = await dnsSettings.get();
			values = structuredClone(fresh.values);
			doc = fresh;
			tlsEnabled = doc.tls_enabled;
			certificateMode = values['server.tls.acme'] ? 'acme' : 'files';
			stale = false;
			preview = null;
			confirmed = false;
		} catch (e) { error = errText(e); }
		finally { busy = false; }
	}
	function set(key: string, value: DnsValue) { values[key] = value; }
	function failure(e: unknown) {
		if (e instanceof ApiError && e.conflict) stale = true;
		error = errText(e);
		preview = null;
	}
	async function validate() {
		if (!doc || disabled) return;
		busy = true;
		error = '';
		try { preview = await dnsSettings.preview({ hash: doc.hash, changes }); }
		catch (e) { failure(e); }
		finally { busy = false; }
	}
	async function apply() {
		if (!doc || !preview || !confirmed || disabled) return;
		busy = true;
		error = '';
		try {
			const restart = preview.changes.some(c => c.restart_required);
			await dnsSettings.apply({ hash: doc.hash, changes, preview_hash: preview.preview_hash });
			savedRestart = restart;
			await load();
			onchange();
			app.notify(restart ? 'DNS settings saved. Restart required for listener or TLS changes.' : 'DNS settings saved and reloaded');
		} catch (e) { failure(e); }
		finally { busy = false; }
	}
	function setMode(mode: string) {
		certificateMode = mode;
		if (mode === 'files') set('server.tls.acme', null);
		else {
			set('server.tls.cert_file', null);
			set('server.tls.key_file', null);
			set('server.tls.acme', doc?.values['server.tls.acme'] ?? null);
			set('server.tls.acme.domains', doc?.values['server.tls.acme.domains'] ?? []);
			set('server.tls.acme.cloudflare.api_token_env', doc?.values['server.tls.acme.cloudflare.api_token_env'] ?? 'CLOUDFLARE_API_TOKEN');
		}
	}
</script>

<section class="card mb-4 min-w-0 space-y-4" aria-label="DNS settings" aria-busy={busy}>
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div><h2 class="text-lg font-semibold">DNS settings</h2><p class="text-sm text-muted">Edit selected settings without replacing your JSONC or unrelated options.</p></div>
		<button class="btn" disabled={busy} onclick={load}>{stale ? 'Reload DNS settings' : 'Discard & reload'}</button>
	</div>
	{#if busy && !doc}<p role="status">Loading DNS settings…</p>{/if}
	{#if error}<p class="rounded-lg border border-warn/50 p-3 text-sm text-warn" role="alert">{error}</p>{/if}
	{#if stale}<p class="text-sm text-warn">The configuration changed. Copy any edits you need, then reload DNS settings and preview again.</p>{/if}
	{#if externalDirty}<p class="text-sm text-warn">Save or revert your JSONC edits before editing DNS settings.</p>{/if}
	{#if savedRestart}<p class="rounded-lg border border-warn/50 p-3 text-sm text-warn" role="status">Listener/TLS configuration was saved. The running listeners have not changed. Restart warren through your deployment manager to activate it.</p>{/if}
	{#if doc}
	<p class="rounded-lg border border-line p-3 text-sm text-muted">Cluster sync: <b>{doc.sync_mode}</b>. {doc.sync_mode === 'auto' ? 'Shared-file changes can propagate automatically to peers. Listener and TLS settings in shared files may therefore affect other nodes after their restart.' : doc.sync_mode === 'manual' ? 'Changes stay local until you push shared files, but this node can still receive peer changes.' : 'Automatic config sync is off on this node.'} Node-local settings belong in local.jsonc.</p>
	<fieldset disabled={disabled} class="min-w-0 space-y-5">
		<legend class="sr-only">Resolver and listener settings</legend>
		<div class="grid min-w-0 gap-4 lg:grid-cols-2">
			<div class="min-w-0 space-y-3">
				<h3 class="label">Upstream resolution · reload</h3>
				<label class="block text-sm">Upstream servers, one per line<textarea class="input mt-1 min-h-24 w-full font-mono text-xs" aria-label="Upstream servers" value={lines(values['upstream.servers'])} oninput={e => set('upstream.servers', split(e.currentTarget.value))}></textarea></label>
				<p class="text-xs text-muted">UDP: udp://1.1.1.1:53 · TCP: tcp://1.1.1.1:53 · TLS: tls://1.1.1.1:853#cloudflare-dns.com · HTTPS: https://1.1.1.1/dns-query#cloudflare-dns.com. Use h3:// for HTTP/3, quic:// for DoQ, or paste a supported sdns:// resolver stamp.</p>
				<p class="text-xs text-muted">For a literal HTTPS endpoint, #dns-name sets its certificate identity. Without it the certificate must cover the IP. Hostname endpoints need a bootstrap resolver. Credentials and query strings are not supported.</p>
				<label class="block text-sm">Bootstrap servers, one literal UDP endpoint per line<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Bootstrap servers" value={lines(values['upstream.bootstrap_servers'])} oninput={e => set('upstream.bootstrap_servers', split(e.currentTarget.value))}></textarea></label>
				<label class="block text-sm">Fallback upstream servers, one per line<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Fallback upstream servers" value={lines(values['upstream.fallback_servers'])} oninput={e => set('upstream.fallback_servers', split(e.currentTarget.value))}></textarea></label>
				<p class="text-xs text-muted">Fallback runs only if the default upstream tier fails. NXDOMAIN is a reply, not a failure. Conditional forwarders never use this tier.</p>
				<div class="grid grid-cols-2 gap-3">
					<label class="text-sm">Timeout (ms)<input class="input mt-1 w-full" type="number" min="1" value={Number(values['upstream.timeout_ms'])} oninput={e => set('upstream.timeout_ms', e.currentTarget.valueAsNumber)} /></label>
					<label class="text-sm">Strategy<select class="input mt-1 w-full" value={String(values['upstream.strategy'])} onchange={e => set('upstream.strategy', e.currentTarget.value)}><option value="race_all">Race all</option><option value="fastest_n">Fastest N</option></select></label>
				</div>
				{#if values['upstream.strategy'] === 'fastest_n'}<label class="block text-sm">Upstreams per query<input class="input mt-1 w-full" type="number" min="1" value={Number(values['upstream.fastest_n'])} oninput={e => set('upstream.fastest_n', e.currentTarget.valueAsNumber)} /></label>{/if}
			</div>
			<div class="min-w-0 space-y-3">
				<h3 class="label">Conditional forwarding · reload</h3>
				<p class="text-xs text-muted">Longest zone suffix wins. Forwarded names bypass blocking and rebinding protection.</p>
				{#each forwarders as f, i}
				<div class="rounded-lg border border-line p-3 space-y-2">
					<label class="block text-sm">Zone<input class="input mt-1 w-full" aria-label={`Forwarder ${i + 1} zone`} value={f.zone} oninput={e => set('forwarders', forwarders.map((row, n) => n === i ? { ...row, zone: e.currentTarget.value } : row))} /></label>
					<label class="block text-sm">Servers, one per line<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`Forwarder ${i + 1} servers`} value={f.servers.join('\n')} oninput={e => set('forwarders', forwarders.map((row, n) => n === i ? { ...row, servers: split(e.currentTarget.value) } : row))}></textarea></label>
					<button class="btn" onclick={() => set('forwarders', forwarders.filter((_, n) => n !== i))}>Remove forwarder {i + 1}</button>
				</div>
				{/each}
				<button class="btn" onclick={() => set('forwarders', [...forwarders, { zone: '', servers: [] }])}>Add conditional forwarder</button>
			</div>
		</div>
		<div class="border-t border-line pt-4 space-y-3">
			<h3 class="label">Client listeners · restart required</h3>
			<p class="text-sm text-muted">These addresses bind only at startup. Saving does not move the running DNS or web listener. Keep a working management path before restarting.</p>
			<div class="grid gap-3 lg:grid-cols-2">
				<label class="block text-sm">UDP + TCP addresses, one per line<textarea class="input mt-1 w-full font-mono text-xs" aria-label="DNS listener addresses" value={lines(values['server.listen'])} oninput={e => set('server.listen', split(e.currentTarget.value))}></textarea></label>
				<label class="block text-sm">HTTP management address (blank disables)<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.http_listen'] ?? '')} oninput={e => set('server.http_listen', e.currentTarget.value.trim() || null)} /><span class="mt-1 block text-xs text-muted">IP:port, for example 127.0.0.1:8053 or [::1]:8053</span></label>
			</div>
			<label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={tlsEnabled} />Enable encrypted DNS listeners</label>
			{#if tlsEnabled}
			<div class="grid gap-3 lg:grid-cols-3">
				{#each [['dot_listen', 'DoT'], ['doh_listen', 'DoH'], ['doq_listen', 'DoQ']] as [key, label]}
				<label class="block text-sm">{label} addresses, one per line<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`${label} listener addresses`} value={lines(values[`server.tls.${key}`])} oninput={e => set(`server.tls.${key}`, split(e.currentTarget.value))}></textarea></label>
				{/each}
			</div>
			<div class="grid gap-3 lg:grid-cols-2">
				<label class="block text-sm">DoH path<input class="input mt-1 w-full" value={String(values['server.tls.doh_path'] ?? '/dns-query')} oninput={e => set('server.tls.doh_path', e.currentTarget.value)} /></label>
				<label class="block text-sm">Encrypted listener ACL (CIDRs, one per line)<textarea class="input mt-1 w-full font-mono text-xs" value={lines(values['server.tls.acl'])} oninput={e => set('server.tls.acl', split(e.currentTarget.value))}></textarea></label>
			</div>
			<label class="block text-sm">Certificate source<select class="input mt-1 w-full" value={certificateMode} onchange={e => setMode(e.currentTarget.value)}><option value="files">PEM file references</option><option value="acme">ACME with Cloudflare</option></select></label>
			{#if certificateMode === 'files'}
			<div class="grid gap-3 lg:grid-cols-2">
				<label class="block text-sm">Certificate file path<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.cert_file'] ?? '')} oninput={e => set('server.tls.cert_file', e.currentTarget.value.trim() || null)} /></label>
				<label class="block text-sm">Private key file path<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.key_file'] ?? '')} oninput={e => set('server.tls.key_file', e.currentTarget.value.trim() || null)} /></label>
			</div>
			<p class="text-xs text-muted">Paths only. File contents are never loaded here. Replacing certificate contents at the same configured paths is picked up every 10 seconds, without a restart.</p>
			{:else}
			<div class="grid gap-3 lg:grid-cols-2">
				<label class="block text-sm">Certificate domains, one per line<textarea class="input mt-1 w-full" value={lines(values['server.tls.acme.domains'])} oninput={e => set('server.tls.acme.domains', split(e.currentTarget.value))}></textarea></label>
				<label class="block text-sm">Cloudflare token environment variable<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.acme.cloudflare.api_token_env'] ?? '')} oninput={e => set('server.tls.acme.cloudflare.api_token_env', e.currentTarget.value)} /></label>
			</div>
			<p class="text-xs text-muted">Enter the environment variable name, never the API token. Existing ACME directory, zone and renewal options are retained. Advanced options remain in JSONC.</p>
			{/if}
			{/if}
		</div>
	</fieldset>
	<div class="flex flex-wrap items-center gap-3 border-t border-line pt-4">
		<button class="btn-primary" disabled={disabled || !dirty} onclick={validate}>Validate & preview DNS changes</button>
		<span class="text-xs text-muted">{Object.keys(changes).length} selected fields · no writes until confirmation</span>
	</div>
	{#if preview}
	<div class="rounded-lg border border-line p-3 space-y-3" aria-label="DNS settings preview">
		<h3 class="font-semibold">Review DNS changes</h3>
		{#each preview.changes as c}<div class="min-w-0 text-sm"><b class="font-mono break-all">{c.field}</b><span class="ml-2 text-xs text-muted">{c.restart_required ? 'Restart required' : 'Applies on reload'}</span><div class="mt-1 grid gap-2 sm:grid-cols-2"><pre class="overflow-auto rounded bg-black/10 p-2 text-xs" aria-label={`${c.field} before`}>{JSON.stringify(c.before, null, 2)}</pre><pre class="overflow-auto rounded bg-black/10 p-2 text-xs" aria-label={`${c.field} after`}>{JSON.stringify(c.after, null, 2)}</pre></div></div>{/each}
		<p class="text-sm text-muted">Structural validation only. This preview does not send DNS queries, test server reachability or read certificate files.</p>
		<label class="flex items-start gap-2 text-sm"><input type="checkbox" bind:checked={confirmed} disabled={disabled} />I reviewed these changes{preview.changes.some(c => c.restart_required) ? ' and understand that listener/TLS changes require a restart' : ''}.</label>
		<button class="btn-primary" disabled={disabled || !confirmed || !preview.changes.length} onclick={apply}>Confirm & save DNS settings</button>
	</div>
	{/if}
	{/if}
</section>
