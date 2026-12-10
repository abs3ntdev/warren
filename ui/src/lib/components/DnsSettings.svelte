<script lang="ts">
	import { Plus, RotateCw, Trash2 } from '@lucide/svelte';
	import { ApiError } from '#lib/api.ts';
	import { DEFAULT_DNSCRYPT_CONFIG } from '#lib/dnscrypt.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import DnscryptSettings from './DnscryptSettings.svelte';
	import {
		dnsSettings,
		type BlockResponseMode,
		type DdrConfig,
		type DnscryptConfig,
		type DnsSettingsDoc,
		type DnsSettingsPreview,
		type DnsValue,
		type EcsConfig,
		type Forwarder,
		type QnameMinimization,
		type RecursorConfig,
		type UpstreamMode,
		type UpstreamPoolConfig,
		type UpstreamStrategy,
		type WebhookConfig,
		type WebhookFormat
	} from '#lib/dns-settings.ts';

	interface PoolRow {
		id: number;
		name: string;
		pool: UpstreamPoolConfig;
	}

	interface WebhookRow {
		id: number;
		url: string;
		format: WebhookFormat;
		token_header: string;
		token_file: string;
		token_env: string;
		headersText: string;
	}

	let { refreshKey = 0, externalDirty = false, onchange = () => {}, ondirty = (_dirty: boolean) => {} }: {
		refreshKey?: number;
		externalDirty?: boolean;
		onchange?: () => void;
		ondirty?: (dirty: boolean) => void;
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
	let poolRows = $state<PoolRow[]>([]);
	let webhookRows = $state<WebhookRow[]>([]);
	let nextRowId = 0;

	const SWITCH_CLS =
		"relative h-4.5 w-8 shrink-0 cursor-pointer appearance-none rounded-full border border-line-strong bg-panel2 transition-colors checked:border-accent checked:bg-accent before:absolute before:top-0.5 before:left-0.5 before:h-3 before:w-3 before:rounded-full before:bg-fg/65 before:transition-transform before:content-[''] checked:before:translate-x-3.5 checked:before:bg-accent-fg disabled:cursor-not-allowed disabled:opacity-50";

	const disabled = $derived(busy || app.readOnly || externalDirty || stale);
	const lines = (value: DnsValue | undefined) => (Array.isArray(value) ? value.join('\n') : '');
	const split = (text: string) => text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
	const DEFAULT_RECURSOR: RecursorConfig = {
		dnssec: true,
		ns_cache_size: 4096,
		record_cache_size: 65536,
		validation_cache_size: 8192,
		max_recursion_depth: 24,
		ipv4_only: false,
		prime: true,
		root_hints_file: null,
		qname_minimization: 'relaxed',
		case_randomization: false,
		opportunistic_encryption: false,
		reprime_interval_secs: 43200,
		max_outbound_qps: 0
	};
	const forwarders = $derived((values.forwarders ?? []) as Forwarder[]);
	const upstreamMode = $derived(((values['upstream.mode'] as UpstreamMode | null | undefined) ?? 'forward'));
	const recursor = $derived<RecursorConfig>({
		...DEFAULT_RECURSOR,
		...((values['upstream.recursor'] as Partial<RecursorConfig> | null | undefined) ?? {})
	});
	const dnscrypt = $derived<DnscryptConfig>({
		...DEFAULT_DNSCRYPT_CONFIG,
		...((values['upstream.dnscrypt'] as Partial<DnscryptConfig> | null | undefined) ?? {})
	});
	const primaryServers = $derived((Array.isArray(values['upstream.servers']) ? values['upstream.servers'] : []) as string[]);
	const fallbackServers = $derived((Array.isArray(values['upstream.fallback_servers']) ? values['upstream.fallback_servers'] : []) as string[]);
	const ecs = $derived((values['upstream.ecs'] as EcsConfig | null | undefined) ?? null);
	const ecsEnabled = $derived(Boolean(ecs?.enabled));
	const responseMode = $derived(((values['blocking.response_mode'] as BlockResponseMode | null | undefined) ?? 'nxdomain'));
	const responseIps = $derived((Array.isArray(values['blocking.response_ip']) ? values['blocking.response_ip'] : []) as string[]);
	const ddr = $derived((values['server.tls.ddr'] as DdrConfig | null | undefined) ?? null);
	const ddrEnabled = $derived(Boolean(ddr?.enabled));

	function canonical(value: unknown): string {
		if (value === null || typeof value !== 'object') return JSON.stringify(value);
		if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
		const entries = Object.entries(value as Record<string, unknown>)
			.filter(([, v]) => v !== undefined)
			.sort(([a], [b]) => a.localeCompare(b));
		return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
	}

	function formatHeaders(headers?: Record<string, string>): string {
		if (!headers) return '';
		return Object.entries(headers)
			.map(([k, v]) => `${k}: ${v}`)
			.join('\n');
	}

	function parseHeaders(text: string): Record<string, string> {
		const out: Record<string, string> = {};
		for (const raw of text.split(/\r?\n/)) {
			const line = raw.trim();
			if (!line) continue;
			const idx = line.indexOf(':');
			if (idx <= 0) continue;
			const key = line.slice(0, idx).trim();
			const val = line.slice(idx + 1).trim();
			if (key) out[key] = val;
		}
		return out;
	}

	function formatPreviewValue(value: DnsValue): string {
		if (value === null || value === undefined) return 'null';
		return JSON.stringify(value, null, 2);
	}

	const changes = $derived.by(() => {
		if (!doc) return {};
		const out: Record<string, DnsValue> = {};
		for (const [key, value] of Object.entries(values)) {
			if (key.startsWith('server.tls.') && !tlsEnabled) continue;
			if (key.startsWith('server.tls.acme.') && certificateMode !== 'acme') continue;
			if (key.startsWith('server.tls.') && !doc.tls_enabled) {
				if (key === 'server.tls.pad_responses') {
					if (value === null || value === true) continue;
				} else if (value === null || value === false || (Array.isArray(value) && !value.length)) {
					continue;
				}
				if (key === 'server.tls.ddr' && value && typeof value === 'object' && !(value as DdrConfig).enabled) continue;
			}
			if (canonical(value) !== canonical(doc.values[key])) out[key] = value;
		}
		if (doc.tls_enabled && !tlsEnabled) out['server.tls'] = null;
		return out;
	});

	const dirty = $derived(Object.keys(changes).length > 0);
	$effect(() => {
		ondirty(dirty);
	});
	$effect(() => {
		refreshKey;
		void load();
	});
	$effect(() => {
		canonical(changes);
		preview = null;
		confirmed = false;
	});

	async function load() {
		busy = true;
		error = '';
		try {
			const fresh = await dnsSettings.get();
			values = structuredClone(fresh.values);
			doc = fresh;
			tlsEnabled = doc.tls_enabled;
			certificateMode = values['server.tls.acme'] ? 'acme' : 'files';
			const rawPools = (values['upstream.pools'] ?? {}) as Record<string, UpstreamPoolConfig>;
			poolRows = Object.entries(rawPools).map(([name, pool]) => ({
				id: ++nextRowId,
				name,
				pool: structuredClone(pool)
			}));
			const rawWebhooks = (Array.isArray(values['alerts.webhooks']) ? values['alerts.webhooks'] : []) as WebhookConfig[];
			webhookRows = rawWebhooks.map((wh) => ({
				id: ++nextRowId,
				url: wh.url ?? '',
				format: wh.format ?? 'generic',
				token_header: wh.token_header ?? '',
				token_file: wh.token_file ?? '',
				token_env: wh.token_env ?? '',
				headersText: formatHeaders(wh.headers)
			}));
			stale = false;
			preview = null;
			confirmed = false;
		} catch (e) {
			error = errText(e);
		} finally {
			busy = false;
		}
	}

	function set(key: string, value: DnsValue) {
		values[key] = value;
	}

	function updateRecursor(patch: Partial<RecursorConfig>) {
		const base: RecursorConfig = { ...DEFAULT_RECURSOR, ...recursor };
		const next: RecursorConfig = { ...base, ...patch };
		if (!next.root_hints_file) next.root_hints_file = null;
		set('upstream.recursor', next);
	}

	function syncPools(rows: PoolRow[]) {
		poolRows = rows;
		const map: Record<string, UpstreamPoolConfig> = {};
		for (const row of rows) {
			const clean: UpstreamPoolConfig = { servers: row.pool.servers };
			if (row.pool.strategy) clean.strategy = row.pool.strategy;
			if (row.pool.timeout_ms != null && !Number.isNaN(row.pool.timeout_ms)) clean.timeout_ms = row.pool.timeout_ms;
			if (row.pool.fallback_servers?.length) clean.fallback_servers = row.pool.fallback_servers;
			map[row.name.trim()] = clean;
		}
		set('upstream.pools', map);
	}

	function updatePoolRow(id: number, patch: Partial<PoolRow>) {
		syncPools(poolRows.map((row) => (row.id === id ? { ...row, ...patch } : row)));
	}

	function updatePoolConfig(id: number, patch: Partial<UpstreamPoolConfig>) {
		syncPools(poolRows.map((row) => (row.id === id ? { ...row, pool: { ...row.pool, ...patch } } : row)));
	}

	function toggleEcs(enabled: boolean) {
		if (!enabled) {
			if (doc?.values['upstream.ecs'] === null) {
				set('upstream.ecs', null);
			} else {
				const base = ecs ?? { enabled: false, ipv4_prefix: 24, ipv6_prefix: 56 };
				set('upstream.ecs', { ...base, enabled: false });
			}
			return;
		}
		const base = ecs ?? { enabled: true, ipv4_prefix: 24, ipv6_prefix: 56 };
		set('upstream.ecs', { ...base, enabled: true });
	}

	function updateEcs(patch: Partial<EcsConfig>) {
		const base: EcsConfig = ecs ? { ...ecs } : { enabled: true, ipv4_prefix: 24, ipv6_prefix: 56 };
		const next: EcsConfig = { ...base, ...patch };
		if (!next.custom_ip) delete next.custom_ip;
		set('upstream.ecs', next);
	}

	function toggleDdr(enabled: boolean) {
		if (!enabled) {
			if (doc?.values['server.tls.ddr'] === null) {
				set('server.tls.ddr', null);
			} else {
				updateDdr({ enabled: false });
			}
			return;
		}
		updateDdr({ enabled: true });
	}

	function updateDdr(patch: Partial<DdrConfig>) {
		const base: DdrConfig = ddr ? { ...ddr } : { enabled: false, ipv4: [], ipv6: [], ttl: 3600 };
		const next: DdrConfig = { ...base, ...patch };
		if (!next.hostname) delete next.hostname;
		if (!next.doh_path) delete next.doh_path;
		if (next.dot_port == null || Number.isNaN(next.dot_port)) delete next.dot_port;
		if (next.doh_port == null || Number.isNaN(next.doh_port)) delete next.doh_port;
		if (next.doq_port == null || Number.isNaN(next.doq_port)) delete next.doq_port;
		if (!next.ipv4) next.ipv4 = [];
		if (!next.ipv6) next.ipv6 = [];
		if (next.ttl == null || Number.isNaN(next.ttl)) next.ttl = 3600;
		set('server.tls.ddr', next);
	}

	function syncWebhooks(rows: WebhookRow[]) {
		webhookRows = rows;
		const list: WebhookConfig[] = rows.map((r) => {
			const item: WebhookConfig = { url: r.url.trim(), format: r.format };
			if (r.token_header.trim()) item.token_header = r.token_header.trim();
			if (r.token_file.trim()) item.token_file = r.token_file.trim();
			if (r.token_env.trim()) item.token_env = r.token_env.trim();
			const headers = parseHeaders(r.headersText);
			if (Object.keys(headers).length) item.headers = headers;
			return item;
		});
		set('alerts.webhooks', list);
	}

	function updateWebhookRow(id: number, patch: Partial<WebhookRow>) {
		syncWebhooks(webhookRows.map((row) => (row.id === id ? { ...row, ...patch } : row)));
	}

	function optionalPort(input: HTMLInputElement): number | undefined {
		return input.value.trim() === '' ? undefined : input.valueAsNumber;
	}

	function failure(e: unknown) {
		if (e instanceof ApiError && e.conflict) stale = true;
		error = errText(e);
		preview = null;
	}

	async function validate() {
		if (!doc || disabled) return;
		busy = true;
		error = '';
		try {
			preview = await dnsSettings.preview({ hash: doc.hash, changes });
		} catch (e) {
			failure(e);
		} finally {
			busy = false;
		}
	}

	async function apply() {
		if (!doc || !preview || !confirmed || disabled) return;
		busy = true;
		error = '';
		try {
			const restart = preview.changes.some((c) => c.restart_required);
			await dnsSettings.apply({ hash: doc.hash, changes, preview_hash: preview.preview_hash });
			savedRestart = restart;
			await load();
			onchange();
			app.notify(restart ? 'DNS settings saved. Restart required for listener or TLS changes.' : 'DNS settings saved and reloaded');
		} catch (e) {
			failure(e);
		} finally {
			busy = false;
		}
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

<section class="card mb-4 min-w-0 p-0" aria-label="DNS settings" aria-busy={busy}>
	<div class="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4">
		<div>
			<h2 class="text-[15px] font-semibold tracking-tight text-fg">DNS settings</h2>
			<p class="mt-0.5 text-xs text-muted">Edit selected settings without replacing your JSONC or unrelated options.</p>
		</div>
		<button class="btn" disabled={busy} onclick={load}>
			<RotateCw size={13} strokeWidth={1.75} class={busy ? 'animate-spin' : ''} aria-hidden="true" />
			<span>{stale ? 'Reload DNS settings' : 'Discard & reload'}</span>
		</button>
	</div>

	{#if (busy && !doc) || error || stale || externalDirty || savedRestart}
		<div class="space-y-2.5 border-b border-line px-5 py-3.5">
			{#if busy && !doc}<p class="text-xs text-muted" role="status">Loading DNS settings…</p>{/if}
			{#if error}<p class="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">{error}</p>{/if}
			{#if stale}<p class="text-xs text-warn">The configuration changed. Copy any edits you need, then reload DNS settings and preview again.</p>{/if}
			{#if externalDirty}<p class="text-xs text-warn">Save or revert your JSONC edits before editing DNS settings.</p>{/if}
			{#if savedRestart}<p class="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" role="status">Listener/TLS configuration was saved. The running listeners have not changed. Restart warren through your deployment manager to activate it.</p>{/if}
		</div>
	{/if}

	{#if doc}
		<div class="flex items-start gap-2.5 border-b border-line bg-panel2/25 px-5 py-2.5 text-xs text-muted">
			<span class="led mt-1 {doc.sync_mode === 'auto' ? 'bg-ok' : doc.sync_mode === 'manual' ? 'bg-cache' : 'bg-muted'}" aria-hidden="true"></span>
			<span class="leading-relaxed">
				Cluster sync: <b class="font-mono font-medium text-fg">{doc.sync_mode}</b>.
				{doc.sync_mode === 'auto'
					? 'Shared-file changes can propagate automatically to peers. Listener and TLS settings in shared files may therefore affect other nodes after their restart.'
					: doc.sync_mode === 'manual'
						? 'Changes stay local until you push shared files, but this node can still receive peer changes.'
						: 'Automatic config sync is off on this node.'}
				Node-local settings belong in <code class="font-mono text-fg/80">local.jsonc</code>.
			</span>
		</div>

		<div class="divide-y divide-line">
			<fieldset disabled={disabled} class="min-w-0 divide-y divide-line">
				<legend class="sr-only">Resolver and listener settings</legend>

				<!-- Upstream resolution -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Upstream resolution</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Choose forwarding or built-in root recursion, configure primary/fallback resolvers, and tune timeouts and racing strategy.
						</p>
					</div>

					<div class="min-w-0 space-y-4">
						<div class="grid gap-3 sm:grid-cols-3">
							<label class="block text-xs font-medium text-fg sm:col-span-1">
								Resolution mode
								<select class="input mt-1 w-full" aria-label="Resolution mode" value={upstreamMode} onchange={(e) => set('upstream.mode', e.currentTarget.value as UpstreamMode)}>
									<option value="forward">Forward</option>
									<option value="recursive">Recursive (root + DNSSEC)</option>
								</select>
							</label>
							<label class="block text-xs font-medium text-fg">
								Timeout (ms)
								<input class="input mt-1 w-full font-mono" type="number" min="1" value={Number(values['upstream.timeout_ms'])} oninput={(e) => set('upstream.timeout_ms', e.currentTarget.valueAsNumber)} />
							</label>
							<label class="block text-xs font-medium text-fg">
								Strategy
								<select class="input mt-1 w-full" value={String(values['upstream.strategy'])} onchange={(e) => set('upstream.strategy', e.currentTarget.value)}>
									<option value="race_all">Race all</option>
									<option value="fastest_n">Fastest N</option>
									<option value="strict_order">Strict order</option>
								</select>
							</label>
						</div>

						{#if values['upstream.strategy'] === 'fastest_n'}
							<label class="block max-w-xs text-xs font-medium text-fg">
								Upstreams per query
								<input class="input mt-1 w-full font-mono" type="number" min="1" value={Number(values['upstream.fastest_n'])} oninput={(e) => set('upstream.fastest_n', e.currentTarget.valueAsNumber)} />
							</label>
						{/if}

						{#if upstreamMode === 'recursive'}
							<div class="space-y-3 border-t border-line pt-4">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<span class="text-xs font-medium text-fg">Recursive resolver options</span>
									<span class="chip {recursor.dnssec ? 'bg-ok/12 text-ok' : 'bg-panel2 text-muted'}">{recursor.dnssec ? 'DNSSEC on' : 'DNSSEC off'}</span>
								</div>
								<div class="space-y-2.5">
									<label class="flex items-center gap-2.5 text-[13px] text-fg">
										<input type="checkbox" class={SWITCH_CLS} checked={recursor.dnssec !== false} onchange={(e) => updateRecursor({ dnssec: e.currentTarget.checked })} />
										<span>Validate DNSSEC signatures</span>
									</label>
									<label class="flex items-center gap-2.5 text-[13px] text-fg">
										<input type="checkbox" class={SWITCH_CLS} checked={Boolean(recursor.ipv4_only)} onchange={(e) => updateRecursor({ ipv4_only: e.currentTarget.checked })} />
										<span>Force IPv4-only queries (auto-detects IPv6 when off)</span>
									</label>
									<label class="flex items-center gap-2.5 text-[13px] text-fg">
										<input type="checkbox" class={SWITCH_CLS} checked={recursor.prime !== false} onchange={(e) => updateRecursor({ prime: e.currentTarget.checked })} />
										<span>Prime root &amp; common TLD caches on startup</span>
									</label>
									<div class="space-y-0.5">
										<label class="flex items-center gap-2.5 text-[13px] text-fg">
											<input type="checkbox" class={SWITCH_CLS} checked={Boolean(recursor.opportunistic_encryption)} onchange={(e) => updateRecursor({ opportunistic_encryption: e.currentTarget.checked })} />
											<span>Opportunistic encryption (ADoT / ADoQ)</span>
										</label>
										<p class="pl-10.5 text-xs text-muted">Probes authoritative servers for DoT/DoQ in the background per RFC 9539; zero cold-query penalty.</p>
									</div>
									<div class="space-y-0.5">
										<label class="flex items-center gap-2.5 text-[13px] text-fg">
											<input type="checkbox" class={SWITCH_CLS} checked={Boolean(recursor.case_randomization)} onchange={(e) => updateRecursor({ case_randomization: e.currentTarget.checked })} />
											<span>0x20 bit case randomization</span>
										</label>
										<p class="pl-10.5 text-xs text-muted">Randomizes query letter case on UDP to harden unsigned domains; a few legacy nameservers may reject it.</p>
									</div>
								</div>

								<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
									<label class="block text-xs font-medium text-fg">
										QNAME minimization
										<select
											class="input mt-1 w-full"
											aria-label="QNAME minimization"
											value={recursor.qname_minimization ?? 'relaxed'}
											onchange={(e) => updateRecursor({ qname_minimization: e.currentTarget.value as QnameMinimization })}
										>
											<option value="relaxed">Relaxed (Recommended)</option>
											<option value="strict">Strict (RFC 8020)</option>
										</select>
									</label>
									<label class="block text-xs font-medium text-fg">
										NS cache size
										<input class="input mt-1 w-full font-mono" type="number" min="1" value={recursor.ns_cache_size} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ ns_cache_size: e.currentTarget.valueAsNumber }); }} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Record cache size
										<input class="input mt-1 w-full font-mono" type="number" min="1" value={recursor.record_cache_size} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ record_cache_size: e.currentTarget.valueAsNumber }); }} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Validation cache size
										<input class="input mt-1 w-full font-mono" type="number" min="1" value={recursor.validation_cache_size ?? DEFAULT_RECURSOR.validation_cache_size} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ validation_cache_size: e.currentTarget.valueAsNumber }); }} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Max recursion depth
										<input class="input mt-1 w-full font-mono" type="number" min="1" max="64" value={recursor.max_recursion_depth} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ max_recursion_depth: e.currentTarget.valueAsNumber }); }} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Re-prime interval (s)
										<input class="input mt-1 w-full font-mono" type="number" min="0" value={recursor.reprime_interval_secs ?? DEFAULT_RECURSOR.reprime_interval_secs} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ reprime_interval_secs: e.currentTarget.valueAsNumber }); }} />
										<span class="mt-0.5 block text-[11px] font-normal text-muted">0 = off</span>
									</label>
									<label class="block text-xs font-medium text-fg">
										Max outbound QPS
										<input class="input mt-1 w-full font-mono" type="number" min="0" value={recursor.max_outbound_qps ?? DEFAULT_RECURSOR.max_outbound_qps} oninput={(e) => { if (!Number.isNaN(e.currentTarget.valueAsNumber)) updateRecursor({ max_outbound_qps: e.currentTarget.valueAsNumber }); }} />
										<span class="mt-0.5 block text-[11px] font-normal text-muted">0 = unlimited</span>
									</label>
									<label class="block text-xs font-medium text-fg sm:col-span-2">
										Root hints file (optional)
										<input class="input mt-1 w-full font-mono text-xs" placeholder="Blank uses built-in IANA root hints" value={recursor.root_hints_file ?? ''} oninput={(e) => updateRecursor({ root_hints_file: e.currentTarget.value.trim() || null })} />
									</label>
								</div>
								<p class="text-xs text-muted">Strategy applies to fallback servers, conditional forwarders, and upstream pools.</p>
							</div>
						{/if}

						<div class="space-y-2 border-t border-line pt-4">
							<label class="block text-xs font-medium text-fg">
								Upstream servers, one per line
								<textarea class="input mt-1 min-h-24 w-full font-mono text-xs" aria-label="Upstream servers" value={lines(values['upstream.servers'])} oninput={(e) => set('upstream.servers', split(e.currentTarget.value))}></textarea>
							</label>
							{#if upstreamMode === 'recursive'}
								<p class="text-xs text-warn">Unused for default traffic in recursive mode. Queries resolve directly from root servers unless routed to a pool or conditional forwarder.</p>
							{/if}
							<p class="text-xs leading-relaxed text-muted">
								UDP: <code class="font-mono text-fg/80">udp://1.1.1.1:53</code> · TCP: <code class="font-mono text-fg/80">tcp://1.1.1.1:53</code> · TLS: <code class="font-mono text-fg/80">tls://1.1.1.1:853#cloudflare-dns.com</code> · HTTPS: <code class="font-mono text-fg/80">https://1.1.1.1/dns-query#cloudflare-dns.com</code>. Use <code class="font-mono text-fg/80">h3://</code>, <code class="font-mono text-fg/80">quic://</code>, or paste a supported <code class="font-mono text-fg/80">sdns://</code> stamp.
							</p>
							<p class="text-xs leading-relaxed text-muted">
								For a literal HTTPS endpoint, <code class="font-mono text-fg/80">#dns-name</code> sets its certificate identity. Without it the certificate must cover the IP. Hostname endpoints need a bootstrap resolver. Credentials and query strings are not supported.
							</p>
						</div>

						<div class="grid gap-3 lg:grid-cols-2">
							<label class="block text-xs font-medium text-fg">
								Bootstrap servers, one literal UDP endpoint per line
								<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Bootstrap servers" value={lines(values['upstream.bootstrap_servers'])} oninput={(e) => set('upstream.bootstrap_servers', split(e.currentTarget.value))}></textarea>
							</label>
							<div class="space-y-1">
								<label class="block text-xs font-medium text-fg">
									Fallback upstream servers, one per line
									<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Fallback upstream servers" value={lines(values['upstream.fallback_servers'])} oninput={(e) => set('upstream.fallback_servers', split(e.currentTarget.value))}></textarea>
								</label>
								<p class="text-xs text-muted">
									{upstreamMode === 'recursive'
										? 'Fallback runs only if recursive resolution fails. NXDOMAIN is a reply, not a failure. Conditional forwarders never use this tier.'
										: 'Fallback runs only if the default upstream tier fails. NXDOMAIN is a reply, not a failure. Conditional forwarders never use this tier.'}
								</p>
							</div>
						</div>
					</div>
				</div>

				<!-- Conditional forwarding -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Conditional forwarding</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Longest zone suffix wins. Forwarded names bypass blocking and rebinding protection.
						</p>
					</div>

					<div class="min-w-0 space-y-3">
						{#if forwarders.length > 0}
							<div class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40">
								{#each forwarders as f, i}
									<div class="space-y-2.5 p-3">
										<div class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
											<label class="block text-xs font-medium text-fg">
												Zone
												<input class="input mt-1 w-full font-mono text-xs" aria-label={`Forwarder ${i + 1} zone`} value={f.zone} oninput={(e) => set('forwarders', forwarders.map((row, n) => (n === i ? { ...row, zone: e.currentTarget.value } : row)))} />
											</label>
											<button class="btn text-xs" onclick={() => set('forwarders', forwarders.filter((_, n) => n !== i))}>
												<Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
												<span>Remove forwarder {i + 1}</span>
											</button>
										</div>
										<label class="block text-xs font-medium text-fg">
											Servers, one per line
											<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`Forwarder ${i + 1} servers`} value={f.servers.join('\n')} oninput={(e) => set('forwarders', forwarders.map((row, n) => (n === i ? { ...row, servers: split(e.currentTarget.value) } : row)))}></textarea>
										</label>
									</div>
								{/each}
							</div>
						{/if}
						<button class="btn" onclick={() => set('forwarders', [...forwarders, { zone: '', servers: [] }])}>
							<Plus size={14} strokeWidth={1.75} aria-hidden="true" />
							<span>Add conditional forwarder</span>
						</button>
					</div>
				</div>
			</fieldset>

			<!-- DNSCrypt & Anonymized Relays -->
			<div class="px-5 py-5">
				<DnscryptSettings
					servers={primaryServers}
					fallbackServers={fallbackServers}
					{dnscrypt}
					{disabled}
					onUpdateServers={(next) => set('upstream.servers', next)}
					onUpdateFallbackServers={(next) => set('upstream.fallback_servers', next)}
					onUpdateDnscrypt={(next) => set('upstream.dnscrypt', next)}
				/>
			</div>

			<fieldset disabled={disabled} class="min-w-0 divide-y divide-line">
				<legend class="sr-only">Pools, policy, logging, and listener settings</legend>

				<!-- Upstream pools & ECS -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Upstream pools &amp; ECS</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Named upstream pools assignable per client group (<code class="font-mono text-fg/80">groups[].upstream</code>) and optional RFC 7871 ECS forwarding.
						</p>
						<div class="pt-0.5 font-mono text-[11px] text-muted tabular-nums">
							{poolRows.length} {poolRows.length === 1 ? 'pool' : 'pools'} · ECS {ecsEnabled ? 'on' : 'off'}
						</div>
					</div>

					<div class="min-w-0 space-y-4">
						<div class="space-y-3">
							{#if poolRows.length > 0}
								<div class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40">
									{#each poolRows as row, i (row.id)}
										<div class="space-y-2.5 p-3">
											<div class="grid gap-3 sm:grid-cols-3">
												<label class="block text-xs font-medium text-fg">
													Pool name
													<input class="input mt-1 w-full font-mono text-xs" aria-label={`Pool ${i + 1} name`} placeholder="e.g. kids" value={row.name} oninput={(e) => updatePoolRow(row.id, { name: e.currentTarget.value })} />
												</label>
												<label class="block text-xs font-medium text-fg">
													Pool strategy
													<select class="input mt-1 w-full" aria-label={`Pool ${i + 1} strategy`} value={row.pool.strategy ?? ''} onchange={(e) => updatePoolConfig(row.id, { strategy: (e.currentTarget.value || undefined) as UpstreamStrategy | undefined })}>
														<option value="">Inherit global</option>
														<option value="race_all">Race all</option>
														<option value="fastest_n">Fastest N</option>
														<option value="strict_order">Strict order</option>
													</select>
												</label>
												<label class="block text-xs font-medium text-fg">
													Pool timeout (ms, optional)
													<input class="input mt-1 w-full font-mono" type="number" min="1" aria-label={`Pool ${i + 1} timeout`} value={row.pool.timeout_ms ?? ''} oninput={(e) => updatePoolConfig(row.id, { timeout_ms: optionalPort(e.currentTarget) })} />
												</label>
											</div>
											<div class="grid gap-3 lg:grid-cols-2">
												<label class="block text-xs font-medium text-fg">
													Pool servers, one per line
													<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`Pool ${i + 1} servers`} value={row.pool.servers.join('\n')} oninput={(e) => updatePoolConfig(row.id, { servers: split(e.currentTarget.value) })}></textarea>
												</label>
												<label class="block text-xs font-medium text-fg">
													Pool fallback servers, one per line
													<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`Pool ${i + 1} fallback servers`} value={(row.pool.fallback_servers ?? []).join('\n')} oninput={(e) => updatePoolConfig(row.id, { fallback_servers: split(e.currentTarget.value) })}></textarea>
												</label>
											</div>
											<button class="btn text-xs" onclick={() => syncPools(poolRows.filter((p) => p.id !== row.id))}>
												<Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
												<span>Remove pool {i + 1}</span>
											</button>
										</div>
									{/each}
								</div>
							{/if}
							<button class="btn" onclick={() => syncPools([...poolRows, { id: ++nextRowId, name: '', pool: { servers: [] } }])}>
								<Plus size={14} strokeWidth={1.75} aria-hidden="true" />
								<span>Add upstream pool</span>
							</button>
						</div>

						<div class="space-y-3 border-t border-line pt-4">
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={ecsEnabled} onchange={(e) => toggleEcs(e.currentTarget.checked)} />
								<span>Enable EDNS Client Subnet (ECS)</span>
							</label>
							{#if ecsEnabled}
								<div class="grid gap-3 sm:grid-cols-3">
									<label class="block text-xs font-medium text-fg">
										IPv4 prefix length
										<input class="input mt-1 w-full font-mono" type="number" min="0" max="32" value={ecs?.ipv4_prefix ?? 24} oninput={(e) => updateEcs({ ipv4_prefix: e.currentTarget.valueAsNumber })} />
									</label>
									<label class="block text-xs font-medium text-fg">
										IPv6 prefix length
										<input class="input mt-1 w-full font-mono" type="number" min="0" max="128" value={ecs?.ipv6_prefix ?? 56} oninput={(e) => updateEcs({ ipv6_prefix: e.currentTarget.valueAsNumber })} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Custom ECS IP (optional)
										<input class="input mt-1 w-full font-mono text-xs" placeholder="e.g. 198.51.100.0" value={ecs?.custom_ip ?? ''} oninput={(e) => updateEcs({ custom_ip: e.currentTarget.value.trim() || undefined })} />
									</label>
								</div>
							{/if}
						</div>
					</div>
				</div>

				<!-- Blocking policy -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Blocking policy</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Response mode for blocked queries, Extended DNS Errors, and privacy canary controls.
						</p>
						<div class="pt-0.5"><span class="chip bg-panel2 font-mono text-[11px] text-muted">{responseMode}</span></div>
					</div>

					<div class="min-w-0 space-y-3.5">
						<div class="grid gap-4 lg:grid-cols-2">
							<label class="block text-xs font-medium text-fg">
								Block response mode
								<select class="input mt-1 w-full" value={responseMode} onchange={(e) => set('blocking.response_mode', e.currentTarget.value as BlockResponseMode)}>
									<option value="nxdomain">NXDOMAIN (default)</option>
									<option value="zero_ip">Zero IP (0.0.0.0 / ::)</option>
									<option value="nodata">NODATA (empty answer)</option>
									<option value="refused">REFUSED</option>
									<option value="custom_ip">Custom IP</option>
								</select>
							</label>
							<div class="flex flex-col justify-center gap-2.5 pt-1">
								<label class="flex items-center gap-2.5 text-[13px] text-fg">
									<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['blocking.ede'])} onchange={(e) => set('blocking.ede', e.currentTarget.checked)} />
									<span>RFC 8914 Extended DNS Errors (EDE)</span>
								</label>
								<label class="flex items-center gap-2.5 text-[13px] text-fg">
									<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['blocking.icloud_private_relay'])} onchange={(e) => set('blocking.icloud_private_relay', e.currentTarget.checked)} />
									<span>Block Apple iCloud Private Relay canary domains</span>
								</label>
							</div>
						</div>
						{#if responseMode === 'custom_ip' || responseIps.length > 0}
							<label class="block text-xs font-medium text-fg">
								Custom block response IPs, one per line
								<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Custom block response IPs" placeholder="192.0.2.1&#10;2001:db8::1" value={lines(values['blocking.response_ip'])} oninput={(e) => set('blocking.response_ip', split(e.currentTarget.value))}></textarea>
							</label>
						{/if}
					</div>
				</div>

				<!-- Local query log & privacy -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Local query log &amp; privacy</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							In-memory query log ring buffer with optional disk persistence. Privacy filters also apply to query-log plugins.
						</p>
						<div class="pt-0.5">
							<span class="chip {values['querylog.enabled'] ? 'bg-ok/12 text-ok' : 'bg-panel2 text-muted'}">
								<span class="led {values['querylog.enabled'] ? 'bg-ok' : 'bg-muted'}" aria-hidden="true"></span>
								{values['querylog.enabled'] ? 'enabled' : 'disabled'}
							</span>
						</div>
					</div>

					<div class="min-w-0 space-y-3.5">
						<div class="flex flex-wrap gap-x-6 gap-y-2.5">
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['querylog.enabled'])} onchange={(e) => set('querylog.enabled', e.currentTarget.checked)} />
								<span>Enable built-in local query log</span>
							</label>
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['querylog.persist'])} onchange={(e) => set('querylog.persist', e.currentTarget.checked)} />
								<span>Persist to disk (querylog.jsonl)</span>
							</label>
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['querylog.anonymize_client_ip'])} onchange={(e) => set('querylog.anonymize_client_ip', e.currentTarget.checked)} />
								<span>Anonymize client IPs (/24, /48)</span>
							</label>
						</div>
						<div class="grid gap-3 lg:grid-cols-3">
							<label class="block text-xs font-medium text-fg">
								Max entries
								<input class="input mt-1 w-full font-mono" type="number" min="1" value={Number(values['querylog.max_entries'] ?? 50000)} oninput={(e) => set('querylog.max_entries', e.currentTarget.valueAsNumber)} />
							</label>
							<label class="block text-xs font-medium text-fg">
								Exclude client CIDRs, one per line
								<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Exclude client CIDRs" value={lines(values['querylog.exclude_clients'])} oninput={(e) => set('querylog.exclude_clients', split(e.currentTarget.value))}></textarea>
							</label>
							<label class="block text-xs font-medium text-fg">
								Exclude domain suffixes, one per line
								<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Exclude domain suffixes" value={lines(values['querylog.exclude_domains'])} oninput={(e) => set('querylog.exclude_domains', split(e.currentTarget.value))}></textarea>
							</label>
						</div>
					</div>
				</div>

				<!-- Alert webhooks -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Alert webhooks</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Outbound alert targets. Reference secrets by file path or environment variable name, never inline tokens.
						</p>
						<div class="pt-0.5 font-mono text-[11px] text-muted tabular-nums">
							{webhookRows.length} {webhookRows.length === 1 ? 'webhook' : 'webhooks'}
						</div>
					</div>

					<div class="min-w-0 space-y-3">
						{#if webhookRows.length > 0}
							<div class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40">
								{#each webhookRows as row, i (row.id)}
									<div class="space-y-2.5 p-3">
										<div class="grid gap-3 lg:grid-cols-3">
											<label class="block text-xs font-medium text-fg lg:col-span-2">
												Webhook URL
												<input class="input mt-1 w-full font-mono text-xs" aria-label={`Webhook ${i + 1} URL`} placeholder="https://hooks.example.com/..." value={row.url} oninput={(e) => updateWebhookRow(row.id, { url: e.currentTarget.value })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												Payload format
												<select class="input mt-1 w-full" aria-label={`Webhook ${i + 1} format`} value={row.format} onchange={(e) => updateWebhookRow(row.id, { format: e.currentTarget.value as WebhookFormat })}>
													<option value="generic">Generic</option>
													<option value="discord">Discord</option>
													<option value="slack">Slack</option>
													<option value="gotify">Gotify</option>
													<option value="apprise">Apprise</option>
												</select>
											</label>
										</div>
										<div class="grid gap-3 lg:grid-cols-3">
											<label class="block text-xs font-medium text-fg">
												Token header (optional)
												<input class="input mt-1 w-full font-mono text-xs" aria-label={`Webhook ${i + 1} token header`} placeholder="Authorization" value={row.token_header} oninput={(e) => updateWebhookRow(row.id, { token_header: e.currentTarget.value })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												Token file (optional)
												<input class="input mt-1 w-full font-mono text-xs" aria-label={`Webhook ${i + 1} token file`} placeholder="/run/secrets/webhook-token" value={row.token_file} oninput={(e) => updateWebhookRow(row.id, { token_file: e.currentTarget.value })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												Token env var (optional)
												<input class="input mt-1 w-full font-mono text-xs" aria-label={`Webhook ${i + 1} token env`} placeholder="WEBHOOK_TOKEN" value={row.token_env} oninput={(e) => updateWebhookRow(row.id, { token_env: e.currentTarget.value })} />
											</label>
										</div>
										<label class="block text-xs font-medium text-fg">
											Extra headers (Key: Value, one per line)
											<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`Webhook ${i + 1} headers`} placeholder="X-Source: warren" value={row.headersText} oninput={(e) => updateWebhookRow(row.id, { headersText: e.currentTarget.value })}></textarea>
										</label>
										<button class="btn text-xs" onclick={() => syncWebhooks(webhookRows.filter((w) => w.id !== row.id))}>
											<Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
											<span>Remove webhook {i + 1}</span>
										</button>
									</div>
								{/each}
							</div>
						{/if}
						<button class="btn" onclick={() => syncWebhooks([...webhookRows, { id: ++nextRowId, url: '', format: 'generic', token_header: '', token_file: '', token_env: '', headersText: '' }])}>
							<Plus size={14} strokeWidth={1.75} aria-hidden="true" />
							<span>Add webhook</span>
						</button>
					</div>
				</div>

				<!-- Server identity & cluster temp-rules sync -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Server identity &amp; sync</h3>
							<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							EDNS identity, UDP cookie hardening, and cluster temp-rule replication.
						</p>
					</div>

					<div class="min-w-0 space-y-4">
						<div class="space-y-1">
							<label class="block max-w-md text-xs font-medium text-fg">
								Server NSID (RFC 5001, applies on reload)
								<input class="input mt-1 w-full font-mono text-xs" aria-label="Server NSID" placeholder="Blank disables NSID" value={String(values['server.nsid'] ?? '')} oninput={(e) => set('server.nsid', e.currentTarget.value.trim() || null)} />
							</label>
							<p class="text-xs text-muted">Returned in EDNS0 option 3 when clients request NSID. Updates live on reload without restarting listeners.</p>
						</div>

						<div class="space-y-0.5">
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={values['server.dns_cookies'] !== false} onchange={(e) => set('server.dns_cookies', e.currentTarget.checked)} />
								<span>DNS Cookies (RFC 7873)</span>
							</label>
							<p class="pl-10.5 text-xs text-muted">Mitigates off-path spoofing and reflection on UDP. Applies live on reload without restarting listeners.</p>
						</div>

						<div class="space-y-0.5 border-t border-line pt-3">
							<label class="flex items-center gap-2.5 text-[13px] text-fg">
								<input type="checkbox" class={SWITCH_CLS} checked={values['cluster.sync.sync_temp_rules'] !== false} onchange={(e) => set('cluster.sync.sync_temp_rules', e.currentTarget.checked)} />
								<span>Replicate expiring allow/block temp rules across cluster peers</span>
							</label>
							<p class="pl-10.5 text-xs text-muted">Propagates temporary overrides and client pauses to configured cluster peers.</p>
						</div>
					</div>
				</div>

				<!-- Client listeners -->
				<div class="grid items-start gap-4 px-5 py-5 md:grid-cols-[240px_1fr]">
					<div class="space-y-1.5">
						<div class="flex flex-wrap items-center gap-2">
							<h3 class="text-[13px] font-semibold text-fg">Client listeners</h3>
							<span class="chip bg-warn/12 font-mono text-[10px] text-warn">restart</span>
						</div>
						<p class="text-xs leading-relaxed text-muted">
							Addresses bind only at startup. Saving does not move the running DNS or web listener. Keep a working management path before restarting.
						</p>
					</div>

					<div class="min-w-0 space-y-4">
						<div class="grid gap-3 lg:grid-cols-2">
							<label class="block text-xs font-medium text-fg">
								UDP + TCP addresses, one per line
								<textarea class="input mt-1 w-full font-mono text-xs" aria-label="DNS listener addresses" value={lines(values['server.listen'])} oninput={(e) => set('server.listen', split(e.currentTarget.value))}></textarea>
							</label>
							<label class="block text-xs font-medium text-fg">
								HTTP management address (blank disables)
								<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.http_listen'] ?? '')} oninput={(e) => set('server.http_listen', e.currentTarget.value.trim() || null)} />
								<span class="mt-1 block text-xs font-normal text-muted">IP:port, for example 127.0.0.1:8053 or [::1]:8053</span>
							</label>
						</div>

						<label class="flex items-center gap-2.5 text-[13px] text-fg">
							<input type="checkbox" class={SWITCH_CLS} bind:checked={tlsEnabled} />
							<span>Enable encrypted DNS listeners</span>
						</label>

						{#if tlsEnabled}
							<div class="space-y-4 border-t border-line pt-4">
								<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
									{#each [['dot_listen', 'DoT'], ['doh_listen', 'DoH'], ['doh3_listen', 'DoH3'], ['doq_listen', 'DoQ']] as [key, label]}
										<label class="block text-xs font-medium text-fg">
											{label} addresses, one per line
											<textarea class="input mt-1 w-full font-mono text-xs" aria-label={`${label} listener addresses`} value={lines(values[`server.tls.${key}`])} oninput={(e) => set(`server.tls.${key}`, split(e.currentTarget.value))}></textarea>
										</label>
									{/each}
								</div>

								<div class="grid gap-3 lg:grid-cols-2">
									<label class="block text-xs font-medium text-fg">
										DoH path
										<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.doh_path'] ?? '/dns-query')} oninput={(e) => set('server.tls.doh_path', e.currentTarget.value)} />
									</label>
									<label class="block text-xs font-medium text-fg">
										Encrypted listener ACL (CIDRs, one per line)
										<textarea class="input mt-1 w-full font-mono text-xs" value={lines(values['server.tls.acl'])} oninput={(e) => set('server.tls.acl', split(e.currentTarget.value))}></textarea>
									</label>
								</div>

								<div class="grid gap-3 lg:grid-cols-2">
									<label class="block text-xs font-medium text-fg">
										Trusted proxies (DoH X-Forwarded-For, CIDRs one per line)
										<textarea class="input mt-1 w-full font-mono text-xs" aria-label="Trusted proxies" value={lines(values['server.tls.trusted_proxies'])} oninput={(e) => set('server.tls.trusted_proxies', split(e.currentTarget.value))}></textarea>
									</label>
									<div class="flex flex-col justify-center gap-2.5 pt-1">
										<label class="flex items-center gap-2.5 text-[13px] text-fg">
											<input type="checkbox" class={SWITCH_CLS} checked={Boolean(values['server.tls.client_id'])} onchange={(e) => set('server.tls.client_id', e.currentTarget.checked)} />
											<span>Extract ClientID from DoH path / DoT &amp; DoQ SNI</span>
										</label>
										<label class="flex items-center gap-2.5 text-[13px] text-fg">
											<input type="checkbox" class={SWITCH_CLS} checked={values['server.tls.pad_responses'] !== false} onchange={(e) => set('server.tls.pad_responses', e.currentTarget.checked)} />
											<span>EDNS0 padding (RFC 8467)</span>
										</label>
									</div>
								</div>

								<div class="space-y-3 border-t border-line pt-4">
									<label class="flex items-center gap-2.5 text-[13px] text-fg">
										<input type="checkbox" class={SWITCH_CLS} checked={ddrEnabled} onchange={(e) => toggleDdr(e.currentTarget.checked)} />
										<span>Discovery of Designated Resolvers (DDR — _dns.resolver.arpa)</span>
									</label>
									{#if ddrEnabled}
										<div class="grid gap-3 lg:grid-cols-2">
											<label class="block text-xs font-medium text-fg">
												DDR hostname
												<input class="input mt-1 w-full font-mono text-xs" placeholder="dns.example.com" value={ddr?.hostname ?? ''} oninput={(e) => updateDdr({ hostname: e.currentTarget.value.trim() || undefined })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												DDR TTL (seconds)
												<input class="input mt-1 w-full font-mono" type="number" min="0" value={ddr?.ttl ?? 3600} oninput={(e) => updateDdr({ ttl: e.currentTarget.valueAsNumber })} />
											</label>
										</div>
										<div class="grid gap-3 lg:grid-cols-2">
											<label class="block text-xs font-medium text-fg">
												DDR IPv4 hints, one per line
												<textarea class="input mt-1 w-full font-mono text-xs" aria-label="DDR IPv4 hints" value={(ddr?.ipv4 ?? []).join('\n')} oninput={(e) => updateDdr({ ipv4: split(e.currentTarget.value) })}></textarea>
											</label>
											<label class="block text-xs font-medium text-fg">
												DDR IPv6 hints, one per line
												<textarea class="input mt-1 w-full font-mono text-xs" aria-label="DDR IPv6 hints" value={(ddr?.ipv6 ?? []).join('\n')} oninput={(e) => updateDdr({ ipv6: split(e.currentTarget.value) })}></textarea>
											</label>
										</div>
										<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
											<label class="block text-xs font-medium text-fg">
												DDR DoT port (optional)
												<input class="input mt-1 w-full font-mono" type="number" min="1" max="65535" value={ddr?.dot_port ?? ''} oninput={(e) => updateDdr({ dot_port: optionalPort(e.currentTarget) })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												DDR DoH port (optional)
												<input class="input mt-1 w-full font-mono" type="number" min="1" max="65535" value={ddr?.doh_port ?? ''} oninput={(e) => updateDdr({ doh_port: optionalPort(e.currentTarget) })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												DDR DoQ port (optional)
												<input class="input mt-1 w-full font-mono" type="number" min="1" max="65535" value={ddr?.doq_port ?? ''} oninput={(e) => updateDdr({ doq_port: optionalPort(e.currentTarget) })} />
											</label>
											<label class="block text-xs font-medium text-fg">
												DDR DoH path (optional)
												<input class="input mt-1 w-full font-mono text-xs" placeholder="/dns-query" value={ddr?.doh_path ?? ''} oninput={(e) => updateDdr({ doh_path: e.currentTarget.value.trim() || undefined })} />
											</label>
										</div>
									{/if}
								</div>

								<div class="space-y-3 border-t border-line pt-4">
									<label class="block max-w-xs text-xs font-medium text-fg">
										Certificate source
										<select class="input mt-1 w-full" value={certificateMode} onchange={(e) => setMode(e.currentTarget.value)}>
											<option value="files">PEM file references</option>
											<option value="acme">ACME with Cloudflare</option>
										</select>
									</label>
									{#if certificateMode === 'files'}
										<div class="grid gap-3 lg:grid-cols-2">
											<label class="block text-xs font-medium text-fg">
												Certificate file path
												<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.cert_file'] ?? '')} oninput={(e) => set('server.tls.cert_file', e.currentTarget.value.trim() || null)} />
											</label>
											<label class="block text-xs font-medium text-fg">
												Private key file path
												<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.key_file'] ?? '')} oninput={(e) => set('server.tls.key_file', e.currentTarget.value.trim() || null)} />
											</label>
										</div>
										<p class="text-xs text-muted">Paths only. File contents are never loaded here. Replacing certificate contents at the same configured paths is picked up every 10 seconds, without a restart.</p>
									{:else}
										<div class="grid gap-3 lg:grid-cols-2">
											<label class="block text-xs font-medium text-fg">
												Certificate domains, one per line
												<textarea class="input mt-1 w-full font-mono text-xs" value={lines(values['server.tls.acme.domains'])} oninput={(e) => set('server.tls.acme.domains', split(e.currentTarget.value))}></textarea>
											</label>
											<label class="block text-xs font-medium text-fg">
												Cloudflare token environment variable
												<input class="input mt-1 w-full font-mono text-xs" value={String(values['server.tls.acme.cloudflare.api_token_env'] ?? '')} oninput={(e) => set('server.tls.acme.cloudflare.api_token_env', e.currentTarget.value)} />
											</label>
										</div>
										<p class="text-xs text-muted">Enter the environment variable name, never the API token. Existing ACME directory, zone and renewal options are retained. Advanced options remain in JSONC.</p>
									{/if}
								</div>
							</div>
						{/if}
					</div>
				</div>
			</fieldset>
		</div>

		<div class="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-panel2/25 px-5 py-3.5">
			<div class="flex flex-wrap items-center gap-3">
				<button class="btn-primary" disabled={disabled || !dirty} onclick={validate}>Validate & preview DNS changes</button>
				<span class="font-mono text-xs text-muted tabular-nums">{Object.keys(changes).length} selected fields · no writes until confirmation</span>
			</div>
		</div>

		{#if preview}
			<div class="space-y-4 border-t border-line bg-panel2/20 px-5 py-5" aria-label="DNS settings preview">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-[14px] font-semibold text-fg">Review DNS changes</h3>
					<span class="font-mono text-xs text-muted tabular-nums">{preview.changes.length} {preview.changes.length === 1 ? 'change' : 'changes'}</span>
				</div>
				<div class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-panel">
					{#each preview.changes as c}
						<div class="min-w-0 space-y-2 p-3.5 text-sm">
							<div class="flex flex-wrap items-center gap-2">
								<b class="font-mono text-xs break-all text-fg">{c.field}</b>
								<span class="chip {c.restart_required ? 'bg-warn/12 text-warn' : 'bg-ok/12 text-ok'}">
									{c.restart_required ? 'Restart required' : 'Applies on reload'}
								</span>
							</div>
							<div class="grid gap-2 sm:grid-cols-2">
								<pre class="max-h-48 overflow-auto rounded-md border border-line bg-bg p-2.5 font-mono text-xs text-fg" aria-label={`${c.field} before`}>{formatPreviewValue(c.before)}</pre>
								<pre class="max-h-48 overflow-auto rounded-md border border-line bg-bg p-2.5 font-mono text-xs text-fg" aria-label={`${c.field} after`}>{formatPreviewValue(c.after)}</pre>
							</div>
						</div>
					{/each}
				</div>
				<p class="text-xs text-muted">Structural validation only. This preview does not send DNS queries, test server reachability or read certificate files.</p>
				<label class="flex items-start gap-2.5 text-[13px] text-fg">
					<input type="checkbox" class="mt-0.5 h-4 w-4 shrink-0 cursor-pointer accent-accent" bind:checked={confirmed} disabled={disabled} />
					<span>I reviewed these changes{preview.changes.some((c) => c.restart_required) ? ' and understand that listener/TLS changes require a restart' : ''}.</span>
				</label>
				<button class="btn-primary" disabled={disabled || !confirmed || !preview.changes.length} onclick={apply}>Confirm & save DNS settings</button>
			</div>
		{/if}
	{/if}
</section>
