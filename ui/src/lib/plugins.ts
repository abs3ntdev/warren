// Plugin management (src/api/plugins.rs, docs/API.md "Plugins"). Wire shapes from the server.
import { api } from './api';

export type PluginState = 'ok' | 'error' | 'disabled' | 'breaker_open' | 'degraded';

export interface Permission {
	level: 'info' | 'warn';
	kind: 'hook' | 'http' | 'net' | 'tls' | 'secret' | 'kv' | 'dns' | 'call';
	text: string;
}

export interface CallStats {
	hook: string;
	calls: number;
	errors: number;
	filtered: number;
	avg_ms: number;
}

export interface PeerPlugin {
	peer: string;
	reachable: boolean | null;
	running: boolean;
	sha256: string | null;
	same_module: boolean;
}

export interface Capabilities {
	allow_http: string[];
	tls_pins?: Record<string, string>;
	insecure_tls?: string[];
	kv: boolean;
	allow_net: string[];
	dns_resolve: boolean;
	call_plugins: Record<string, string[]>;
}

export interface Limits {
	memory_mb: number;
	bg_timeout_ms: number;
	fuel: number | null;
	control_timeout_ms?: number | null;
	hot_timeout_us: number;
	instances: number;
	breaker_failures: number;
	breaker_secs: number;
}

export interface SecretRef {
	file: string | null;
	env: string | null;
}

/** `GET /plugins` row (`warren plugin info` + management fields). */
export interface PluginView {
	name: string;
	enabled: boolean;
	path: string;
	source?: string;
	sha256: string | null;
	pinned_sha256: string | null;
	digest_ok: boolean;
	provider: string;
	status: { state: string; rules: number; last_error: string | null; last_success_unix: number | null; last_attempt_unix: number | null; cached_at_unix: number | null } | null;
	load_error: string | null;
	last_error: string | null;
	state: PluginState;
	hooks: Record<string, unknown>;
	hooks_allow: string[] | null;
	capabilities: Capabilities;
	limits: Limits;
	failure: 'fail_open' | 'fail_closed';
	api: string | null;
	exports: string[];
	filters?: { zones: string[]; qtypes: number[]; clients: string[]; groups: string[] };
	breaker?: { open: boolean; consecutive_failures: number; open_until_unix: number | null; trips: number };
	config_schema?: unknown;
	config_path: string | null;
	config: Record<string, unknown>;
	secrets: Record<string, SecretRef>;
	permissions: Permission[];
	calls: CallStats[];
	read_methods: string[];
	peers: PeerPlugin[];
	kv_bytes: number | null;
	/** The minimal `plugins[]` entry as written (edit starts from this). */
	entry: PluginEntry | null;
	/** Client-side: row came from a server without plugin management (derived fields, no config). */
	legacy?: boolean;
}

/** A `plugins[]` config entry (what install / update write). */
export interface PluginEntry {
	name: string;
	path?: string;
	source?: string;
	sha256?: string;
	enabled?: boolean;
	hooks?: { allow?: string[]; [k: string]: unknown };
	capabilities?: Partial<Capabilities>;
	secrets?: Record<string, { file?: string; env?: string }>;
	limits?: Partial<Limits>;
	failure?: 'fail_open' | 'fail_closed';
	config?: Record<string, unknown>;
}

/** `POST /plugins/inspect` / `POST /plugins/upload`. */
export interface Inspected {
	source: string | null;
	path: string;
	sha256: string;
	size: number;
	api: string;
	exports: string[];
	hot: boolean;
	imports: string[];
	config_schema: unknown;
	used_by: string[];
}

export interface PluginDiff {
	name: string;
	sha256_before: string | null;
	sha256_after: string | null;
	source_before: string | null;
	source_after: string | null;
	added: Permission[];
	removed: Permission[];
	changed: string[];
}

export const HOT_HOOKS = ['request.filter', 'request.resolve', 'request.block', 'response.post'];

const enc = encodeURIComponent;

export const pluginsApi = {
	list: async () => (await api.raw<Partial<PluginView>[]>('GET', '/plugins')).map(normalize),
	get: async (name: string) => normalize(await api.raw<Partial<PluginView>>('GET', `/plugins/${enc(name)}`)),
	inspect: (source: string, sha256?: string) => api.raw<Inspected>('POST', '/plugins/inspect', { body: sha256 ? { source, sha256 } : { source } }),
	install: (plugin: PluginEntry, hash?: string) => api.raw<PluginView>('POST', '/plugins', { body: { plugin, hash } }),
	update: (name: string, plugin: PluginEntry, hash?: string) => api.raw<PluginView>('PUT', `/plugins/${enc(name)}`, { body: { plugin, hash } }),
	diff: (name: string, plugin: PluginEntry) => api.raw<PluginDiff>('POST', `/plugins/${enc(name)}/diff`, { body: { plugin } }),
	setEnabled: (name: string, enabled: boolean, hash?: string) => api.raw<PluginView>('POST', `/plugins/${enc(name)}/enabled`, { body: { enabled, hash } }),
	remove: (name: string, deleteData: boolean, hash?: string) =>
		api.raw<{ removed: string; data_removed: boolean }>('DELETE', `/plugins/${enc(name)}`, { query: { delete_data: deleteData ? 1 : undefined, hash } }),
	call: (name: string, method: string, params: unknown) => api.raw<unknown>('POST', `/plugins/${enc(name)}/call/${enc(method)}`, { body: params ?? null })
};

/** Servers before plugin management send plain `plugin info` rows: derive the rest client-side. */
export function normalize(r: Partial<PluginView>): PluginView {
	const v = r as PluginView;
	if (v.state && v.permissions) return v;
	const exports = v.exports ?? [];
	const st = v.status?.state;
	const state: PluginState = !v.enabled ? 'disabled' : v.breaker?.open ? 'breaker_open' : v.load_error || st === 'error' || !v.sha256 ? 'error' : st === 'stale' ? 'degraded' : 'ok';
	const entry: PluginEntry = { name: v.name, capabilities: v.capabilities, hooks: v.hooks as PluginEntry['hooks'] };
	return {
		...v,
		state,
		last_error: v.load_error ?? v.status?.last_error ?? null,
		pinned_sha256: null,
		digest_ok: true,
		config_path: null,
		hooks_allow: null,
		config: v.config ?? {},
		secrets: v.secrets ?? {},
		permissions: permissionsFor(entry, exports, v.filters?.zones ?? []),
		calls: v.calls ?? [],
		read_methods: v.read_methods ?? ['list', 'stats', 'status', 'search', 'count', 'client_summary', 'history', 'show', 'diff', 'name', 'events', 'trends', 'upstreams', 'new_domains', 'search_leaks', 'anomalies'],
		peers: v.peers ?? [],
		kv_bytes: v.kv_bytes ?? null,
		entry: v.entry ?? null,
		legacy: true
	};
}

/** Raw `.wasm` upload (not JSON): `POST /plugins/upload`. */
export async function uploadWasm(file: File): Promise<Inspected> {
	const { BASE, getToken, mockEnabled, handleUnauthorized, ApiError } = await import('./api');
	const headers: Record<string, string> = { 'Content-Type': 'application/wasm' };
	const t = getToken();
	if (t) headers.Authorization = `Bearer ${t}`;
	const init: RequestInit = { method: 'POST', headers, body: file };
	let res: Response;
	if ((import.meta.env.DEV || import.meta.env.VITE_MOCK === '1') && mockEnabled()) {
		const { handle } = await import('./mock');
		res = await handle(new Request(new URL(`${BASE}/plugins/upload`, location.origin), { ...init, body: await file.arrayBuffer() }));
	} else res = await fetch(`${BASE}/plugins/upload`, init);
	const data = await res.json().catch(() => null);
	if (!res.ok) {
		if (res.status === 401) handleUnauthorized();
		throw new ApiError(res.status, data?.error?.code ?? 'http_error', data?.error?.message ?? `${res.status}`);
	}
	return data as Inspected;
}

/** Client-side mirror of `permissions()` in src/api/plugins.rs (review screen preview). */
export function permissionsFor(e: PluginEntry, exports: string[], zones: string[] = []): Permission[] {
	const out: Permission[] = [];
	const allowed = (e.hooks?.allow ?? exports).filter((h) => exports.includes(h));
	const scope = zones.length ? `every query for zones ${zones.join(', ')}` : 'every query';
	const blurb: Record<string, string> = {
		'rules.refresh': 'publishes DNS rules (rules.refresh)',
		'log.batch': 'receives the query log (log.batch)',
		'events.on': 'receives server events (events.on)',
		'control.call': 'answers API / CLI calls (control.call)',
		'blocklist.fetch': `feeds blocklist ${(e.hooks?.blocklist as { list_name?: string } | undefined)?.list_name ?? e.name} (blocklist.fetch)`
	};
	for (const h of allowed)
		out.push(HOT_HOOKS.includes(h) ? { level: 'warn', kind: 'hook', text: `runs ${h} on ${scope} (DNS hot path)` } : { level: 'info', kind: 'hook', text: blurb[h] ?? `runs ${h}` });
	const c = e.capabilities ?? {};
	for (const h of c.allow_http ?? []) {
		const insecure = (c.insecure_tls ?? []).includes(h);
		const pinned = !!c.tls_pins?.[h];
		out.push({ level: insecure ? 'warn' : 'info', kind: 'http', text: `can reach https://${h} and http://${h}${insecure ? ' (TLS not verified)' : pinned ? ' (pinned certificate)' : ''}` });
	}
	for (const a of c.allow_net ?? []) out.push({ level: broadNet(a) ? 'warn' : 'info', kind: 'net', text: `can open TCP/UDP sockets to ${a}` });
	if (c.kv) out.push({ level: 'info', kind: 'kv', text: 'own storage (kv)' });
	if (c.dns_resolve) out.push({ level: 'info', kind: 'dns', text: 'can resolve names through this server' });
	for (const [t, ms] of Object.entries(c.call_plugins ?? {}))
		for (const m of ms) out.push({ level: m === '*' ? 'warn' : 'info', kind: 'call', text: m === '*' ? `can call any method of plugin ${t}` : `can call plugin ${t}.${m}` });
	for (const [k, s] of Object.entries(e.secrets ?? {})) out.push({ level: 'info', kind: 'secret', text: `can read secret ${k} (${s.file ? `file ${s.file}` : `env ${s.env}`})` });
	return out;
}

export function broadNet(a: string): boolean {
	const host = a.includes(':') ? a.slice(0, a.lastIndexOf(':')) : a;
	return host === '*' || host === '0.0.0.0' || host === '[::]' || host === '::';
}

export const stateTone: Record<PluginState, string> = {
	ok: 'bg-accent/15 text-accent',
	degraded: 'bg-warn/15 text-warn',
	error: 'bg-block/15 text-block',
	breaker_open: 'bg-block/15 text-block',
	disabled: 'bg-panel2 text-muted'
};
export const stateLabel: Record<PluginState, string> = { ok: 'ok', degraded: 'stale', error: 'error', breaker_open: 'breaker open', disabled: 'disabled' };
