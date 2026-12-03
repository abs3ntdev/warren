// Mock of the plugin management API (src/api/plugins.rs). Rows mirror a live Tower
// `GET /api/v1/plugins` (names, paths, capabilities, limits, hooks, status shapes), plus a hot
// plugin with an open breaker and a disabled one so every state is visible.

import type { CallStats, Capabilities, Inspected, Limits, PluginDiff, PluginEntry, PluginView } from '../plugins';
import { permissionsFor } from '../plugins';

interface Ctx {
	json: (v: unknown, status?: number) => Response;
	err: (status: number, code: string, msg: string) => Response;
	hash: () => string;
	bumpHash: () => void;
}

const nowS = () => Math.floor(Date.now() / 1000);
const LIMITS: Limits = { bg_timeout_ms: 10000, breaker_failures: 5, breaker_secs: 30, fuel: null, hot_timeout_us: 2000, instances: 4, memory_mb: 64 };
const caps = (c: Partial<Capabilities>): Capabilities => ({ allow_http: [], allow_net: [], call_plugins: {}, dns_resolve: false, kv: false, ...c });
const log = (flush_ms = 1000, spool_max_mb = 0) => ({ batch_size: 500, flush_ms, queue: 10000, spool_max_mb, spool_retry_secs: 30 });
const rules = (interval_secs: number, o: Record<string, unknown> = {}) => ({ cache_max_age_secs: null, groups: false, interval_secs, provider: null, ptr: false, ...o });
const READ = ['list', 'stats', 'status', 'search', 'count', 'client_summary', 'history', 'show', 'diff', 'name', 'events', 'trends', 'upstreams', 'new_domains', 'search_leaks', 'anomalies'];
const PEER = 'http://192.168.0.100:8053';

interface Seed {
	name: string;
	sha256: string;
	exports: string[];
	capabilities: Capabilities;
	hooks: Record<string, unknown>;
	config: Record<string, unknown>;
	secrets?: Record<string, { file?: string; env?: string }>;
	status: PluginView['status'];
	calls: CallStats[];
	source?: string;
	enabled?: boolean;
	breaker?: PluginView['breaker'];
	filters?: PluginView['filters'];
	load_error?: string | null;
	schema?: unknown;
	kv_bytes?: number | null;
	peerSame?: boolean;
}

const st = (n: number, last = 30) => ({ cached_at_unix: nowS() - 86400, last_attempt_unix: nowS() - last, last_error: null, last_success_unix: nowS() - last, rules: n, state: 'ok' });

let seeds: Seed[] = [
	{
		name: 'pangolin',
		sha256: 'e6e27c5c03577aef1ed33842b461151a2fdae42fd8779010aba439474d00642d',
		exports: ['rules.refresh'],
		capabilities: caps({ allow_http: ['pangolin-api.asdf.cafe'] }),
		hooks: { blocklist: null, flows: false, log: log(), rules: rules(60) },
		config: { endpoint: 'https://pangolin-api.asdf.cafe', local_answer: ['192.168.0.229'], org_id: 'home' },
		secrets: { api_key: { file: 'secrets/pangolin.key' } },
		status: st(49),
		calls: [{ hook: 'rules.refresh', calls: 2804, errors: 3, filtered: 0, avg_ms: 182.4 }],
		schema: { type: 'object', required: ['endpoint', 'local_answer'], properties: { endpoint: { type: 'string', pattern: '^https?://' }, local_answer: { type: 'array', items: { type: 'string' } } } },
		kv_bytes: null,
		peerSame: true
	},
	{
		name: 'devices',
		sha256: 'ecc75baf97702253ba63798ecd426b90126e821e22f879c867b6862a15afb2ed',
		exports: ['rules.refresh', 'log.batch', 'control.call'],
		capabilities: caps({ allow_http: ['192.168.0.1'], dns_resolve: true, kv: true, tls_pins: { '192.168.0.1': '89acf2bde3c972a66c77c2adb8b6efe51ce97669eca3c1306058ce8f4085e1fd' } }),
		hooks: { blocklist: null, flows: true, log: log(2000), rules: rules(60, { groups: true, provider: 'unifi', ptr: true }) },
		config: { unifi: { url: 'https://192.168.0.1', site: 'default', records: true, groups: true } },
		secrets: { unifi_key: { file: 'secrets/unifi.key' } },
		status: st(141, 40),
		calls: [
			{ hook: 'control.call', calls: 9120, errors: 0, filtered: 0, avg_ms: 4.1 },
			{ hook: 'log.batch', calls: 41022, errors: 0, filtered: 0, avg_ms: 1.2 },
			{ hook: 'rules.refresh', calls: 2803, errors: 12, filtered: 0, avg_ms: 640.7 }
		],
		kv_bytes: 182_331,
		peerSame: true
	},
	{
		name: 'config-history',
		sha256: 'da4978e78d7aa6be39211954d5706a31fc7561a8391599545cd2648616cc8eac',
		exports: ['events.on', 'control.call'],
		capabilities: caps({ kv: true }),
		hooks: { blocklist: null, flows: false, log: log(), rules: null },
		config: {},
		status: null,
		calls: [
			{ hook: 'control.call', calls: 312, errors: 0, filtered: 0, avg_ms: 9.8 },
			{ hook: 'events.on', calls: 1204, errors: 0, filtered: 0, avg_ms: 2.2 }
		],
		kv_bytes: 1_402_118,
		peerSame: true
	},
	{
		name: 'insights',
		sha256: 'c4d7c54bd13cd1c4e23852e646f34a6374bfba4d70283b8510afd250ea8fd9bb',
		exports: ['rules.refresh', 'log.batch', 'control.call'],
		capabilities: caps({ kv: true, call_plugins: { devices: ['list'] } }),
		hooks: { blocklist: null, flows: false, log: log(2000), rules: rules(300) },
		config: {},
		status: st(0, 200),
		calls: [
			{ hook: 'control.call', calls: 2210, errors: 1, filtered: 0, avg_ms: 6.5 },
			{ hook: 'log.batch', calls: 41010, errors: 0, filtered: 0, avg_ms: 0.9 },
			{ hook: 'rules.refresh', calls: 561, errors: 0, filtered: 0, avg_ms: 21.0 }
		],
		kv_bytes: 66_201,
		peerSame: true
	},
	{
		name: 'pg-querylog',
		sha256: '4c0086329444b630cc441084748b4bafc9e64ed50146143a9dc310e2dfe26ce1',
		exports: ['rules.refresh', 'log.batch', 'events.on', 'control.call'],
		capabilities: caps({ allow_net: ['postgresql18:5432'] }),
		hooks: { blocklist: null, flows: false, log: log(1000, 64), rules: rules(3600) },
		config: { host: 'postgresql18', port: 5432, database: 'warren', user: 'warren', retention_days: 90 },
		secrets: { password: { file: 'secrets/pg.password' } },
		status: st(0, 2800),
		calls: [
			{ hook: 'control.call', calls: 18_244, errors: 2, filtered: 0, avg_ms: 38.2 },
			{ hook: 'events.on', calls: 1204, errors: 0, filtered: 0, avg_ms: 3.0 },
			{ hook: 'log.batch', calls: 82_011, errors: 4, filtered: 0, avg_ms: 12.6 },
			{ hook: 'rules.refresh', calls: 47, errors: 0, filtered: 0, avg_ms: 410.0 }
		],
		kv_bytes: null,
		peerSame: true
	},
	{
		name: 'rebinding',
		source: 'ghcr.io/abs3ntdev/warren-plugin-rebinding:0.2.0',
		sha256: '7f1e0b2c9a4d3e5f60718293a4b5c6d7e8f90112233445566778899aabbccdd',
		exports: ['response.post'],
		capabilities: caps({}),
		hooks: { blocklist: null, flows: false, log: log(), rules: null, allow: ['response.post'] },
		config: { private_domains: ['lan', 'home.arpa'] },
		status: null,
		breaker: { open: true, consecutive_failures: 5, open_until_unix: nowS() + 22, trips: 3 },
		filters: { zones: ['example.com', 'asdf.cafe'], qtypes: [1, 28], clients: [], groups: [] },
		calls: [{ hook: 'response.post', calls: 512_003, errors: 41, filtered: 1_880_220, avg_ms: 0.04 }],
		load_error: null,
		kv_bytes: null,
		peerSame: false
	},
	{
		name: 'tailscale',
		source: 'ghcr.io/abs3ntdev/warren-plugin-tailscale:0.3.1',
		sha256: '0aa1bb2cc3dd4ee5ff60718293a4b5c6d7e8f9011223344556677889900aabb1',
		exports: ['rules.refresh'],
		capabilities: caps({ allow_http: ['api.tailscale.com'] }),
		hooks: { blocklist: null, flows: false, log: log(), rules: rules(120), allow: ['rules.refresh'] },
		config: { tailnet: 'example.ts.net', suffix: 'ts.lan' },
		secrets: { api_key: { env: 'TS_API_KEY' } },
		enabled: false,
		status: null,
		calls: [],
		kv_bytes: null,
		peerSame: false
	}
];

function view(s: Seed): PluginView {
	const enabled = s.enabled !== false;
	const running = enabled;
	const entry: PluginEntry = {
		name: s.name,
		...(s.source ? { source: s.source, sha256: s.sha256 } : { path: `/usr/share/warren/plugins/${s.name}.wasm` }),
		...(enabled ? {} : { enabled: false }),
		hooks: Object.fromEntries(Object.entries(s.hooks).filter(([k, v]) => v !== null && !['log', 'flows', 'blocklist'].includes(k) || (k === 'flows' && v))) as PluginEntry['hooks'],
		...(Object.values(s.capabilities).some((v) => (Array.isArray(v) ? v.length : typeof v === 'object' ? Object.keys(v ?? {}).length : v)) ? { capabilities: s.capabilities } : {}),
		...(s.secrets ? { secrets: s.secrets } : {}),
		config: s.config
	};
	const zones = s.filters?.zones ?? [];
	const state = !enabled ? 'disabled' : s.breaker?.open ? 'breaker_open' : s.load_error ? 'error' : 'ok';
	return {
		name: s.name,
		enabled,
		path: s.source ? `/var/lib/warren/plugins/store/${s.sha256}.wasm` : `/usr/share/warren/plugins/${s.name}.wasm`,
		...(s.source ? { source: s.source } : {}),
		sha256: running ? s.sha256 : null,
		pinned_sha256: s.source ? s.sha256 : null,
		digest_ok: true,
		provider: (s.hooks.rules as { provider?: string } | null)?.provider ?? `plugin:${s.name}`,
		status: enabled ? s.status : null,
		load_error: s.load_error ?? null,
		last_error: s.load_error ?? (s.breaker?.open ? 'response.post: timed out after 2000 us' : null),
		state,
		hooks: s.hooks,
		hooks_allow: (s.hooks.allow as string[] | undefined) ?? null,
		capabilities: s.capabilities,
		limits: LIMITS,
		failure: 'fail_open',
		api: running ? '0.2.0' : null,
		exports: running ? s.exports : [],
		...(s.filters ? { filters: s.filters } : {}),
		...(s.breaker ? { breaker: s.breaker } : {}),
		config_schema: s.schema ?? { type: 'object' },
		config_path: s.source ? null : `/usr/share/warren/plugins/${s.name}.wasm`,
		config: s.config,
		secrets: Object.fromEntries(Object.entries(s.secrets ?? {}).map(([k, v]) => [k, { file: v.file ?? null, env: v.env ?? null }])),
		permissions: permissionsFor(entry, s.exports, zones),
		calls: s.calls,
		read_methods: READ,
		peers: [{ peer: PEER, reachable: true, running: enabled && s.peerSame !== false, sha256: enabled && s.peerSame !== false ? s.sha256 : null, same_module: enabled && s.peerSame !== false }],
		kv_bytes: s.kv_bytes ?? null,
		entry
	};
}

// Inspect fixtures: the registry "serves" these refs. Anything else under ghcr.io is a 502.
const STORE: Record<string, Omit<Inspected, 'source' | 'path' | 'used_by'>> = {
	'ghcr.io/abs3ntdev/warren-plugin-blocklist-http:0.2.0': {
		sha256: '3b9d1f0e8c7a6b5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d',
		size: 324_072,
		api: '0.2.0',
		exports: ['blocklist.fetch', 'control.call'],
		hot: false,
		imports: ['wasi:http/outgoing-handler@0.2.6', 'warren:plugin/host@0.2.0', 'warren:plugin/kv@0.2.0'],
		config_schema: { type: 'object', required: ['url'], properties: { url: { type: 'string' }, format: { type: 'string', enum: ['auto', 'hosts', 'domains', 'adblock'] } } }
	},
	'ghcr.io/abs3ntdev/warren-plugin-hotprobe:0.1.0': {
		sha256: '9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d',
		size: 201_552,
		api: '0.2.0',
		exports: ['request.filter', 'request.block', 'response.post', 'events.on', 'control.call'],
		hot: true,
		imports: ['wasi:sockets/tcp@0.2.6', 'warren:plugin/host@0.2.0', 'warren:plugin/dns@0.2.0', 'warren:plugin/net@0.2.0'],
		config_schema: { type: 'object' }
	},
	'ghcr.io/abs3ntdev/warren-plugin-rebinding:0.3.0': {
		sha256: '1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d',
		size: 188_004,
		api: '0.2.0',
		exports: ['response.post', 'control.call'],
		hot: true,
		imports: ['warren:plugin/host@0.2.0', 'warren:plugin/kv@0.2.0'],
		config_schema: { type: 'object' }
	}
};
const shaOf = (s: string) => Object.values(STORE).find((x) => x.sha256 === s);
const REGISTRIES = ['ghcr.io'];

export async function pluginsMock(c: Ctx, m: string, path: string, p: URLSearchParams, req: Request): Promise<Response> {
	const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
	const find = (n: string) => seeds.find((s) => s.name === n);
	const stale = (h?: string) => h && h !== c.hash();
	const body = async <T>() => (await req.json()) as T;

	if (m === 'GET' && parts.length === 1) return c.json(seeds.map(view));
	if (m === 'GET' && parts.length === 2) {
		const s = find(parts[1]);
		return s ? c.json(view(s)) : c.err(404, 'not_found', `no plugin named ${parts[1]}`);
	}
	if (m === 'POST' && parts[1] === 'inspect') {
		const { source } = await body<{ source: string }>();
		const ref = source.trim().replace(/^oci:\/\//, '');
		const reg = ref.split('/')[0];
		if (!REGISTRIES.includes(reg)) return c.err(403, 'registry_not_allowed', `registry ${reg} is not in api.plugin_registries (${REGISTRIES.join(', ')})`);
		const mod = STORE[ref];
		if (!mod) return c.err(502, 'pull_failed', `GET https://${reg}/v2/${ref.slice(reg.length + 1).split(':')[0]}/manifests/${ref.split(':')[1] ?? 'latest'}: HTTP 404 Not Found`);
		return c.json({ ...mod, source: ref, path: `/var/lib/warren/plugins/store/${mod.sha256}.wasm`, used_by: seeds.filter((s) => s.sha256 === mod.sha256).map((s) => s.name) });
	}
	if (m === 'POST' && parts[1] === 'upload') {
		const b = new Uint8Array(await req.arrayBuffer());
		if (b[0] !== 0 || b[1] !== 0x61 || b[2] !== 0x73 || b[3] !== 0x6d) return c.err(400, 'bad_request', 'not a wasm module (upload the raw .wasm file)');
		const mod = STORE['ghcr.io/abs3ntdev/warren-plugin-blocklist-http:0.2.0'];
		return c.json({ ...mod, size: b.length, source: null, path: `/var/lib/warren/plugins/store/${mod.sha256}.wasm`, used_by: [] }, 201);
	}
	const write = async () => body<{ plugin: PluginEntry; hash?: string }>();
	const check = (e: PluginEntry): Response | null => {
		if (!e.name || !/^[a-z0-9_-]+$/.test(e.name)) return c.err(400, 'bad_request', `plugin ${JSON.stringify(e.name)}: name must be non-empty [a-z0-9_-]`);
		if (!e.sha256) return c.err(400, 'bad_request', 'plugin: sha256 is required (inspect or upload the module first)');
		if (!e.hooks?.allow) return c.err(400, 'bad_request', 'plugin: hooks.allow is required (grant hooks explicitly)');
		const mod = shaOf(e.sha256) ?? (seeds.find((s) => s.sha256 === e.sha256) ? { exports: seeds.find((s) => s.sha256 === e.sha256)!.exports } : null);
		if (!mod) return c.err(409, 'conflict', `module ${e.sha256}.wasm is not in the store; inspect or upload it first`);
		for (const h of e.hooks.allow) if (!mod.exports.includes(h)) return c.err(400, 'bad_request', `plugin: hooks.allow names "${h}", which the module does not export (${mod.exports.join(', ')})`);
		return null;
	};
	const toSeed = (e: PluginEntry, prev?: Seed): Seed => ({
		name: e.name,
		source: e.source,
		sha256: e.sha256!,
		exports: shaOf(e.sha256!)?.exports ?? prev?.exports ?? [],
		capabilities: caps(e.capabilities ?? {}),
		hooks: { blocklist: null, flows: false, log: log(), rules: null, ...(e.hooks ?? {}) },
		config: e.config ?? {},
		secrets: e.secrets,
		enabled: e.enabled,
		status: null,
		calls: prev?.calls ?? [],
		kv_bytes: prev?.kv_bytes ?? null,
		peerSame: true
	});
	if (m === 'POST' && parts.length === 1) {
		const { plugin, hash } = await write();
		if (stale(hash)) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const bad = check(plugin);
		if (bad) return bad;
		if (find(plugin.name)) return c.err(409, 'conflict', `a plugin named ${plugin.name} already exists`);
		const s = toSeed(plugin);
		seeds = [...seeds, s];
		c.bumpHash();
		return c.json(view(s), 201);
	}
	const s = find(parts[1]);
	if (!s) return c.err(404, 'not_found', `no plugin named ${parts[1]}`);
	if (m === 'PUT' && parts.length === 2) {
		const { plugin, hash } = await write();
		if (stale(hash)) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const bad = check(plugin);
		if (bad) return bad;
		const n = toSeed(plugin, s);
		seeds = seeds.map((x) => (x.name === s.name ? n : x));
		c.bumpHash();
		return c.json(view(n));
	}
	if (m === 'POST' && parts[2] === 'diff') {
		const { plugin } = await write();
		const bad = check(plugin);
		if (bad) return bad;
		const before = view(s).permissions;
		const after = permissionsFor(plugin, shaOf(plugin.sha256!)?.exports ?? s.exports, s.filters?.zones ?? []);
		const key = (x: { text: string }) => x.text;
		const old = view(s).entry!;
		const d: PluginDiff = {
			name: s.name,
			sha256_before: s.sha256,
			sha256_after: plugin.sha256 ?? null,
			source_before: s.source ?? null,
			source_after: plugin.source ?? null,
			added: after.filter((a) => !before.some((b) => key(b) === key(a))),
			removed: before.filter((b) => !after.some((a) => key(a) === key(b))),
			changed: [...new Set([...Object.keys(old), ...Object.keys(plugin)])].filter((k) => JSON.stringify((old as unknown as Record<string, unknown>)[k]) !== JSON.stringify((plugin as unknown as Record<string, unknown>)[k]))
		};
		return c.json(d);
	}
	if (m === 'POST' && parts[2] === 'enabled') {
		const { enabled, hash } = await body<{ enabled: boolean; hash?: string }>();
		if (stale(hash)) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		s.enabled = enabled;
		if (enabled) s.breaker = s.breaker ? { ...s.breaker, open: false, consecutive_failures: 0 } : undefined;
		c.bumpHash();
		return c.json(view(s));
	}
	if (m === 'DELETE' && parts.length === 2) {
		if (stale(p.get('hash') ?? undefined)) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		seeds = seeds.filter((x) => x.name !== s.name);
		c.bumpHash();
		return c.json({ removed: s.name, data_removed: p.get('delete_data') === '1' && (s.kv_bytes ?? 0) > 0 });
	}
	if (m === 'POST' && parts[2] === 'call') {
		const method = parts[3];
		const params = await req.json().catch(() => null);
		if (!s.exports.includes('control.call')) return c.err(502, 'plugin_error', `plugin ${s.name} has no control hook`);
		if (method === 'stats') return c.json({ plugin: s.name, calls: s.calls, params });
		if (method === 'list' && s.name === 'devices') return c.json([{ ip: '192.168.0.10', name: 'abs-desktop', source: 'unifi' }]);
		return c.err(502, 'plugin_error', `unknown method ${method}`);
	}
	return c.err(405, 'method_not_allowed', `${m} ${path}`);
}
