// Data source for the topology page. Prefers the aggregate `GET /topology`; servers that predate
// it (404) get the same shape assembled from older read endpoints, flagged with `partial`.

import { ApiError, BASE, getToken, handleUnauthorized, mockEnabled } from '../api';
import type { BlockList, Device, Explain, Group, RecursorStatus, Rewrite, Status, TempRule, Upstreams } from '../types';
import type { ProviderStatus, TopoPlugin, Topology } from './types';

async function get<T>(path: string): Promise<T> {
	const init: RequestInit = { headers: { Accept: 'application/json', ...(getToken() ? { Authorization: `Bearer ${getToken()}` } : {}) } };
	let res: Response;
	if ((import.meta.env.DEV || import.meta.env.VITE_MOCK === '1') && mockEnabled()) {
		const { handle } = await import('../mock');
		if (path === '/topology') {
			const { mockTopology } = await import('../mock/topology');
			return (await mockTopology(get)) as T;
		}
		res = await handle(new Request(new URL(`${BASE}${path}`, location.origin), init));
	} else res = await fetch(`${BASE}${path}`, init);
	const data = await res.json().catch(() => null);
	if (!res.ok) {
		if (res.status === 401) handleUnauthorized();
		throw new ApiError(res.status, data?.error?.code ?? 'http_error', data?.error?.message ?? `${res.status} ${res.statusText}`);
	}
	return data as T;
}

/** Strip JSONC comments and trailing commas (strings respected). */
function jsonc(text: string): unknown {
	let out = '';
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (c === '"') {
			const s = i;
			for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++;
			out += text.slice(s, i + 1);
		} else if (c === '/' && text[i + 1] === '/') while (i < text.length && text[i] !== '\n') i++;
		else if (c === '/' && text[i + 1] === '*') {
			i = text.indexOf('*/', i + 2);
			if (i < 0) break;
			i++;
		} else out += c;
	}
	return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

type Cfg = {
	server?: { tls?: { dot_listen?: string[]; doh_listen?: string[]; doq_listen?: string[] } };
	acl?: { allow?: string[]; drop_any?: boolean };
	views?: { name: string; clients?: string[]; providers?: string[] }[];
	forwarders?: { zone: string; servers: string[] }[];
	cluster?: { peers?: string[]; interval_secs?: number };
	cache?: { enabled?: boolean; max_entries?: number };
};

async function assemble(): Promise<Topology> {
	const opt = <T>(p: Promise<T>, d: T) => p.catch(() => d);
	const [st, ups, groups, lists, rewrites, plugins, temp, cfgDoc, rec] = await Promise.all([
		get<Status & { rewrites_suppressed_by_provider?: Record<string, number> }>('/status'),
		get<Upstreams>('/upstreams'),
		get<Group[]>('/groups'),
		get<BlockList[]>('/blocklists'),
		get<Rewrite[]>('/rewrites'),
		opt(get<(TopoPlugin & Record<string, unknown>)[]>('/plugins'), []),
		opt(get<TempRule[]>('/temp-rules'), []),
		opt(get<{ text: string | null; files: Record<string, string> }>('/config'), null),
		opt(get<RecursorStatus>('/recursor'), undefined)
	]);
	let cfg: Cfg = {};
	for (const t of cfgDoc ? (cfgDoc.text ? [cfgDoc.text] : Object.values(cfgDoc.files)) : []) {
		try {
			const c = jsonc(t) as Cfg;
			cfg = { ...cfg, ...c, server: { ...cfg.server, ...c.server } };
		} catch {
			/* unparsable: leave defaults */
		}
	}
	const tls = cfg.server?.tls ?? {};
	const bySource: Record<string, number> = {};
	for (const r of rewrites) bySource[r.source] = (bySource[r.source] ?? 0) + 1;
	return {
		node: st.node,
		version: st.version,
		uptime_secs: st.uptime_secs,
		config_hash: st.config_hash,
		vrrp_state: st.vrrp_state,
		listeners: [
			...st.dns_listen.flatMap((a) => (['udp', 'tcp'] as const).map((proto) => ({ proto, addr: a, queries: 0 }))),
			...(tls.dot_listen ?? []).map((addr) => ({ proto: 'dot' as const, addr, queries: 0 })),
			...(tls.doh_listen ?? []).map((addr) => ({ proto: 'doh' as const, addr, queries: 0 })),
			...(tls.doq_listen ?? []).map((addr) => ({ proto: 'doq' as const, addr, queries: 0 }))
		],
		acl: { allow: cfg.acl?.allow ?? [], drop_any: cfg.acl?.drop_any ?? true },
		views: (cfg.views ?? []).map((v) => ({ name: v.name, clients: v.clients ?? [], providers: v.providers ?? [] })),
		groups: groups.map((g) => ({
			name: g.name,
			enabled: g.enabled,
			clients: g.clients,
			lists: g.lists,
			allow: g.allow.length,
			block: g.block.length,
			services: g.services,
			cname_inspection: g.cname_inspection,
			block_ips: g.block_ips.length,
			schedules: g.schedules.length,
			active_schedules: g.active_schedules ?? []
		})),
		temp_rules: temp.length,
		forwarders: cfg.forwarders ?? [],
		rewrites: bySource,
		providers: st.providers as Record<string, ProviderStatus>,
		blocklists: lists,
		cache: { enabled: cfg.cache?.enabled ?? true, max_entries: cfg.cache?.max_entries ?? 0, ...st.cache },
		upstream: ups,
		recursor: rec,
		plugins: plugins.map((p) => ({ name: p.name, enabled: p.enabled, provider: p.provider, exports: p.exports ?? [], load_error: p.load_error, status: p.status, breaker: p.breaker ?? null })),
		querylog_plugin: st.querylog ? (plugins.find((p) => p.name.includes('querylog'))?.name ?? 'querylog') : null,
		devices_plugin: st.devices ? 'devices' : null,
		decisions: [],
		cluster: { interval_secs: cfg.cluster?.interval_secs ?? 60, peers: (cfg.cluster?.peers ?? []).map((url) => ({ url, reachable: null, in_sync: null })) },
		rewrites_suppressed_by_provider: st.rewrites_suppressed_by_provider,
		partial: ['per-stage decision rates', 'per-listener counts', 'peer sync state']
	};
}

let legacy = false;
/** null = unknown yet; whether `/status` carries `rewrites_suppressed_by_provider` (newer servers). */
let statusHasSuppressed: boolean | null = null;
export async function fetchTopology(): Promise<Topology> {
	if (!legacy) {
		try {
			const wantStatus = statusHasSuppressed !== false;
			const [t, st] = await Promise.all([
				get<Topology>('/topology'),
				wantStatus ? get<{ rewrites_suppressed_by_provider?: Record<string, number> }>('/status').catch(() => null) : null
			]);
			// Suppressed-redundant rewrite counts live on /status (when the server has them at all).
			if (t.rewrites_suppressed_by_provider === undefined && st) {
				statusHasSuppressed = st.rewrites_suppressed_by_provider !== undefined;
				t.rewrites_suppressed_by_provider = st.rewrites_suppressed_by_provider;
			} else if (t.rewrites_suppressed_by_provider !== undefined) statusHasSuppressed = false;
			return t;
		} catch (e) {
			if (!(e instanceof ApiError && e.status === 404 && /GET|not_found/i.test(e.code + e.message))) throw e;
			legacy = true;
		}
	}
	return assemble();
}

export const fetchDevices = () => get<Device[]>('/devices').catch(() => [] as Device[]);
export const explain = (name: string, qtype: string, client: string) =>
	get<Explain>(`/explain?${new URLSearchParams({ name, qtype, client })}`);
