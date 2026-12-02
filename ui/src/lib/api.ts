// Typed client for the warren management API (`/api/v1`, contract in ui/API.md).
// Until the server implements it, requests are answered by an in-browser mock
// (`src/lib/mock`) seeded with data in exactly the wire shapes. Mock is on unless
// built/run with VITE_MOCK=0; `localStorage['warren.mock'] = '0' | '1'` overrides at runtime.

import type {
	BlockList,
	ClientSummary,
	ConfigDiff,
	ConfigDoc,
	Device,
	Explain,
	Group,
	Overview,
	Rewrite,
	SearchParams,
	SearchResponse,
	Session,
	Snapshot,
	StatsParams,
	StatsResponse,
	TempRule,
	Upstreams,
	View
} from './types';

export const BASE = '/api/v1';
const TOKEN_KEY = 'warren.token';

export class ApiError extends Error {
	constructor(
		public status: number,
		public code: string,
		message: string
	) {
		super(message);
	}
}

export function mockEnabled(): boolean {
	const o = typeof localStorage !== 'undefined' ? localStorage.getItem('warren.mock') : null;
	if (o === '0' || o === '1') return o === '1';
	return import.meta.env.VITE_MOCK !== '0';
}

let token: string | null = typeof localStorage !== 'undefined' ? localStorage.getItem(TOKEN_KEY) : null;
let onUnauthorized: (() => void) | null = null;

export function setToken(t: string | null) {
	token = t;
	if (t) localStorage.setItem(TOKEN_KEY, t);
	else localStorage.removeItem(TOKEN_KEY);
}
export const getToken = () => token;
export function onAuthLost(f: () => void) {
	onUnauthorized = f;
}

type Query = Record<string, string | number | boolean | undefined | null>;

function qs(q?: Query): string {
	if (!q) return '';
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
	const s = p.toString();
	return s ? `?${s}` : '';
}

async function request<T>(method: string, path: string, opts: { query?: Query; body?: unknown } = {}): Promise<T> {
	const url = `${BASE}${path}${qs(opts.query)}`;
	const headers: Record<string, string> = { Accept: 'application/json' };
	if (token) headers.Authorization = `Bearer ${token}`;
	if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
	const init: RequestInit = { method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) };
	// e2e tests observe outgoing calls through this optional hook (absent in normal use).
	(globalThis as { __warrenApiHook?: (m: string, p: string, b: string | null) => void }).__warrenApiHook?.(
		method,
		`${path}${qs(opts.query)}`,
		typeof init.body === 'string' ? init.body : null
	);
	let res: Response;
	if (mockEnabled()) {
		const { handle } = await import('./mock');
		res = await handle(new Request(new URL(url, location.origin), init));
	} else {
		res = await fetch(url, init);
	}
	if (res.status === 204) return undefined as T;
	const data = await res.json().catch(() => null);
	if (!res.ok) {
		if (res.status === 401 && path !== '/auth/login') {
			setToken(null);
			onUnauthorized?.();
		}
		const e = data?.error ?? {};
		throw new ApiError(res.status, e.code ?? 'http_error', e.message ?? `${res.status} ${res.statusText}`);
	}
	return data as T;
}

const enc = encodeURIComponent;

export const api = {
	// auth
	login: (username: string, password: string) => request<Session>('POST', '/auth/login', { body: { username, password } }),
	logout: () => request<void>('POST', '/auth/logout'),
	me: () => request<{ user: string; expires_at: number }>('GET', '/auth/me'),

	// status
	overview: () => request<Overview>('GET', '/overview'),
	upstreams: () => request<Upstreams>('GET', '/upstreams'),
	flushCache: () => request<{ flushed: boolean }>('POST', '/cache/flush'),

	// query history (pg-querylog)
	search: (p: SearchParams) => request<SearchResponse>('GET', '/querylog/search', { query: p as Query }),
	stats: (p: StatsParams) => request<StatsResponse>('GET', '/querylog/stats', { query: p as Query }),
	clientSummary: (client: string, since?: number) =>
		request<ClientSummary>('GET', `/querylog/clients/${enc(client)}`, { query: { since } }),
	explain: (name: string, qtype: string, client: string) => request<Explain>('GET', '/explain', { query: { name, qtype, client } }),

	// temporary allow/block
	tempRules: () => request<TempRule[]>('GET', '/temp-rules'),
	addTempRule: (r: { domain: string; action: 'allow' | 'block'; ttl_secs: number; group?: string | null; reason?: string }) =>
		request<TempRule>('POST', '/temp-rules', { body: r }),
	removeTempRule: (id: number) => request<{ removed: boolean }>('DELETE', `/temp-rules/${id}`),
	/** Permanent allow: appends `domain` to the group's `allow` (or every group when null) and reloads. */
	allowForever: (domain: string, group: string | null) => request<Group[]>('POST', '/allow', { body: { domain, group } }),

	// devices (devices plugin)
	devices: () => request<Device[]>('GET', '/devices'),
	labelDevice: (ip: string, name: string) => request<Device>('PUT', `/devices/${enc(ip)}/label`, { body: { name } }),
	forgetDevice: (ip: string) => request<{ ip: string; forgotten: boolean }>('DELETE', `/devices/${enc(ip)}`),

	// config-backed resources
	groups: () => request<Group[]>('GET', '/groups'),
	saveGroup: (g: Group, originalName?: string) =>
		originalName ? request<Group>('PUT', `/groups/${enc(originalName)}`, { body: g }) : request<Group>('POST', '/groups', { body: g }),
	deleteGroup: (name: string) => request<void>('DELETE', `/groups/${enc(name)}`),
	services: () => request<string[]>('GET', '/services'),

	lists: () => request<BlockList[]>('GET', '/lists'),
	saveList: (l: Pick<BlockList, 'name' | 'url' | 'path' | 'format'>, originalName?: string) =>
		originalName ? request<BlockList>('PUT', `/lists/${enc(originalName)}`, { body: l }) : request<BlockList>('POST', '/lists', { body: l }),
	deleteList: (name: string) => request<void>('DELETE', `/lists/${enc(name)}`),
	refreshLists: () => request<{ name: string; entries?: number; error?: string }[]>('POST', '/lists/refresh'),

	rewrites: () => request<Rewrite[]>('GET', '/rewrites'),
	saveRewrites: (rw: Rewrite[]) => request<Rewrite[]>('PUT', '/rewrites', { body: rw.filter((r) => r.source === 'config') }),
	views: () => request<View[]>('GET', '/views'),

	config: () => request<ConfigDoc>('GET', '/config'),
	diffConfig: (text: string) => request<ConfigDiff>('POST', '/config/diff', { body: { text } }),
	saveConfig: (text: string, hash: string) => request<ConfigDoc>('PUT', '/config', { body: { text, hash } }),
	snapshots: () => request<Snapshot[]>('GET', '/snapshots'),
	snapshot: (id: string) => request<ConfigDoc>('GET', `/snapshots/${enc(id)}`),
	rollback: (id: string) => request<{ rolled_back_to: Snapshot; config_hash: string }>('POST', `/snapshots/${enc(id)}/rollback`)
};

export type Api = typeof api;
