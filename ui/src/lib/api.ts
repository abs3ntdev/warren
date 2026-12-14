// Typed client for the warren management API (`/api/v1`, contract in docs/API.md + docs/api.schema.json on the server).
// Until the server implements it, requests are answered by an in-browser mock
// (`src/lib/mock`) seeded with data in exactly the wire shapes. Mock is OFF unless
// built/run with VITE_MOCK=1 (the e2e suite does this); `localStorage['warren.mock'] = '0' | '1'`
// overrides at runtime. Default off so a plain `pnpm build` is always safe to deploy.

import type {
	BlockList,
	BypassResp,
	BypassSettings,
	BypassToggles,
	ClientSummary,
	ConfigDiff,
	ConfigDoc,
	Device,
	Explain,
	Group,
	HistoryDiff,
	HistoryEntry,
	HistoryRev,
	ListReq,
	Principal,
	AuthConfig,
	RefreshResult,
	Rewrite,
	Rollback,
	SearchParams,
	SearchResponse,
	Session,
	Snapshot,
	SnapshotDoc,
	Status,
	SyncMode,
	SyncPushResult,
	SyncStatus,
	StatsParams,
	StatsResponse,
	CoreStats,
	TempRule,
	Upstreams,
	UpstreamFailures,
	RecursorApiResp,
	RateLimitStatus,
	DnscryptCatalog,
	DnscryptProbeReq,
	DnscryptProbeResp,
	StampInfo,
	View,
	OnboardingEndpoints,
	AppleProfileReq,
	DownloadToken,
	DeviceCheck,
	RecentClient,
	SearchLeaks,
	ClientAttribution,
	TriageResponse,
	ZonesListResp,
	ZoneDetailResp,
	ZoneMutationReq,
	ZoneRecordConfig,
	ZoneDeleteRecordReq,
	ZoneExportResp,
	ZoneTransferResp,
	ZoneNotifyResp,
	ReplicatePeerReq,
	ReplicatePeerResp,
	ZoneDnssecStatus,
	DnssecKeyRole,
	TsigKeysResp,
	CreateTsigKeyReq,
	CreateTsigKeyResp,
	OkHashResp
} from './types';
import type { RewritesDocument } from './rewrites';
import type { Readiness, ResolutionDiagnostics } from './diagnostics';
import { normalizeZoneConfig, zoneKey, type ZoneRef } from './zones';

export const BASE = '/api/v1';
const TOKEN_KEY = 'warren.token';

export class ApiError extends Error {
	/** `conflict` (409): duplicate name, stale config `hash`, list in use, invalid config on disk. */
	get conflict() {
		return this.status === 409;
	}
	constructor(
		public status: number,
		public code: string,
		message: string
	) {
		super(message);
	}
}

export const MOCK_AVAILABLE = import.meta.env.DEV || import.meta.env.VITE_MOCK === '1';

export function mockEnabled(): boolean {
	if (!(import.meta.env.DEV || import.meta.env.VITE_MOCK === '1')) return false;
	const o = typeof localStorage !== 'undefined' ? localStorage.getItem('warren.mock') : null;
	if (o === '0' || o === '1') return o === '1';
	return import.meta.env.VITE_MOCK === '1';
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
export function handleUnauthorized() {
	setToken(null);
	onUnauthorized?.();
}

type Query = Record<string, string | number | boolean | undefined | null>;

function qs(q?: Query): string {
	if (!q) return '';
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
	const s = p.toString();
	return s ? `?${s}` : '';
}

export async function request<T>(method: string, path: string, opts: { query?: Query; body?: unknown } = {}): Promise<T> {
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
	if ((import.meta.env.DEV || import.meta.env.VITE_MOCK === '1') && mockEnabled()) {
		const { handle } = await import('./mock');
		// e2e tests simulate concurrent writers through the same in-browser backend.
		(globalThis as { __warrenMock?: unknown }).__warrenMock = { handle };
		res = await handle(new Request(new URL(url, location.origin), init));
	} else {
		res = await fetch(url, init);
	}
	if (res.status === 204) return undefined as T;
	const data = await res.json().catch(() => null);
	if (!res.ok) {
		if (res.status === 401 && !path.startsWith('/auth/login') && !path.startsWith('/auth/oidc')) {
			handleUnauthorized();
		}
		const e = data?.error ?? {};
		throw new ApiError(res.status, e.code ?? 'http_error', e.message ?? `${res.status} ${res.statusText}`);
	}
	return data as T;
}

const enc = encodeURIComponent;

function zoneRequest<T>(method: string, zone: ZoneRef, suffix = '', body?: unknown) {
	return request<T>(method, `/zones/${enc(zone.name)}${suffix}`, { query: { key: zoneKey(zone) }, body });
}

function normalizeZoneDetail(detail: ZoneDetailResp): ZoneDetailResp {
	return { ...detail, config: normalizeZoneConfig(detail.config), live_records: detail.live_records ?? [] };
}

export const api = {
	/** Untyped escape hatch for feature modules (e.g. `catalog.ts`) that keep their own types. */
	raw: <T>(method: string, path: string, opts: { query?: Query; body?: unknown } = {}) => request<T>(method, path, opts),
	// auth: local user (or token name + token value). Static tokens can also be used directly as a bearer.
	authConfig: () => request<AuthConfig>('GET', '/auth/config'),
	login: (username: string, password: string) => request<Session>('POST', '/auth/login', { body: { username, password } }),
	/** Pick up the session minted by the OIDC callback (HttpOnly hand-off cookie, one shot). */
	oidcSession: () => request<Session>('POST', '/auth/oidc/session'),
	logout: () => request<void>('POST', '/auth/logout'),
	me: () => request<Principal>('GET', '/auth/me'),

	// status
	status: () => request<Status>('GET', '/status'),
	readiness: () => request<Readiness>('GET', '/readiness'),
	resolutionDiagnostics: () => request<ResolutionDiagnostics>('GET', '/resolution-diagnostics'),
	upstreams: () => request<Upstreams>('GET', '/upstreams'),
	upstreamFailures: (label: string) => request<UpstreamFailures>('GET', `/upstreams/${enc(label)}/failures`),
	recursor: () => request<RecursorApiResp>('GET', '/recursor'),
	coreStats: (top = 20, include_system = false) => request<CoreStats>('GET', '/stats', { query: { top, include_system } }),
	ratelimit: () => request<RateLimitStatus>('GET', '/ratelimit'),

	// DNSCrypt & DNS stamps
	dnscryptCatalog: () => request<DnscryptCatalog>('GET', '/dnscrypt/catalog'),
	dnscryptSyncCatalog: () => request<DnscryptCatalog>('POST', '/dnscrypt/catalog/sync'),
	dnscryptDecode: (stamp: string) => request<StampInfo>('POST', '/dnscrypt/decode', { body: { stamp } }),
	dnscryptProbe: (req: DnscryptProbeReq) => request<DnscryptProbeResp>('POST', '/dnscrypt/probe', { body: req }),

	// onboarding ("Connect a device")
	onboarding: () => request<OnboardingEndpoints>('GET', '/onboarding'),
	appleToken: (r: AppleProfileReq) => request<DownloadToken>('POST', '/onboarding/apple/token', { body: r }),
	deviceCheck: (client: string) => request<DeviceCheck>('GET', '/onboarding/check', { query: { client } }),
	recentEncrypted: () => request<RecentClient[]>('GET', '/onboarding/check'),
	cache: (query: { search?: string; record_type?: string; after?: string; limit?: number } = {}) => request<import('./types').CachePage>('GET', '/cache', { query }),
	purgeCache: (domain: string) => request<{ domain: string; removed: number; scope: 'node' }>('POST', '/cache/purge', { body: { domain } }),
	flushCache: () => request<{ flushed: boolean }>('POST', '/cache/flush'),

	// query history (query-log plugin)
	search: (p: SearchParams) => request<SearchResponse>('GET', '/querylog/search', { query: p as Query }),
	stats: (p: StatsParams) => request<StatsResponse>('GET', '/querylog/stats', { query: p as Query }),
	searchLeaks: (p: { since?: number; client?: string; limit?: number } = {}) => request<SearchLeaks>('GET', '/querylog/search-leaks', { query: p }),
	clientSummary: (client: string, since?: number) =>
		request<ClientSummary>('GET', `/querylog/clients/${enc(client)}`, { query: { since } }),
	explain: (name: string, qtype: string, client: string) => request<Explain>('GET', '/explain', { query: { name, qtype, client } }),
	triage: (client: string, since?: string, limit?: number) => request<TriageResponse>('GET', '/triage', { query: { client, since, limit } }),

	// temporary allow/block
	tempRules: () => request<TempRule[]>('GET', '/temp-rules'),
	addTempRule: (r: { domain: string; action: 'allow' | 'block'; ttl_secs: number; group?: string | null; reason?: string | null }) =>
		request<TempRule>('POST', '/temp-rules', { body: r }),
	/** `404 not_found` for unknown ids. */
	removeTempRule: (id: number) => request<{ removed: boolean }>('DELETE', `/temp-rules/${id}`),
	/** Permanent allow: appends `domain` to the group's `allow` (or every group when null) and reloads. */
	allowForever: (domain: string, group: string | null) => request<Group[]>('POST', '/allow', { body: { domain, group } }),

	// devices (devices plugin)
	devices: () => request<Device[]>('GET', '/devices'),
	clientAttribution: () => request<Record<string, ClientAttribution>>('GET', '/clients/attribution'),
	labelDevice: (ip: string, name: string) => request<Device>('PUT', `/devices/${enc(ip)}/label`, { body: { name } }),
	forgetDevice: (ip: string) => request<unknown>('DELETE', `/devices/${enc(ip)}`),
	/** Bypass detector: suspects (devices plugin) + encrypted DNS / Firefox canary toggles. */
	bypass: (window_hours?: number, refresh?: boolean) => request<BypassResp>('GET', '/bypass', { query: { window_hours, refresh: refresh ? 1 : undefined } }),
	saveBypass: (s: BypassSettings) => request<BypassToggles>('PUT', '/bypass/settings', { body: s }),

	// config-backed resources
	groups: () => request<Group[]>('GET', '/groups'),
	saveGroup: ({ active_schedules: _a, dynamic_clients: _d, ...g }: Group, originalName?: string) =>
		originalName ? request<Group>('PUT', `/groups/${enc(originalName)}`, { body: g }) : request<Group>('POST', '/groups', { body: g }),
	deleteGroup: (name: string) => request<void>('DELETE', `/groups/${enc(name)}`),
	services: () => request<string[]>('GET', '/services'),

	lists: () => request<BlockList[]>('GET', '/blocklists'),
	saveList: (l: ListReq, originalName?: string) =>
		originalName
			? request<BlockList>('PUT', `/blocklists/${enc(originalName)}`, { body: l })
			: request<BlockList>('POST', '/blocklists', { body: l }),
	deleteList: (name: string) => request<void>('DELETE', `/blocklists/${enc(name)}`),
	refreshLists: () => request<RefreshResult[]>('POST', '/blocklists/refresh'),

	rewrites: () => request<Rewrite[]>('GET', '/rewrites'),
	rewriteConfig: () => request<RewritesDocument>('GET', '/rewrites/config'),
	saveRewrites: (document: RewritesDocument) => request<RewritesDocument>('PUT', '/rewrites', { body: document }),
	views: () => request<View[]>('GET', '/views'),

	// authoritative zones & TSIG keys
	zones: async () => {
		const list = await request<ZonesListResp>('GET', '/zones');
		return { ...list, zones: list.zones.map(z => ({ ...z, primaries: z.primaries ?? [], views: z.views ?? [], clients: z.clients ?? [] })) };
	},
	zone: (z: ZoneRef) => zoneRequest<ZoneDetailResp>('GET', z).then(normalizeZoneDetail),
	createZone: (req: ZoneMutationReq) => request<ZoneDetailResp>('POST', '/zones', { body: req }).then(normalizeZoneDetail),
	updateZone: (z: ZoneRef, req: ZoneMutationReq) => zoneRequest<ZoneDetailResp>('PUT', z, '', req).then(normalizeZoneDetail),
	deleteZone: (z: ZoneRef) => zoneRequest<OkHashResp>('DELETE', z),
	addZoneRecord: (z: ZoneRef, record: ZoneRecordConfig) => zoneRequest<ZoneDetailResp>('POST', z, '/records', { record }).then(normalizeZoneDetail),
	deleteZoneRecord: (z: ZoneRef, req: ZoneDeleteRecordReq) => zoneRequest<ZoneDetailResp>('DELETE', z, '/records', req).then(normalizeZoneDetail),
	exportZone: (z: ZoneRef) => zoneRequest<ZoneExportResp>('GET', z, '/export'),
	importZone: (z: ZoneRef, bind: string, replace = false) =>
		zoneRequest<ZoneDetailResp>('POST', z, '/import', { bind, replace }).then(normalizeZoneDetail),
	transferZone: (z: ZoneRef) => zoneRequest<ZoneTransferResp>('POST', z, '/transfer'),
	notifyZone: (z: ZoneRef) => zoneRequest<ZoneNotifyResp>('POST', z, '/notify'),
	replicateZoneToPeer: (z: ZoneRef, req: ReplicatePeerReq = {}) => zoneRequest<ReplicatePeerResp>('POST', z, '/replicate-peer', req),
	zoneDnssec: (z: ZoneRef) => zoneRequest<ZoneDnssecStatus>('GET', z, '/dnssec'),
	signZone: (z: ZoneRef) => zoneRequest<ZoneDnssecStatus>('POST', z, '/dnssec/sign'),
	rolloverZoneDnssec: (z: ZoneRef, kind: DnssecKeyRole) => zoneRequest<ZoneDnssecStatus>('POST', z, '/dnssec/rollover', { kind }),
	tsigKeys: () => request<TsigKeysResp>('GET', '/tsig'),
	createTsigKey: (req: CreateTsigKeyReq) => request<CreateTsigKeyResp>('POST', '/tsig', { body: req }),
	deleteTsigKey: (name: string) => request<OkHashResp>('DELETE', `/tsig/${enc(name)}`),

	config: () => request<ConfigDoc>('GET', '/config'),
	diffConfig: (text: string, limit?: number) => request<ConfigDiff>('POST', '/config/diff', { body: limit ? { text, limit } : { text } }),
	/** Single-file configs. `409 conflict` when `hash` is stale. */
	saveConfig: (text: string, hash: string) => request<ConfigDoc>('PUT', '/config', { body: { text, hash } }),
	/** Generic write: `text` or `files` (directory configs), optional `hash` guard and `source`. */
	applyConfig: (b: { text?: string; files?: Record<string, string>; hash?: string; source?: string }) =>
		request<ConfigDoc>('POST', '/config/apply', { body: b }),
	snapshots: () => request<Snapshot[]>('GET', '/snapshots'),
	snapshot: (id: string) => request<SnapshotDoc>('GET', `/snapshots/${enc(id)}`),
	rollback: (id: string) => request<Rollback>('POST', `/snapshots/${enc(id)}/rollback`),

	// cluster config sync
	syncStatus: () => request<SyncStatus>('GET', '/cluster/sync'),
	/** Push the shared config to every peer. `force` overwrites peers that diverged (resolves a conflict). */
	syncPush: (force = false) => request<{ results: SyncPushResult[]; status: SyncStatus }>('POST', '/cluster/sync', { body: { force } }),
	/** Replace this node's shared config with the peer's (default: first peer). */
	syncPull: (peer?: string) => request<{ applied: boolean; hash: string; peer: string; status: SyncStatus }>('POST', '/cluster/sync/pull', { body: peer ? { peer } : {} }),
	setSyncMode: (mode: SyncMode, syncDnssecKeys?: boolean) =>
		request<SyncStatus>('PUT', '/cluster/sync/mode', {
			body: syncDnssecKeys === undefined ? { mode } : { mode, sync_dnssec_keys: syncDnssecKeys }
		}),

	// config history (config-history plugin; 404 not_found when not configured)
	history: (n?: number) => request<HistoryEntry[]>('GET', '/history', { query: { n } }),
	historyRev: (rev: number | string) => request<HistoryRev>('GET', `/history/${enc(String(rev))}`),
	historyDiff: (from: number | string, to: number | string = 'HEAD') =>
		request<HistoryDiff>('GET', '/history/diff', { query: { from, to } }),
	/** Documented rollback: fetch the revision's files, then apply them guarded by the current `hash` (409 if stale). */
	rollbackToRev: async (rev: number, hash: string) => {
		const r = await api.historyRev(rev);
		return api.applyConfig({ files: r.files, hash, source: `rollback to ${rev}` });
	}
};

export type Api = typeof api;

/** Fetch a binary endpoint (e.g. `.mobileconfig`) with the bearer token and save it via a blob link. */
export async function downloadFile(path: string, query?: Query): Promise<void> {
	const url = `${BASE}${path}${qs(query)}`;
	const headers: Record<string, string> = {};
	if (token) headers.Authorization = `Bearer ${token}`;
	let res: Response;
	if ((import.meta.env.DEV || import.meta.env.VITE_MOCK === '1') && mockEnabled()) {
		const { handle } = await import('./mock');
		res = await handle(new Request(new URL(url, location.origin), { headers }));
	} else res = await fetch(url, { headers });
	if (!res.ok) {
		if (res.status === 401) handleUnauthorized();
		const e = (await res.json().catch(() => null))?.error ?? {};
		throw new ApiError(res.status, e.code ?? 'http_error', e.message ?? `${res.status}`);
	}
	const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'download';
	const a = document.createElement('a');
	a.href = URL.createObjectURL(await res.blob());
	a.download = name;
	a.click();
	setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
