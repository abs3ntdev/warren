// Clients, blocking pause and one-click rules (`src/api/clients.rs`, docs/API.md "Clients, pause and one-click rules").

import { request } from '../api';
import type { TempRule } from '../types';

export interface Pause {
	id: number;
	expires_at: number; // unix seconds (far future when forever)
	forever: boolean;
	group: string | null;
	client: string | null;
}
export interface PeerSync {
	peer: string;
	ok: boolean;
	error: string | null;
}
export interface PauseState {
	pause: Pause | null;
	peers: PeerSync[];
}
export interface ClientTempRule extends TempRule {
	client?: string;
}
export interface ClientInfo {
	ip: string;
	group: string | null;
	group_exact: boolean;
	/** `config` or the plugin-defined dynamic source (e.g. `unifi:IoT`); null without a group. */
	group_source?: string | null;
	view: string | null;
	blocked: boolean;
	pause: Pause | null;
	temp_rules: ClientTempRule[];
}
export type Scope = 'client' | 'group' | 'everyone';
export interface RuleReq {
	domain: string;
	action: 'allow' | 'block';
	scope: Scope;
	client?: string | null;
	group?: string | null;
	/** Omit for permanent (config). */
	ttl_secs?: number | null;
	reason?: string | null;
}
export interface RuleResult {
	kind: 'temp' | 'config';
	rule: ClientTempRule | null;
	domain: string;
	action: 'allow' | 'block';
	groups: string[];
}

const enc = encodeURIComponent;
/** `ttl` in seconds, `null` = until resumed. */
const pauseBody = (ttl: number | null) => (ttl ? { ttl_secs: ttl } : {});

export const clientsApi = {
	pause: () => request<PauseState>('GET', '/pause'),
	pauseAll: (ttl: number | null) => request<PauseState>('POST', '/pause', { body: pauseBody(ttl) }),
	resumeAll: () => request<PauseState>('DELETE', '/pause'),
	client: (ip: string) => request<ClientInfo>('GET', `/clients/${enc(ip)}`),
	setGroup: (ip: string, group: string | null) => request<ClientInfo>('PUT', `/clients/${enc(ip)}/group`, { body: { group } }),
	setBlocked: (ip: string, blocked: boolean) => request<ClientInfo>('PUT', `/clients/${enc(ip)}/blocked`, { body: { blocked } }),
	pauseClient: (ip: string, ttl: number | null) => request<ClientInfo>('POST', `/clients/${enc(ip)}/pause`, { body: pauseBody(ttl) }),
	resumeClient: (ip: string) => request<ClientInfo>('DELETE', `/clients/${enc(ip)}/pause`),
	addRule: (r: RuleReq) => request<RuleResult>('POST', '/rules', { body: r }),
	/** Undo a rule returned by `addRule`. */
	undoRule: (r: RuleResult) =>
		r.kind === 'temp' && r.rule
			? request<{ removed: boolean }>('DELETE', `/temp-rules/${r.rule.id}`)
			: request<{ removed: boolean }>('POST', '/rules/remove', { body: { domain: r.domain, action: r.action, groups: r.groups } })
};

export const PAUSE_OPTIONS: { label: string; secs: number | null }[] = [
	{ label: '5 min', secs: 300 },
	{ label: '30 min', secs: 1800 },
	{ label: '1 hour', secs: 3600 },
	{ label: 'Until I resume', secs: null }
];

export function fmtCountdown(expiresAt: number, nowMs = Date.now()): string {
	const s = Math.max(0, Math.round(expiresAt - nowMs / 1000));
	const h = Math.floor(s / 3600),
		m = Math.floor((s % 3600) / 60),
		sec = s % 60;
	const p = (n: number) => String(n).padStart(2, '0');
	return h ? `${h}:${p(m)}:${p(sec)}` : `${m}:${p(sec)}`;
}

// Common multi-label public suffixes; enough to group by "registrable domain" without shipping the PSL.
const MULTI = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'ne.jp', 'or.jp', 'com.br', 'com.cn', 'com.mx', 'co.in', 'co.za', 'com.tr', 'com.sg', 'com.hk', 'co.kr', 'github.io', 'herokuapp.com', 'cloudfront.net', 'azurewebsites.net', 'blogspot.com', 'appspot.com', 'web.app', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app']);

/** eTLD+1 (best effort): `ads.foo.co.uk` -> `foo.co.uk`, `x.doubleclick.net` -> `doubleclick.net`. */
export function registrable(name: string): string {
	const l = name.toLowerCase().replace(/\.$/, '').split('.');
	if (l.length <= 2) return l.join('.');
	const last2 = l.slice(-2).join('.');
	return MULTI.has(last2) ? l.slice(-3).join('.') : last2;
}
