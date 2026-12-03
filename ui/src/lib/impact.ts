// Blocklist impact simulator ("what would this break?"): wire types, API calls and polling.
// Server: src/api/impact.rs (jobs) + src/blocking/impact.rs (report), contract in docs/API.md.

import { api } from './api';

export type Effect = 'block' | 'unblock';

export interface ImpactReq {
	catalog_id?: string;
	url?: string;
	remove_list?: string;
	rule?: { domain: string; action: 'block' | 'allow' };
	groups?: string[] | null;
	days?: number;
	exceptions?: string[];
	heavy?: number;
	fresh?: boolean;
}

export interface Totals {
	queries: number;
	pairs: number;
	clients: number;
	domains: number;
}

export interface ClientImpact {
	client: string;
	name: string | null;
	group: string | null;
	blocked_queries: number;
	unblocked_queries: number;
	domains: { domain: string; effect: Effect; queries: number }[];
}

export interface DomainImpact {
	domain: string;
	effect: Effect;
	queries: number;
	clients: number;
	names: string[];
	rule: string | null;
	source: string | null;
	groups: string[];
}

export interface ImpactWarning {
	domain: string;
	effect: Effect;
	client: string;
	client_name: string | null;
	queries: number;
	message: string;
}

export interface ImpactResult {
	label: string;
	days: number;
	since_ms: number;
	list_entries: number | null;
	truncated: boolean;
	heavy: number;
	newly_blocked: Totals;
	newly_unblocked: Totals;
	pairs_scanned: number;
	queries_scanned: number;
	by_client: ClientImpact[];
	by_domain: DomainImpact[];
	warnings: ImpactWarning[];
}

export type JobState = 'queued' | 'fetching' | 'running' | 'done' | 'failed' | 'cancelled';

export interface ImpactJob {
	id: string;
	state: JobState;
	request: ImpactReq;
	progress: { pairs_done: number; pairs_total: number | null };
	created_ms: number;
	finished_ms: number | null;
	cached: boolean;
	error: string | null;
	result?: ImpactResult;
}

export const impactApi = {
	start: (r: ImpactReq) => api.raw<ImpactJob>('POST', '/blocklists/impact', { body: r }),
	get: (id: string) => api.raw<ImpactJob>('GET', `/blocklists/impact/${encodeURIComponent(id)}`),
	list: () => api.raw<ImpactJob[]>('GET', '/blocklists/impact'),
	cancel: (id: string) => api.raw<ImpactJob>('DELETE', `/blocklists/impact/${encodeURIComponent(id)}`)
};

export const finished = (s: JobState) => s === 'done' || s === 'failed' || s === 'cancelled';

/** Human label for a request (dialog title). */
export function describe(r: ImpactReq): string {
	if (r.catalog_id) return `adding ${r.catalog_id}`;
	if (r.url) return `adding ${r.url}`;
	if (r.remove_list) return `removing ${r.remove_list}`;
	if (r.rule) return `${r.rule.action === 'block' ? 'blocking' : 'allowing'} ${r.rule.domain}`;
	return 'change';
}

/** Exceptions chosen in the preview become permanent allow rules (all groups) once enabled. */
export async function applyExceptions(domains: string[]): Promise<void> {
	const { clientsApi } = await import('./clients/api');
	for (const domain of domains) await clientsApi.addRule({ domain, action: 'allow', scope: 'everyone', ttl_secs: null, reason: 'ui: impact preview exception' });
}
