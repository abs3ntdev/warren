// Analytics API: pg-querylog schema v3 rollups (`trends`, `upstreams`, `new_domains`) and the
// insights anomaly ring. Shapes are the plugin wire format (PLUGINS.md, pg-querylog analytics).
import { request } from './api';
import type { QueryResult, TopEntry } from './types';

export type Range = '24h' | '7d' | '30d' | '90d';

export interface TrendPoint {
	t: number; // epoch ms, bucket start (UTC)
	total: number;
	blocked: number;
	cached: number;
	error: number;
	rewrite: number;
	blocked_pct: number;
	cache_pct: number;
	clients: number;
	domains: number;
}
export interface Mover {
	name: string;
	count: number;
	prev: number;
	delta: number;
	change_pct: number | null; // null when the name is new this period
}
export interface Trends {
	range: string;
	bucket: 'day' | 'week';
	since: number;
	until: number;
	totals: Omit<TrendPoint, 't'>;
	series: TrendPoint[];
	clients: { client: string; series: { t: number; total: number; blocked: number; cached: number }[] }[];
	top_clients: (TopEntry & { blocked: number })[];
	top_domains: (TopEntry & { blocked: number })[];
	rising: Mover[];
	falling: Mover[];
}

export interface UpstreamPoint {
	t: number;
	wins: number;
	errors: number;
	failures: number;
	timeouts: number;
	avg_ms: number | null;
	p50_ms: number | null;
	p95_ms: number | null;
	p99_ms: number | null;
}
export interface UpstreamHistory {
	range: string;
	bucket: 'hour' | 'day';
	since: number;
	until: number;
	total_wins: number;
	upstreams: (Omit<UpstreamPoint, 't' | 'errors'> & { upstream: string; win_share: number; series: UpstreamPoint[] })[];
}

export interface NewDomain {
	first_seen: string;
	first_seen_ms: number;
	client: string;
	name: string;
	result: QueryResult | null;
	minute_count: number;
	burst: boolean;
}
export interface NewDomains {
	rows: NewDomain[];
	total: number;
	burst_threshold: number;
	history_start: string | null;
}
export interface NewDomainsParams {
	client?: string;
	since?: number;
	until?: number;
	result?: string;
	domain?: string;
	limit?: number;
	burst?: number;
}

export type Anomaly =
	| { kind: 'new_domains'; ts_ms: number; client: string; count: number; examples: string[]; name?: string }
	| { kind: 'rate_spike'; ts_ms: number; client: string; last_minute: number; baseline_per_min: number; name?: string };
export interface Anomalies {
	anomalies: Anomaly[];
	new_domains_per_minute: number;
}

type Q = Record<string, string | number | undefined>;

export const analytics = {
	trends: (p: { range?: Range; bucket?: 'day' | 'week'; clients?: string; top?: number }) => request<Trends>('GET', '/querylog/trends', { query: p as Q }),
	upstreamHistory: (p: { range?: Range; bucket?: 'hour' | 'day' }) => request<UpstreamHistory>('GET', '/querylog/upstreams', { query: p as Q }),
	newDomains: (p: NewDomainsParams) => request<NewDomains>('GET', '/querylog/new-domains', { query: p as Q }),
	/** insights plugin; 404 when not configured. */
	anomalies: (p: { client?: string; since_ms?: number; limit?: number } = {}) => request<Anomalies>('GET', '/insights/anomalies', { query: p as Q })
};

export const RANGE_MS: Record<Range, number> = { '24h': 864e5, '7d': 7 * 864e5, '30d': 30 * 864e5, '90d': 90 * 864e5 };
