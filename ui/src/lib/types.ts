// Wire types for /api/v1 (see ui/API.md). Query-history shapes mirror the pg-querylog
// control contract in PLUGINS.md exactly; devices mirror the devices plugin `list`.

export type QueryResult = 'allowed' | 'blocked' | 'cached' | 'rewrite' | 'error';
export type Bucket = '1m' | '5m' | '1h';

export interface QueryRow {
	ts: string; // RFC 3339 UTC
	client: string;
	name: string;
	qtype: number;
	rcode: number | null;
	stage: string;
	action: string;
	group: string | null;
	upstream: string | null;
	duration_us: number;
	answer: string[];
	result: QueryResult;
	rule: string | null;
}

export interface SearchParams {
	since?: number | string;
	until?: number | string;
	client?: string;
	domain?: string;
	domain_match?: 'substring' | 'suffix';
	qtype?: number;
	result?: QueryResult;
	group?: string;
	limit?: number;
	cursor?: string;
}

export interface SearchResponse {
	rows: QueryRow[];
	next_cursor: string | null;
}

export interface TopEntry {
	key: string | null;
	count: number;
}

export interface Counts {
	total: number;
	blocked: number;
	cached: number;
	error: number;
	rewrite: number;
}

export interface SeriesPoint extends Counts {
	t: number; // epoch ms, bucket start
}

export interface StatsParams {
	since?: number | string;
	until?: number | string;
	bucket?: Bucket;
	top?: number;
	client?: string;
	group?: string;
}

export interface StatsResponse {
	bucket: Bucket;
	bucket_secs: number;
	totals: Counts;
	series: SeriesPoint[];
	top_domains: TopEntry[];
	top_clients: TopEntry[];
	top_blocked: TopEntry[];
}

export interface ClientSummary extends Counts {
	client: string;
	distinct_domains: number;
	first_seen: string | null;
	last_seen: string | null;
	avg_duration_us: number | null;
	groups: TopEntry[];
	qtypes: TopEntry[];
	top_domains: TopEntry[];
	top_blocked: TopEntry[];
}

export interface Device {
	ip: string;
	mac: string | null;
	name: string | null;
	source: string | null; // label | lease:<name> | ptr
	first_seen: number | null; // unix seconds
	last_seen: number | null;
	queries: number;
}

export type Stage = 'acl' | 'temp_rules' | 'rewrite' | 'forwarder' | 'blocking' | 'cache' | 'upstream' | 'rebinding' | 'plugin';

export interface TraceStep {
	stage: Stage;
	decision: string;
	rule?: string | null;
	detail?: string | null;
}

export interface Explain {
	name: string;
	qtype: string;
	client: string;
	group: string | null;
	steps: TraceStep[];
	decided_by: Stage | null;
	rcode: string;
	answers: string[];
}

export interface TempRule {
	id: number;
	domain: string;
	action: 'allow' | 'block';
	group: string | null;
	expires_at: number; // unix seconds
	reason?: string;
}

export interface Overview {
	version: string;
	uptime_secs: number;
	node: string;
	vrrp_state: string | null;
	dns_listen: string[];
	cache: { entries: number; hits: number; stale_hits: number; misses: number };
	rewrites: number;
	lists: { name: string; entries: number }[];
	temp_rules: number;
	querylog: boolean; // pg-querylog configured; history pages need it
}

export type BreakerState = 'closed' | 'open' | 'half_open';

export interface UpstreamRow {
	upstream: string;
	state: BreakerState;
	score: number;
	latency_ms: number | null;
	error_rate: number;
	timeout_rate: number;
	divergence_rate: number;
	queries: number;
	failures: number;
	consecutive_failures: number;
	ejections: number;
	divergences: number;
}

export interface Upstreams {
	strategy: string;
	divergence_total: number;
	upstreams: UpstreamRow[];
}

export type Weekday = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';

export interface Schedule {
	name: string;
	days: Weekday[];
	start: string; // HH:MM
	end: string;
	tz?: string | null;
	block: string[];
	services: string[];
	lists: string[];
	block_all: boolean;
}

export interface Group {
	name: string;
	clients: string[];
	enabled: boolean;
	lists: string[];
	allow: string[];
	block: string[];
	services: string[];
	cname_inspection: boolean;
	block_ips: string[];
	schedules: Schedule[];
	/** Read-only: schedules currently active (server-computed). */
	active_schedules?: string[];
}

export interface BlockList {
	name: string;
	url: string | null;
	path: string | null;
	format: string;
	entries: number;
	updated_at: number | null; // unix seconds of last successful fetch
	error: string | null;
	used_by: string[]; // groups referencing the list
}

export interface Rewrite {
	name: string;
	answer: string[];
	action: 'answer' | 'upstream';
	ttl: number | null;
	/** Provider-sourced rewrites (pangolin, docker, tailscale) are read-only. */
	source: string;
}

export interface View {
	name: string;
	clients: string[];
	rewrites: Rewrite[];
}

export interface Snapshot {
	id: string;
	created_at: number;
	hash: string;
	reason: string;
}

export interface ConfigDoc {
	hash: string;
	text: string; // JSONC as on disk (single file) or merged fragments
}

export interface DiffEntry {
	name: string;
	before: string;
	after: string;
}

export interface ConfigDiff {
	changed: number;
	sample: DiffEntry[];
	sections: string[];
}

export interface Session {
	token: string;
	user: string;
	expires_at: number;
}

export interface Paged<T> {
	items: T[];
}
