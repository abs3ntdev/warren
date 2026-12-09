// Wire shape of `GET /api/v1/topology` (docs/API.md, `Topology` in docs/api.schema.json).

import type { BlockList, RecursorStatus, UpstreamMode, UpstreamRow } from '../types';

export interface ProviderStatus {
	/** `ok`, `cached`, `stale`, `error` or `starting`. */
	state: string;
	rules: number;
	last_success_unix: number | null;
	last_attempt_unix: number | null;
	last_error: string | null;
	cached_at_unix: number | null;
}

export interface TopoListener {
	proto: 'udp' | 'tcp' | 'dot' | 'doh' | 'doq';
	addr: string;
	queries: number;
}

export interface TopoGroup {
	name: string;
	enabled: boolean;
	clients: string[];
	lists: string[];
	allow: number;
	block: number;
	services: string[];
	cname_inspection: boolean;
	block_ips: number;
	schedules: number;
	active_schedules: string[];
}

export interface TopoPlugin {
	name: string;
	enabled: boolean;
	provider: string;
	exports: string[];
	load_error: string | null;
	status: ProviderStatus | null;
	breaker: { state?: string; [k: string]: unknown } | null;
}

export interface TopoPeer {
	url: string;
	reachable: boolean | null;
	in_sync: boolean | null;
}

export interface Topology {
	node: string;
	version: string;
	uptime_secs: number;
	config_hash: string;
	vrrp_state: string | null;
	listeners: TopoListener[];
	acl: { allow: string[]; drop_any: boolean };
	views: { name: string; clients: string[]; providers: string[] }[];
	groups: TopoGroup[];
	temp_rules: number;
	forwarders: { zone: string; servers: string[] }[];
	/** Rules per source (`config`, `docker`, `plugin:<name>`, ...). */
	rewrites: Record<string, number>;
	providers: Record<string, ProviderStatus>;
	blocklists: BlockList[];
	cache: { enabled: boolean; max_entries: number; entries: number; hits: number; stale_hits: number; misses: number };
	upstream: {
		mode?: UpstreamMode;
		strategy: string;
		divergence_total: number;
		upstreams: UpstreamRow[];
		forwarder_servers?: string[];
		pool_servers?: string[];
	};
	recursor?: RecursorStatus;
	plugins: TopoPlugin[];
	querylog_plugin: string | null;
	devices_plugin: string | null;
	/** Cumulative served queries by deciding stage + action. */
	decisions: { stage: string; action: string; count: number }[];
	cluster: { interval_secs: number; peers: TopoPeer[] };
	/** Exact rewrites suppressed as redundant under a wildcard, per provider (`/status`, newer servers only). */
	rewrites_suppressed_by_provider?: Record<string, number>;
	/** Set by the client when the server has no `/topology` and the map was assembled from older endpoints. */
	partial?: string[];
}
