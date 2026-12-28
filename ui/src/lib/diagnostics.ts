type Role = 'MASTER' | 'BACKUP' | 'FAULT' | 'STOP';
export type Parity = 'unknown' | 'disabled' | 'match' | 'ttl_only' | 'mismatch';

export interface Health {
	providers: number;
	providers_unhealthy: number;
	upstreams: number;
	upstreams_failing: number;
	all_down: boolean;
	outage?: boolean;
	max_latency_ms: number | null;
	max_error_rate: number | null;
}

interface Context {
	since_ms: number;
	sampled_at_ms: number;
	vrrp: Role | null;
	health: Health;
	traffic: { servfail: number; local_success: number; external_success: number };
	retry?: {
		qps: number;
		repeated_pairs: number | null;
		clients: number | null;
		timeout_pct: number | null;
		suppressed: number;
		coalesced: number;
		outage: boolean;
	};
	missing_peers?: boolean;
	affected: { domains: number; clients: number; truncated: boolean } | null;
	peers_checked: number;
	peers_down: number;
	peers_drifted: number;
	peers_unhealthy: number;
	parity: Parity;
}

export interface Incident {
	kind: 'vrrp_transition' | 'servfail_burst' | 'retry_storm' | 'missing_peers' | 'upstream_error' | 'upstream_latency' | 'provider' | 'peer' | 'drift' | 'rewrite_mismatch';
	started_at_ms: number;
	recovered_at_ms: number | null;
	previous_vrrp: Role | null;
	context: Context;
}

export interface Readiness {
	status: 'unknown' | 'disabled' | 'ready' | 'degraded';
	ready: boolean;
	current: Context;
	parity: {
		checked_at_ms: number | null;
		status: Parity;
		patterns: number | null;
		wildcards: number | null;
		peers: { index: number; reachable: boolean; drift: boolean | null; status: Parity; health: Health | null }[];
	};
	incidents: Incident[];
}

export interface ResolutionDiagnostics {
	upstream: {
		failures: Record<string, number>;
		recursive: Record<string, number>;
		efficiency: { upstream: string; attempts: number; wins: number; win_ms: number }[];
	};
	cache: {
		fresh: number;
		stale: number;
		misses: number;
		stale_age: { le_secs: number | null; count: number }[];
		stale_age_sum_secs: number;
		refresh_ok: number;
		refresh_failed: number;
		predictive_prefetch: number;
		predictive_hits: number;
		predictive_unused: number;
		top_stale: { name: string; count: number }[];
	};
}
