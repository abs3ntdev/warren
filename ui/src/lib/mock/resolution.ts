import type { Readiness, ResolutionDiagnostics } from '../diagnostics';

const start = Date.now() - 10 * 60_000;

export function readiness(): Readiness {
	const now = Date.now();
	const sample = (at: number): Readiness['current'] => ({
		since_ms: at - 5000, sampled_at_ms: at, vrrp: 'MASTER',
		health: { providers: 5, providers_unhealthy: 1, upstreams: 4, upstreams_failing: 1, all_down: false, max_latency_ms: 31.2, max_error_rate: 0.62 },
		traffic: { servfail: 1, local_success: 12, external_success: 81 }, affected: null,
		peers_checked: 2, peers_down: 0, peers_drifted: 1, peers_unhealthy: 0, parity: 'unknown'
	});
	const current = sample(now);
	return {
		status: 'degraded', ready: false, current,
		parity: {
			checked_at_ms: now - 8000, status: 'unknown', patterns: 52, wildcards: 3,
			peers: [
				{ index: 0, reachable: true, drift: false, status: 'ttl_only', health: { ...current.health, providers_unhealthy: 0, upstreams_failing: 0, max_error_rate: 0.01 } },
				{ index: 1, reachable: true, drift: true, status: 'unknown', health: null }
			]
		},
		incidents: [
			{ kind: 'drift', started_at_ms: start + 300_000, recovered_at_ms: null, previous_vrrp: null, context: sample(start + 300_000) },
			{ kind: 'servfail_burst', started_at_ms: start + 5000, recovered_at_ms: start + 45000, previous_vrrp: null,
				context: { ...sample(start + 5000), traffic: { ...current.traffic, servfail: 17 }, affected: { domains: 9, clients: 4, truncated: true } } },
			{ kind: 'vrrp_transition', started_at_ms: start, recovered_at_ms: start, previous_vrrp: 'BACKUP', context: sample(start) }
		]
	};
}

export const resolution: ResolutionDiagnostics = {
	upstream: {
		failures: { returned: 3, timeout: 14, refused: 2, protocol: 0, recursive: 0, transport: 1, unavailable: 0 },
		recursive: { timeout: 2, validation: 4, transport: 0, limit: 0, rate_limited: 0, rcode: 0, other: 0 },
		efficiency: [
			{ upstream: 'https://9.9.9.9#73d82a451bae0f18', attempts: 840, wins: 630, win_ms: 12.4 },
			{ upstream: 'tls://1.1.1.1', attempts: 790, wins: 235, win_ms: 18.6 },
			{ upstream: 'https://8.8.8.8#52c604ab48376b33', attempts: 310, wins: 135, win_ms: 24.8 },
			{ upstream: 'udp://9.9.9.10', attempts: 60, wins: 0, win_ms: 0 }
		]
	},
	cache: {
		fresh: 3250, stale: 40, misses: 820, stale_age_sum_secs: 96000,
		stale_age: [1, 10, 60, 300, 3600, 86400, null].map((le_secs, i) => ({ le_secs, count: [8, 21, 31, 36, 38, 39, 40][i] })),
		refresh_ok: 93, refresh_failed: 7, predictive_prefetch: 80, predictive_hits: 120, predictive_unused: 11,
		top_stale: [{ name: 'assets.example.net', count: 13 }, { name: 'updates.example.org', count: 6 }]
	}
};
