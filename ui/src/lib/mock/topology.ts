// Mock `GET /topology`. Assembled from the other mock endpoints (same groups, lists, rewrites and
// upstreams the rest of the demo uses, so traces through /explain land on real nodes), plus the
// pieces only /topology has. Shapes mirror a live server (Tower, 2026-12): plugin `exports` are
// `rules.refresh` / `log.batch` / `control.call`, provider status is the full ProviderStatus, and
// docker without a socket reports `error` with a "socket ... not found" message (shown as idle).

import type { BlockList, Group, Rewrite, TempRule, Upstreams } from '../types';
import type { ProviderStatus, Topology } from '../topology/types';

type Get = <T>(path: string) => Promise<T>;

const started = Date.now() - (3 * 86400 + 4021) * 1000;
const nowS = () => Math.floor(Date.now() / 1000);

function status(state: string, rules: number, ageS: number, err: string | null = null): ProviderStatus {
	const t = nowS();
	return {
		state,
		rules,
		last_success_unix: state === 'ok' || state === 'stale' ? t - ageS : null,
		last_attempt_unix: t - Math.min(ageS, 40),
		last_error: err,
		cached_at_unix: state === 'ok' ? t - 86000 : null
	};
}

/** Cumulative counter that grows at `perSec` since mock start, with a little wobble. */
function counter(perSec: number, phase = 0) {
	const s = (Date.now() - started) / 1000;
	return Math.floor(s * perSec + Math.sin(s / 30 + phase) * perSec * 4);
}

export async function mockTopology(get: Get): Promise<Topology> {
	const [groups, lists, rewrites, ups, temp] = await Promise.all([
		get<Group[]>('/groups'),
		get<BlockList[]>('/blocklists'),
		get<Rewrite[]>('/rewrites'),
		get<Upstreams>('/upstreams'),
		get<TempRule[]>('/temp-rules')
	]);
	const bySource: Record<string, number> = {};
	for (const r of rewrites) bySource[r.source] = (bySource[r.source] ?? 0) + 1;
	// Pad provider rule counts so the demo looks like a real homelab (counts only; names come from /rewrites).
	if (bySource.pangolin) bySource.pangolin += 48;
	const qps = 41;
	const d = (stage: string, action: string, share: number, phase = 0) => ({ stage, action, count: counter(qps * share, phase) });
	return {
		node: 'dns-a',
		version: '0.1.0-mock',
		uptime_secs: Math.floor((Date.now() - started) / 1000),
		config_hash: '2744187775a10e82',
		vrrp_state: 'MASTER',
		listeners: [
			{ proto: 'udp', addr: '0.0.0.0:53', queries: counter(qps * 0.93) },
			{ proto: 'tcp', addr: '0.0.0.0:53', queries: counter(qps * 0.02) },
			{ proto: 'dot', addr: '0.0.0.0:853', queries: counter(qps * 0.03) },
			{ proto: 'doh', addr: '0.0.0.0:8443', queries: counter(qps * 0.015) },
			{ proto: 'doq', addr: '0.0.0.0:853', queries: counter(qps * 0.005) }
		],
		acl: { allow: ['127.0.0.1/32', '::1/128', '192.168.0.0/16', '100.64.0.0/10', '172.16.0.0/12'], drop_any: true },
		views: [
			{ name: 'tailnet', clients: ['100.64.0.0/10'], providers: ['tailscale'] },
			{ name: 'lan', clients: [], providers: [] }
		],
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
		forwarders: [
			{ zone: '0.168.192.in-addr.arpa', servers: ['192.168.0.1'] },
			{ zone: 'lan', servers: ['192.168.0.1'] }
		],
		rewrites: bySource,
		providers: {
			pangolin: status('ok', bySource.pangolin ?? 0, 22),
			tailscale: status('ok', bySource.tailscale ?? 0, 41),
			docker: status('error', 0, 0, 'docker socket /var/run/docker.sock not found'),
			'plugin:devices': status('ok', 0, 12),
			'plugin:pg-querylog': status('ok', 0, 8),
			// `localStorage['warren.mock.topo.many'] = '1'`: a busier homelab (more than 6 sources) for e2e.
			...(typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.topo.many') === '1'
				? { netbox: status('ok', 120, 30), consul: status('ok', 64, 12), k8s: status('stale', 210, 900, 'apiserver timeout'), 'home-assistant': status('ok', 18, 50) }
				: {})
		},
		blocklists: lists,
		cache: { enabled: true, max_entries: 100_000, entries: 18_442, hits: counter(qps * 0.31), stale_hits: counter(qps * 0.06), misses: counter(qps * 0.45) },
		upstream: ups,
		plugins: [
			{ name: 'devices', enabled: true, provider: 'plugin:devices', exports: ['rules.refresh', 'log.batch', 'control.call'], load_error: null, status: status('ok', 0, 12), breaker: null },
			{ name: 'pg-querylog', enabled: true, provider: 'plugin:pg-querylog', exports: ['rules.refresh', 'log.batch', 'control.call'], load_error: null, status: status('ok', 0, 8), breaker: null },
			{ name: 'insights', enabled: true, provider: 'plugin:insights', exports: ['log.batch', 'control.call'], load_error: null, status: null, breaker: null }
		],
		querylog_plugin: 'pg-querylog',
		devices_plugin: 'devices',
		decisions: [
			d('acl', 'drop', 0.004),
			d('temp_rules', 'nxdomain', 0.006, 1),
			d('rewrite', 'answer', 0.04, 2),
			d('blocking', 'nxdomain', 0.13, 3),
			d('blocking', 'cname', 0.006, 4),
			d('cache', 'hit', 0.31, 5),
			d('cache', 'stale', 0.06, 6),
			d('upstream', 'no error', 0.43, 7),
			d('upstream', 'servfail', 0.004, 8)
		],
		cluster: {
			interval_secs: 60,
			peers: [
				{ url: 'http://tower.lan:8053', reachable: true, in_sync: true },
				{ url: 'http://dietpi.lan:8053', reachable: true, in_sync: false }
			]
		},
		rewrites_suppressed_by_provider: { static: 1, pangolin: 7 }
	};
}
