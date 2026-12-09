// Pure model: Topology snapshot (+ devices, + previous snapshot for rates) -> nodes and edges.
// No DOM here so it is easy to reason about; layout is done by dagre in layout.ts.

import type { Device, Explain } from '../types';
import type { ProviderStatus, Topology } from './types';

export type Health = 'ok' | 'warn' | 'error' | 'idle' | 'off';
export type Kind = 'client' | 'listener' | 'stage' | 'source' | 'list' | 'upstream' | 'forward' | 'answer' | 'sink';

export interface Link {
	label: string;
	href: string;
}

export interface TNode {
	id: string;
	kind: Kind;
	title: string;
	sub: string;
	/** Short right-aligned metric (e.g. `78% hit`). */
	badge?: string;
	health: Health;
	/** Status line shown in the panel. */
	status?: string;
	error?: string | null;
	stats: [string, string][];
	/** Config-ish snippet for the panel. */
	snippet?: unknown;
	links: Link[];
}

export interface TEdge {
	id: string;
	from: string;
	to: string;
	label?: string;
	/** Queries per second on this edge when known (drives animation speed). */
	rate?: number;
	/** Short-circuit answer edges (decided here). */
	dashed?: boolean;
}

export interface Graph {
	nodes: TNode[];
	edges: TEdge[];
	/** Aggregate rates from two snapshots (null on the first poll). */
	rates: { qps: number; hitPct: number | null; blockedPct: number | null } | null;
}

/** Real pipeline order (src/pipeline.rs handle_core). */
export const SPINE = ['acl', 'group', 'temp_rules', 'rewrite', 'forwarder', 'blocking', 'cache', 'upstream'] as const;

const q = (p: Record<string, string | undefined>) => {
	const s = new URLSearchParams();
	for (const [k, v] of Object.entries(p)) if (v) s.set(k, v);
	const t = s.toString();
	return t ? `?${t}` : '';
};
export const qlog = (p: Record<string, string | undefined>): Link => ({ label: 'Query log', href: `/querylog${q(p)}` });

const fmtN = (n: number) => (n < 1000 ? String(n) : n < 1e6 ? `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)}k` : `${(n / 1e6).toFixed(1)}M`);
export const fmtRate = (r: number) => (r >= 10 ? `${r.toFixed(0)} q/s` : r >= 0.1 ? `${r.toFixed(1)} q/s` : r > 0 ? `${(r * 60).toFixed(1)} q/m` : '0 q/s');
const ago = (t: number | null) => {
	if (!t) return 'never';
	const s = Math.max(0, Math.floor(Date.now() / 1000) - t);
	return s < 90 ? `${s}s ago` : s < 5400 ? `${Math.round(s / 60)}m ago` : s < 172800 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`;
};

/** Provider/plugin health. A missing docker socket is idle, not broken. */
export function providerHealth(s: ProviderStatus | null | undefined, enabled = true): Health {
	if (!enabled) return 'off';
	if (!s) return 'idle';
	if (s.state === 'ok') return 'ok';
	if (s.state === 'starting') return 'idle';
	if (s.state === 'cached' || s.state === 'stale') return 'warn';
	if (s.state === 'error' && /socket .* not found|no such file/i.test(s.last_error ?? '')) return 'idle';
	return 'error';
}

// ---------------------------------------------------------------- CIDR matching (client -> group)
function parseIp(ip: string): bigint | null {
	if (ip.includes(':')) {
		const [h, t] = ip.split('::');
		const hs = h ? h.split(':') : [];
		const ts = t !== undefined ? (t ? t.split(':') : []) : [];
		if (t === undefined && hs.length !== 8) return null;
		const parts = [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts];
		let v = 0n;
		for (const p of parts) v = (v << 16n) | BigInt(parseInt(p || '0', 16));
		return v | (1n << 200n); // tag v6
	}
	const p = ip.split('.').map(Number);
	if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return null;
	return BigInt(((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]);
}
function inCidr(ip: string, cidr: string): number {
	const [net, len] = cidr.split('/');
	const a = parseIp(ip),
		b = parseIp(net);
	if (a === null || b === null) return -1;
	const v6 = a >> 200n === 1n;
	if (v6 !== (b >> 200n === 1n)) return -1;
	const bits = v6 ? 128 : 32;
	const l = len === undefined ? bits : Number(len);
	const mask = l === 0 ? 0n : ((1n << BigInt(l)) - 1n) << BigInt(bits - l);
	const strip = (x: bigint) => (v6 ? x & ((1n << 128n) - 1n) : x);
	return (strip(a) & mask) === (strip(b) & mask) ? l : -1;
}
/** Longest CIDR match wins (blocking.rs). */
export function groupFor(ip: string, groups: { name: string; clients: string[]; enabled?: boolean }[]): string | null {
	let best: [string, number] | null = null;
	for (const g of groups) {
		if (g.enabled === false) continue;
		for (const c of g.clients) {
			const l = inCidr(ip, c);
			if (l >= 0 && (!best || l > best[1])) best = [g.name, l];
		}
	}
	return best?.[0] ?? null;
}

// ---------------------------------------------------------------- rates
export interface Sample {
	at: number;
	t: Topology;
}
function decided(t: Topology): Map<string, number> {
	const m = new Map<string, number>();
	for (const d of t.decisions) m.set(d.stage, (m.get(d.stage) ?? 0) + d.count);
	return m;
}
function decidedAction(t: Topology, stage: string, re: RegExp) {
	return t.decisions.filter((d) => d.stage === stage && re.test(d.action)).reduce((s, d) => s + d.count, 0);
}

// ---------------------------------------------------------------- build
export function buildGraph(cur: Sample, prev: Sample | null, devices: Device[]): Graph {
	const t = cur.t;
	const nodes: TNode[] = [];
	const edges: TEdge[] = [];
	const node = (n: TNode) => (nodes.push(n), n);
	const edge = (from: string, to: string, extra: Partial<TEdge> = {}) => edges.push({ id: `${from}>${to}`, from, to, ...extra });

	// Rates: deltas of cumulative counters between two polls.
	const dt = prev ? (cur.at - prev.at) / 1000 : 0;
	const usable = prev && dt > 0.5 && prev.t.uptime_secs <= t.uptime_secs;
	const rate = (a: number, b: number) => (usable ? Math.max(0, a - b) / dt : undefined);
	const dNow = decided(t),
		dPrev = prev ? decided(prev.t) : new Map<string, number>();
	const sum = (m: Map<string, number>) => [...m.values()].reduce((s, n) => s + n, 0);
	const haveDecisions = t.decisions.length > 0 || (prev?.t.decisions.length ?? 0) > 0;
	const stageRate = (s: string) => rate(dNow.get(s) ?? 0, dPrev.get(s) ?? 0);
	const cacheHits = t.cache.hits + t.cache.stale_hits,
		cacheLook = cacheHits + t.cache.misses;
	const pHits = prev ? prev.t.cache.hits + prev.t.cache.stale_hits : 0,
		pLook = prev ? pHits + prev.t.cache.misses : 0;
	const hitRate = rate(cacheHits, pHits),
		lookRate = rate(cacheLook, pLook);
	const listenerSum = (x: Topology) => x.listeners.reduce((s, l) => s + l.queries, 0);
	// Older servers (no /topology): no decisions or per-listener counts; cache lookups ~ queries reaching the cache.
	const totalQps = haveDecisions ? rate(sum(dNow), sum(dPrev)) : listenerSum(t) > 0 ? rate(listenerSum(t), prev ? listenerSum(prev.t) : 0) : lookRate;
	const blockedNow = decidedAction(t, 'blocking', /./) + decidedAction(t, 'temp_rules', /nxdomain/) + decidedAction(t, 'plugin', /nxdomain/);
	const blockedPrev = prev ? decidedAction(prev.t, 'blocking', /./) + decidedAction(prev.t, 'temp_rules', /nxdomain/) + decidedAction(prev.t, 'plugin', /nxdomain/) : 0;
	const blockedQps = haveDecisions ? rate(blockedNow, blockedPrev) : undefined;
	// Totals since start (stable, available on the first poll).
	const totalAll = sum(dNow);
	const pct = (n: number, d: number) => (d > 0 ? (n / d) * 100 : null);
	const hitPctAll = pct(cacheHits, cacheLook);
	const blockedPctAll = haveDecisions ? pct(blockedNow, totalAll) : null;

	// ---- clients: one node per group segment with matching devices
	const devByGroup = new Map<string, Device[]>();
	for (const d of devices) {
		const g = groupFor(d.ip, t.groups) ?? '(no group)';
		devByGroup.set(g, [...(devByGroup.get(g) ?? []), d]);
	}
	for (const g of t.groups) {
		const ds = devByGroup.get(g.name) ?? [];
		const queries = ds.reduce((s, d) => s + d.queries, 0);
		node({
			id: `client:${g.name}`,
			kind: 'client',
			title: g.name,
			sub: g.clients.slice(0, 2).join(', ') + (g.clients.length > 2 ? ` +${g.clients.length - 2}` : ''),
			badge: t.devices_plugin ? `${ds.length} dev` : undefined,
			health: g.enabled ? (ds.length || !t.devices_plugin ? 'ok' : 'idle') : 'off',
			status: g.enabled ? 'enabled' : 'disabled',
			stats: [
				['clients', g.clients.join(', ') || 'none'],
				...(t.devices_plugin ? ([['devices', String(ds.length)], ['device queries', fmtN(queries)]] as [string, string][]) : []),
				['blocklists', g.lists.join(', ') || 'none'],
				['active schedules', g.active_schedules.join(', ') || 'none']
			],
			snippet: { devices: ds.slice(0, 12).map((d) => `${d.ip}${d.name ? ` ${d.name}` : ''} (${d.queries})`) },
			links: [
				{ label: 'Groups', href: '/groups' },
				...(t.devices_plugin ? [{ label: 'Devices', href: '/devices' }] : []),
				qlog({ group: g.name })
			]
		});
	}
	const orphan = devByGroup.get('(no group)') ?? [];
	if (orphan.length) {
		node({
			id: 'client:(none)',
			kind: 'client',
			title: 'ungrouped clients',
			sub: 'no group CIDR matches',
			badge: `${orphan.length} dev`,
			health: 'idle',
			stats: [['devices', String(orphan.length)]],
			snippet: { devices: orphan.slice(0, 12).map((d) => `${d.ip}${d.name ? ` ${d.name}` : ''}`) },
			links: [{ label: 'Devices', href: '/devices' }, { label: 'Groups', href: '/groups' }]
		});
	}

	// ---- listeners (one node per transport, addresses listed)
	const byProto = new Map<string, { addrs: string[]; queries: number; prev: number }>();
	for (const l of t.listeners) {
		const e = byProto.get(l.proto) ?? { addrs: [], queries: l.queries, prev: prev?.t.listeners.find((x) => x.proto === l.proto)?.queries ?? 0 };
		e.addrs.push(l.addr);
		byProto.set(l.proto, e);
	}
	const protoName: Record<string, string> = { udp: 'UDP', tcp: 'TCP', dot: 'DoT', doh: 'DoH', doq: 'DoQ' };
	for (const [p, e] of byProto) {
		const r = rate(e.queries, e.prev);
		const ports = [...new Set(e.addrs.map((a) => a.slice(a.lastIndexOf(':') + 1)))];
		node({
			id: `listener:${p}`,
			kind: 'listener',
			title: `${protoName[p] ?? p} :${ports.join(',')}`,
			sub: e.addrs.join(' '),
			badge: r !== undefined ? fmtRate(r) : e.queries ? fmtN(e.queries) : undefined,
			health: 'ok',
			stats: [
				['addresses', e.addrs.join(', ')],
				['requests since start', fmtN(e.queries)]
			],
			links: [{ label: 'Settings', href: '/settings' }]
		});
		edge(`listener:${p}`, 'acl', { rate: r, label: r !== undefined ? fmtRate(r) : undefined });
	}

	// ---- spine stages
	const reach: Record<string, number | undefined> = {};
	if (totalQps !== undefined && haveDecisions) {
		let left = totalQps;
		const before: Record<string, string[]> = { acl: [], group: ['acl'], temp_rules: ['acl'], rewrite: ['acl', 'temp_rules', 'plugin'], forwarder: ['acl', 'temp_rules', 'plugin', 'rewrite'] };
		void before;
		for (const s of SPINE) {
			reach[s] = Math.max(0, left);
			if (s !== 'group' && s !== 'forwarder') left -= stageRate(s) ?? 0;
		}
	}
	const stage = (id: string, n: Omit<TNode, 'id' | 'kind'>) => node({ id, kind: 'stage', ...n });

	stage('acl', {
		title: 'ACL',
		sub: `${t.acl.allow.length} networks${t.acl.drop_any ? ' · drop ANY' : ''}`,
		badge: haveDecisions && (dNow.get('acl') ?? 0) ? `${fmtN(dNow.get('acl') ?? 0)} drop` : undefined,
		health: 'ok',
		stats: [
			['allow', t.acl.allow.join(', ')],
			['drop ANY', t.acl.drop_any ? 'yes' : 'no'],
			['dropped since start', haveDecisions ? fmtN(dNow.get('acl') ?? 0) : 'n/a']
		],
		snippet: { acl: t.acl },
		links: [{ label: 'Settings', href: '/settings' }]
	});
	stage('group', {
		title: t.views.length ? 'Group & view' : 'Group',
		sub: `${t.groups.length} groups${t.views.length ? ` · ${t.views.length} views` : ''} · longest CIDR`,
		health: t.groups.length ? 'ok' : 'idle',
		stats: [
			['groups', t.groups.map((g) => g.name).join(', ') || 'none'],
			['views', t.views.map((v) => `${v.name} (${v.providers.join('+') || 'all'})`).join(', ') || 'none']
		],
		snippet: { views: t.views },
		links: [{ label: 'Groups', href: '/groups' }, { label: 'Rewrites & views', href: '/rewrites' }]
	});
	stage('temp_rules', {
		title: 'Temp rules',
		sub: `${t.temp_rules} active`,
		health: t.temp_rules ? 'ok' : 'idle',
		stats: [['active rules', String(t.temp_rules)], ['decided since start', haveDecisions ? fmtN(dNow.get('temp_rules') ?? 0) : 'n/a']],
		links: [{ label: 'Groups (temp rules)', href: '/groups' }]
	});
	const rwTotal = Object.values(t.rewrites).reduce((s, n) => s + n, 0);
	const supp = t.rewrites_suppressed_by_provider;
	const suppTotal = supp ? Object.values(supp).reduce((s, n) => s + n, 0) : null;
	const rwR = stageRate('rewrite');
	stage('rewrite', {
		title: 'Rewrites',
		sub: `${fmtN(rwTotal)} rules · ${Object.keys(t.rewrites).length} sources`,
		badge: rwR !== undefined ? fmtRate(rwR) : haveDecisions ? fmtN(dNow.get('rewrite') ?? 0) : undefined,
		health: 'ok',
		stats: [
			['rules', fmtN(rwTotal)],
			...(suppTotal !== null ? ([['suppressed (redundant)', fmtN(suppTotal)]] as [string, string][]) : []),
			['answered since start', haveDecisions ? fmtN(dNow.get('rewrite') ?? 0) : 'n/a'],
			['precedence', 'exact > longer wildcard > shorter, ties: earliest provider']
		],
		links: [{ label: 'Rewrites', href: '/rewrites' }, qlog({ result: 'rewrite' })]
	});
	stage('forwarder', {
		title: 'Forwarders',
		sub: t.forwarders.length ? `${t.forwarders.length} zones` : 'none',
		health: t.forwarders.length ? 'ok' : 'idle',
		stats: [['zones', t.forwarders.map((f) => f.zone).join(', ') || 'none'], ['note', 'forwarded names skip blocking and rebinding']],
		snippet: { forwarders: t.forwarders },
		links: [{ label: 'Settings', href: '/settings' }]
	});
	const cnameGroups = t.groups.filter((g) => g.cname_inspection).length;
	const ipGroups = t.groups.filter((g) => g.block_ips > 0).length;
	const sched = t.groups.reduce((s, g) => s + g.schedules, 0);
	const activeSched = t.groups.flatMap((g) => g.active_schedules.map((s) => `${g.name}/${s}`));
	const blR = stageRate('blocking');
	stage('blocking', {
		title: 'Blocking',
		sub: `${t.blocklists.length} lists · ${sched} schedules${cnameGroups ? ' · CNAME' : ''}${ipGroups ? ' · IP' : ''}`,
		badge: blockedPctAll !== null ? `${blockedPctAll.toFixed(1)}% blk` : undefined,
		health: t.blocklists.some((l) => l.error) ? 'warn' : 'ok',
		stats: [
			['blocklist entries', fmtN(t.blocklists.reduce((s, l) => s + l.entries, 0))],
			['blocked rate', blR !== undefined ? fmtRate(blR) : 'n/a'],
			['blocked since start', haveDecisions ? fmtN(blockedNow) : 'n/a'],
			['schedules', `${sched} (${activeSched.join(', ') || 'none active'})`],
			['CNAME inspection', `${cnameGroups}/${t.groups.length} groups`],
			['answer IP blocking', `${ipGroups}/${t.groups.length} groups`],
			['precedence', 'group allow > block > lists (suffix match)']
		],
		links: [{ label: 'Blocklists', href: '/blocklists' }, { label: 'Groups', href: '/groups' }, qlog({ result: 'blocked' })]
	});
	const hitR = hitRate !== undefined && lookRate && lookRate > 0.05 ? (hitRate / lookRate) * 100 : null;
	stage('cache', {
		title: 'Cache',
		sub: t.cache.enabled ? `${fmtN(t.cache.entries)} / ${fmtN(t.cache.max_entries)} entries` : 'disabled',
		badge: hitPctAll !== null ? `${(hitR ?? hitPctAll).toFixed(0)}% hit` : undefined,
		health: t.cache.enabled ? 'ok' : 'off',
		stats: [
			['entries', `${fmtN(t.cache.entries)} of ${fmtN(t.cache.max_entries)}`],
			['hit ratio (since start)', hitPctAll !== null ? `${hitPctAll.toFixed(1)}%` : 'n/a'],
			['hit ratio (now)', hitR !== null ? `${hitR.toFixed(1)}%` : 'n/a'],
			['hits / stale / misses', `${fmtN(t.cache.hits)} / ${fmtN(t.cache.stale_hits)} / ${fmtN(t.cache.misses)}`]
		],
		links: [{ label: 'Settings', href: '/settings' }, qlog({ result: 'cached' })]
	});
	const isRecursive = Boolean(t.recursor?.enabled || t.upstream.mode === 'recursive');
	const recSnap = t.recursor?.enabled ? t.recursor.snapshot : null;
	const ups = t.upstream.upstreams;
	const activeUps = ups.filter((u) => u.role !== 'inactive');
	const fallbackUps = activeUps.filter((u) => u.role === 'fallback' || (isRecursive && !u.role));
	const inactiveUps = ups.filter((u) => u.role === 'inactive');
	const healthy = activeUps.filter((u) => u.state === 'closed').length;
	stage('upstream', {
		title: isRecursive ? 'Resolution' : 'Upstreams',
		sub: isRecursive
			? `recursive · DNSSEC ${recSnap?.dnssec ? 'on' : 'off'}${fallbackUps.length ? ` · ${fallbackUps.length} fallback` : ''}`
			: `${t.upstream.strategy} · ${healthy}/${activeUps.length} healthy`,
		badge: lookRate !== undefined && hitRate !== undefined ? fmtRate(Math.max(0, lookRate - hitRate)) : undefined,
		health: isRecursive ? (recSnap && !recSnap.primed ? 'warn' : 'ok') : healthy === activeUps.length ? 'ok' : healthy ? 'warn' : 'error',
		stats: isRecursive
			? [
					['mode', 'recursive'],
					['DNSSEC', recSnap ? (recSnap.dnssec ? 'on' : 'off') : 'n/a'],
					...(recSnap ? ([['recursive queries', fmtN(recSnap.queries_total)], ['timeouts / errors', `${fmtN(recSnap.timeouts)} / ${fmtN(recSnap.errors)}`]] as [string, string][]) : []),
					...(fallbackUps.length ? ([['fallback upstreams', `${fallbackUps.length} (${t.upstream.strategy})`]] as [string, string][]) : []),
					...(inactiveUps.length ? ([['inactive servers', String(inactiveUps.length)]] as [string, string][]) : []),
					['servfail since start', haveDecisions ? fmtN(decidedAction(t, 'upstream', /servfail/)) : 'n/a']
				]
			: [
					['strategy', t.upstream.strategy],
					['answer divergences', fmtN(t.upstream.divergence_total)],
					['servfail since start', haveDecisions ? fmtN(decidedAction(t, 'upstream', /servfail/)) : 'n/a']
				],
		links: [{ label: 'Upstreams', href: '/upstreams' }, qlog({ result: 'allowed' }), qlog({ result: 'error' })].map((l, i) => (i === 2 ? { ...l, label: 'Query log (errors)' } : l))
	});
	for (let i = 0; i + 1 < SPINE.length; i++) {
		const a = SPINE[i],
			b = SPINE[i + 1];
		const r = b === 'upstream' ? (lookRate !== undefined && hitRate !== undefined ? Math.max(0, lookRate - hitRate) : undefined) : reach[b];
		edge(a, b, { rate: r, label: b === 'upstream' && r !== undefined ? `miss ${fmtRate(r)}` : r !== undefined ? fmtRate(r) : undefined });
	}
	// clients -> group resolution
	for (const n of nodes.filter((n) => n.kind === 'client')) edge(n.id, 'group');

	// ---- answer sink + short-circuit edges
	node({
		id: 'answer',
		kind: 'answer',
		title: 'Answer',
		sub: totalQps !== undefined ? `${fmtRate(totalQps)} total` : `${fmtN(totalAll)} served`,
		health: 'ok',
		stats: [
			['served since start', haveDecisions ? fmtN(totalAll) : 'n/a'],
			['blocked', blockedPctAll !== null ? `${blockedPctAll.toFixed(1)}%` : 'n/a'],
			['cache hit', hitPctAll !== null ? `${hitPctAll.toFixed(1)}%` : 'n/a']
		],
		snippet: haveDecisions ? Object.fromEntries(t.decisions.map((d) => [`${d.stage}/${d.action}`, d.count])) : undefined,
		links: [qlog({}), { label: 'Dashboard', href: '/' }]
	});
	const short = (from: string, label: string, r: number | undefined) => edge(from, 'answer', { dashed: true, rate: r, label: r !== undefined ? `${label} ${fmtRate(r)}` : label });
	short('rewrite', 'rewritten', stageRate('rewrite'));
	short('blocking', 'blocked', blockedQps);
	short('cache', 'hit', hitRate);

	// ---- rewrite sources (providers + config)
	const sources = new Set([...Object.keys(t.rewrites), ...Object.keys(t.providers)]);
	for (const src of sources) {
		const st = t.providers[src];
		const plugin = src.startsWith('plugin:') ? t.plugins.find((p) => p.provider === src) : undefined;
		// Plugins without rules and without a rules hook do not feed rewrites.
		if (plugin && !plugin.exports.includes('rules.refresh')) continue;
		const rules = t.rewrites[src] ?? st?.rules ?? 0;
		if (plugin && rules === 0 && !t.rewrites[src] && plugin.exports.some((e) => e !== 'rules.refresh')) continue;
		const s = supp?.[src === 'config' ? 'static' : src] ?? supp?.[src];
		const h = src === 'config' ? 'ok' : providerHealth(st, plugin?.enabled ?? true);
		node({
			id: `src:${src}`,
			kind: 'source',
			title: src.replace(/^plugin:/, ''),
			sub: `${fmtN(rules)} rules${s ? ` · ${fmtN(s)} redundant` : ''}${src.startsWith('plugin:') ? ' · plugin' : src === 'config' ? ' · static' : ' · provider'}`,
			badge: st ? st.state : undefined,
			health: h,
			status: st ? `${st.state}, last success ${ago(st.last_success_unix)}` : 'static config',
			error: st?.last_error ?? plugin?.load_error ?? null,
			stats: [
				['rules', fmtN(rules)],
				...(s !== undefined ? ([['suppressed as redundant', fmtN(s)]] as [string, string][]) : []),
				...(st ? ([['last attempt', ago(st.last_attempt_unix)], ['cached snapshot', st.cached_at_unix ? ago(st.cached_at_unix) : 'none']] as [string, string][]) : [])
			],
			snippet: plugin ? { exports: plugin.exports, breaker: plugin.breaker } : st,
			links: [{ label: 'Rewrites from this source', href: `/rewrites${q({ source: src })}` }, ...(plugin ? [{ label: 'Settings (plugins)', href: '/settings' }] : [])]
		});
		edge(`src:${src}`, 'rewrite', { label: `${fmtN(rules)}` });
	}

	// ---- blocklists
	for (const l of t.blocklists) {
		node({
			id: `list:${l.name}`,
			kind: 'list',
			title: l.name,
			sub: `${fmtN(l.entries)} entries · ${l.used_by.length} groups`,
			health: l.error ? 'warn' : l.entries ? 'ok' : 'idle',
			status: l.updated_at ? `updated ${ago(l.updated_at)}` : 'not fetched yet',
			error: l.error,
			stats: [
				['entries', fmtN(l.entries)],
				['source', l.source === 'plugin' ? 'blocklist plugin' : (l.url ?? l.path ?? 'config')],
				['used by', l.used_by.join(', ') || 'no group']
			],
			snippet: { url: l.url, path: l.path, format: l.format },
			links: [{ label: 'Blocklists', href: '/blocklists' }, qlog({ result: 'blocked' })]
		});
		edge(`list:${l.name}`, 'blocking', { label: fmtN(l.entries) });
	}

	// ---- forwarder zones
	for (const f of t.forwarders) {
		const id = `fwd:${f.zone}`;
		node({
			id,
			kind: 'forward',
			title: f.zone,
			sub: `→ ${f.servers.join(', ')}`,
			health: 'ok',
			stats: [['servers', f.servers.join(', ')]],
			links: [{ label: 'Settings', href: '/settings' }, qlog({ domain: f.zone })]
		});
		edge('forwarder', id, { dashed: true });
	}

	// ---- upstreams (and built-in recursor in recursive mode)
	if (isRecursive) {
		const recRate = recSnap && prev?.t.recursor?.snapshot ? rate(recSnap.queries_total, prev.t.recursor.snapshot.queries_total) : undefined;
		node({
			id: 'up:recursive',
			kind: 'upstream',
			title: 'Built-in recursor',
			sub: recSnap
				? `iterative · DNSSEC ${recSnap.dnssec ? 'on' : 'off'}${recSnap.ipv4_only_mode && recSnap.ipv4_only_mode !== 'off' ? ' · IPv4-only' : ''}`
				: 'iterative recursive resolver',
			badge: recRate !== undefined ? fmtRate(recRate) : recSnap ? `${fmtN(recSnap.queries_total)} q` : undefined,
			health: recSnap ? (recSnap.primed ? 'ok' : 'warn') : 'ok',
			status: recSnap ? (recSnap.primed ? 'primed' : 'priming') : 'recursive',
			stats: recSnap
				? [
						['queries', fmtN(recSnap.queries_total)],
						['DNSSEC secure / insecure / bogus', `${fmtN(recSnap.dnssec_secure)} / ${fmtN(recSnap.dnssec_insecure)} / ${fmtN(recSnap.dnssec_bogus)}`],
						['timeouts / errors', `${fmtN(recSnap.timeouts)} / ${fmtN(recSnap.errors)}`],
						['roots primed', `${recSnap.prime_ok}/${recSnap.prime_ok + recSnap.prime_failed || recSnap.roots}`],
						['caches (NS / rec / val)', `${fmtN(recSnap.ns_cache_size)} / ${fmtN(recSnap.record_cache_size)} / ${fmtN(recSnap.validation_cache_size)}`]
					]
				: [['mode', 'recursive']],
			links: [{ label: 'Upstreams', href: '/upstreams' }, qlog({ result: 'allowed' })]
		});
		edge('upstream', 'up:recursive', { rate: recRate, label: recRate !== undefined ? fmtRate(recRate) : undefined });
		edge('up:recursive', 'answer', { rate: recRate });
	}
	const pu = new Map((prev?.t.upstream.upstreams ?? []).map((u) => [u.upstream, u.queries]));
	for (const u of activeUps) {
		const r = pu.has(u.upstream) ? rate(u.queries, pu.get(u.upstream)!) : undefined;
		const isFallback = u.role === 'fallback' || (isRecursive && !u.role);
		const id = `up:${u.upstream}`;
		node({
			id,
			kind: 'upstream',
			title: u.upstream.replace(/^[a-z]+:\/\//, '').replace(/#.*/, ''),
			sub: `${isFallback ? 'fallback · ' : ''}${u.upstream.split(':')[0]}${u.upstream.includes('#') ? ` · ${u.upstream.split('#')[1]}` : ''}`,
			badge: u.latency_ms != null ? `${u.latency_ms.toFixed(0)} ms` : isFallback ? 'fallback' : undefined,
			health: u.state === 'closed' ? (isFallback && u.queries === 0 ? 'idle' : 'ok') : u.state === 'half_open' ? 'warn' : 'error',
			status: `${isFallback ? 'fallback · ' : ''}${u.state === 'closed' ? 'healthy' : u.state === 'open' ? 'ejected (circuit open)' : 'half-open probe'}`,
			stats: [
				...(u.role || isFallback ? ([['role', isFallback ? 'fallback' : u.role ?? 'primary']] as [string, string][]) : []),
				['latency', u.latency_ms != null ? `${u.latency_ms.toFixed(1)} ms` : 'n/a'],
				['score', u.latency_ms != null ? u.score.toFixed(3) : 'n/a'],
				['queries', fmtN(u.queries)],
				['errors / timeouts', `${(u.error_rate * 100).toFixed(1)}% / ${(u.timeout_rate * 100).toFixed(1)}%`],
				['ejections', String(u.ejections)],
				['consecutive failures', String(u.consecutive_failures)],
				['divergences', String(u.divergences)]
			],
			links: [{ label: 'Upstreams', href: '/upstreams' }, qlog({ result: 'allowed' })]
		});
		edge('upstream', id, { dashed: isFallback, rate: r, label: r !== undefined ? fmtRate(r) : isFallback ? 'fallback' : undefined });
		edge(id, 'answer', { dashed: isFallback, rate: r });
	}

	// ---- plugins with log / control hooks (query-log sink, devices, insights ...)
	for (const p of t.plugins) {
		const log = p.exports.some((e) => e.startsWith('log') || e.startsWith('query-log'));
		if (!log) continue;
		const isQl = p.name === t.querylog_plugin;
		const isDev = p.name === t.devices_plugin;
		const id = `sink:${p.name}`;
		const hooks = p.exports.map((e) => (e.startsWith('rules') ? 'rules' : e.startsWith('log') || e.startsWith('query-log') ? 'log' : e.startsWith('control') ? 'control' : e)).join(' · ');
		node({
			id,
			kind: 'sink',
			title: p.name,
			sub: `${isQl ? 'query-log sink · ' : isDev ? 'devices · ' : ''}${hooks}`,
			badge: p.status?.state,
			health: p.load_error ? 'error' : providerHealth(p.status, p.enabled),
			status: p.enabled ? (p.status ? `${p.status.state}, last run ${ago(p.status.last_success_unix)}` : 'loaded') : 'disabled',
			error: p.load_error ?? p.status?.last_error ?? null,
			stats: [
				['hooks', p.exports.join(', ')],
				['breaker', p.breaker ? String(p.breaker.state ?? JSON.stringify(p.breaker)) : 'none']
			],
			snippet: { exports: p.exports, provider: p.provider },
			links: [
				...(isQl ? [qlog({})] : []),
				...(isDev ? [{ label: 'Devices', href: '/devices' }] : []),
				{ label: 'Settings (plugins)', href: '/settings' },
				...(p.name.includes('history') ? [{ label: 'History', href: '/history' }] : [])
			]
		});
		edge('answer', id, { dashed: true, label: 'log' });
		// The devices plugin also names clients: show it feeding the client side.
		if (isDev) edge(id, 'group', { dashed: true, label: 'names' });
	}

	return {
		nodes,
		edges,
		rates: totalQps !== undefined ? { qps: totalQps, hitPct: hitR ?? hitPctAll, blockedPct: blockedQps !== undefined && totalQps ? (blockedQps / totalQps) * 100 : blockedPctAll } : null
	};
}

// ---------------------------------------------------------------- trace (explain -> highlighted path)
export interface TracePath {
	nodes: Set<string>;
	edges: Set<string>;
	decidedBy: string | null;
	rule: string | null;
	summary: string;
}

export function tracePath(g: Graph, e: Explain): TracePath {
	const ids = new Set(g.nodes.map((n) => n.id));
	const path: string[] = [];
	const extra: [string, string][] = [];
	const add = (id: string) => ids.has(id) && !path.includes(id) && path.push(id);
	if (e.group && ids.has(`client:${e.group}`)) add(`client:${e.group}`);
	let rule: string | null = null;
	const decided = e.decided_by;
	for (const s of e.steps) {
		const st = s.stage === 'rebinding' || s.stage === 'plugin' ? null : s.stage;
		if (st === 'acl') {
			add('acl');
			if (s.decision !== 'drop') add('group');
		} else if (st) add(st);
		if (s.rule && (s.stage === decided || s.decision === 'allow' || s.stage === 'forwarder')) rule = s.rule;
		if (s.stage === 'rewrite' && s.rule && s.decision !== 'view') {
			const src = s.rule.split(':').slice(0, -1).join(':');
			const id = `src:${src === 'static' ? 'config' : src}`;
			if (ids.has(id)) extra.push([id, 'rewrite']);
		}
		if (s.stage === 'blocking' && s.detail) {
			const list = s.detail.replace(/^cname hop \d+ \S+: /, '').replace(/ \(group .*\)$/, '');
			if (ids.has(`list:${list}`)) extra.push([`list:${list}`, 'blocking']);
		}
		if (s.stage === 'forwarder' && s.rule && ids.has(`fwd:${s.rule}`)) extra.push(['forwarder', `fwd:${s.rule}`]);
		if (s.stage === 'upstream' && s.rule && ids.has(`up:${s.rule}`)) extra.push(['upstream', `up:${s.rule}`]);
		else if (s.stage === 'upstream' && !s.rule && s.decision === 'recursive' && ids.has('up:recursive')) extra.push(['upstream', 'up:recursive']);
	}
	// Spine stages the trace skipped (temp_rules has no step without a rule) still lie on the path.
	const last = path.filter((p) => (SPINE as readonly string[]).includes(p)).map((p) => SPINE.indexOf(p as (typeof SPINE)[number]));
	const maxI = last.length ? Math.max(...last) : -1;
	const nodesSet = new Set(path);
	for (let i = 0; i <= maxI; i++) nodesSet.add(SPINE[i]);
	const edgesSet = new Set<string>();
	for (let i = 0; i < maxI; i++) edgesSet.add(`${SPINE[i]}>${SPINE[i + 1]}`);
	if (e.group && nodesSet.has(`client:${e.group}`)) edgesSet.add(`client:${e.group}>group`);
	for (const [a, b] of extra) {
		nodesSet.add(a);
		nodesSet.add(b);
		edgesSet.add(`${a}>${b}`);
	}
	const dropped = e.steps.some((s) => s.stage === 'acl' && s.decision === 'drop');
	if (!dropped) {
		nodesSet.add('answer');
		const up = extra.find(([a]) => a === 'upstream');
		if (up) edgesSet.add(`${up[1]}>answer`);
		else if (decided && decided !== 'upstream') edgesSet.add(`${decided}>answer`);
	}
	const step = e.steps.find((s) => s.stage === decided);
	return {
		nodes: nodesSet,
		edges: new Set([...edgesSet].filter((id) => g.edges.some((x) => x.id === id))),
		decidedBy: decided,
		rule,
		summary: dropped ? 'dropped by ACL' : `${decided ?? 'none'}: ${step?.decision ?? ''} ${e.rcode}${e.answers.length ? ` → ${e.answers.length} answer(s)` : ''}`
	};
}
