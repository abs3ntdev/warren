// Mock of GET /rules/stale and POST /rules/stale/remove (src/api/stale.rs). Rules come from the
// mock config state; hits are fixed per rule so tests are deterministic.

import type { Group, Rewrite } from '../types';
import type { RuleRef, StaleRule, StaleStatus } from '../stale';

interface Ctx {
	rewrites: () => Rewrite[];
	setRewrites: (r: Rewrite[]) => void;
	groups: Group[];
	forwarders: { zone: string; servers: string[] }[];
	json: (v: unknown, status?: number) => Response;
	err: (status: number, code: string, msg: string) => Response;
	hash: () => string;
	bumpHash: () => void;
}

const DAY = 86_400_000;
// days since last hit (null = never within retention), hits
const HITS: Record<string, [number | null, number]> = {
	'rewrite|grafana.lan': [0.01, 912],
	'rewrite|jellyfin.lan': [0.2, 3021],
	'rewrite|nas.lan': [45, 40],
	'rewrite|*.home.example.com': [0.05, 18_220],
	'rewrite|vpn.home.example.com': [null, 0],
	'allow|lan|s.youtube.com': [0.3, 77],
	'allow|lan|clients4.google.com': [null, 0],
	'forwarder|corp.example': [null, 0],
	'forwarder|168.192.in-addr.arpa': [0.01, 5120]
};
const RETENTION = 90;

function candidates(c: Ctx): (RuleRef & { detail: string; approximate: boolean })[] {
	const out: (RuleRef & { detail: string; approximate: boolean })[] = [];
	for (const r of c.rewrites().filter((r) => r.source === 'config'))
		out.push({ kind: 'rewrite', name: r.name, detail: r.action === 'upstream' ? 'action upstream' : `answer ${r.answer.join(', ')}`, approximate: r.action === 'upstream' });
	for (const g of c.groups) {
		for (const d of g.allow) out.push({ kind: 'allow', name: d, group: g.name, detail: 'allow (suffix)', approximate: true });
		for (const d of g.block) out.push({ kind: 'block', name: d, group: g.name, detail: 'block (suffix)', approximate: false });
		for (const s of g.schedules) for (const d of s.block) out.push({ kind: 'schedule_block', name: d, group: g.name, schedule: s.name, detail: `schedule ${s.name} ${s.start}-${s.end}`, approximate: false });
	}
	for (const f of c.forwarders) out.push({ kind: 'forwarder', name: f.zone, detail: `-> ${f.servers.join(', ')}`, approximate: true });
	return out;
}

const key = (r: RuleRef) => [r.kind, r.group, r.schedule, r.name].filter((x) => x != null).join('|');

export async function staleMock(c: Ctx, m: string, path: string, p: URLSearchParams, req: Request): Promise<Response> {
	if (path === '/rules/stale' && m === 'GET') {
		const days = Number(p.get('days') ?? 30);
		if (!(days >= 1 && days <= 3650)) return c.err(400, 'bad_request', 'days must be 1..=3650');
		const now = Date.now();
		const all = candidates(c);
		const rules: StaleRule[] = all
			.map((r) => {
				const [ago, hits] = HITS[key(r)] ?? (r.kind === 'block' ? [45, 3] : [null, 0]);
				const last = ago == null || ago > RETENTION ? null : now - ago * DAY;
				const inWin = last != null && last >= now - days * DAY ? hits : 0;
				const h = last == null ? 0 : hits;
				const status: StaleStatus = last == null ? 'never_matched_within_retention' : inWin ? 'active' : 'stale';
				return { ...r, source: 'config', file: 'warren.jsonc', hits: h, hits_in_window: inWin, last_hit_ms: last, status };
			})
			.filter((r) => p.get('all') === 'true' || r.status !== 'active')
			.sort((a, b) => (a.last_hit_ms ?? 0) - (b.last_hit_ms ?? 0) || key(a).localeCompare(key(b)));
		const start = now - 9 * DAY;
		return c.json({ days, querylog_plugin: 'pg-querylog', retention_days: RETENTION, history_start_ms: start, history_shorter_than_window: start > now - days * DAY, checked: all.length, rules, hash: c.hash() });
	}
	if (path === '/rules/stale/remove' && m === 'POST') {
		const b = (await req.json()) as { rules: RuleRef[]; hash?: string };
		if (!b.rules?.length) return c.err(400, 'bad_request', 'no rules given');
		if (b.hash && b.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const have = new Set(candidates(c).map(key));
		for (const r of b.rules) if (!have.has(key(r))) return c.err(404, 'not_found', `${r.kind} rule ${r.name} not found in the config`);
		for (const r of b.rules) {
			if (r.kind === 'rewrite') c.setRewrites(c.rewrites().filter((x) => !(x.source === 'config' && x.name === r.name)));
			if (r.kind === 'forwarder') c.forwarders.splice(c.forwarders.findIndex((f) => f.zone === r.name), 1);
			const g = c.groups.find((g) => g.name === r.group);
			if (g && r.kind === 'allow') g.allow = g.allow.filter((d) => d !== r.name);
			if (g && r.kind === 'block') g.block = g.block.filter((d) => d !== r.name);
			if (g && r.kind === 'schedule_block') for (const s of g.schedules) if (s.name === r.schedule) s.block = s.block.filter((d) => d !== r.name);
		}
		c.bumpHash();
		return c.json({ removed: b.rules.map((r) => ({ ...r, file: 'warren.jsonc' })), config_hash: c.hash() });
	}
	return c.err(405, 'method_not_allowed', `${m} ${path}`);
}
