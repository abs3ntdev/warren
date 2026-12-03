// Mock of the impact simulator (POST/GET/DELETE /blocklists/impact). Shapes mirror
// src/api/impact.rs + src/blocking/impact.rs; numbers are deterministic per request so e2e tests
// can assert on them. A job advances one step per poll (queued -> fetching -> running -> done).

import type { ImpactJob, ImpactReq, ImpactResult, DomainImpact, ClientImpact, Effect } from '../impact';

interface Hit {
	client: string;
	name: string | null;
	group: string;
	domain: string;
	names: string[];
	queries: number;
}

// Newly blocked by a smart-TV style list; heavy hitter on the living room TV.
const BLOCK: Hit[] = [
	{ client: '192.168.0.42', name: 'living-room-tv', group: 'lan', domain: 'youtube.com', names: ['www.youtube.com', 'youtubei.googleapis.youtube.com'], queries: 1204 },
	{ client: '192.168.0.57', name: 'kids-ipad', group: 'kids', domain: 'youtube.com', names: ['m.youtube.com'], queries: 88 },
	{ client: '192.168.0.42', name: 'living-room-tv', group: 'lan', domain: 'samsungcloudsolution.com', names: ['api.samsungcloudsolution.com'], queries: 310 },
	{ client: '192.168.0.10', name: 'abs-desktop', group: 'lan', domain: 'netflix.com', names: ['ichnaea.netflix.com'], queries: 42 },
	{ client: '192.168.0.42', name: 'living-room-tv', group: 'lan', domain: 'netflix.com', names: ['ichnaea.netflix.com', 'nrdp.prod.ftl.netflix.com'], queries: 17 }
];
const UNBLOCK: Hit[] = [
	{ client: '192.168.0.23', name: 'pixel-8', group: 'lan', domain: 'doubleclick.net', names: ['ads.doubleclick.net'], queries: 230 },
	{ client: '192.168.0.10', name: 'abs-desktop', group: 'lan', domain: 'googlesyndication.com', names: ['pagead2.googlesyndication.com'], queries: 61 }
];

interface Job {
	job: ImpactJob;
	steps: number;
	key: string;
}
const jobs: Job[] = [];
let next = 1;

const keyOf = (r: ImpactReq) => JSON.stringify({ ...r, fresh: undefined });

function label(r: ImpactReq): string {
	if (r.catalog_id) return r.catalog_id;
	if (r.url) return new URL(r.url).host;
	if (r.remove_list) return `removing ${r.remove_list}`;
	return `${r.rule!.action === 'block' ? 'blocking' : 'allowing'} ${r.rule!.domain}`;
}

function report(r: ImpactReq): ImpactResult {
	const days = r.days ?? 7;
	const heavy = r.heavy ?? 500;
	const scale = (q: number) => Math.max(1, Math.round((q * days) / 7));
	const exc = new Set((r.exceptions ?? []).map((d) => d.toLowerCase().replace(/^\*\./, '')));
	let hits: [Hit, Effect][];
	if (r.remove_list) hits = UNBLOCK.map((h) => [h, 'unblock']);
	else if (r.rule?.action === 'allow') hits = UNBLOCK.filter((h) => h.domain === r.rule!.domain || r.rule!.domain.endsWith(`.${h.domain}`)).map((h) => [h, 'unblock']);
	else if (r.rule) hits = BLOCK.filter((h) => h.domain === r.rule!.domain).map((h) => [h, 'block']);
	else hits = BLOCK.map((h) => [h, 'block']);
	hits = hits.filter(([h, e]) => e === 'unblock' || !exc.has(h.domain)).map(([h, e]) => [{ ...h, queries: scale(h.queries) }, e]);
	const lbl = label(r);
	const doms = new Map<string, DomainImpact>();
	const clients = new Map<string, ClientImpact>();
	for (const [h, e] of hits) {
		const k = `${h.domain}|${e}`;
		const d = doms.get(k) ?? { domain: h.domain, effect: e, queries: 0, clients: 0, names: [], rule: e === 'block' ? h.domain : 'ads', source: e === 'block' ? `list:whatif-${lbl}` : 'list:hagezi-pro', groups: [] };
		d.queries += h.queries;
		d.clients += 1;
		for (const n of h.names) if (!d.names.includes(n)) d.names.push(n);
		if (!d.groups.includes(h.group)) d.groups.push(h.group);
		doms.set(k, d);
		const c = clients.get(h.client) ?? { client: h.client, name: h.name, group: h.group, blocked_queries: 0, unblocked_queries: 0, domains: [] };
		if (e === 'block') c.blocked_queries += h.queries;
		else c.unblocked_queries += h.queries;
		c.domains.push({ domain: h.domain, effect: e, queries: h.queries });
		clients.set(h.client, c);
	}
	const tot = (e: Effect) => {
		const hs = hits.filter(([, x]) => x === e).map(([h]) => h);
		return { queries: hs.reduce((a, h) => a + h.queries, 0), pairs: hs.reduce((a, h) => a + h.names.length, 0), clients: new Set(hs.map((h) => h.client)).size, domains: new Set(hs.map((h) => h.domain)).size };
	};
	const warnings = hits
		.filter(([h]) => h.queries >= heavy)
		.map(([h, e]) => ({ domain: h.domain, effect: e, client: h.client, client_name: h.name, queries: h.queries, message: `${lbl} would ${e} ${h.domain} on ${h.name ?? h.client}, ${h.queries.toLocaleString('en-US')} queries` }))
		.sort((a, b) => b.queries - a.queries);
	return {
		label: lbl,
		days,
		since_ms: Date.now() - days * 86400_000,
		list_entries: r.catalog_id || r.url ? 18_542 : null,
		truncated: false,
		heavy,
		newly_blocked: tot('block'),
		newly_unblocked: tot('unblock'),
		pairs_scanned: 4_210 * days,
		queries_scanned: 61_877 * days,
		by_client: [...clients.values()].sort((a, b) => b.blocked_queries + b.unblocked_queries - (a.blocked_queries + a.unblocked_queries)),
		by_domain: [...doms.values()].sort((a, b) => b.queries - a.queries),
		warnings
	};
}

function advance(j: Job) {
	const s = j.job;
	if (s.state === 'cancelled' || s.state === 'done' || s.state === 'failed') return;
	j.steps++;
	const r = s.request;
	if (r.url?.includes('fail')) {
		Object.assign(s, { state: 'failed', error: 'fetching list: HTTP status client error (404 Not Found)', finished_ms: Date.now() });
		return;
	}
	const total = 4_210 * (r.days ?? 7);
	if (j.steps === 1) s.state = r.catalog_id || r.url ? 'fetching' : 'running';
	else if (j.steps < 4) Object.assign(s, { state: 'running', progress: { pairs_done: Math.round((total * (j.steps - 1)) / 3), pairs_total: total } });
	else Object.assign(s, { state: 'done', progress: { pairs_done: total, pairs_total: total }, finished_ms: Date.now(), result: report(r) });
}

type J = (v: unknown, status?: number) => Response;
type E = (status: number, code: string, message: string) => Response;

export async function impactMock(m: string, path: string, req: Request, json: J, err: E, lists: string[], groups: string[]): Promise<Response> {
	const id = path.match(/^\/blocklists\/impact\/([^/]+)$/)?.[1];
	if (path === '/blocklists/impact' && m === 'GET') return json(jobs.map((j) => ({ ...j.job, result: undefined })).reverse());
	if (path === '/blocklists/impact' && m === 'POST') {
		const r = (await req.json()) as ImpactReq;
		const n = [r.catalog_id, r.url, r.remove_list, r.rule].filter((x) => x != null).length;
		if (n !== 1) return err(400, 'bad_request', 'give exactly one of catalog_id, url, remove_list, rule');
		if (r.remove_list && !lists.includes(r.remove_list)) return err(404, 'not_found', `no list ${r.remove_list}`);
		if (r.groups?.some((g) => !groups.includes(g))) return err(400, 'bad_request', `unknown group ${r.groups.find((g) => !groups.includes(g))}`);
		if (r.rule && !/^[a-z0-9*.-]+\.?$/i.test(r.rule.domain.trim())) return err(400, 'bad_request', `bad domain "${r.rule.domain}"`);
		const key = keyOf(r);
		const hit = !r.fresh && jobs.find((j) => j.key === key && j.job.state === 'done');
		if (hit) return json({ ...hit.job, cached: true });
		const job: ImpactJob = { id: `imp-${next++}`, state: 'queued', request: { ...r, fresh: undefined }, progress: { pairs_done: 0, pairs_total: null }, created_ms: Date.now(), finished_ms: null, cached: false, error: null };
		jobs.push({ job, steps: 0, key });
		return json(job, 202);
	}
	const j = jobs.find((x) => x.job.id === id);
	if (!j) return err(404, 'not_found', `no impact job ${id}`);
	if (m === 'GET') {
		advance(j);
		return json(j.job);
	}
	if (m === 'DELETE') {
		if (!j.job.finished_ms) Object.assign(j.job, { state: 'cancelled', finished_ms: Date.now() });
		return json(j.job);
	}
	return err(405, 'method_not_allowed', `${m} ${path}`);
}
