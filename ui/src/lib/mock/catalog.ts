// Mock of the catalog routes (GET /blocklists/catalog, POST /blocklists/catalog/apply,
// GET /blocklists/overlap, GET /blocklists/test). Shapes mirror src/api/catalog.rs and were checked
// against a live server (Tower, 2026-12-02). The catalog data is the server's embedded file.

import raw from '../../../../crates/warren-config/src/catalog.jsonc?raw';
import type { BlockList, Explain, Group } from '../types';
import type { Catalog, CatalogList, CatalogProvider } from '../catalog';

type Entry = Omit<CatalogList, 'enabled' | 'live'>;
const data: { version: number; updated: string; providers: CatalogProvider[]; lists: Entry[] } = JSON.parse(
	raw
		.split('\n')
		.filter((l) => !l.trim().startsWith('//'))
		.join('\n')
);
for (const l of data.lists) {
	const p = data.providers.find((x) => x.id === l.provider)!;
	l.homepage ??= p.homepage;
	l.license ??= p.license;
}

/** Same folding as `blocking::catalog::url_key`. */
export function urlKey(url: string): string {
	let s = url.trim();
	const i = s.indexOf('://');
	if (i >= 0) s = s.slice(i + 3);
	const j = s.indexOf('/');
	const host = (j < 0 ? s : s.slice(0, j)).toLowerCase();
	const path = (j < 0 ? '' : s.slice(j + 1)).replace(/\/+$/, '');
	const seg = path.split('/');
	const gh = (o: string, r: string, rest: string[]) => `gh/${o.toLowerCase()}/${r.toLowerCase()}/${rest.join('/')}`;
	if (host === 'raw.githubusercontent.com' && seg.length >= 4) return gh(seg[0], seg[1], seg[2] === 'refs' && seg.length >= 6 && seg[3] === 'heads' ? seg.slice(5) : seg.slice(3));
	if (host === 'cdn.jsdelivr.net' && seg.length >= 4 && seg[0] === 'gh') return gh(seg[1], seg[2].split('@')[0], seg.slice(3));
	if (host.endsWith('.github.io') && seg.length >= 2) return gh(host.slice(0, -'.github.io'.length), seg[0], seg.slice(1));
	return `${host}/${path}`;
}

const allUrls = (e: Entry) => [e.url, ...Object.values(e.urls ?? {})];
const match = (url: string | null | undefined) => (url ? data.lists.find((e) => allUrls(e).some((u) => urlKey(u) === urlKey(url))) : undefined);

// Deterministic fake domain sets per list so overlap/test have something consistent to show.
const UNIQUE_SHARE: Record<string, number> = { 'hagezi-pro': 0.18, 'oisd-big': 0.22, 'firebog-easyprivacy': 0.35, 'perflyst-smarttv': 0.85 };

interface Ctx {
	lists: BlockList[];
	groups: Group[];
	usedBy: (n: string) => string[];
	json: (v: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
	bumpHash: () => string;
	hash: () => string;
	explain: (name: string, qtype: string, client: string) => Explain;
}

function catalog(c: Ctx): Catalog {
	const byId = new Map<string, BlockList>();
	for (const l of c.lists) {
		const e = match(l.url);
		if (e) byId.set(e.id, l);
	}
	const matched = new Set([...byId.values()].map((l) => l.name));
	return {
		version: data.version,
		updated: data.updated,
		hash: c.hash(),
		providers: data.providers,
		lists: data.lists.map((e) => {
			const l = byId.get(e.id);
			return {
				...e,
				enabled: !!l,
				live: l
					? { name: l.name, url: l.url ?? '', entries: l.entries, unique: Math.round(l.entries * (UNIQUE_SHARE[e.id] ?? 0.5)), updated_at: l.updated_at ?? null, error: l.error ?? null, used_by: c.usedBy(l.name) }
					: null
			};
		}),
		unmatched: c.lists.filter((l) => l.source === 'config' && !matched.has(l.name)).map((l) => l.name),
		bytes_per_entry: 30.6
	};
}

export async function catalogMock(m: string, path: string, p: URLSearchParams, req: Request, c: Ctx): Promise<Response> {
	if (path === '/blocklists/catalog' && m === 'GET') return c.json(catalog(c));
	if (path === '/blocklists/catalog/apply' && m === 'POST') {
		const b = (await req.json()) as { enable?: string[]; disable?: string[]; groups?: string[] | null; hash?: string | null };
		const enable = b.enable ?? [];
		const disable = b.disable ?? [];
		for (const id of [...enable, ...disable]) if (!data.lists.some((e) => e.id === id)) return c.err(400, 'bad_request', `unknown catalog id ${id}`);
		if (b.hash && b.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		if (b.groups?.some((g) => !c.groups.some((x) => x.name === g))) return c.err(400, 'bad_request', 'unknown group');
		const enabled: [string, string][] = [];
		const disabled: [string, string][] = [];
		for (const id of disable) {
			for (const l of c.lists.filter((l) => match(l.url)?.id === id)) {
				c.lists.splice(c.lists.indexOf(l), 1);
				for (const g of c.groups) {
					g.lists = g.lists.filter((x) => x !== l.name);
					for (const s of g.schedules) s.lists = s.lists.filter((x) => x !== l.name);
				}
				disabled.push([id, l.name]);
			}
		}
		for (const id of enable) {
			if (c.lists.some((l) => match(l.url)?.id === id)) continue;
			const e = data.lists.find((x) => x.id === id)!;
			const name = c.lists.some((l) => l.name === id) ? `catalog-${id}` : id;
			c.lists.push({ name, source: 'config', url: e.url, path: null, format: e.format ?? 'auto', entries: e.entries, updated_at: Math.floor(Date.now() / 1000), error: null, used_by: [] });
			for (const g of c.groups) if (!b.groups || b.groups.includes(g.name)) if (!g.lists.includes(name)) g.lists.push(name);
			enabled.push([id, name]);
		}
		if (enabled.length || disabled.length) c.bumpHash();
		return c.json({ enabled, disabled, catalog: catalog(c) });
	}
	if (path === '/blocklists/overlap' && m === 'GET') {
		const cat = catalog(c);
		const live = c.lists.filter((l) => l.source === 'config' || l.source === 'plugin');
		const ids: Record<string, string> = {};
		for (const e of cat.lists) if (e.live) ids[e.live.name] = e.id;
		const lists = live.map((l) => {
			const id = ids[l.name];
			return { name: l.name, entries: l.entries, unique: Math.round(l.entries * (UNIQUE_SHARE[id] ?? 0.5)) };
		});
		const pairs = lists.map((a, i) => lists.map((b, j) => (i === j ? a.entries : Math.round(Math.min(a.entries - a.unique, b.entries - b.unique) * 0.6))));
		return c.json({ generation: 7, total: lists.reduce((s, l) => s + l.unique, 0) + Math.round(lists.reduce((s, l) => s + l.entries - l.unique, 0) / 2), lists, pairs, compute_ms: 41.7, catalog_ids: ids });
	}
	if (path === '/blocklists/test' && m === 'GET') {
		const name = (p.get('name') ?? '').trim().toLowerCase().replace(/\.$/, '');
		if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(name)) return c.err(400, 'bad_request', 'bad domain');
		const cat = catalog(c);
		const ids: Record<string, string> = {};
		for (const e of cat.lists) if (e.live) ids[e.live.name] = e.id;
		// Ad/tracker-looking names match the big ad lists; everything else matches nothing.
		const labels = name.split('.');
		const rule = labels.slice(-2).join('.');
		const adish = /(ad|track|doubleclick|analytics|telemetry|metrics|pixel)/.test(name);
		const matches: { kind: string; source: string; rule: string; action: string; matching: string; catalog_id: string | null }[] = adish
			? c.lists
					.filter((l) => l.entries > 40_000 && l.source === 'config')
					.map((l) => ({ kind: 'list', source: l.name, rule, action: 'block', matching: 'suffix', catalog_id: ids[l.name] ?? null }))
			: [];
		for (const g of c.groups) {
			const a = g.allow.find((d) => name === d || name.endsWith(`.${d}`));
			if (a) matches.unshift({ kind: 'group', source: g.name, rule: a, action: 'allow', matching: 'suffix', catalog_id: null });
		}
		const explain = c.explain(name, 'A', p.get('client') ?? '127.0.0.1');
		if (matches.some((x) => x.action === 'block') && !matches.some((x) => x.action === 'allow')) {
			explain.decided_by = 'blocking';
			explain.rcode = 'NXDomain';
			explain.answers = [];
			explain.steps = [...explain.steps.filter((s) => s.stage === 'acl' || s.stage === 'rewrite' || s.stage === 'forwarder'), { stage: 'blocking', decision: 'nxdomain', rule, detail: `list:${matches[0].source} (group ${explain.group ?? 'default'})` }];
		}
		return c.json({ name, matches, explain });
	}
	return c.err(405, 'method_not_allowed', `${m} ${path}`);
}
