import type { CachePage, CacheRow } from '../types';

let entries: CacheRow[] = [
	{ domain: 'app.example.com', record_type: 'A', variant: 'A', status: 'positive', answers: ['app.example.com. A 203.0.113.9'], answers_truncated: false, remaining_ttl: 240, stale: false, stale_servable: false },
	{ domain: 'app.example.com', record_type: 'AAAA', variant: 'AAAA|do', status: 'positive', answers: ['app.example.com. AAAA 2001:db8::9'], answers_truncated: false, remaining_ttl: 180, stale: false, stale_servable: false },
	{ domain: 'missing.example.com', record_type: 'A', variant: 'A', status: 'nxdomain', answers: [], answers_truncated: false, remaining_ttl: 0, stale: true, stale_servable: true },
	{ domain: 'empty.example.com', record_type: 'HTTPS', variant: 'HTTPS', status: 'nodata', answers: [], answers_truncated: false, remaining_ttl: 60, stale: false, stale_servable: false },
	...Array.from({ length: 53 }, (_, i): CacheRow => ({ domain: `record${String(i).padStart(2, '0')}.example.net`, record_type: 'A', variant: 'A', status: 'positive', answers: [`record${i}.example.net. A 203.0.113.${i + 1}`], answers_truncated: false, remaining_ttl: 120, stale: false, stale_servable: false }))
];

export async function cacheMock(method: string, path: string, p: URLSearchParams, req: Request): Promise<Response> {
	if (method === 'POST' && path === '/cache/flush') {
		entries = [];
		return Response.json({ flushed: true });
	}
	if (method === 'POST' && path === '/cache/purge') {
		const input = (await req.json() as { domain: string }).domain;
		if (!input || input.length > 254 || input.endsWith('..') || input.replace(/\.$/, '').split('.').some((s) => !/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(s))) return Response.json({ error: { code: 'bad_request', message: 'domain must be a DNS name, not a URL or wildcard' } }, { status: 400 });
		const domain = input.toLowerCase().replace(/\.$/, '');
		const removed = entries.filter((e) => e.domain === domain).length;
		entries = entries.filter((e) => e.domain !== domain);
		return Response.json({ domain, removed, scope: 'node' });
	}
	if (method === 'GET' && path === '/cache') {
		const search = (p.get('search') ?? '').toLowerCase().replace(/\.$/, '');
		const type = (p.get('record_type') ?? '').toUpperCase();
		const after = p.get('after');
		const key = (e: CacheRow) => `${e.domain}|${e.variant}`;
		const matching = entries.filter((e) => e.domain.includes(search) && (!type || type === e.record_type)).sort((a, b) => key(a).localeCompare(key(b)));
		const rows = matching.filter((e) => !after || key(e) > after);
		const limit = Math.min(200, Math.max(1, Number(p.get('limit') ?? 50)));
		const page = rows.slice(0, limit);
		const response: CachePage = { scope: 'node', enabled: true, total: entries.length, negative: entries.filter((e) => e.status !== 'positive').length, stale: entries.filter((e) => e.stale).length, matched: matching.length, entries: page, next_cursor: rows.length > limit ? key(page.at(-1)!) : null };
		return Response.json(response);
	}
	return Response.json({ error: { code: 'not_found', message: 'unknown cache operation' } }, { status: 404 });
}
