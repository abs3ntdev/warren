import type { Rewrite, View } from '../types';
import { displayRewrite, type RewritesDocument, type StaticRewrite } from '../rewrites';

interface Context {
	rewrites: () => Rewrite[];
	setRewrites: (rules: Rewrite[]) => void;
	hash: () => string;
	bumpHash: () => void;
	json: (value: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
}

export const mockViews: View[] = [
	{ name: 'lan', clients: ['192.168.0.0/16'], providers: ['static', 'docker'] },
	{ name: 'tailnet', clients: ['100.64.0.0/10'], providers: ['static', 'pangolin'] }
];

/** Shared mock state remains owned by the dispatcher, not a second hidden rule list. */
export async function rewritesMock(c: Context, method: string, path: string, req: Request): Promise<Response> {
	const snapshot = (): RewritesDocument => ({
		hash: c.hash(),
		rewrites: c
			.rewrites()
			.filter((r) => r.source === 'config')
			.map((r): StaticRewrite => {
				const out: StaticRewrite = {
					name: r.name,
					action: r.action === 'upstream' ? 'upstream' : 'answer',
					ttl: r.ttl
				};
				if (r.answer.length) out.answer = r.answer;
				if (r.answers && Object.keys(r.answers).length) out.answers = r.answers;
				if (r.views?.length) out.views = r.views;
				if (r.cname) out.cname = r.cname;
				if (r.txt?.length) out.txt = r.txt;
				if (r.mx?.length) out.mx = r.mx;
				if (r.srv?.length) out.srv = r.srv;
				if (r.ptr) out.ptr = r.ptr;
				if (r.caa?.length) out.caa = r.caa;
				return out;
			})
	});
	if (path === '/views') return c.json(mockViews);
	if (method === 'GET') return c.json(path === '/rewrites/config' ? snapshot() : c.rewrites());
	const document = (await req.json()) as RewritesDocument;
	if (!document.hash || !Array.isArray(document.rewrites)) return c.err(400, 'bad_request', 'expected {hash, rewrites}; load /rewrites/config first');
	if (document.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
	const allowed = new Set(['name', 'answer', 'action', 'ttl', 'answers', 'views', 'cname', 'txt', 'mx', 'srv', 'ptr', 'caa']);
	if (document.rewrites.some((r) => Object.keys(r).some((k) => !allowed.has(k)))) return c.err(400, 'bad_request', 'static rewrites must not contain provider display metadata');
	c.setRewrites([...document.rewrites.map(displayRewrite), ...c.rewrites().filter((r) => r.source !== 'config')]);
	c.bumpHash();
	return c.json(snapshot());
}
