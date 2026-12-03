// Mock for `/bypass` in the server's wire shape (devices plugin `bypass` + toggles).
// Rows mirror a live UniFi OS gateway (stat/sta) and warren's devices plugin output.
import type { BypassResp, BypassSettings, BypassSuspect, Group } from '../types';

const nowS = () => Math.floor(Date.now() / 1000);

let canary = true;
const encrypted = new Set<string>(['kids']);

const suspects = (): BypassSuspect[] => [
	{
		ip: '192.168.0.57', ips: ['192.168.0.57', 'fd44:1169:b238:eaca::57'], mac: '6c:5a:b0:2e:ee:09', name: 'kids-ipad', vendor: 'Apple, Inc.',
		network: 'Default', vlan: null, online: true, queries: 1204, last_query: nowS() - 120,
		reasons: [{ kind: 'encrypted_dns', detail: 'looked up dns.google, mozilla.cloudflare-dns.com', count: 37, last_seen: nowS() - 300 }]
	},
	{
		ip: '192.168.40.184', ips: ['192.168.40.184'], mac: 'b4:23:a2:35:53:c0', name: 'pioneer ecoasis', vendor: null,
		network: 'IoT', vlan: 40, online: true, queries: 0, last_query: null,
		reasons: [{ kind: 'no_queries', detail: '16338148 bytes via UniFi, 0 queries in 6h', last_seen: nowS() - 60 }]
	},
	{
		ip: '192.168.0.11', ips: ['192.168.0.11'], mac: 'f0:18:98:44:2c:aa', name: 'macbook', vendor: 'Apple, Inc.',
		network: 'Default', vlan: null, online: true, queries: 5012, last_query: nowS() - 20,
		reasons: [{ kind: 'firefox_canary', detail: 'Firefox checked use-application-dns.net (NXDOMAIN keeps its DoH off when firefox_canary is on)', count: 4, last_seen: nowS() - 900 }]
	}
];

export interface BypassCtx {
	groups: Group[];
	json: (v: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
}

function toggles(c: BypassCtx) {
	return {
		firefox_canary: canary,
		groups: c.groups.map((g) => ({ name: g.name, block_encrypted_dns: encrypted.has(g.name) })),
		encrypted_dns_domains: 58,
		list: 'builtin:encrypted-dns',
		canary: 'use-application-dns.net'
	};
}

export async function bypassMock(m: string, path: string, q: URLSearchParams, req: Request, c: BypassCtx): Promise<Response> {
	if (path === '/bypass' && m === 'GET') {
		const w = q.get('window_hours');
		if (w !== null && !/^\d+$/.test(w)) return c.err(400, 'bad_request', 'window_hours: expected a positive integer');
		const r: BypassResp = {
			detector: 'devices',
			window_hours: w ? Number(w) : 6,
			generated_at: nowS(),
			unifi: { polled_at: nowS() - 42, clients: 90, error: null },
			suspects: suspects(),
			toggles: toggles(c)
		};
		return c.json(r);
	}
	if (path === '/bypass/settings' && m === 'PUT') {
		const b = JSON.parse((await req.text()) || '{}') as BypassSettings;
		for (const name of Object.keys(b.groups ?? {})) if (!c.groups.some((g) => g.name === name)) return c.err(404, 'not_found', `no group ${name}`);
		if (b.firefox_canary !== undefined) canary = b.firefox_canary;
		for (const [name, on] of Object.entries(b.groups ?? {})) on ? encrypted.add(name) : encrypted.delete(name);
		return c.json(toggles(c));
	}
	return c.err(405, 'method_not_allowed', `${m} ${path}`);
}
