// Mock for `/bypass` in the server's wire shape (devices plugin `bypass` + UniFi traffic
// cross-check + toggles).
// Rows mirror a live UniFi OS gateway (stat/sta, traffic-flows) and warren's devices plugin output.
import type { BypassResp, BypassSettings, BypassSuspect, BypassTraffic, Group } from '../types';

const nowS = () => Math.floor(Date.now() / 1000);

let canary = true;
const encrypted = new Set<string>(['kids']);

const traffic = (t: Partial<BypassTraffic>): BypassTraffic => ({
	mac: null, ips: [], name: null, network: null, flows: 0, bytes: 0, destinations: 0, resolved: 0, resolved_elsewhere: 0,
	unresolved: [], unresolved_count: 0, unresolved_other: 0, dot: [], plain_dns: [], doh: [], last_seen_ms: Date.now() - 60_000, upstream_only: false,
	...t
});

const suspects = (): BypassSuspect[] => [
	{
		ip: '192.168.40.71', ips: ['192.168.40.71'], mac: '50:14:79:aa:10:71', name: 'android-tv', vendor: 'Google, Inc.',
		network: 'IoT', vlan: 40, online: true, queries: 0, last_query: null, score: 100,
		reasons: [
			{ kind: 'dot', detail: 'DoT/DoQ (port 853) to 8.8.8.8:853, 8.8.4.4:853', count: 14, last_seen: nowS() - 60 },
			{ kind: 'unresolved', detail: '6 of 7 internet destinations (web ports) had no matching warren answer for this client (e.g. 142.250.69.206:443, 172.217.14.238:443, 34.120.5.2:443, +3 more)', count: 6, last_seen: nowS() - 60 },
			{ kind: 'no_queries', detail: '48211200 bytes via UniFi, 0 queries in 6h', last_seen: nowS() - 60 }
		],
		evidence: [
			'+60 DoT/DoQ (port 853) to 8.8.8.8:853, 8.8.4.4:853',
			'+35 6 of 7 internet destinations (web ports) had no matching warren answer for this client (e.g. 142.250.69.206:443, 172.217.14.238:443, 34.120.5.2:443, +3 more)',
			'+20 48211200 bytes via UniFi, 0 queries in 6h'
		],
		traffic: traffic({
			mac: '50:14:79:aa:10:71', ips: ['192.168.40.71'], name: 'android-tv', network: 'IoT', flows: 31, bytes: 48211200, destinations: 9, resolved: 1,
			dot: [{ ip: '8.8.8.8', port: 853, flows: 9, bytes: 41200 }, { ip: '8.8.4.4', port: 853, flows: 5, bytes: 20100 }],
			unresolved: [{ ip: '142.250.69.206', port: 443, flows: 8, bytes: 40100000, domains: ['www.youtube.com'] }, { ip: '172.217.14.238', port: 443, flows: 4, bytes: 6100000 }],
			unresolved_count: 6
		})
	},
	{
		ip: '192.168.0.57', ips: ['192.168.0.57', 'fd44:1169:b238:eaca::57'], mac: '6c:5a:b0:2e:ee:09', name: 'kids-ipad', vendor: 'Apple, Inc.',
		network: 'Default', vlan: null, online: true, queries: 1204, last_query: nowS() - 120, score: 75,
		reasons: [
			{ kind: 'encrypted_dns', detail: 'looked up dns.google, mozilla.cloudflare-dns.com', count: 37, last_seen: nowS() - 300 },
			{ kind: 'doh_ip', detail: 'HTTPS to known DoH resolver 1.1.1.1:443 without a warren answer', count: 3, last_seen: nowS() - 240 }
		],
		evidence: ['+45 HTTPS to known DoH resolver 1.1.1.1:443 without a warren answer', '+30 encrypted DNS lookups: looked up dns.google, mozilla.cloudflare-dns.com'],
		traffic: traffic({ mac: '6c:5a:b0:2e:ee:09', ips: ['192.168.0.57'], name: 'kids-ipad', network: 'Default', flows: 120, bytes: 9_800_000, destinations: 40, resolved: 39, doh: [{ ip: '1.1.1.1', port: 443, flows: 3, bytes: 9000 }] })
	}
];

const dismissed = (): BypassSuspect[] => [
	{
		ip: '192.168.0.11', ips: ['192.168.0.11'], mac: 'f0:18:98:44:2c:aa', name: 'macbook', vendor: 'Apple, Inc.',
		network: 'Default', vlan: null, online: true, queries: 5012, last_query: nowS() - 20, score: 5,
		reasons: [
			{ kind: 'firefox_canary', detail: 'Firefox checked use-application-dns.net (NXDOMAIN keeps its DoH off when firefox_canary is on)', count: 4, last_seen: nowS() - 900 },
			{ kind: 'encrypted_dns', detail: 'looked up mozilla.cloudflare-dns.com', count: 2, last_seen: nowS() - 900 }
		],
		// Fresh flows show no encrypted-DNS traffic: the lookup is info only (0 points).
		evidence: ['+5 Firefox checked use-application-dns.net', 'looked up mozilla.cloudflare-dns.com, but no encrypted-DNS traffic seen in 60m (not scored)', '-10 all 52 internet destinations match warren answers'],
		traffic: traffic({ mac: 'f0:18:98:44:2c:aa', ips: ['192.168.0.11'], name: 'macbook', network: 'Default', flows: 300, bytes: 20_000_000, destinations: 52, resolved: 52 })
	},
	{
		ip: '192.168.40.184', ips: ['192.168.40.184'], mac: 'f8:17:2d:45:a7:2b', name: 'pioneer ecoasis', vendor: null,
		network: 'IoT', vlan: 40, online: true, queries: 0, last_query: null, score: 5,
		reasons: [{ kind: 'no_queries', detail: '18216650 bytes via UniFi, 0 queries in 6h', last_seen: nowS() - 60 }],
		evidence: ['+5 18216650 bytes via UniFi, 0 queries in 6h but no outgoing internet flows in 60m (quiet or LAN-only device)'],
		traffic: null
	},
	{
		ip: '192.168.0.100', ips: ['192.168.0.100'], mac: 'dc:a6:32:00:01:00', name: 'Raspberry Pi', vendor: 'Raspberry Pi Trading Ltd',
		network: 'Default', vlan: null, online: true, queries: 1, last_query: nowS() - 3000, score: 70, excluded: 'warren listen / advertise address',
		reasons: [{ kind: 'dot', detail: 'DoT/DoQ (port 853) to 9.9.9.10:853', count: 2, last_seen: nowS() - 60 }],
		evidence: ['excluded: warren listen / advertise address', '+60 DoT/DoQ (port 853) to 9.9.9.10:853'],
		traffic: traffic({ ips: ['192.168.0.100'], flows: 2, destinations: 1, dot: [{ ip: '9.9.9.10', port: 853, flows: 2, bytes: 3000 }] })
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
			source: { name: 'unifi', polled_at: nowS() - 42, clients: 90, error: null },
			suspects: suspects(),
			dismissed: dismissed(),
			// `localStorage['warren.mock.flows'] = 'down'`: every flow source failed, no earlier result.
			traffic:
				typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.flows') === 'down'
					? { generated_at: nowS(), window_mins: 60, flows: 0, devices: 0, sources: ['devices'], dns_source: 'cache', error: 'devices flows: timed out after 10000 ms', available: false, stale: false, truncated: false }
					: { generated_at: nowS() - 5, window_mins: 60, flows: 2707, devices: 16, sources: ['devices'], dns_source: 'querylog', error: null, available: true, stale: false, flows_cached_at: nowS() - 30, truncated: false },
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
