// Mock for the onboarding API (`/onboarding/*`). Endpoint values mirror Tower's live config
// (server.tls: acme dns.asdf.cafe, doh_listen :8443 /dns-query, dot/doq :853; keepalived VIPs as
// api.advertise_addresses) in exactly the server's wire shapes (src/api/onboarding.rs).
import type { AppleProfileReq, DeviceCheck, OnboardingEndpoints, RecentClient } from '../types';

type Ctx = { json: (v: unknown, status?: number) => Response; err: (s: number, c: string, m: string) => Response; role: string };

export const endpoints: OnboardingEndpoints = {
	hostname: 'dns.asdf.cafe',
	doh_url: 'https://dns.asdf.cafe:8443/dns-query',
	dot: { host: 'dns.asdf.cafe', port: 853 },
	doq: { host: 'dns.asdf.cafe', port: 853 },
	plain: ['192.168.0.101', 'fd44:1169:b238:ea01::101'],
	plain_wildcard: false,
	can_sign: true,
	querylog: true
};

const nowS = () => Math.floor(Date.now() / 1000);
// Clients with recent encrypted connections. 192.168.0.11 (macbook) uses DoH, the phone DoT.
const seen: Record<string, { protocol: 'dot' | 'doh' | 'doq'; ago: number; count: number }[]> = {
	'192.168.0.11': [{ protocol: 'doh', ago: 40, count: 12 }],
	'192.168.0.23': [{ protocol: 'dot', ago: 95, count: 3 }],
	'100.101.12.7': [{ protocol: 'doq', ago: 600, count: 1 }]
};
// Plain-only clients (queries in the log, no encrypted connection).
const plainOnly: Record<string, number> = { '192.168.0.10': 1520, '192.168.0.42': 311 };

const tokens = new Map<string, { exp: number; r: AppleProfileReq }>();

function esc(s: string) {
	return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function mobileconfig(r: AppleProfileReq): string {
	const proto = r.protocol ?? 'doh';
	const dns = proto === 'doh' ? `<key>DNSProtocol</key><string>HTTPS</string><key>ServerURL</key><string>${endpoints.doh_url}</string>` : `<key>DNSProtocol</key><string>TLS</string><key>ServerName</key><string>${endpoints.hostname}</string>`;
	const rules =
		r.on_demand === 'always'
			? '<key>OnDemandRules</key><array><dict><key>Action</key><string>Connect</string></dict></array>'
			: r.on_demand === 'except_ssids'
				? `<key>OnDemandRules</key><array><dict><key>Action</key><string>Disconnect</string><key>InterfaceTypeMatch</key><string>WiFi</string><key>SSIDMatch</key><array>${(r.ssids ?? []).map((s) => `<string>${esc(s)}</string>`).join('')}</array></dict><dict><key>Action</key><string>Connect</string></dict></array>`
				: '';
	return `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.dnsSettings.managed</string><key>DNSSettings</key><dict>${dns}</dict>${rules}</dict></array><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer></dict></plist>\n`;
}

function validate(r: AppleProfileReq, c: Ctx): Response | null {
	if (r.on_demand === 'except_ssids' && !(r.ssids ?? []).length) return c.err(400, 'bad_request', 'on_demand = except_ssids needs at least one ssid');
	return null;
}

function file(r: AppleProfileReq): Response {
	return new Response(mobileconfig(r), {
		headers: { 'Content-Type': 'application/x-apple-aspen-config', 'Content-Disposition': `attachment; filename="dns.asdf.cafe-${r.protocol ?? 'doh'}.mobileconfig"` }
	});
}

export async function onboardingMock(m: string, path: string, p: URLSearchParams, req: Request, c: Ctx): Promise<Response | null> {
	if (path === '/onboarding' && m === 'GET') return c.json(endpoints);
	if (path === '/onboarding/apple/profile' && m === 'GET') {
		if (c.role !== 'admin') return c.err(403, 'forbidden', 'admin token required');
		const r: AppleProfileReq = { protocol: (p.get('protocol') as 'doh' | 'dot') ?? 'doh', on_demand: (p.get('on_demand') as AppleProfileReq['on_demand']) ?? 'none', ssids: (p.get('ssids') ?? '').split(',').filter(Boolean) };
		return validate(r, c) ?? file(r);
	}
	if (path === '/onboarding/apple/token' && m === 'POST') {
		const r = (await req.json()) as AppleProfileReq;
		const bad = validate(r, c);
		if (bad) return bad;
		const token = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
		tokens.set(token, { exp: nowS() + 600, r });
		return c.json({ token, path: `/api/v1/onboarding/apple/download/${token}`, expires_at: nowS() + 600 });
	}
	const dl = path.match(/^\/onboarding\/apple\/download\/([0-9a-f]+)$/);
	if (dl) {
		const t = tokens.get(dl[1]);
		if (!t || t.exp < nowS()) return c.err(410, 'expired', 'download link expired or unknown; generate a new QR code');
		return file(t.r);
	}
	if (path === '/onboarding/check' && m === 'GET') {
		const client = p.get('client');
		if (!client) {
			const out: RecentClient[] = Object.entries(seen).map(([client, ps]) => ({ client, protocols: ps.map((x) => ({ protocol: x.protocol, last_seen: nowS() - x.ago, count: x.count })) }));
			return c.json(out);
		}
		if (!/^[0-9a-fA-F:.]+$/.test(client) || !(client.includes('.') || client.includes(':'))) return c.err(400, 'bad_request', `client: not an IP: ${client}`);
		const enc = (seen[client] ?? []).map((x) => ({ protocol: x.protocol, last_seen: nowS() - x.ago, count: x.count }));
		const total = enc.length ? enc[0].count * 40 : (plainOnly[client] ?? 0);
		const out: DeviceCheck = {
			client,
			encrypted: enc,
			queries: { total, last_seen: total ? nowS() - 20 : null },
			latest: enc[0]?.protocol ?? (total ? 'plain' : null)
		};
		return c.json(out);
	}
	return null;
}

/** Test hook: mark a client as seen over `protocol` now. */
export function markSeen(client: string, protocol: 'dot' | 'doh' | 'doq') {
	seen[client] = [{ protocol, ago: 0, count: (seen[client]?.[0]?.count ?? 0) + 1 }];
}
