// Deterministic workbench demo. Never opens sockets or calls fetch.
// The shared dispatcher authenticates first. POST also checks the supplied principal role here.
import type { DnsMetadata, DnsProbe, DnsRecord, DnsResult } from '../dns-diagnostics';

const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR', 'SRV', 'CAA', 'HTTPS', 'SVCB', 'DNSKEY', 'DS', 'NAPTR', 'TLSA'];
const targets = [
	{ id: 'upstream-0', label: 'Configured upstream 1 (demo)', target: 'udp://192.0.2.53:53' },
	{ id: 'upstream-1', label: 'Configured upstream 2 (demo)', target: 'tcp://192.0.2.54:53' },
	{ id: 'upstream-2', label: 'Configured upstream 3 (demo)', target: 'tls://192.0.2.55:853#dns.example.com' },
	{ id: 'upstream-3', label: 'Configured upstream 4 (demo)', target: 'https://192.0.2.56:443/dns-query#dns.example.com' },
	{ id: 'local-0-udp', label: 'This node (udp, demo)', target: 'udp://127.0.0.1:53' },
	{ id: 'local-0-tcp', label: 'This node (tcp, demo)', target: 'tcp://127.0.0.1:53' }
];
const metadata: DnsMetadata = {
	targets, types, max_timeout_ms: 10000, max_concurrency: 8, query_requires_admin: true,
	note: 'Demo only: no network queries. Configured/custom probes bypass routing, blocking and cache. This node targets use the normal listener pipeline in a real deployment.'
};
const fail = (status: number, message: string, code = 'bad_request') => Response.json({ error: { code, message } }, { status });

function validName(name: string): boolean {
	if (name === '.') return true;
	const bare = name.replace(/\.$/, '');
	return bare.length > 0 && bare.length <= 253 && bare.split('.').every((label) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label));
}

function validTarget(target: string): boolean {
	if (target.startsWith('https://')) return targets.some((t) => t.target === target);
	if (target.length > 512 || !/^(udp|tcp|tls):\/\//.test(target)) return false;
	try {
		const url = new URL(target);
		const host = url.hostname.toLowerCase();
		const ipv6 = host.startsWith('[') && host.endsWith(']');
		if ((!ipv6 && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) || url.username || url.password || url.search || (url.pathname && url.pathname !== '/')) return false;
		if (['0.0.0.0', '255.255.255.255', '[::]', '[::ffff:0:0]', '[::ffff:ffff:ffff]'].includes(host) || (ipv6 ? /^\[ff/i.test(host) : Number(host.split('.')[0]) >= 224)) return false;
		if (!ipv6 && host.split('.').some((n) => Number(n) > 255)) return false;
		const tls = url.protocol === 'tls:';
		const port = Number(url.port || (tls ? 853 : 53));
		if (port < 1 || port > 65535 || (port !== (tls ? 853 : 53) && !targets.some((t) => t.target === target))) return false;
		if (!tls) return !url.hash;
		const sni = url.hash.slice(1);
		return !!sni && sni.length <= 253 && !/^\d+\.\d+\.\d+\.\d+$/.test(sni) && sni.split('.').every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s));
	} catch { return false; }
}

export async function diagnosticsMock(method: string, path: string, req: Request, role: string): Promise<Response | null> {
	if (path !== '/diagnostics/dns') return null;
	if (method === 'GET') return Response.json(metadata);
	if (method !== 'POST') return fail(405, 'Use GET for metadata or POST for a query', 'method_not_allowed');
	if (role !== 'admin') return fail(403, 'admin role required', 'forbidden');
	const body = await req.text();
	if (new TextEncoder().encode(body).length > 4096) return fail(413, 'DNS diagnostic body exceeds 4096 bytes', 'payload_too_large');
	let input: unknown;
	try { input = JSON.parse(body); } catch { return fail(400, 'invalid diagnostic request'); }
	if (!input || typeof input !== 'object' || Array.isArray(input)) return fail(400, 'invalid diagnostic request');
	const p = input as Partial<DnsProbe>;
	if (Object.keys(p).some((k) => !['name', 'record_type', 'target', 'timeout_ms'].includes(k)) || typeof p.name !== 'string' || typeof p.record_type !== 'string' || typeof p.target !== 'string') return fail(400, 'name, record_type and target are required');
	if (!validName(p.name)) return fail(400, "name must be an ASCII DNS name or '.' for the DNS root");
	if (!types.includes(p.record_type.toUpperCase())) return fail(400, 'unsupported DNS record type');
	if (!validTarget(p.target)) return fail(400, 'Use a literal DNS endpoint on port 53, DoT on port 853 with a certificate name, or an exact configured DoH target');
	const timeout = p.timeout_ms ?? 3000;
	if (!Number.isInteger(timeout) || timeout < 1 || timeout > 10000) return fail(400, 'timeout_ms must be between 1 and 10000');
	const name = p.name === '.' ? '.' : `${p.name.replace(/\.$/, '').toLowerCase()}.`;
	const recordType = p.record_type.toUpperCase();
	const record = (type: string, data: string, ttl = 300, owner = name): DnsRecord => ({ name: owner, record_type: type, class: 'IN', ttl, data });
	const examples: Record<string, string> = {
		A: '192.0.2.80', AAAA: '2001:db8::80', CNAME: 'service.example.com.', MX: '10 mail.example.com.',
		NS: name === '.' ? 'a.root-servers.net.' : 'ns.example.com.', TXT: '"Demo fixture, not a live DNS answer"',
		SOA: 'ns.example.com. hostmaster.example.com. 2026120401 3600 600 86400 300', PTR: 'host.example.com.',
		SRV: '10 20 443 service.example.com.', CAA: '0 issue "example.com"', HTTPS: '1 . alpn="h2"', SVCB: '1 service.example.com.'
	};
	const negative = name === 'missing.example.com.';
	const timedOut = name === 'timeout.example.com.';
	const local = targets.some((t) => t.id.startsWith('local-') && t.target === p.target);
	const response: DnsResult = {
		name, record_type: recordType, target: p.target, timeout_ms: timeout, elapsed_ms: timedOut ? timeout : 0.8,
		ok: !timedOut, rcode: timedOut ? null : negative ? 'NXDOMAIN' : 'NOERROR',
		transport_note: `Demo response, no network query. ${local ? 'This node listener: routing, blocking and cache apply in a real deployment' : 'Direct resolver probe: warren routing, blocking and cache bypassed in a real deployment'}`,
		error: timedOut ? { code: 'timeout', message: `Demo timeout: no complete DNS response within ${timeout}ms` } : null,
		flags: timedOut ? null : { aa: false, tc: false, rd: true, ra: true, ad: false, cd: false },
		answer: negative || timedOut || !examples[recordType] ? [] : [record(recordType, examples[recordType])],
		authority: timedOut ? [] : negative ? [record('SOA', examples.SOA, 300, 'example.com.')] : [record('NS', 'ns.example.com.', 600, name === '.' ? '.' : 'example.com.')],
		additional: timedOut || negative ? [] : [record('A', '192.0.2.53', 600, 'ns.example.com.')], edns: null
	};
	return Response.json(response);
}
