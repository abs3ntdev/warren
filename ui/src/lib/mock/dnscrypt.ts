import type {
	CatalogRelay,
	CatalogResolver,
	DnscryptCatalog,
	DnscryptProbeReq,
	DnscryptProbeResp,
	StampInfo
} from '../types';

type MockHelpers = {
	json: (value: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
	role: 'read' | 'admin';
};

// ---------------------------------------------------------------- binary DNS stamp codec (mock)

function b64urlEncode(bytes: Uint8Array): string {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str: string): Uint8Array {
	const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
	const bin = atob(padded);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function pushLp(buf: number[], s: string | Uint8Array) {
	const bytes = typeof s === 'string' ? enc.encode(s) : s;
	buf.push(bytes.length & 0xff);
	for (const b of bytes) buf.push(b);
}

function pushProps(buf: number[], dnssec: boolean, noLog: boolean, noFilter: boolean) {
	let b0 = 0;
	if (dnssec) b0 |= 1;
	if (noLog) b0 |= 2;
	if (noFilter) b0 |= 4;
	buf.push(b0, 0, 0, 0, 0, 0, 0, 0);
}

function encodeDnscryptStamp(
	addr: string,
	providerName: string,
	seed: number,
	dnssec: boolean,
	noLog: boolean,
	noFilter: boolean
): string {
	const buf: number[] = [0x01];
	pushProps(buf, dnssec, noLog, noFilter);
	pushLp(buf, addr);
	const pk = new Uint8Array(32);
	for (let i = 0; i < 32; i++) pk[i] = (seed * 31 + i * 17 + 7) & 0xff;
	pushLp(buf, pk);
	pushLp(buf, providerName);
	return `sdns://${b64urlEncode(new Uint8Array(buf))}`;
}

function encodeSecureStamp(
	proto: 0x02 | 0x03 | 0x04,
	addr: string,
	host: string,
	path: string | null,
	dnssec: boolean,
	noLog: boolean,
	noFilter: boolean,
	hasPin = false
): string {
	const buf: number[] = [proto];
	pushProps(buf, dnssec, noLog, noFilter);
	pushLp(buf, addr);
	if (hasPin) {
		const pin = new Uint8Array(32).fill(0xab);
		pushLp(buf, pin);
	} else {
		buf.push(0);
	}
	pushLp(buf, host);
	if (proto === 0x02) pushLp(buf, path ?? '/dns-query');
	return `sdns://${b64urlEncode(new Uint8Array(buf))}`;
}

function encodeRelayStamp(addr: string): string {
	const buf: number[] = [0x81];
	pushLp(buf, addr);
	return `sdns://${b64urlEncode(new Uint8Array(buf))}`;
}

function readLp(bytes: Uint8Array, pos: number): [Uint8Array, number] {
	if (pos >= bytes.length) throw new Error('truncated DNS stamp');
	const len = bytes[pos];
	const end = pos + 1 + len;
	if (end > bytes.length) throw new Error('truncated DNS stamp field');
	return [bytes.subarray(pos + 1, end), end];
}

function readVlp(bytes: Uint8Array, pos: number): [Uint8Array[], number] {
	const items: Uint8Array[] = [];
	let cur = pos;
	while (true) {
		if (cur >= bytes.length) throw new Error('truncated VLP in DNS stamp');
		const rawLen = bytes[cur];
		const more = (rawLen & 0x80) !== 0;
		const len = rawLen & 0x7f;
		const end = cur + 1 + len;
		if (end > bytes.length) throw new Error('truncated VLP item in DNS stamp');
		if (len > 0) items.push(bytes.subarray(cur + 1, end));
		cur = end;
		if (!more) break;
	}
	return [items, cur];
}

export function decodeMockStamp(spec: string): StampInfo {
	const trimmed = spec.trim();
	if (!trimmed.startsWith('sdns://')) throw new Error('stamp must start with sdns://');
	const payload = trimmed.slice(7);
	if (!payload || !/^[A-Za-z0-9_-]+$/.test(payload)) {
		throw new Error('invalid base64url characters in DNS stamp');
	}
	let raw: Uint8Array;
	try {
		raw = b64urlDecode(payload);
	} catch {
		throw new Error('invalid base64url encoding in DNS stamp');
	}
	if (raw.length < 2) throw new Error('DNS stamp too short');
	const proto = raw[0];

	if (proto === 0x81) {
		const [addrBytes] = readLp(raw, 1);
		const addr = dec.decode(addrBytes);
		if (!addr) throw new Error('relay stamp missing address');
		return {
			protocol: 'dnscrypt-relay',
			display_name: addr,
			provider_name: null,
			addr,
			path: null,
			dnssec: false,
			no_log: false,
			no_filter: false,
			has_pins: false,
			pin_count: 0
		};
	}

	if (raw.length < 10) throw new Error('DNS stamp header truncated');
	const p0 = raw[1];
	const dnssec = (p0 & 1) !== 0;
	const no_log = (p0 & 2) !== 0;
	const no_filter = (p0 & 4) !== 0;
	const [addrBytes, afterAddr] = readLp(raw, 9);
	const rawAddr = dec.decode(addrBytes);
	const addr = rawAddr || null;

	if (proto === 0x00) {
		if (!addr) throw new Error('plain stamp missing address');
		return {
			protocol: 'plain',
			display_name: addr,
			provider_name: null,
			addr,
			path: null,
			dnssec,
			no_log,
			no_filter,
			has_pins: false,
			pin_count: 0
		};
	}

	if (proto === 0x01) {
		const [pkBytes, afterPk] = readLp(raw, afterAddr);
		if (pkBytes.length !== 32) throw new Error('DNSCrypt stamp public key must be 32 bytes');
		const [provBytes] = readLp(raw, afterPk);
		const provider_name = dec.decode(provBytes);
		if (!provider_name) throw new Error('DNSCrypt stamp missing provider name');
		return {
			protocol: 'dnscrypt',
			display_name: provider_name,
			provider_name,
			addr: addr ? (addr.includes(':') && !addr.endsWith(']') ? addr : `${addr}:443`) : null,
			path: null,
			dnssec,
			no_log,
			no_filter,
			has_pins: false,
			pin_count: 0
		};
	}

	if (proto === 0x02 || proto === 0x03 || proto === 0x04) {
		const [hashes, afterHashes] = readVlp(raw, afterAddr);
		const [hostBytes, afterHost] = readLp(raw, afterHashes);
		const host = dec.decode(hostBytes);
		let path: string | null = null;
		if (proto === 0x02 && afterHost < raw.length) {
			const [pathBytes] = readLp(raw, afterHost);
			path = dec.decode(pathBytes) || '/dns-query';
		}
		const protocol = proto === 0x02 ? 'doh' : proto === 0x03 ? 'dot' : 'doq';
		const display_name = host || addr || protocol;
		return {
			protocol,
			display_name,
			provider_name: host || null,
			addr,
			path,
			dnssec,
			no_log,
			no_filter,
			has_pins: hashes.length > 0,
			pin_count: hashes.length
		};
	}

	throw new Error(`unsupported DNS stamp protocol 0x${proto.toString(16)}`);
}

// ---------------------------------------------------------------- mock catalog seed

function makeResolver(name: string, description: string, stamp: string): CatalogResolver {
	const info = decodeMockStamp(stamp);
	const ipv6 = Boolean(info.addr && info.addr.startsWith('['));
	return {
		name,
		description,
		stamp,
		protocol: info.protocol,
		addr: info.addr,
		ipv6,
		provider_name: info.provider_name,
		dnssec: info.dnssec,
		no_log: info.no_log,
		no_filter: info.no_filter,
		has_pins: info.has_pins
	};
}

function makeRelay(name: string, description: string, addr: string): CatalogRelay {
	const stamp = encodeRelayStamp(addr);
	return {
		name,
		description,
		stamp,
		addr,
		ipv6: addr.startsWith('[')
	};
}

export const DEMO_DNSCRYPT_STAMP = encodeDnscryptStamp(
	'9.9.9.9:8443',
	'2.dnscrypt-cert.quad9.net',
	11,
	true,
	true,
	false
);
export const DEMO_RELAY_STAMP = encodeRelayStamp('51.158.108.203:443');

const builtinResolvers: CatalogResolver[] = [
	makeResolver(
		'quad9-dnscrypt-ip4-filter-pri',
		'Quad9 (anycast) DNSCrypt — DNSSEC, no-log, malware filtering',
		DEMO_DNSCRYPT_STAMP
	),
	makeResolver(
		'quad9-dnscrypt-ip4-nofilter-pri',
		'Quad9 (anycast) DNSCrypt — DNSSEC, no-log, unfiltered',
		encodeDnscryptStamp('9.9.9.10:8443', '2.dnscrypt-cert.quad9.net', 12, true, true, true)
	),
	makeResolver(
		'adguard-dns-dnscrypt',
		'AdGuard DNS DNSCrypt primary — DNSSEC, no-log, ad/tracker filtering',
		encodeDnscryptStamp('94.140.14.14:5443', '2.dnscrypt.default.ns1.adguard.com', 21, true, true, false)
	),
	makeResolver(
		'cloudflare-doh',
		'Cloudflare (anycast) DNS-over-HTTPS — DNSSEC, no-log, unfiltered',
		encodeSecureStamp(0x02, '1.1.1.1:443', 'cloudflare-dns.com', '/dns-query', true, true, true)
	),
	makeResolver(
		'mullvad-doh',
		'Mullvad DNS-over-HTTPS — DNSSEC, no-log, unfiltered',
		encodeSecureStamp(0x02, '194.242.2.2:443', 'dns.mullvad.net', '/dns-query', true, true, true, true)
	),
	makeResolver(
		'quad9-dot-ip4-filter-pri',
		'Quad9 (anycast) DNS-over-TLS — DNSSEC, no-log, malware filtering',
		encodeSecureStamp(0x03, '9.9.9.9:853', 'dns.quad9.net', null, true, true, false)
	),
	makeResolver(
		'adguard-dns-doq',
		'AdGuard DNS over QUIC — DNSSEC, no-log, ad/tracker filtering',
		encodeSecureStamp(0x04, '94.140.14.14:853', 'dns.adguard-dns.com', null, true, true, false)
	)
];

const syncedExtraResolvers: CatalogResolver[] = [
	makeResolver(
		'mullvad-doq-adblock',
		'Mullvad DNS over QUIC — DNSSEC, no-log, ad/tracker blocking',
		encodeSecureStamp(0x04, '194.242.2.3:853', 'adblock.dns.mullvad.net', null, true, true, false)
	),
	makeResolver(
		'libredns-dnscrypt',
		'LibreDNS (Germany) DNSCrypt — DNSSEC, no-log, unfiltered',
		encodeDnscryptStamp('116.202.176.26:443', '2.dnscrypt-cert.libredns.gr', 33, true, true, true)
	),
	makeResolver(
		'scaleway-fr-dnscrypt',
		'Scaleway Paris DNSCrypt — DNSSEC, no-log, unfiltered',
		encodeDnscryptStamp('212.47.228.136:443', '2.dnscrypt-cert.scaleway-fr.dns', 44, true, true, true)
	),
	makeResolver(
		'quad9-dnscrypt-ip6-filter-pri',
		'Quad9 (anycast IPv6) DNSCrypt — DNSSEC, no-log, malware filtering',
		encodeDnscryptStamp('[2620:fe::fe]:8443', '2.dnscrypt-cert.quad9.net', 55, true, true, false)
	),
	makeResolver(
		'mullvad-doh-ipv6',
		'Mullvad DNS-over-HTTPS (IPv6) — DNSSEC, no-log, unfiltered',
		encodeSecureStamp(0x02, '[2a07:e340::2]:443', 'dns.mullvad.net', '/dns-query', true, true, true, true)
	)
];

const syncedRelays: CatalogRelay[] = [
	makeRelay('anon-scaleway-ams', 'Scaleway Amsterdam — non-logging anonymized DNSCrypt relay', '51.158.108.203:443'),
	makeRelay('anon-cs-nyc', 'CryptoStorm New York — anonymized DNSCrypt relay (IPv4)', '45.32.230.225:443'),
	makeRelay('anon-cs-de', 'CryptoStorm Frankfurt — anonymized DNSCrypt relay (IPv4)', '195.201.164.53:443'),
	makeRelay('anon-cs-ch', 'CryptoStorm Zurich — anonymized DNSCrypt relay (IPv4)', '185.107.80.84:443'),
	makeRelay('anon-ipv6-nl', 'Amsterdam IPv6 anonymized DNSCrypt relay', '[2001:bc8:182c:a03::1]:443'),
	makeRelay('anon-mullvad-se', 'Stockholm anonymized DNSCrypt relay', '193.138.218.74:443')
];

let syncedAt: number | null = null;

function currentCatalog(): DnscryptCatalog {
	if (syncedAt != null) {
		return {
			source: 'synced',
			synced_at_unix: syncedAt,
			verified: true,
			resolvers: [...builtinResolvers, ...syncedExtraResolvers],
			relays: syncedRelays
		};
	}
	return {
		source: 'builtin',
		synced_at_unix: null,
		verified: false,
		resolvers: builtinResolvers,
		relays: []
	};
}

export async function dnscryptMock(
	method: string,
	path: string,
	req: Request,
	{ json, err, role }: MockHelpers
): Promise<Response> {
	if (method === 'GET' && path === '/dnscrypt/catalog') {
		return json(currentCatalog());
	}
	if (method === 'POST' && path === '/dnscrypt/catalog/sync') {
		if (role !== 'admin') return err(403, 'forbidden', 'admin role required');
		syncedAt = Math.floor(Date.now() / 1000);
		return json(currentCatalog());
	}
	if (method === 'POST' && path === '/dnscrypt/decode') {
		try {
			const body = (await req.json()) as { stamp?: string };
			if (!body?.stamp || typeof body.stamp !== 'string') {
				return err(400, 'bad_request', 'stamp is required');
			}
			return json(decodeMockStamp(body.stamp));
		} catch (e) {
			return err(400, 'invalid_stamp', e instanceof Error ? e.message : String(e));
		}
	}
	if (method === 'POST' && path === '/dnscrypt/probe') {
		try {
			const body = (await req.json()) as DnscryptProbeReq;
			if (!body?.stamp || typeof body.stamp !== 'string') {
				return err(400, 'bad_request', 'stamp is required');
			}
			const info = decodeMockStamp(body.stamp);
			if (info.protocol !== 'dnscrypt') {
				return err(400, 'bad_request', `handshake probe requires a DNSCrypt (0x01) stamp, got ${info.protocol}`);
			}
			const relays = Array.isArray(body.relays) ? body.relays.filter(Boolean) : [];
			const requireAnon = Boolean(body.require_anonymized);
			const nowSec = Math.floor(Date.now() / 1000);
			let activeRelay: string | null = null;
			for (const r of relays) {
				try {
					const ri = decodeMockStamp(r);
					if (ri.protocol === 'dnscrypt-relay' && ri.addr && ri.addr !== info.addr) {
						activeRelay = ri.addr;
						break;
					}
				} catch {
					// skip invalid relay in mock
				}
			}
			if (requireAnon && !activeRelay) {
				const resp: DnscryptProbeResp = {
					info,
					status: {
						provider_name: info.provider_name ?? info.display_name,
						resolver_addr: info.addr ?? '0.0.0.0:443',
						anonymized: false,
						require_anonymized: true,
						configured_relays: relays,
						active_relay: null,
						cert_serial: null,
						cipher_suite: null,
						cert_ts_start: null,
						cert_ts_end: null,
						last_refreshed_unix: nowSec,
						last_error: 'require_anonymized is enabled, but no reachable relay distinct from resolver IP is configured'
					},
					latency_ms: 0
				};
				return json(resp);
			}
			const resp: DnscryptProbeResp = {
				info,
				status: {
					provider_name: info.provider_name ?? info.display_name,
					resolver_addr: info.addr ?? '0.0.0.0:443',
					anonymized: Boolean(activeRelay),
					require_anonymized: requireAnon,
					configured_relays: relays,
					active_relay: activeRelay,
					cert_serial: 1712048912,
					cipher_suite: 'XChaCha20-Poly1305',
					cert_ts_start: nowSec - 6 * 3600,
					cert_ts_end: nowSec + 18 * 3600,
					last_refreshed_unix: nowSec,
					last_error: null
				},
				latency_ms: activeRelay ? 34.6 : 19.2
			};
			return json(resp);
		} catch (e) {
			return err(400, 'invalid_stamp', e instanceof Error ? e.message : String(e));
		}
	}
	return err(404, 'not_found', `unknown dnscrypt endpoint ${path}`);
}
