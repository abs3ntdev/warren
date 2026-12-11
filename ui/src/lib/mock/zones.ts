import type {
	CreateTsigKeyReq,
	DnssecAlgorithm,
	DnssecKeyInfo,
	DnssecKeyRole,
	DsRecordInfo,
	ReplicatePeerReq,
	ReplicatePeerResp,
	TsigKeyMeta,
	ZoneConfig,
	ZoneDeleteRecordReq,
	ZoneDetailResp,
	ZoneDnssecStatus,
	ZoneMutationReq,
	ZoneRecordConfig,
	ZoneRecordView,
	ZoneSummary,
	ZoneSyncStatus
} from '../types';
import { defaultDnssecConfig, defaultSoa, normalizeZoneConfig, normalizeZoneName, zoneKey } from '../zones';

interface MockZonesCtx {
	hash: () => string;
	bumpHash: () => void;
	json: (value: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
}

interface StoredZone {
	config: ZoneConfig;
	serial: number;
	live_records: ZoneRecordView[];
	dnssec: ZoneDnssecStatus | null;
	sync: ZoneSyncStatus | null;
}

const nowS = () => Math.floor(Date.now() / 1000);

function algNumber(alg: DnssecAlgorithm | string | number): number {
	if (typeof alg === 'number') return alg;
	if (alg === 'ecdsa-p384-sha384' || alg === '14') return 14;
	if (alg === 'ed25519' || alg === '15') return 15;
	return 13;
}

function fakeHex(seed: number, len: number): string {
	let s = seed >>> 0;
	let out = '';
	for (let i = 0; i < len; i++) {
		s = (s * 1664525 + 1013904223) >>> 0;
		out += ((s >>> 24) & 0xf).toString(16);
	}
	return out.toUpperCase();
}

function fakeBase64(bytesLen: number): string {
	const bytes = new Uint8Array(bytesLen);
	if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
		crypto.getRandomValues(bytes);
	} else {
		for (let i = 0; i < bytesLen; i++) bytes[i] = (i * 73 + 41) & 0xff;
	}
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
}

function makeDsRecords(zoneName: string, ksk: DnssecKeyInfo): DsRecordInfo[] {
	const alg = algNumber(ksk.algorithm);
	const sha256 = fakeHex(ksk.key_tag * 31 + 1, 64);
	const sha384 = fakeHex(ksk.key_tag * 97 + 7, 96);
	const fq = `${normalizeZoneName(zoneName)}.`;
	return [
		{
			key_tag: ksk.key_tag,
			algorithm: alg,
			digest_type: 2,
			digest_hex: sha256,
			bind_record: `${fq} 3600 IN DS ${ksk.key_tag} ${alg} 2 ${sha256}`
		},
		{
			key_tag: ksk.key_tag,
			algorithm: alg,
			digest_type: 4,
			digest_hex: sha384,
			bind_record: `${fq} 3600 IN DS ${ksk.key_tag} ${alg} 4 ${sha384}`
		}
	];
}

function makeInitialDnssec(zone: ZoneConfig): ZoneDnssecStatus {
	const t = nowS();
	const alg = algNumber(zone.dnssec.algorithm);
	const baseTag = [...zone.name].reduce((acc, c) => (acc * 33 + c.charCodeAt(0)) & 0xffff, 12345);
	const ksk: DnssecKeyInfo = {
		key_tag: (baseTag | 1024) & 0xffff,
		role: 'ksk',
		state: 'active',
		algorithm: alg,
		flags: 257,
		created_at_unix: t - 86400 * 45,
		dnskey_rdata: `257 3 ${alg} mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==`
	};
	const zsk: DnssecKeyInfo = {
		key_tag: ((baseTag + 7919) | 2048) & 0xffff,
		role: 'zsk',
		state: 'active',
		algorithm: alg,
		flags: 256,
		created_at_unix: t - 86400 * 14,
		dnskey_rdata: `256 3 ${alg} oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWzJaOau8XNEZeqCYKD5ar0IRd8KqXXFJkqmVfRvMGPmM1x8fGAa2XhSA==`
	};
	const validDays = zone.dnssec.sig_validity_days || 30;
	return {
		enabled: true,
		algorithm: zone.dnssec.algorithm,
		nsec3: zone.dnssec.nsec3,
		keys: [ksk, zsk],
		ds_records: makeDsRecords(zone.name, ksk),
		sig_inception: t - 3600,
		sig_expiration: t + validDays * 86400,
		needs_resign: false
	};
}

function buildLiveRecords(config: ZoneConfig, serial: number): ZoneRecordView[] {
	const out: ZoneRecordView[] = [];
	if (config.kind === 'primary' && config.soa) {
		const s = config.soa;
		out.push({
			name: '@',
			rtype: 'SOA',
			ttl: s.ttl ?? config.default_ttl,
			value: `${s.mname} ${s.rname} ${serial} ${s.refresh} ${s.retry} ${s.expire} ${s.minimum}`
		});
	}
	for (const r of config.records) {
		out.push({
			name: r.name,
			rtype: r.rtype.toUpperCase(),
			ttl: r.ttl ?? config.default_ttl,
			value: r.value
		});
	}
	return out;
}

function exportBindText(z: StoredZone): string {
	const origin = `${normalizeZoneName(z.config.name)}.`;
	const lines: string[] = [
		`; Zone file for ${origin} (serial ${z.serial})`,
		`$ORIGIN ${origin}`,
		`$TTL ${z.config.default_ttl}`,
		''
	];
	for (const r of z.live_records) {
		lines.push(`${r.name.padEnd(24)} ${String(r.ttl).padStart(6)} IN ${r.rtype.padEnd(6)} ${r.value}`);
	}
	return `${lines.join('\n')}\n`;
}

function parseBindRecords(bind: string, zoneName: string, defaultTtl: number): ZoneRecordConfig[] {
	const origin = normalizeZoneName(zoneName);
	const out: ZoneRecordConfig[] = [];
	let currentTtl = defaultTtl;
	for (const raw of bind.split(/\r?\n/)) {
		const line = raw.replace(/;.*$/, '').trim();
		if (!line) continue;
		if (line.startsWith('$TTL')) {
			const parsed = Number(line.split(/\s+/)[1]);
			if (Number.isInteger(parsed) && parsed >= 0) currentTtl = parsed;
			continue;
		}
		if (line.startsWith('$ORIGIN')) continue;
		const parts = line.split(/\s+/);
		if (parts.length < 3) continue;
		let idx = 0;
		let name = parts[idx++];
		if (name.toLowerCase() === `${origin}.` || name.toLowerCase() === origin) name = '@';
		else if (name.toLowerCase().endsWith(`.${origin}.`)) name = name.slice(0, -(origin.length + 2));
		let ttl: number | null = currentTtl;
		if (/^\d+$/.test(parts[idx] ?? '')) {
			ttl = Number(parts[idx++]);
		}
		if ((parts[idx] ?? '').toUpperCase() === 'IN') idx++;
		if (/^\d+$/.test(parts[idx] ?? '')) {
			ttl = Number(parts[idx++]);
		}
		const rtype = (parts[idx++] ?? '').toUpperCase();
		const value = parts.slice(idx).join(' ').trim();
		if (!rtype || !value || rtype === 'SOA') continue;
		out.push({ name, rtype, ttl, value });
	}
	return out;
}

// ---------------------------------------------------------------- seed state
const tsigState: TsigKeyMeta[] = [
	{ name: 'secondary-xfer', algorithm: 'hmac-sha256', source: 'config' },
	{ name: 'ddns-dhcp', algorithm: 'hmac-sha512', source: 'env:DDNS_TSIG_SECRET' }
];

const primaryZoneConfig: ZoneConfig = {
	name: 'home.example.com',
	kind: 'primary',
	enabled: true,
	default_ttl: 300,
	file: null,
	soa: {
		mname: 'ns1.home.example.com.',
		rname: 'hostmaster.home.example.com.',
		serial: 2026120801,
		refresh: 3600,
		retry: 600,
		expire: 1209600,
		minimum: 300,
		ttl: 3600
	},
	records: [
		{ name: '@', rtype: 'NS', ttl: 3600, value: 'ns1.home.example.com.' },
		{ name: '@', rtype: 'NS', ttl: 3600, value: 'ns2.home.example.com.' },
		{ name: 'ns1', rtype: 'A', ttl: 3600, value: '192.168.0.53' },
		{ name: 'ns2', rtype: 'A', ttl: 3600, value: '192.168.0.54' },
		{ name: '@', rtype: 'A', ttl: 300, value: '192.168.0.80' },
		{ name: '@', rtype: 'AAAA', ttl: 300, value: 'fd00:192:168::80' },
		{ name: '@', rtype: 'ANAME', ttl: 300, value: 'ingress.example.com.' },
		{ name: 'www', rtype: 'CNAME', ttl: 300, value: 'home.example.com.' },
		{ name: 'grafana', rtype: 'A', ttl: 300, value: '192.168.0.80' },
		{ name: 'nas', rtype: 'A', ttl: 300, value: '192.168.0.81' },
		{ name: '@', rtype: 'MX', ttl: 3600, value: '10 mail.home.example.com.' },
		{ name: '@', rtype: 'TXT', ttl: 300, value: '"v=spf1 -all"' },
		{ name: '@', rtype: 'CAA', ttl: 3600, value: '0 issue "letsencrypt.org"' },
		{ name: '_https._tcp', rtype: 'SRV', ttl: 300, value: '10 5 443 grafana.home.example.com.' }
	],
	primaries: [],
	primary_tsig: null,
	allow_transfer: [{ cidr: '192.168.0.54/32', tsig_key: 'secondary-xfer' }],
	also_notify: [{ addr: '192.168.0.54:53', tsig_key: 'secondary-xfer' }],
	allow_update: [{ cidr: '192.168.0.1/32', tsig_key: 'ddns-dhcp' }],
	dnssec: {
		enabled: true,
		algorithm: 'ecdsa-p256-sha256',
		nsec3: true,
		nsec3_iterations: 0,
		nsec3_salt_len: 8,
		sig_validity_days: 30,
		resign_before_days: 7,
		key_dir: null
	},
	views: ['lan'],
	clients: ['192.168.0.0/16']
};

const secondaryZoneConfig: ZoneConfig = {
	name: 'corp.internal',
	kind: 'secondary',
	enabled: true,
	default_ttl: 600,
	file: null,
	soa: null,
	records: [],
	primaries: ['10.8.0.1:53', 'tls://10.8.0.2:853#ns2.corp.internal'],
	primary_tsig: 'secondary-xfer',
	allow_transfer: [],
	also_notify: [],
	allow_update: [],
	dnssec: defaultDnssecConfig(),
	views: [],
	clients: []
};

const stubZoneConfig: ZoneConfig = {
	name: 'lab.local',
	kind: 'stub',
	enabled: true,
	default_ttl: 300,
	file: null,
	soa: null,
	records: [],
	primaries: ['192.168.10.2:53'],
	primary_tsig: null,
	allow_transfer: [],
	also_notify: [],
	allow_update: [],
	dnssec: defaultDnssecConfig(),
	views: [],
	clients: ['192.168.10.0/24']
};

const zonesState: StoredZone[] = [
	{
		config: structuredClone(primaryZoneConfig),
		serial: 2026120801,
		live_records: buildLiveRecords(primaryZoneConfig, 2026120801),
		dnssec: makeInitialDnssec(primaryZoneConfig),
		sync: { last_sync_unix: null, last_error: null, last_notify_unix: nowS() - 900 }
	},
	{
		config: structuredClone(secondaryZoneConfig),
		serial: 2026120704,
		live_records: [
			{ name: '@', rtype: 'SOA', ttl: 600, value: 'ns1.corp.internal. admin.corp.internal. 2026120704 1800 300 604800 300' },
			{ name: '@', rtype: 'NS', ttl: 3600, value: 'ns1.corp.internal.' },
			{ name: 'ns1', rtype: 'A', ttl: 3600, value: '10.8.0.1' },
			{ name: 'git', rtype: 'A', ttl: 300, value: '10.8.0.20' },
			{ name: 'ci', rtype: 'A', ttl: 300, value: '10.8.0.21' },
			{ name: 'registry', rtype: 'CNAME', ttl: 300, value: 'git.corp.internal.' }
		],
		dnssec: null,
		sync: { last_sync_unix: nowS() - 420, last_error: null, last_notify_unix: null }
	},
	{
		config: structuredClone(stubZoneConfig),
		serial: 2026120501,
		live_records: [
			{ name: '@', rtype: 'SOA', ttl: 300, value: 'ns1.lab.local. hostmaster.lab.local. 2026120501 3600 600 604800 300' },
			{ name: '@', rtype: 'NS', ttl: 300, value: 'ns1.lab.local.' },
			{ name: 'ns1', rtype: 'A', ttl: 300, value: '192.168.10.2' }
		],
		dnssec: null,
		sync: { last_sync_unix: nowS() - 1800, last_error: null, last_notify_unix: null }
	}
];

function toSummary(z: StoredZone): ZoneSummary {
	return {
		name: z.config.name,
		kind: z.config.kind,
		enabled: z.config.enabled,
		serial: z.serial,
		record_count: z.live_records.length,
		default_ttl: z.config.default_ttl,
		file: z.config.file ?? null,
		primaries: [...z.config.primaries],
		dnssec_enabled: z.config.kind === 'primary' && z.config.dnssec.enabled,
		dnssec_signed: !!(z.config.kind === 'primary' && z.config.dnssec.enabled && z.dnssec && z.dnssec.sig_expiration),
		sig_expiration: z.dnssec?.sig_expiration ?? null,
		last_sync_unix: z.sync?.last_sync_unix ?? null,
		last_error: z.sync?.last_error ?? null,
		allow_transfer_count: z.config.allow_transfer.length,
		allow_update_count: z.config.allow_update.length,
		also_notify_count: z.config.also_notify.length,
		views: [...(z.config.views ?? [])],
		clients: [...(z.config.clients ?? [])]
	};
}

function toDetail(z: StoredZone, hash: string): ZoneDetailResp {
	return {
		hash,
		config: structuredClone(z.config),
		serial: z.serial,
		record_count: z.live_records.length,
		live_records: structuredClone(z.live_records),
		dnssec: z.dnssec ? structuredClone(z.dnssec) : null,
		sync: z.sync ? structuredClone(z.sync) : null
	};
}

export async function zonesMock(c: MockZonesCtx, method: string, path: string, req: Request): Promise<Response> {
	const key = new URL(req.url).searchParams.get('key');
	function findZone(rawName: string): StoredZone | undefined {
		if (key) return zonesState.find(z => zoneKey(z.config) === key);
		const matches = zonesState.filter(z => normalizeZoneName(z.config.name) === normalizeZoneName(rawName));
		return matches.find(z => !z.config.views.length && !z.config.clients.length) ?? matches[0];
	}
	const body = async <T>() => (await req.json()) as T;

	// ---- TSIG endpoints ----
	if (path === '/tsig' && method === 'GET') {
		return c.json({ hash: c.hash(), keys: structuredClone(tsigState) });
	}
	if (path === '/tsig' && method === 'POST') {
		const b = await body<CreateTsigKeyReq>();
		if (b.hash && b.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const name = b.name?.trim();
		if (!name) return c.err(400, 'bad_request', 'TSIG key name is required');
		if (tsigState.some((k) => k.name.toLowerCase() === name.toLowerCase())) {
			return c.err(409, 'conflict', `TSIG key ${name} already exists`);
		}
		let source = 'config';
		let generated_secret: string | null = null;
		if (b.generate) {
			generated_secret = fakeBase64(32);
			source = 'config';
		} else if (b.secret_env?.trim()) {
			source = `env:${b.secret_env.trim()}`;
		} else if (b.secret_file?.trim()) {
			source = `file:${b.secret_file.trim()}`;
		} else if (b.secret?.trim()) {
			source = 'config';
		} else {
			return c.err(400, 'bad_request', 'provide secret, secret_env, secret_file, or generate: true');
		}
		const key: TsigKeyMeta = { name, algorithm: b.algorithm ?? 'hmac-sha256', source };
		tsigState.push(key);
		c.bumpHash();
		return c.json({ hash: c.hash(), key, generated_secret }, 201);
	}
	let mt: RegExpMatchArray | null;
	if ((mt = path.match(/^\/tsig\/([^/]+)$/)) && method === 'DELETE') {
		const name = decodeURIComponent(mt[1]);
		const idx = tsigState.findIndex((k) => k.name === name);
		if (idx < 0) return c.err(404, 'not_found', `no TSIG key ${name}`);
		tsigState.splice(idx, 1);
		c.bumpHash();
		return c.json({ ok: true, hash: c.hash() });
	}

	// ---- Zones list / create ----
	if (path === '/zones' && method === 'GET') {
		return c.json({ hash: c.hash(), zones: zonesState.map(toSummary) });
	}
	if (path === '/zones' && method === 'POST') {
		const b = await body<ZoneMutationReq>();
		if (b.hash && b.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const cfg = normalizeZoneConfig(b.zone);
		cfg.name = normalizeZoneName(cfg.name);
		if (!cfg.name) return c.err(400, 'bad_request', 'zone name is required');
		if (zonesState.some(z => zoneKey(z.config) === zoneKey(cfg))) return c.err(409, 'conflict', `zone ${cfg.name} already exists`);
		if (cfg.kind === 'primary' && !cfg.soa) cfg.soa = defaultSoa(cfg.name);
		if (!cfg.dnssec) cfg.dnssec = defaultDnssecConfig();
		const serial = cfg.soa?.serial ?? 2026120801;
		const stored: StoredZone = {
			config: cfg,
			serial,
			live_records: buildLiveRecords(cfg, serial),
			dnssec: cfg.kind === 'primary' && cfg.dnssec.enabled ? makeInitialDnssec(cfg) : null,
			sync: cfg.kind === 'primary' ? { last_sync_unix: null, last_error: null, last_notify_unix: null } : { last_sync_unix: nowS(), last_error: null, last_notify_unix: null }
		};
		zonesState.push(stored);
		c.bumpHash();
		return c.json(toDetail(stored, c.hash()), 201);
	}

	// ---- Per-zone sub-routes ----
	if ((mt = path.match(/^\/zones\/([^/]+)\/records$/))) {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind !== 'primary') return c.err(400, 'bad_request', 'records can only be modified on primary zones');
		if (method === 'POST') {
			const { record } = await body<{ record: ZoneRecordConfig }>();
			if (!record?.name?.trim() || !record?.rtype?.trim() || !record?.value?.trim()) {
				return c.err(400, 'bad_request', 'record name, rtype, and value are required');
			}
			z.config.records.push({
				name: record.name.trim(),
				rtype: record.rtype.trim().toUpperCase(),
				ttl: record.ttl ?? null,
				value: record.value.trim()
			});
			z.serial += 1;
			if (z.config.soa) z.config.soa.serial = z.serial;
			z.live_records = buildLiveRecords(z.config, z.serial);
			c.bumpHash();
			return c.json(toDetail(z, c.hash()));
		}
		if (method === 'DELETE') {
			const reqDel = await body<ZoneDeleteRecordReq>();
			const targetName = reqDel.name.trim().toLowerCase();
			const targetType = reqDel.rtype.trim().toUpperCase();
			const before = z.config.records.length;
			z.config.records = z.config.records.filter((r) => {
				const sameName = r.name.trim().toLowerCase() === targetName;
				const sameType = r.rtype.trim().toUpperCase() === targetType;
				const sameVal = reqDel.value === undefined ? true : r.value.trim() === reqDel.value.trim();
				return !(sameName && sameType && sameVal);
			});
			if (z.config.records.length === before) return c.err(404, 'not_found', 'matching record not found');
			z.serial += 1;
			if (z.config.soa) z.config.soa.serial = z.serial;
			z.live_records = buildLiveRecords(z.config, z.serial);
			c.bumpHash();
			return c.json(toDetail(z, c.hash()));
		}
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/export$/)) && method === 'GET') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		return c.json({ zone: z.config.name, serial: z.serial, bind: exportBindText(z) });
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/import$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind !== 'primary') return c.err(400, 'bad_request', 'BIND import is only supported on primary zones');
		const { bind, replace } = await body<{ bind: string; replace?: boolean }>();
		if (!bind?.trim()) return c.err(400, 'bad_request', 'BIND zone text is empty');
		const parsed = parseBindRecords(bind, z.config.name, z.config.default_ttl);
		if (!parsed.length) return c.err(400, 'bad_request', 'no valid records found in BIND input');
		z.config.records = replace ? parsed : [...z.config.records, ...parsed];
		z.serial += 1;
		if (z.config.soa) z.config.soa.serial = z.serial;
		z.live_records = buildLiveRecords(z.config, z.serial);
		c.bumpHash();
		return c.json(toDetail(z, c.hash()));
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/transfer$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind === 'primary') return c.err(400, 'bad_request', 'transfer is only applicable to secondary or stub zones');
		z.serial += 1;
		z.sync = { ...(z.sync ?? {}), last_sync_unix: nowS(), last_error: null };
		const soaIdx = z.live_records.findIndex((r) => r.rtype === 'SOA');
		if (soaIdx >= 0) {
			z.live_records[soaIdx] = {
				...z.live_records[soaIdx],
				value: z.live_records[soaIdx].value.replace(/\b\d{8,10}\b/, String(z.serial))
			};
		}
		return c.json({ ok: true, serial: z.serial });
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/notify$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		z.sync = { ...(z.sync ?? {}), last_notify_unix: nowS() };
		return c.json({
			sent: z.config.also_notify.map((t) => ({ addr: t.addr, ok: true, error: null }))
		});
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/replicate-peer$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind !== 'primary') return c.err(400, 'bad_request', 'only primary zones can be replicated to a peer');
		const b = await body<ReplicatePeerReq>().catch(() => ({}) as ReplicatePeerReq);
		const peer = b?.peer?.trim() || 'http://dietpi:8053';
		const tsig_key = 'ha-zone-sync';
		if (!tsigState.some((k) => k.name === tsig_key)) {
			tsigState.push({ name: tsig_key, algorithm: 'hmac-sha256', source: 'config' });
		}
		const primary_addr =
			b?.primary_addr?.trim() ||
			(b?.use_tls ? `tls://192.168.0.53:853#ns1.${z.config.name}` : '192.168.0.53:53');
		if (!z.config.allow_transfer.some((e) => e.tsig_key === tsig_key)) {
			z.config.allow_transfer.push({ cidr: '192.168.0.54/32', tsig_key });
		}
		if (!z.config.also_notify.some((t) => t.tsig_key === tsig_key)) {
			z.config.also_notify.push({ addr: '192.168.0.54:53', tsig_key });
		}
		z.sync = { ...(z.sync ?? {}), last_notify_unix: nowS() };
		c.bumpHash();
		const resp: ReplicatePeerResp = {
			ok: true,
			peer,
			tsig_key,
			primary_addr,
			secondary_created: true,
			notified: true
		};
		return c.json(resp);
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/dnssec$/)) && method === 'GET') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (!z.dnssec) {
			return c.json({
				enabled: false,
				algorithm: z.config.dnssec.algorithm,
				nsec3: z.config.dnssec.nsec3,
				keys: [],
				ds_records: [],
				sig_inception: null,
				sig_expiration: null,
				needs_resign: false
			} satisfies ZoneDnssecStatus);
		}
		return c.json(structuredClone(z.dnssec));
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/dnssec\/sign$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind !== 'primary') return c.err(400, 'bad_request', 'DNSSEC signing is only available on primary zones');
		if (!z.config.dnssec.enabled) return c.err(400, 'bad_request', 'enable DNSSEC on this zone before signing');
		const t = nowS();
		if (!z.dnssec) z.dnssec = makeInitialDnssec(z.config);
		z.dnssec.sig_inception = t - 60;
		z.dnssec.sig_expiration = t + (z.config.dnssec.sig_validity_days || 30) * 86400;
		z.dnssec.needs_resign = false;
		z.serial += 1;
		if (z.config.soa) z.config.soa.serial = z.serial;
		z.live_records = buildLiveRecords(z.config, z.serial);
		return c.json(structuredClone(z.dnssec));
	}

	if ((mt = path.match(/^\/zones\/([^/]+)\/dnssec\/rollover$/)) && method === 'POST') {
		const z = findZone(decodeURIComponent(mt[1]));
		if (!z) return c.err(404, 'not_found', `no zone ${decodeURIComponent(mt[1])}`);
		if (z.config.kind !== 'primary' || !z.config.dnssec.enabled) {
			return c.err(400, 'bad_request', 'DNSSEC must be enabled on this primary zone');
		}
		const { kind } = await body<{ kind: DnssecKeyRole }>();
		if (kind !== 'zsk' && kind !== 'ksk') return c.err(400, 'bad_request', 'kind must be zsk or ksk');
		const t = nowS();
		if (!z.dnssec) z.dnssec = makeInitialDnssec(z.config);
		const alg = algNumber(z.config.dnssec.algorithm);
		for (const k of z.dnssec.keys) {
			if (k.role === kind && k.state === 'active') k.state = 'retiring';
		}
		const nextTag = ((Math.max(...z.dnssec.keys.map((k) => k.key_tag), 10000) + 137) % 60000) + 1000;
		const freshKey: DnssecKeyInfo = {
			key_tag: nextTag,
			role: kind,
			state: 'active',
			algorithm: alg,
			flags: kind === 'ksk' ? 257 : 256,
			created_at_unix: t,
			dnskey_rdata: `${kind === 'ksk' ? 257 : 256} 3 ${alg} ${fakeBase64(48)}`
		};
		z.dnssec.keys = [freshKey, ...z.dnssec.keys];
		if (kind === 'ksk') {
			z.dnssec.ds_records = [...makeDsRecords(z.config.name, freshKey), ...z.dnssec.ds_records.slice(0, 2)];
		}
		z.dnssec.sig_inception = t - 60;
		z.dnssec.sig_expiration = t + (z.config.dnssec.sig_validity_days || 30) * 86400;
		z.dnssec.needs_resign = false;
		z.serial += 1;
		if (z.config.soa) z.config.soa.serial = z.serial;
		z.live_records = buildLiveRecords(z.config, z.serial);
		return c.json(structuredClone(z.dnssec));
	}

	// ---- Single zone GET / PUT / DELETE ----
	if ((mt = path.match(/^\/zones\/([^/]+)$/))) {
		const name = decodeURIComponent(mt[1]);
		const cur = findZone(name);
		if (!cur) return c.err(404, 'not_found', `no zone ${name}`);
		if (method === 'GET') return c.json(toDetail(cur, c.hash()));
		if (method === 'DELETE') {
			zonesState.splice(zonesState.indexOf(cur), 1);
			c.bumpHash();
			return c.json({ ok: true, hash: c.hash() });
		}
		if (method === 'PUT') {
			const b = await body<ZoneMutationReq>();
			if (b.hash && b.hash !== c.hash()) return c.err(409, 'conflict', 'config changed since it was read (stale hash)');
			const nextCfg = normalizeZoneConfig(b.zone);
			nextCfg.name = normalizeZoneName(nextCfg.name || cur.config.name);
			if (zonesState.some(z => z !== cur && zoneKey(z.config) === zoneKey(nextCfg))) {
				return c.err(409, 'conflict', `zone ${nextCfg.name} already exists`);
			}
			if (nextCfg.kind === 'primary') {
				if (!nextCfg.soa) nextCfg.soa = defaultSoa(nextCfg.name);
				cur.serial = Math.max(nextCfg.soa.serial, cur.serial);
				nextCfg.soa.serial = cur.serial;
				cur.live_records = buildLiveRecords(nextCfg, cur.serial);
				if (nextCfg.dnssec.enabled) {
					if (!cur.dnssec || cur.dnssec.algorithm !== nextCfg.dnssec.algorithm) {
						cur.dnssec = makeInitialDnssec(nextCfg);
					} else {
						cur.dnssec.enabled = true;
						cur.dnssec.nsec3 = nextCfg.dnssec.nsec3;
					}
				} else {
					cur.dnssec = null;
				}
			} else {
				cur.dnssec = null;
			}
			cur.config = nextCfg;
			c.bumpHash();
			return c.json(toDetail(cur, c.hash()));
		}
	}

	return c.err(404, 'not_found', `no route ${method} ${path}`);
}
