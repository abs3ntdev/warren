import type { DnssecAlgorithm, TsigAlgorithm, ZoneConfig, ZoneDnssecConfig, ZoneKind, ZoneSoaConfig } from './types';

export interface RecordTypeSpec {
	type: string;
	placeholder: string;
	namePlaceholder?: string;
	hint: string;
}

export const RECORD_TYPES: RecordTypeSpec[] = [
	{ type: 'A', placeholder: '192.168.1.10', hint: 'IPv4 address' },
	{ type: 'AAAA', placeholder: '2001:db8::10', hint: 'IPv6 address' },
	{ type: 'CNAME', placeholder: 'target.example.com.', hint: 'Canonical target hostname' },
	{ type: 'ANAME', placeholder: 'ingress.example.com.', hint: 'Apex alias / CNAME flattening (A/AAAA)' },
	{ type: 'NS', placeholder: 'ns1.example.com.', hint: 'Authoritative nameserver hostname' },
	{ type: 'TXT', placeholder: '"v=spf1 -all"', hint: 'Text string(s), quote spaces' },
	{ type: 'MX', placeholder: '10 mail.example.com.', hint: 'Preference and mail exchange host' },
	{ type: 'SRV', namePlaceholder: '_service._tcp', placeholder: '10 5 443 target.example.com.', hint: 'Priority, weight, port, target' },
	{ type: 'PTR', namePlaceholder: '10', placeholder: 'host.example.com.', hint: 'Reverse DNS target hostname' },
	{ type: 'CAA', placeholder: '0 issue "letsencrypt.org"', hint: 'Flags, tag (issue/issuewild/iodef), value' },
	{ type: 'HTTPS', placeholder: '1 . alpn="h2,h3"', hint: 'Priority, target, SvcParams' },
	{ type: 'SVCB', namePlaceholder: '_dns', placeholder: '1 dns.example.com. alpn="dot"', hint: 'Priority, target, SvcParams' },
	{ type: 'DS', placeholder: '12345 13 2 <sha256-hex>', hint: 'Delegation signer: keytag alg digesttype digest' },
	{ type: 'NAPTR', placeholder: '100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .', hint: 'Order, pref, flags, service, regexp, replacement' }
];

export const ZONE_RECORD_TYPES = RECORD_TYPES;
export const RECORD_TYPE_MAP: Record<string, RecordTypeSpec> = Object.fromEntries(RECORD_TYPES.map((r) => [r.type, r]));

export const DNSSEC_ALGORITHMS: { value: DnssecAlgorithm; label: string; rfc: string }[] = [
	{ value: 'ecdsa-p256-sha256', label: 'ECDSA P-256 (SHA-256)', rfc: 'Alg 13' },
	{ value: 'ecdsa-p384-sha384', label: 'ECDSA P-384 (SHA-384)', rfc: 'Alg 14' },
	{ value: 'ed25519', label: 'Ed25519', rfc: 'Alg 15' }
];

export const TSIG_ALGORITHMS: { value: TsigAlgorithm; label: string }[] = [
	{ value: 'hmac-sha256', label: 'HMAC-SHA256 (recommended)' },
	{ value: 'hmac-sha384', label: 'HMAC-SHA384' },
	{ value: 'hmac-sha512', label: 'HMAC-SHA512' }
];

export function normalizeZoneName(name: string): string {
	return name.trim().toLowerCase().replace(/\.+$/, '');
}

export type ZoneRef = Pick<ZoneConfig, 'name' | 'views' | 'clients'>;

// Use the API's explicit apex|views|clients selector even for an unscoped zone:
// a bare name can fall back to a sibling if the default zone disappears.
export function zoneKey(zone: ZoneRef): string {
	const list = (items: string[]) => [...new Set(items)].sort().join(',');
	return `${normalizeZoneName(zone.name) || '.'}|${list(zone.views)}|${list(zone.clients)}`;
}

export function zoneScope(zone: ZoneRef): string {
	const parts = [];
	if (zone.views.length) parts.push(`Views: ${zone.views.join(', ')}`);
	if (zone.clients.length) parts.push(`Clients: ${zone.clients.join(', ')}`);
	return parts.join(' · ') || 'Unscoped';
}

export function zoneLabel(zone: ZoneRef): string {
	return `${zone.name} (${zoneScope(zone)})`;
}

export function fqdn(name: string): string {
	const n = normalizeZoneName(name);
	return n ? `${n}.` : '.';
}

export function todaySerial(): number {
	const d = new Date();
	const yyyy = d.getUTCFullYear();
	const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
	const dd = String(d.getUTCDate()).padStart(2, '0');
	return Number(`${yyyy}${mm}${dd}01`);
}

export function defaultSoa(zoneName: string): ZoneSoaConfig {
	const z = normalizeZoneName(zoneName) || 'example.com';
	return {
		mname: `ns1.${z}.`,
		rname: `hostmaster.${z}.`,
		serial: todaySerial(),
		refresh: 3600,
		retry: 600,
		expire: 1209600,
		minimum: 300,
		ttl: 3600
	};
}

export function defaultDnssecConfig(): ZoneDnssecConfig {
	return {
		enabled: false,
		algorithm: 'ecdsa-p256-sha256',
		nsec3: true,
		nsec3_iterations: 0,
		nsec3_salt_len: 0,
		sig_validity_days: 14,
		resign_before_days: 3,
		key_dir: null
	};
}

// Serde omits empty vectors and the default DNSSEC config. Unlike the create
// form, reading a zone must not invent an SOA or change the configured apex.
export function normalizeZoneConfig(c: Partial<ZoneConfig> & { name: string }): ZoneConfig {
	return {
		kind: 'primary', enabled: true, default_ttl: 3600,
		...c,
		records: c.records ?? [],
		primaries: c.primaries ?? [],
		allow_transfer: c.allow_transfer ?? [],
		allow_update: c.allow_update ?? [],
		also_notify: c.also_notify ?? [],
		views: c.views ?? [],
		clients: c.clients ?? [],
		dnssec: { ...defaultDnssecConfig(), ...c.dnssec }
	};
}

export function defaultZoneConfig(name = '', kind: ZoneKind = 'primary'): ZoneConfig {
	const clean = normalizeZoneName(name);
	return {
		name: clean,
		kind,
		enabled: true,
		default_ttl: 300,
		file: null,
		soa: kind === 'primary' ? defaultSoa(clean) : null,
		records: [],
		primaries: [],
		primary_tsig: null,
		allow_transfer: [],
		also_notify: [],
		allow_update: [],
		dnssec: defaultDnssecConfig(),
		views: [],
		clients: []
	};
}

export function kindBadgeClass(kind: ZoneKind): string {
	switch (kind) {
		case 'primary':
			return 'bg-accent/12 text-accent';
		case 'secondary':
			return 'bg-cache/12 text-cache';
		case 'stub':
			return 'bg-violet/12 text-violet';
	}
}

export function kindLabel(kind: ZoneKind): string {
	switch (kind) {
		case 'primary':
			return 'Primary';
		case 'secondary':
			return 'Secondary';
		case 'stub':
			return 'Stub';
	}
}

export function digestTypeLabel(dt: number | string): string {
	const s = String(dt).toLowerCase();
	if (s === '2' || s === 'sha-256' || s === 'sha256') return 'SHA-256 (2)';
	if (s === '4' || s === 'sha-384' || s === 'sha384') return 'SHA-384 (4)';
	if (s === '1' || s === 'sha-1' || s === 'sha1') return 'SHA-1 (1)';
	return String(dt);
}

export function dnssecAlgorithmLabel(alg: number | string): string {
	const s = String(alg).toLowerCase();
	if (s === '13' || s === 'ecdsa-p256-sha256' || s === 'ecdsap256sha256') return 'ECDSA P-256 (13)';
	if (s === '14' || s === 'ecdsa-p384-sha384' || s === 'ecdsap384sha384') return 'ECDSA P-384 (14)';
	if (s === '15' || s === 'ed25519') return 'Ed25519 (15)';
	return String(alg);
}

export async function copyText(text: string): Promise<boolean> {
	try {
		if (navigator.clipboard?.writeText) {
			await navigator.clipboard.writeText(text);
			return true;
		}
	} catch {
		// fall through to textarea fallback
	}
	try {
		const el = document.createElement('textarea');
		el.value = text;
		el.style.position = 'fixed';
		el.style.opacity = '0';
		document.body.appendChild(el);
		el.select();
		const ok = document.execCommand('copy');
		document.body.removeChild(el);
		return ok;
	} catch {
		return false;
	}
}

export function downloadText(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
	const blob = new Blob([content], { type: mime });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	a.click();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}
