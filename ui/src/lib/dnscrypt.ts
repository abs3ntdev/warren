import type { DnscryptConfig } from './dns-settings';

export const DEFAULT_DNSCRYPT_CONFIG: DnscryptConfig = {
	relays: [],
	routes: {},
	require_anonymized: false,
	cert_refresh_secs: 14400,
	resolvers_url: null,
	relays_url: null
};

export function isStamp(value: string): boolean {
	return value.trim().startsWith('sdns://');
}

export function shortStamp(stamp: string, head = 16, tail = 8): string {
	const s = stamp.trim();
	if (s.length <= head + tail + 3) return s;
	return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export function normalizeProtocol(protocol?: string | null): string {
	return (protocol ?? '').trim().toLowerCase();
}

export function isDnscryptProtocol(protocol?: string | null): boolean {
	return normalizeProtocol(protocol) === 'dnscrypt';
}

export function isRelayProtocol(protocol?: string | null): boolean {
	const p = normalizeProtocol(protocol);
	return p === 'dnscrypt-relay' || p === 'dnscrypt_relay' || p === 'relay';
}

export function protocolBadgeLabel(protocol?: string | null, asStamp = false): string {
	switch (normalizeProtocol(protocol)) {
		case 'dnscrypt':
			return 'DNSCrypt';
		case 'dnscrypt-relay':
		case 'dnscrypt_relay':
		case 'relay':
			return 'DNSCrypt Relay';
		case 'doh':
			return asStamp ? 'DoH stamp' : 'DoH';
		case 'dot':
			return asStamp ? 'DoT stamp' : 'DoT';
		case 'doq':
			return asStamp ? 'DoQ stamp' : 'DoQ';
		case 'plain':
			return asStamp ? 'Plain stamp' : 'Plain DNS';
		default:
			return protocol ? (asStamp ? `${protocol} stamp` : protocol) : 'DNS stamp';
	}
}

export function protocolBadgeClass(protocol?: string | null): string {
	switch (normalizeProtocol(protocol)) {
		case 'dnscrypt':
			return 'bg-cache/15 text-cache';
		case 'dnscrypt-relay':
		case 'dnscrypt_relay':
		case 'relay':
			return 'bg-accent/15 text-accent';
		case 'doh':
			return 'bg-purple-500/15 text-purple-400';
		case 'dot':
			return 'bg-cache/15 text-cache';
		case 'doq':
			return 'bg-accent/15 text-accent';
		default:
			return 'bg-panel2 text-muted';
	}
}

export interface CertExpiryInfo {
	text: string;
	expired: boolean;
	soon: boolean;
}

export function fmtCertExpiry(tsEnd: number | null | undefined): CertExpiryInfo | null {
	if (tsEnd == null) return null;
	const diffSecs = tsEnd - Math.floor(Date.now() / 1000);
	if (diffSecs <= 0) return { text: 'expired', expired: true, soon: true };
	if (diffSecs < 3600) {
		return { text: `expires in ${Math.max(1, Math.floor(diffSecs / 60))}m`, expired: false, soon: true };
	}
	if (diffSecs < 86400) {
		const hours = Math.floor(diffSecs / 3600);
		return { text: `expires in ${hours}h`, expired: false, soon: hours < 2 };
	}
	const days = Math.floor(diffSecs / 86400);
	return { text: `expires in ${days}d`, expired: false, soon: false };
}
