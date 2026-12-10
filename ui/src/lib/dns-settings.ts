import { api } from './api';

export type UpstreamStrategy = 'race_all' | 'fastest_n' | 'strict_order';
export type UpstreamMode = 'forward' | 'recursive';
export type QnameMinimization = 'relaxed' | 'strict';

export interface RecursorConfig {
	dnssec: boolean;
	ns_cache_size: number;
	record_cache_size: number;
	validation_cache_size: number;
	max_recursion_depth: number;
	ipv4_only: boolean;
	prime: boolean;
	root_hints_file?: string | null;
	qname_minimization: QnameMinimization;
	case_randomization: boolean;
	opportunistic_encryption: boolean;
	reprime_interval_secs: number;
	max_outbound_qps: number;
}

export interface DnscryptConfig {
	relays: string[];
	routes: Record<string, string[]>;
	require_anonymized: boolean;
	cert_refresh_secs: number;
	resolvers_url: string | null;
	relays_url: string | null;
}

export interface UpstreamPoolConfig {
	servers: string[];
	strategy?: UpstreamStrategy;
	timeout_ms?: number;
	fallback_servers?: string[];
}

export interface EcsConfig {
	enabled: boolean;
	ipv4_prefix: number;
	ipv6_prefix: number;
	custom_ip?: string | null;
}

export type BlockResponseMode = 'nxdomain' | 'zero_ip' | 'nodata' | 'refused' | 'custom_ip';

export interface DdrConfig {
	enabled: boolean;
	hostname?: string | null;
	ipv4?: string[];
	ipv6?: string[];
	dot_port?: number | null;
	doh_port?: number | null;
	doq_port?: number | null;
	doh_path?: string | null;
	ttl?: number;
}

export type WebhookFormat = 'generic' | 'discord' | 'slack' | 'gotify' | 'apprise';

export interface WebhookConfig {
	url: string;
	format: WebhookFormat;
	token_header?: string | null;
	token_file?: string | null;
	token_env?: string | null;
	headers?: Record<string, string>;
}

export interface Forwarder {
	zone: string;
	servers: string[];
}

export type DnsValue =
	| string
	| number
	| boolean
	| string[]
	| null
	| Record<string, unknown>
	| Record<string, UpstreamPoolConfig>
	| RecursorConfig
	| DnscryptConfig
	| EcsConfig
	| DdrConfig
	| WebhookConfig[]
	| Forwarder[];

export interface DnsSettingsDoc {
	hash: string;
	values: Record<string, DnsValue>;
	sync_mode: 'auto' | 'manual' | 'off';
	tls_enabled: boolean;
	restart_fields: string[];
}

export interface DnsSettingsChange {
	hash: string;
	changes: Record<string, DnsValue>;
	preview_hash?: string;
}

export interface DnsSettingsPreview {
	hash: string;
	preview_hash: string;
	changes: { field: string; before: DnsValue; after: DnsValue; restart_required: boolean }[];
}

export const dnsSettings = {
	get: () => api.raw<DnsSettingsDoc>('GET', '/settings/dns'),
	preview: (body: DnsSettingsChange) => api.raw<DnsSettingsPreview>('POST', '/settings/dns/preview', { body }),
	apply: (body: DnsSettingsChange) => api.raw<DnsSettingsDoc>('PUT', '/settings/dns', { body })
};
