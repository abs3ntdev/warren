import { api } from './api';

export type DnsValue = string | number | string[] | null | Record<string, unknown> | Forwarder[];
export interface Forwarder { zone: string; servers: string[] }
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
