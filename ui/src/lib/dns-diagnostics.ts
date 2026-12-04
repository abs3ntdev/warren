import { api } from './api';

export interface DnsTarget { id: string; label: string; target: string }
export interface DnsMetadata {
	targets: DnsTarget[]; types: string[]; max_timeout_ms: number; max_concurrency: number;
	query_requires_admin: boolean; note: string;
}
export interface DnsProbe {
	name: string; record_type: string; target: string; timeout_ms: number;
}
export interface DnsRecord { name: string; record_type: string; class: string; ttl: number; data: string }
export interface DnsResult extends DnsProbe {
	ok: boolean; elapsed_ms: number; transport_note: string;
	error: { code: string; message: string } | null; rcode: string | null;
	flags: Record<string, boolean> | null;
	answer: DnsRecord[]; authority: DnsRecord[]; additional: DnsRecord[]; edns?: string | null;
}
export const dnsDiagnostics = {
	metadata: () => api.raw<DnsMetadata>('GET', '/diagnostics/dns'),
	query: (body: DnsProbe) => api.raw<DnsResult>('POST', '/diagnostics/dns', { body })
};
