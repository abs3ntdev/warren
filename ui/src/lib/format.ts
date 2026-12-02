import type { QueryResult } from './types';

const QTYPES: Record<number, string> = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };
export const QTYPE_OPTIONS = [1, 28, 65, 5, 12, 15, 16, 33, 64, 2, 6];
export const qtypeName = (n: number) => QTYPES[n] ?? `TYPE${n}`;

const RCODES: Record<number, string> = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };
export const rcodeName = (n: number | null) => (n === null ? 'dropped' : (RCODES[n] ?? `RCODE${n}`));

export const fmtInt = (n: number | null | undefined) => (n == null ? '–' : n.toLocaleString());
export function fmtCompact(n: number): string {
	if (n < 1000) return String(n);
	if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)}k`;
	return `${(n / 1e6).toFixed(1)}M`;
}
export const fmtPct = (num: number, den: number, digits = 1) => (den ? `${((num / den) * 100).toFixed(digits)}%` : '–');

export function fmtDuration(us: number | null | undefined): string {
	if (us == null) return '–';
	if (us < 1000) return `${us} µs`;
	if (us < 1e6) return `${(us / 1000).toFixed(us < 1e4 ? 1 : 0)} ms`;
	return `${(us / 1e6).toFixed(2)} s`;
}

export function fmtUptime(s: number): string {
	const d = Math.floor(s / 86400),
		h = Math.floor((s % 86400) / 3600),
		m = Math.floor((s % 3600) / 60);
	return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

/** Relative "3m ago" / "in 2h" for unix seconds or ms or ISO. */
export function fmtAgo(t: number | string | null | undefined): string {
	if (t == null) return 'never';
	const ms = typeof t === 'string' ? Date.parse(t) : t < 1e12 ? t * 1000 : t;
	const d = (Date.now() - ms) / 1000;
	const a = Math.abs(d);
	const s = a < 60 ? `${Math.floor(a)}s` : a < 3600 ? `${Math.floor(a / 60)}m` : a < 86400 ? `${Math.floor(a / 3600)}h` : `${Math.floor(a / 86400)}d`;
	return d >= 0 ? `${s} ago` : `in ${s}`;
}

export function fmtTime(t: string | number): string {
	const d = new Date(typeof t === 'number' && t < 1e12 ? t * 1000 : t);
	return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
export function fmtDateTime(t: string | number): string {
	const d = new Date(typeof t === 'number' && t < 1e12 ? t * 1000 : t);
	return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export const RESULT_STYLE: Record<QueryResult, { label: string; cls: string }> = {
	allowed: { label: 'allowed', cls: 'bg-accent/15 text-accent' },
	blocked: { label: 'blocked', cls: 'bg-block/15 text-block' },
	cached: { label: 'cached', cls: 'bg-cache/15 text-cache' },
	rewrite: { label: 'rewrite', cls: 'bg-purple-500/15 text-purple-400' },
	error: { label: 'error', cls: 'bg-warn/15 text-warn' }
};
