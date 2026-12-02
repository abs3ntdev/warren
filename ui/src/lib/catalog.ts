// Blocklist catalog: wire types, API calls and the selection logic used by the Catalog tab.
// Server: src/api/catalog.rs, data: src/blocking/catalog.jsonc.

import { api } from './api';
import type { Explain } from './types';

export interface CatalogProvider {
	id: string;
	name: string;
	homepage: string;
	license: string;
	description: string;
}

export interface LiveList {
	name: string;
	url: string;
	entries: number;
	unique: number;
	updated_at: number | null;
	error: string | null;
	used_by: string[];
}

export interface CatalogList {
	id: string;
	name: string;
	provider: string;
	group: string;
	description: string;
	recommended: boolean;
	entries: number;
	url: string;
	urls?: Record<string, string>;
	format?: string | null;
	includes: string[];
	exclusive?: string | null;
	caveat?: string | null;
	homepage?: string | null;
	license?: string | null;
	enabled: boolean;
	live: LiveList | null;
}

export interface Catalog {
	version: number;
	updated: string;
	hash: string | null;
	providers: CatalogProvider[];
	lists: CatalogList[];
	unmatched: string[];
	bytes_per_entry: number;
}

export interface CatalogApplied {
	enabled: [string, string][];
	disabled: [string, string][];
	catalog: Catalog;
}

export interface Overlap {
	generation: number;
	total: number;
	lists: { name: string; entries: number; unique: number }[];
	pairs: number[][];
	compute_ms: number;
	catalog_ids: Record<string, string>;
}

export interface RuleMatch {
	kind: 'list' | 'group';
	source: string;
	rule: string;
	action: 'block' | 'allow';
	matching: 'suffix' | 'exact' | 'subdomains';
	catalog_id: string | null;
}

export interface DomainTest {
	name: string;
	matches: RuleMatch[];
	explain: Explain;
}

export const catalogApi = {
	get: () => api.raw<Catalog>('GET', '/blocklists/catalog'),
	/** `409 conflict` when `hash` is stale. */
	apply: (b: { enable: string[]; disable: string[]; groups?: string[] | null; hash?: string | null }) =>
		api.raw<CatalogApplied>('POST', '/blocklists/catalog/apply', { body: b }),
	overlap: () => api.raw<Overlap>('GET', '/blocklists/overlap'),
	test: (name: string, client?: string) => api.raw<DomainTest>('GET', '/blocklists/test', { query: { name, client } })
};

/** Transitive `includes` of `id`. */
export function includedBy(byId: Map<string, CatalogList>, id: string): Set<string> {
	const out = new Set<string>();
	const todo = [id];
	while (todo.length) {
		for (const i of byId.get(todo.pop()!)?.includes ?? []) if (i !== id && !out.has(i)) (out.add(i), todo.push(i));
	}
	return out;
}

export interface Warning {
	kind: 'redundant' | 'exclusive' | 'heavy';
	ids: string[];
	text: string;
}

/** Above this the table alone needs more than a low-memory node (DietPi arm64) should spend. */
export const HEAVY_BYTES = 96 * 1024 * 1024;

/** Fallback when the server has no built table yet (Tower measured ~30 B/entry, 2026-12). */
export const DEFAULT_BYTES_PER_ENTRY = 30;

export function analyze(lists: CatalogList[], selected: Set<string>, bytesPerEntry: number) {
	const byId = new Map(lists.map((l) => [l.id, l]));
	const warnings: Warning[] = [];
	const covered = new Set<string>();
	const sel = lists.filter((l) => selected.has(l.id));
	for (const a of sel) {
		for (const b of includedBy(byId, a.id)) {
			covered.add(b);
			if (selected.has(b)) warnings.push({ kind: 'redundant', ids: [a.id, b], text: `${byId.get(b)!.name} is already included in ${a.name}: selecting both is redundant.` });
		}
	}
	const ex = new Map<string, CatalogList[]>();
	for (const l of sel) if (l.exclusive) ex.set(l.exclusive, [...(ex.get(l.exclusive) ?? []), l]);
	for (const g of ex.values()) {
		const notCovered = g.filter((l) => !g.some((o) => o !== l && includedBy(byId, o.id).has(l.id)));
		if (g.length > 1 && notCovered.length > 1) warnings.push({ kind: 'exclusive', ids: g.map((l) => l.id), text: `${g.map((l) => l.name).join(' and ')} are alternatives: pick one.` });
	}
	// Redundant lists add (almost) nothing; count each selected list once.
	const domains = sel.filter((l) => !covered.has(l.id)).reduce((a, l) => a + (l.live?.entries || l.entries), 0);
	const bytes = domains * (bytesPerEntry || DEFAULT_BYTES_PER_ENTRY);
	if (bytes > HEAVY_BYTES)
		warnings.push({ kind: 'heavy', ids: [], text: `Estimated ~${fmtMB(bytes)} for the blocklist table: heavy for low-memory nodes (e.g. the DietPi arm64 box). Consider mini/medium variants.` });
	return { domains, bytes, warnings, covered };
}

export const fmtMB = (b: number) => `${(b / 1024 / 1024).toFixed(b < 10 * 1024 * 1024 ? 1 : 0)} MB`;
