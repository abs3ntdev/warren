/**
 * Command palette registry (Ctrl+K / Cmd+K / `/`).
 *
 * Pages, commands, data sources and domain actions register here; `CommandPalette.svelte` only
 * reads the registry. Registrations are module-level, so put them in a module the layout imports
 * (`defaults.ts`, or your own file imported from it). Every `register*` returns an unregister fn
 * and re-registering an `id` replaces the previous entry.
 *
 *   registerPage({ href: '/clients', label: 'Clients', keywords: ['devices', 'per-client rules'] });
 *   registerCommand({ id: 'cmd:refresh-lists', title: 'Refresh blocklists', run: async () => { ... } });
 *   registerSource({ id: 'clients', group: 'Clients', load: async () => (await api.x()).map(...) });
 *   registerDomainAction({ id: 'allow', title: (d) => `Allow ${d}`, run: (d, ctx) => ... });
 */

/** One row in the palette. Either `href` (navigate) or `run` (action), or both (run, then navigate). */
export interface PaletteItem {
	/** Stable id, used for recent items and keys. Prefix with the kind: `page:/x`, `device:1.2.3.4`. */
	id: string;
	title: string;
	subtitle?: string;
	/** Section heading in the result list ("Pages", "Devices", ...). */
	group: string;
	/** Extra search terms (not shown). */
	keywords?: string[];
	href?: string;
	run?: (ctx: PaletteContext) => void | Promise<void>;
	/** Admin-only (hidden for `read` tokens). */
	admin?: boolean;
}

/** What an action can do with the open palette. */
export interface PaletteContext {
	close(): void;
	goto(href: string): Promise<void>;
	/** Replace the result list with a read-only detail panel (Esc goes back). */
	show(detail: PaletteDetail): void;
	notify(text: string, kind?: 'ok' | 'err'): void;
}

export interface PaletteDetail {
	title: string;
	/** `tone`: ok | block | warn | muted. */
	lines: { label: string; value: string; tone?: 'ok' | 'block' | 'warn' | 'muted' }[];
	/** Optional follow-up link shown under the panel. */
	link?: { href: string; label: string };
}

/** Async list of items (devices, groups, ...). Results are cached for `ttlMs` (default 30 s). */
export interface PaletteSource {
	id: string;
	group: string;
	load: () => Promise<Omit<PaletteItem, 'group'>[]>;
	ttlMs?: number;
}

/** Offered when the query looks like a domain name. */
export interface DomainAction {
	id: string;
	title: (domain: string) => string;
	subtitle?: string;
	href?: (domain: string) => string;
	run?: (domain: string, ctx: PaletteContext) => void | Promise<void>;
	admin?: boolean;
	/** Lower sorts first (default 100). */
	order?: number;
}

const pages = new Map<string, PaletteItem>();
const commands = new Map<string, PaletteItem>();
const sources = new Map<string, PaletteSource>();
const domainActions = new Map<string, DomainAction>();

function put<T>(m: Map<string, T>, id: string, v: T) {
	m.set(id, v);
	return () => {
		if (m.get(id) === v) m.delete(id);
	};
}

export function registerPage(p: { href: string; label: string; keywords?: string[]; subtitle?: string }) {
	const id = `page:${p.href}`;
	return put(pages, id, { id, title: p.label, subtitle: p.subtitle ?? p.href, group: 'Pages', keywords: p.keywords, href: p.href });
}

export function registerCommand(c: Omit<PaletteItem, 'group'> & { group?: string }) {
	return put(commands, c.id, { group: 'Actions', ...c });
}

export function registerSource(s: PaletteSource) {
	cache.delete(s.id);
	return put(sources, s.id, s);
}

export function registerDomainAction(a: DomainAction) {
	return put(domainActions, a.id, a);
}

export const listPages = () => [...pages.values()];
export const listCommands = () => [...commands.values()];
export const listSources = () => [...sources.values()];
export const listDomainActions = () => [...domainActions.values()].sort((a, b) => (a.order ?? 100) - (b.order ?? 100));

// ---------------------------------------------------------------- source cache

const cache = new Map<string, { at: number; items: Promise<PaletteItem[]> }>();

/** Cached `load()` of one source. Failures resolve to `[]` and are not cached. */
export function loadSource(s: PaletteSource, now = Date.now()): Promise<PaletteItem[]> {
	const hit = cache.get(s.id);
	if (hit && now - hit.at < (s.ttlMs ?? 30_000)) return hit.items;
	const items = s
		.load()
		.then((xs) => xs.map((x) => ({ ...x, group: s.group })))
		.catch(() => {
			cache.delete(s.id);
			return [] as PaletteItem[];
		});
	cache.set(s.id, { at: now, items });
	return items;
}

/** Drop cached lists (e.g. after a write). */
export function invalidateSources(id?: string) {
	if (id) cache.delete(id);
	else cache.clear();
}

// ---------------------------------------------------------------- helpers

const DOMAIN_RE = /^(?=.{1,253}\.?$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?$/i;

/** `example.com`, `ads.x.co.uk` yes. IPs, single labels, paths no. */
export function looksLikeDomain(q: string): boolean {
	return DOMAIN_RE.test(q.trim());
}

export function normalizeDomain(q: string): string {
	return q.trim().toLowerCase().replace(/\.$/, '');
}
