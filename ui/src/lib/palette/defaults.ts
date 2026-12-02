/**
 * Built-in palette entries: core pages, commands, data sources and domain actions. Pages added
 * by other features register themselves the same way (see `registry.ts` and ui/README.md).
 */
import { api } from '../api';
import { app } from '../stores.svelte';
import type { Explain } from '../types';
import { registerCommand, registerDomainAction, registerPage, registerSource, invalidateSources, type PaletteContext } from './registry';

const enc = encodeURIComponent;

for (const [href, label, keywords] of [
	['/', 'Dashboard', ['home', 'overview', 'stats']],
	['/querylog', 'Query log', ['queries', 'log', 'search']],
	['/devices', 'Devices', ['clients', 'hosts', 'leases']],
	['/groups', 'Groups & schedules', ['groups', 'schedules', 'parental']],
	['/blocklists', 'Blocklists', ['lists', 'adblock', 'filters']],
	['/blocklists?tab=catalog', 'Blocklist catalog', ['hagezi', 'oisd', '1hosts', 'catalog', 'providers', 'overlap']],
	['/topology', 'Topology', ['map', 'pipeline', 'flow', 'cluster', 'trace']],
	['/trends', 'Trends', ['analytics', 'rollups', 'graphs', 'history']],
	['/insights/new-domains', 'New domains', ['first seen', 'newly observed', 'insights']],
	['/rewrites', 'Rewrites & views', ['dns', 'records', 'local']],
	['/history', 'Config history', ['history', 'revisions', 'rollback']],
	['/upstreams', 'Upstreams', ['resolvers', 'forwarders', 'latency']],
	['/settings', 'Settings', ['config', 'jsonc']]
] as [string, string, string[]][])
	registerPage({ href, label, keywords });

// Settings page sections (static: the page has no per-section routes).
for (const [id, title, keywords] of [
	['config', 'Config editor', ['jsonc', 'edit', 'preview impact', 'diff']],
	['history', 'Config history', ['revisions', 'rollback', 'snapshots']],
	['browser', 'This browser', ['mock', 'demo data', 'sign out', 'theme']]
] as [string, string, string[]][])
	registerCommand({ id: `settings:${id}`, group: 'Settings', title, subtitle: 'Settings', keywords, href: id === 'history' ? '/history' : '/settings' });

registerCommand({
	id: 'cmd:flush-cache',
	title: 'Flush cache',
	subtitle: 'POST /cache/flush',
	keywords: ['clear', 'dns cache'],
	admin: true,
	run: async (ctx) => {
		await api.flushCache();
		ctx.notify('Cache flushed');
		ctx.close();
	}
});

registerCommand({
	id: 'cmd:refresh-lists',
	title: 'Refresh blocklists',
	subtitle: 'POST /blocklists/refresh',
	keywords: ['update', 'fetch', 'download'],
	admin: true,
	run: async (ctx) => {
		const r = await api.refreshLists();
		const bad = r.filter((x) => x.error).length;
		ctx.notify(bad ? `Refreshed ${r.length} lists, ${bad} failed` : `Refreshed ${r.length} lists`, bad ? 'err' : 'ok');
		invalidateSources('blocklists');
		ctx.close();
	}
});

// The management API has no global pause yet (docs/API.md: temp rules are per domain). Until it
// does, this explains that and points at group toggles instead of faking a call.
registerCommand({
	id: 'cmd:pause-5m',
	title: 'Pause blocking 5m',
	subtitle: 'disable blocking for 5 minutes',
	keywords: ['disable', 'stop', 'off', 'snooze'],
	admin: true,
	run: (ctx) =>
		ctx.show({
			title: 'Pause blocking 5m',
			lines: [
				{ label: 'status', value: 'not supported by the server yet', tone: 'warn' },
				{ label: 'why', value: 'docs/API.md has no pause endpoint, and temp rules need a domain' },
				{ label: 'meanwhile', value: 'disable a group, or allow one domain for 1h with "Allow <domain>"', tone: 'muted' }
			],
			link: { href: '/groups', label: 'Open groups' }
		})
});

registerCommand({ id: 'cmd:theme', title: 'Toggle dark mode', keywords: ['theme', 'light', 'dark'], run: (ctx) => {
	const dark = document.documentElement.classList.toggle('dark');
	localStorage.setItem('warren.theme', dark ? 'dark' : 'light');
	ctx.close();
} });
registerCommand({ id: 'cmd:logout', title: 'Sign out', keywords: ['logout'], run: (ctx) => {
	ctx.close();
	void app.logout();
} });

// ---------------------------------------------------------------- data sources (cached 30 s)

registerSource({
	id: 'devices',
	group: 'Devices',
	load: async () =>
		(await api.devices()).map((d) => ({
			id: `device:${d.ip}`,
			title: d.name ?? d.ip,
			subtitle: [d.name ? d.ip : null, d.mac].filter(Boolean).join(' · '),
			keywords: [d.ip, d.mac ?? ''],
			href: `/devices/${enc(d.ip)}`
		}))
});
registerSource({
	id: 'domains',
	group: 'Domains',
	load: async () =>
		[...new Set((await api.coreStats(50)).top_names.map((t) => t.name.replace(/\.$/, '')))].map((n) => ({
			id: `domain:${n}`,
			title: n,
			subtitle: 'top queried · open in query log',
			href: `/querylog?domain=${enc(n)}`
		}))
});
registerSource({
	id: 'rewrites',
	group: 'Rewrites',
	load: async () =>
		(await api.rewrites()).map((r) => ({
			id: `rewrite:${r.source}:${r.name}`,
			title: r.name,
			subtitle: `${r.action === 'upstream' ? 'upstream' : r.answer.join(', ')} · ${r.source}`,
			keywords: r.answer,
			href: '/rewrites'
		}))
});
registerSource({
	id: 'blocklists',
	group: 'Blocklists',
	load: async () =>
		(await api.lists()).map((l) => ({ id: `list:${l.name}`, title: l.name, subtitle: `${l.entries.toLocaleString()} rules · ${l.source}`, href: '/blocklists' }))
});
registerSource({
	id: 'groups',
	group: 'Groups',
	load: async () =>
		(await api.groups()).map((g) => ({
			id: `group:${g.name}`,
			title: g.name,
			subtitle: `${g.clients.length} clients · ${g.enabled ? 'enabled' : 'disabled'}`,
			keywords: g.clients,
			href: '/groups'
		}))
});
registerSource({
	id: 'upstreams',
	group: 'Upstreams',
	load: async () =>
		(await api.upstreams()).upstreams.map((u) => ({
			id: `upstream:${u.upstream}`,
			title: u.upstream,
			subtitle: `${u.state}${u.latency_ms != null ? ` · ${Math.round(u.latency_ms)} ms` : ''}`,
			href: '/upstreams'
		}))
});

// ---------------------------------------------------------------- domain actions

const explainLines = (e: Explain) => [
	{ label: 'result', value: `${e.rcode}${e.answers.length ? ` · ${e.answers.join(', ')}` : ''}`, tone: e.rcode === 'NXDomain' ? ('block' as const) : ('ok' as const) },
	{ label: 'decided by', value: e.decided_by ?? 'none' },
	{ label: 'group', value: e.group ?? 'none', tone: 'muted' as const },
	...e.steps.map((s) => ({ label: s.stage, value: [s.decision, s.rule, s.detail].filter(Boolean).join(' · '), tone: 'muted' as const }))
];

registerDomainAction({ id: 'querylog', order: 10, title: (d) => `Open ${d} in query log`, href: (d) => `/querylog?domain=${enc(d)}` });
registerDomainAction({
	id: 'explain',
	order: 20,
	title: (d) => `Explain ${d}`,
	subtitle: 'run the pipeline (GET /explain)',
	run: async (d, ctx) => {
		const e = await api.explain(d, 'A', '127.0.0.1');
		ctx.show({ title: `Explain ${d}`, lines: explainLines(e), link: { href: `/querylog?domain=${enc(d)}`, label: 'Open in query log' } });
	}
});
registerDomainAction({
	id: 'test-lists',
	order: 30,
	title: (d) => `Test ${d} against blocklists`,
	subtitle: 'blocking stage of /explain',
	run: async (d, ctx) => {
		const e = await api.explain(d, 'A', '127.0.0.1');
		const b = e.steps.find((s) => s.stage === 'blocking');
		const blocked = !!b && b.decision !== 'pass' && b.decision !== 'allow';
		ctx.show({
			title: `${d}: ${blocked ? 'blocked' : 'not blocked'}`,
			lines: [
				{ label: 'blocking', value: b ? [b.decision, b.rule].filter(Boolean).join(' · ') : 'stage skipped', tone: blocked ? 'block' : 'ok' },
				...(b?.detail ? [{ label: 'detail', value: b.detail, tone: 'muted' as const }] : []),
				{ label: 'decided by', value: e.decided_by ?? 'none', tone: 'muted' }
			],
			link: { href: '/blocklists', label: 'Open blocklists' }
		});
	}
});
const temp = (action: 'allow' | 'block') => async (d: string, ctx: PaletteContext) => {
	await api.addTempRule({ domain: d, action, ttl_secs: 3600, reason: 'ui: command palette' });
	ctx.notify(`${action === 'allow' ? 'Allowed' : 'Blocked'} ${d} for 1 hour (all groups)`);
	ctx.close();
};
registerDomainAction({ id: 'allow', order: 40, admin: true, title: (d) => `Allow ${d} for 1h`, subtitle: 'temp rule, all groups', run: temp('allow') });
registerDomainAction({ id: 'block', order: 50, admin: true, title: (d) => `Block ${d} for 1h`, subtitle: 'temp rule, all groups', run: temp('block') });
