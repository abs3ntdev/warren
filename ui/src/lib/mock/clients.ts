// Mock of /clients, /pause and /rules (src/api/clients.rs). Pause and client rules live in the
// shared temp-rule state, exactly like the server (domain "*" = pause, optional `client`).

import type { Group, TempRule } from '../types';
import type { ClientInfo, Pause, RuleReq, RuleResult } from '../clients/api';

export interface MockCtx {
	temp: () => (TempRule & { client?: string })[];
	setTemp: (t: (TempRule & { client?: string })[]) => void;
	nextId: () => number;
	groups: Group[];
	groupOf: (ip: string) => string | null;
	json: (v: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
	config: { deny: string[] };
}

const FOREVER = 100 * 365 * 86400;
const nowS = () => Math.floor(Date.now() / 1000);

const toPause = (t: TempRule & { client?: string }): Pause => ({
	id: t.id,
	expires_at: t.expires_at,
	forever: t.expires_at > nowS() + FOREVER / 2,
	group: t.group,
	client: t.client ?? null
});
const isPause = (t: TempRule & { client?: string }, group: string | null, client: string | null) =>
	t.domain === '*' && t.action === 'allow' && t.group === group && (t.client ?? null) === client && t.expires_at > nowS();

export function pauseFor(c: MockCtx, group: string | null, client: string | null): Pause | null {
	const t = c.temp().find((x) => isPause(x, group, client));
	return t ? toPause(t) : null;
}

/** Mock group assignment: exact `/32` wins over the built-in CIDR guess. */
function groupFor(c: MockCtx, ip: string): string | null {
	return c.groups.find((g) => g.clients.includes(`${ip}/32`))?.name ?? dynamicOf(c, ip)?.group ?? c.groupOf(ip);
}

/** Dynamic (plugin) membership; exact config entries win. */
function dynamicOf(c: MockCtx, ip: string): { group: string; source: string } | null {
	if (c.groups.some((g) => g.clients.includes(`${ip}/32`))) return null;
	for (const g of c.groups) {
		const d = g.dynamic_clients?.find((x) => x.ip === ip);
		if (d) return { group: g.name, source: d.source };
	}
	return null;
}

function info(c: MockCtx, ip: string): ClientInfo {
	const group = groupFor(c, ip);
	return {
		ip,
		group,
		group_exact: c.groups.some((g) => g.clients.includes(`${ip}/32`)),
		group_source: group ? (dynamicOf(c, ip)?.source ?? 'config') : null,
		view: ip.startsWith('100.') ? 'tailnet' : 'lan',
		blocked: c.config.deny.includes(`${ip}/32`),
		pause: pauseFor(c, null, ip) ?? (group ? pauseFor(c, group, null) : null) ?? pauseFor(c, null, null),
		temp_rules: c.temp().filter((t) => t.client === ip && t.expires_at > nowS())
	};
}

function setPause(c: MockCtx, group: string | null, client: string | null, ttl: number | null | undefined) {
	const rest = c.temp().filter((t) => !isPause(t, group, client));
	if (ttl !== undefined) rest.push({ id: c.nextId(), domain: '*', action: 'allow', group, client: client ?? undefined, expires_at: nowS() + (ttl ?? FOREVER), reason: 'pause' });
	c.setTemp(rest);
}

const validIp = (s: string) => /^[\d.]+$|:/.test(s);

/** Returns `null` when the route is not one of ours. */
export async function handleClients(c: MockCtx, path: string, m: string, req: Request, query: URLSearchParams): Promise<Response | null> {
	const body = async <T>(): Promise<T> => {
		const t = await req.text();
		return (t ? JSON.parse(t) : {}) as T;
	};
	let mt: RegExpMatchArray | null;
	if (path === '/pause') {
		if (m === 'GET') return c.json({ pause: pauseFor(c, null, null), peers: [] });
		if (m === 'POST') setPause(c, null, null, (await body<{ ttl_secs?: number }>()).ttl_secs ?? null);
		else if (m === 'DELETE') setPause(c, null, null, undefined);
		else return c.err(405, 'method_not_allowed', `${m} ${path}`);
		const peers = query.has('from_peer') ? [] : [{ peer: 'http://dns-b:8053', ok: true, error: null }];
		return c.json({ pause: pauseFor(c, null, null), peers });
	}
	if (path !== '/clients/attribution' && (mt = path.match(/^\/clients\/([^/]+)(?:\/(group|blocked|pause))?$/))) {
		const ip = decodeURIComponent(mt[1]);
		if (!validIp(ip)) return c.err(400, 'bad_request', `bad client ip "${ip}"`);
		const sub = mt[2];
		if (!sub && m === 'GET') return c.json(info(c, ip));
		if (sub === 'group' && m === 'PUT') {
			const { group } = await body<{ group: string | null }>();
			if (group && !c.groups.some((g) => g.name === group)) return c.err(404, 'not_found', `no group ${group}`);
			for (const g of c.groups) {
				g.clients = g.clients.filter((x) => x !== `${ip}/32`);
				if (g.name === group) g.clients.push(`${ip}/32`);
			}
			return c.json(info(c, ip));
		}
		if (sub === 'blocked' && m === 'PUT') {
			const { blocked } = await body<{ blocked: boolean }>();
			c.config.deny = c.config.deny.filter((x) => x !== `${ip}/32`);
			if (blocked) c.config.deny.push(`${ip}/32`);
			return c.json(info(c, ip));
		}
		if (sub === 'pause' && m === 'POST') {
			setPause(c, null, ip, (await body<{ ttl_secs?: number }>()).ttl_secs ?? null);
			return c.json(info(c, ip));
		}
		if (sub === 'pause' && m === 'DELETE') {
			setPause(c, null, ip, undefined);
			return c.json(info(c, ip));
		}
		return c.err(405, 'method_not_allowed', `${m} ${path}`);
	}
	if (path === '/rules' && m === 'POST') {
		const r = await body<RuleReq>();
		const domain = (r.domain ?? '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
		if (!domain || domain.includes('*') || domain.includes(' ')) return c.err(400, 'bad_request', 'bad domain');
		let group: string | null = null;
		if (r.scope === 'group') {
			group = r.group ?? (r.client ? groupFor(c, r.client) : null);
			if (!group) return c.err(400, 'bad_request', 'scope group needs `group` or `client`');
		}
		if (group && !c.groups.some((g) => g.name === group)) return c.err(400, 'bad_request', `unknown group ${group}`);
		if (r.scope === 'client' && !r.client) return c.err(400, 'bad_request', 'scope client needs `client`');
		if (r.ttl_secs) {
			const t = { id: c.nextId(), domain, action: r.action, group, client: r.scope === 'client' ? (r.client ?? undefined) : undefined, expires_at: nowS() + r.ttl_secs, reason: r.reason ?? undefined };
			c.setTemp([...c.temp(), t]);
			return c.json({ kind: 'temp', rule: t, domain, action: r.action, groups: group ? [group] : [] } satisfies RuleResult, 201);
		}
		if (r.scope === 'client') return c.err(400, 'bad_request', 'permanent rules apply to a group or everyone; assign the client its own group first');
		const touched: string[] = [];
		for (const g of c.groups.filter((x) => !group || x.name === group)) {
			const [add, other] = r.action === 'allow' ? [g.allow, g.block] : [g.block, g.allow];
			const i = other.indexOf(domain);
			if (i >= 0) other.splice(i, 1);
			if (!add.includes(domain)) add.push(domain);
			touched.push(g.name);
		}
		return c.json({ kind: 'config', rule: null, domain, action: r.action, groups: touched } satisfies RuleResult, 201);
	}
	if (path === '/rules/remove' && m === 'POST') {
		const r = await body<{ domain: string; action: 'allow' | 'block'; groups: string[] }>();
		for (const g of c.groups.filter((x) => r.groups.includes(x.name))) {
			const l = r.action === 'allow' ? g.allow : g.block;
			const i = l.indexOf(r.domain);
			if (i >= 0) l.splice(i, 1);
		}
		return c.json({ removed: true });
	}
	return null;
}
