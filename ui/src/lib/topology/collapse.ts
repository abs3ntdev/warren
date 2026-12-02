// Collapse large node families (rewrite sources, blocklists, upstreams, clients, ...) into one
// expandable group node so the map stays readable. Pure: (graph, expanded) -> graph + id map.

import type { Graph, Health, TEdge, TNode, TracePath } from './graph';

/** Families with more members than this collapse into a group node until expanded. */
export const COLLAPSE_OVER = 6;

const FAMILIES: { prefix: string; title: string }[] = [
	{ prefix: 'src:', title: 'rewrite sources' },
	{ prefix: 'list:', title: 'blocklists' },
	{ prefix: 'up:', title: 'upstreams' },
	{ prefix: 'fwd:', title: 'forward zones' },
	{ prefix: 'client:', title: 'client groups' },
	{ prefix: 'sink:', title: 'log plugins' },
	{ prefix: 'listener:', title: 'listeners' }
];
const RANK: Health[] = ['error', 'warn', 'ok', 'idle', 'off'];
const worst = (hs: Health[]): Health => RANK.find((h) => hs.includes(h)) ?? 'idle';

export interface Collapsed {
	graph: Graph;
	/** member node id -> group node id (only for collapsed families). */
	owner: Map<string, string>;
	/** group id -> member count, for every family large enough to collapse (expanded or not). */
	groups: Map<string, number>;
}

export const groupId = (prefix: string) => `grp:${prefix.slice(0, -1)}`;

export function collapse(g: Graph, expanded: ReadonlySet<string>): Collapsed {
	const owner = new Map<string, string>();
	const groups = new Map<string, number>();
	const extra: TNode[] = [];
	for (const f of FAMILIES) {
		const members = g.nodes.filter((n) => n.id.startsWith(f.prefix));
		if (members.length <= COLLAPSE_OVER) continue;
		const id = groupId(f.prefix);
		groups.set(id, members.length);
		if (expanded.has(id)) continue;
		for (const m of members) owner.set(m.id, id);
		const counts = RANK.map((h) => [h, members.filter((m) => m.health === h).length] as const).filter(([, n]) => n);
		extra.push({
			id,
			kind: members[0].kind,
			title: `${members.length} ${f.title}`,
			sub: `${counts.map(([h, n]) => `${n} ${h}`).join(' · ')} · click to expand`,
			health: worst(members.map((m) => m.health)),
			status: 'collapsed: click to expand',
			stats: members.map((m) => [m.title, `${m.health}${m.badge ? ` · ${m.badge}` : ''}`] as [string, string]),
			links: members[0].links.slice(0, 1)
		});
	}
	if (!owner.size) return { graph: g, owner, groups };
	const map = (id: string) => owner.get(id) ?? id;
	const nodes = [...g.nodes.filter((n) => !owner.has(n.id)), ...extra];
	const edges = new Map<string, TEdge>();
	for (const e of g.edges) {
		const from = map(e.from),
			to = map(e.to);
		if (from === to) continue;
		const id = `${from}>${to}`;
		const prev = edges.get(id);
		const merged = from !== e.from || to !== e.to;
		if (!prev) edges.set(id, { ...e, id, from, to, label: merged ? undefined : e.label });
		else if (e.rate !== undefined) prev.rate = (prev.rate ?? 0) + e.rate;
	}
	return { graph: { ...g, nodes, edges: [...edges.values()] }, owner, groups };
}

/** Re-point a trace computed on the full graph at the collapsed graph's group nodes. */
export function mapTrace(t: TracePath | null, c: Collapsed): TracePath | null {
	if (!t || !c.owner.size) return t;
	const m = (id: string) => c.owner.get(id) ?? id;
	const edges = new Set<string>();
	for (const e of t.edges) {
		const [a, b] = e.split('>');
		if (m(a) !== m(b)) edges.add(`${m(a)}>${m(b)}`);
	}
	return { ...t, nodes: new Set([...t.nodes].map(m)), edges };
}
