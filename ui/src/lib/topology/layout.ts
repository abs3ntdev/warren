// dagre layout (left to right). Node sizes are fixed per kind so the layout is stable between
// polls; we only re-run dagre when the set of nodes/edges changes, not when numbers change.

import dagre from '@dagrejs/dagre';
import type { Graph, Kind } from './graph';

export interface Pt {
	x: number;
	y: number;
}
export interface Placed {
	x: number;
	y: number;
	w: number;
	h: number;
}
export interface Layout {
	nodes: Map<string, Placed>;
	edges: Map<string, Pt[]>;
	width: number;
	height: number;
	key: string;
}

// Sized for 15px titles / 13px subtitles: at the minimum fit scale (0.8) titles stay >= 12px on screen.
export const SIZE: Record<Kind, [number, number]> = {
	client: [212, 64],
	listener: [190, 58],
	stage: [212, 72],
	source: [212, 60],
	list: [212, 60],
	forward: [212, 58],
	upstream: [232, 64],
	answer: [190, 74],
	sink: [214, 62]
};

/** Edges that only position things (clients sit left of listeners). */
const MINLEN: Record<string, number> = {};

export const shapeKey = (g: Graph) => g.nodes.map((n) => n.id).join('|') + '#' + g.edges.map((e) => e.id).join('|');

export function layout(g: Graph): Layout {
	const d = new dagre.graphlib.Graph({ multigraph: false });
	const n = g.nodes.length;
	// Denser spacing for large graphs keeps 50+ nodes readable without huge canvases.
	d.setGraph({ rankdir: 'LR', nodesep: n > 40 ? 10 : 16, ranksep: n > 40 ? 44 : 56, edgesep: 8, marginx: 24, marginy: 24 });
	d.setDefaultEdgeLabel(() => ({}));
	const kind = new Map(g.nodes.map((x) => [x.id, x.kind]));
	for (const x of g.nodes) {
		const [w, h] = SIZE[x.kind];
		d.setNode(x.id, { width: w, height: h });
	}
	for (const e of g.edges) {
		// Feedback edges (answer -> log sinks -> group) would pull sinks to the left; skip them for ranking.
		if (e.from.startsWith('sink:') && e.to === 'group') continue;
		const spine = !e.dashed && kind.get(e.from) === 'stage' && kind.get(e.to) === 'stage';
		d.setEdge(e.from, e.to, { minlen: MINLEN[kind.get(e.from) ?? ''] ?? 1, weight: spine ? 8 : e.dashed ? 1 : 2 });
	}
	dagre.layout(d);
	const nodes = new Map<string, Placed>();
	for (const id of d.nodes()) {
		const v = d.node(id);
		nodes.set(id, { x: v.x, y: v.y, w: v.width, h: v.height });
	}
	const edges = new Map<string, Pt[]>();
	for (const e of g.edges) {
		const ed = d.edge(e.from, e.to) as { points?: Pt[] } | undefined;
		const a = nodes.get(e.from),
			b = nodes.get(e.to);
		if (!a || !b) continue;
		edges.set(e.id, ed?.points?.length ? ed.points : [{ x: a.x + a.w / 2, y: a.y }, { x: b.x - b.w / 2, y: b.y }]);
	}
	const gr = d.graph();
	return { nodes, edges, width: gr.width ?? 0, height: gr.height ?? 0, key: shapeKey(g) };
}

/** Smooth path through dagre's control points (Catmull-Rom -> cubic Bézier). */
export function pathD(p: Pt[]): string {
	if (p.length < 2) return '';
	if (p.length === 2) {
		const [a, b] = p;
		const mx = (a.x + b.x) / 2;
		return `M${a.x},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}`;
	}
	let s = `M${p[0].x},${p[0].y}`;
	for (let i = 0; i < p.length - 1; i++) {
		const p0 = p[i - 1] ?? p[i],
			p1 = p[i],
			p2 = p[i + 1],
			p3 = p[i + 2] ?? p2;
		const c1 = { x: p1.x + (p2.x - p0.x) / 6, y: p1.y + (p2.y - p0.y) / 6 };
		const c2 = { x: p2.x - (p3.x - p1.x) / 6, y: p2.y - (p3.y - p1.y) / 6 };
		s += ` C${c1.x},${c1.y} ${c2.x},${c2.y} ${p2.x},${p2.y}`;
	}
	return s;
}
