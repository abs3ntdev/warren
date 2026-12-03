// ELK (layered, DOWN, orthogonal) layout for the topology map. Svelte Flow renders it.
//
// - The pipeline spine (SPINE + answer) gets the highest straightness priority so it forms one column,
//   and is snapped to a shared x afterwards.
// - Feeders (listeners, client groups, rewrite sources, blocklists) enter a stage from the side
//   (WEST port). Forward zones hang off the forwarder's EAST port.
// - Short-circuit answers (stage -> answer, skipping the rest of the spine) are not laid out:
//   they are drawn on demand (hover, selection, trace) in a lane right of the spine.
// - Feedback edges (log sinks -> group) are dropped.
// Node sizes are fixed per kind so the layout is stable between polls; only re-run on shape changes.

import ELK from 'elkjs/lib/elk-api.js';
import type { ElkNode, ElkExtendedEdge } from 'elkjs/lib/elk-api';
import ElkWorker from 'elkjs/lib/elk-worker.min.js?worker';
import { SPINE, type Graph, type Kind, type TEdge } from './graph';

export interface Placed {
	/** Top-left corner. */
	x: number;
	y: number;
	w: number;
	h: number;
}
export type EdgeRole = 'spine' | 'side' | 'down' | 'fast';
export type Side = 't' | 'b' | 'l' | 'r';
export interface Routed {
	role: EdgeRole;
	from: Side;
	to: Side;
	/** Fast lanes: index (0 = innermost) so nested lanes don't overlap. */
	lane?: number;
	/** Fast lanes: distance from the source's right side to the vertical lane. */
	offset?: number;
	/** Explicit orthogonal polyline (flow coordinates, source -> target) for feeder edges. */
	pts?: [number, number][];
	/** Label anchor for routed edges. */
	label?: [number, number];
}
export interface Layout {
	nodes: Map<string, Placed>;
	edges: Map<string, Routed>;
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
	answer: [212, 74],
	sink: [214, 62]
};

export const shapeKey = (g: Graph) => g.nodes.map((n) => n.id).join('|') + '#' + g.edges.map((e) => e.id).join('|');

/** Edges that are never drawn. */
export const dropped = (e: TEdge) => e.from.startsWith('sink:') && e.to === 'group';

/** Max non-spine nodes per layer (ELK wraps the rest into extra layers); split 2 | spine | 2. */
const ROW = 4;
const PER_SIDE = 2;
const GAPX = 28;
const SPINE_SET = new Set<string>([...SPINE, 'answer']);
const SIDE_FEED: Partial<Record<Kind, true>> = { client: true, source: true, list: true };

let elk: InstanceType<typeof ELK> | null = null;
function engine() {
	if (!elk) {
		try {
			elk = new ELK({ workerFactory: () => new ElkWorker() });
		} catch {
			elk = null;
		}
	}
	return elk!;
}

/** Classify every drawn edge: which side it leaves / enters and whether ELK lays it out. */
export function route(g: Graph): Map<string, Routed> {
	const kind = new Map(g.nodes.map((n) => [n.id, n.kind]));
	const ids = new Set(g.nodes.map((n) => n.id));
	const spine = [...SPINE.filter((s) => ids.has(s)), ...(ids.has('answer') ? ['answer'] : [])];
	const idx = new Map(spine.map((s, i) => [s, i]));
	const out = new Map<string, Routed>();
	const fast: TEdge[] = [];
	for (const e of g.edges) {
		if (dropped(e) || !ids.has(e.from) || !ids.has(e.to)) continue;
		const a = idx.get(e.from),
			b = idx.get(e.to);
		if (a !== undefined && b !== undefined) {
			if (e.to === 'answer' && a + 1 !== b) fast.push(e);
			else out.set(e.id, { role: 'spine', from: 'b', to: 't' });
		} else if (b !== undefined && SIDE_FEED[kind.get(e.from)!]) out.set(e.id, { role: 'side', from: 'b', to: 'l' });
		else if (kind.get(e.to) === 'forward') out.set(e.id, { role: 'side', from: 'r', to: 'l' });
		else out.set(e.id, { role: 'down', from: 'b', to: 't' });
	}
	// Lower stages get inner lanes so the elbows nest without crossing.
	fast.sort((x, y) => idx.get(y.from)! - idx.get(x.from)!);
	fast.forEach((e, i) => out.set(e.id, { role: 'fast', from: 'r', to: 'r', lane: i }));
	return out;
}

export async function layout(g: Graph): Promise<Layout> {
	const routes = route(g);
	const kind = new Map(g.nodes.map((n) => [n.id, n.kind]));
	const port = (id: string, s: Side) => `${id}:${s}`;
	const SIDE = { t: 'NORTH', b: 'SOUTH', l: 'WEST', r: 'EAST' } as const;
	const children: ElkNode[] = g.nodes.map((n, order) => {
		const [w, h] = SIZE[n.kind];
		return {
			id: n.id,
			width: w,
			height: h,
			layoutOptions: { 'elk.portConstraints': 'FIXED_SIDE', 'elk.layered.crossingMinimization.positionId': String(order) },
			ports: (['t', 'b', 'l', 'r'] as Side[]).map((s) => ({ id: port(n.id, s), width: 1, height: 1, layoutOptions: { 'elk.port.side': SIDE[s] } }))
		};
	});
	const edges: ElkExtendedEdge[] = [];
	for (const e of g.edges) {
		const r = routes.get(e.id);
		if (!r || r.role === 'fast') continue;
		edges.push({
			id: e.id,
			sources: [port(e.from, r.from)],
			targets: [port(e.to, r.to)],
			layoutOptions: r.role === 'spine' ? { 'elk.layered.priority.straightness': '100', 'elk.layered.priority.direction': '100' } : {}
		});
	}
	// Wrap feeder rows: at most ROW nodes feeding the same stage share a layer. An invisible edge
	// f[i+ROW] -> f[i] lifts the overflow into the layer above, so the map stays narrow.
	const fans = new Map<string, string[]>();
	for (const e of g.edges) {
		const r = routes.get(e.id);
		if (!r || r.role === 'spine' || r.role === 'fast') continue;
		const [hub, leaf, up] = SPINE_SET.has(e.to) ? [e.to, e.from, true] : SPINE_SET.has(e.from) ? [e.from, e.to, false] : [null, null, false];
		if (!hub || !leaf) continue;
		const k = `${hub}:${up ? 'in' : 'out'}`;
		if (!fans.get(k)?.includes(leaf)) fans.set(k, [...(fans.get(k) ?? []), leaf]);
	}
	for (const [k, fs] of fans) {
		// Feeders (into the stage) stack upward; fan-outs (stage -> upstream servers) stack downward.
		const up = k.endsWith(':in');
		for (let i = 0; i + ROW < fs.length; i++)
			edges.push(up ? { id: `wrap:${k}:${i}`, sources: [port(fs[i + ROW], 'b')], targets: [port(fs[i], 't')] } : { id: `wrap:${k}:${i}`, sources: [port(fs[i], 'b')], targets: [port(fs[i + ROW], 't')] });
	}
	const res = await engine().layout({
		id: 'root',
		layoutOptions: {
			'elk.algorithm': 'layered',
			'elk.direction': 'DOWN',
			'elk.edgeRouting': 'ORTHOGONAL',
			'elk.layered.nodePlacement.strategy': 'BRANDES_KOEPF',
			'elk.layered.nodePlacement.bk.fixedAlignment': 'BALANCED',
			'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES',
			'elk.spacing.nodeNode': '28',
			'elk.layered.spacing.nodeNodeBetweenLayers': '44',
			'elk.spacing.edgeNode': '20',
			'elk.spacing.edgeEdge': '12',
			'elk.padding': '[top=20,left=20,bottom=20,right=20]'
		},
		children,
		edges
	});
	const nodes = new Map<string, Placed>();
	for (const c of res.children ?? []) nodes.set(c.id, { x: c.x ?? 0, y: c.y ?? 0, w: c.width ?? 0, h: c.height ?? 0 });

	// Snap the spine to one column (ELK gets it close; this makes it exact).
	const spine = [...SPINE, 'answer'].filter((s) => nodes.has(s));
	const cx = (id: string) => nodes.get(id)!.x + nodes.get(id)!.w / 2;
	let col = spine.map(cx).sort((a, b) => a - b)[Math.floor(spine.length / 2)] ?? 0;
	for (const s of spine) {
		const p = nodes.get(s)!;
		p.x = col - p.w / 2;
	}
	// Bands: every non-spine node belongs to one spine stage (its anchor) and is laid out in rows
	// inside that stage's vertical band: PER_SIDE left | spine | PER_SIDE right, in ELK's x order.
	// A family needing more rows makes its band taller (more spine spacing) instead of spilling into
	// the next stage. Listeners sit above their stage; upstream servers and log sinks below; side
	// feeders (clients, sources, lists, forward zones) centred on it. Only ELK's ordering is kept.
	const spineSet = new Set(spine);
	const anchor = new Map<string, string>();
	for (const e of g.edges) {
		if (!routes.has(e.id) || routes.get(e.id)!.role === 'fast') continue;
		for (const [n, other] of [[e.from, e.to], [e.to, e.from]]) {
			if (spineSet.has(n) || !spineSet.has(other) || !nodes.has(n)) continue;
			// Prefer a real stage over the answer (upstream servers also feed the answer).
			if (!anchor.has(n) || anchor.get(n) === 'answer') anchor.set(n, other);
		}
	}
	const fam = new Map<string, string[]>(spine.map((s) => [s, []]));
	for (const [n, s] of anchor) fam.get(s)!.push(n);
	const ROWH = 64 + 14; // tallest feeder + gap
	const BAND_GAP = 44;
	const half = SIZE.stage[0] / 2 + GAPX;
	const TRUNK = 10; // spacing between a family's parallel trunk lines
	const LORDER = ['udp', 'tcp', 'dot', 'doh', 'doq'];
	const gorder = new Map(g.nodes.map((n, i) => [n.id, i]));
	const lrank = (id: string) => {
		const i = LORDER.indexOf(id.slice(id.indexOf(':') + 1));
		return i < 0 ? LORDER.length + (gorder.get(id) ?? 0) : i;
	};
	/** Side feeders sit in one column stack beside their stage: forward zones right, the rest left. */
	const sideOf = (n: string): 'l' | 'r' => (kind.get(n) === 'forward' ? 'r' : 'l');
	const gapFor = (k: number) => GAPX + 16 + k * TRUNK;
	let y = 20;
	for (const s of spine) {
		const st = nodes.get(s)!;
		const members = fam.get(s)!.sort((a, b) => nodes.get(a)!.x - nodes.get(b)!.x);
		const where = (n: string) => (kind.get(n) === 'listener' ? 'above' : kind.get(n) === 'upstream' || kind.get(n) === 'sink' ? 'below' : 'side');
		const above = members.filter((n) => where(n) === 'above').sort((a, b) => lrank(a) - lrank(b));
		const side = members.filter((n) => where(n) === 'side').sort((a, b) => gorder.get(a)! - gorder.get(b)!);
		const below = members.filter((n) => where(n) === 'below');
		const rowsOf = (ns: string[]) => Array.from({ length: Math.ceil(ns.length / (PER_SIDE * 2)) }, (_, i) => ns.slice(i * PER_SIDE * 2, (i + 1) * PER_SIDE * 2));
		const place = (row: string[], cy: number) => {
			const left = row.filter((_, i) => i % 2 === 0).slice(0, PER_SIDE);
			const right = row.filter((n) => !left.includes(n));
			let x = col - half;
			for (const n of [...left].reverse()) {
				const p = nodes.get(n)!;
				p.x = x - p.w;
				p.y = cy - p.h / 2;
				x = p.x - GAPX;
			}
			x = col + half;
			for (const n of right) {
				const p = nodes.get(n)!;
				p.x = x;
				p.y = cy - p.h / 2;
				x += p.w + GAPX;
			}
		};
		// Listeners: one row, centred on the spine, in protocol order. Their drops need a few
		// staggered bus levels between the row and the stage.
		if (above.length) {
			const ws = above.map((n) => nodes.get(n)!.w);
			let x = col - (ws.reduce((a, b) => a + b, 0) + GAPX * (above.length - 1)) / 2;
			for (const n of above) {
				const p = nodes.get(n)!;
				p.x = x;
				p.y = y + (ROWH - p.h) / 2;
				x += p.w + GAPX;
			}
			y += ROWH + 16 + Math.ceil(above.length / 2) * TRUNK;
		}
		const stacks = { l: side.filter((n) => sideOf(n) === 'l'), r: side.filter((n) => sideOf(n) === 'r') };
		const sideH = Math.max(stacks.l.length, stacks.r.length) * ROWH;
		const bandH = Math.max(st.h, sideH);
		st.y = y + (bandH - st.h) / 2;
		for (const sd of ['l', 'r'] as const) {
			const ns = stacks[sd];
			const top = y + (bandH - ns.length * ROWH) / 2;
			const gap = gapFor(ns.length);
			ns.forEach((n, i) => {
				const p = nodes.get(n)!;
				p.x = sd === 'l' ? col - st.w / 2 - gap - p.w : col + st.w / 2 + gap;
				p.y = top + i * ROWH + (ROWH - p.h) / 2;
			});
		}
		y += bandH;
		if (below.length) y += 28;
		for (const row of rowsOf(below)) {
			place(row, y + ROWH / 2);
			y += ROWH;
		}
		y += BAND_GAP;
	}
	// Side edges enter the stage from whichever side the feeder ended up on.
	for (const [id, r] of routes) {
		if (r.role !== 'side') continue;
		const [a, b] = id.split('>');
		const pa = nodes.get(a),
			pb = nodes.get(b);
		if (!pa || !pb) continue;
		const leftOf = pa.x + pa.w / 2 < pb.x + pb.w / 2;
		r.from = leftOf ? 'r' : 'l';
		r.to = leftOf ? 'l' : 'r';
	}
	// Normalize: the top-left node sits at the padding.
	let minX = Infinity,
		minY = Infinity;
	for (const p of nodes.values()) (minX = Math.min(minX, p.x)), (minY = Math.min(minY, p.y));
	for (const p of nodes.values()) (p.x -= minX - 20), (p.y -= minY - 20);
	col -= minX - 20;
	routeFeeders(g, routes, nodes, kind, spine);
	// Fast lanes run right of everything between the stage and the answer, so they cross nothing.
	const right = col + SIZE.stage[0] / 2;
	const ans = nodes.get('answer');
	for (const [id, r] of routes) {
		if (r.role !== 'fast' || !ans) continue;
		const src = nodes.get(id.split('>')[0]);
		if (!src) continue;
		let edge = right;
		for (const [nid, p] of nodes) if (!spine.includes(nid) && p.y + p.h > src.y && p.y < ans.y + ans.h) edge = Math.max(edge, p.x + p.w);
		r.offset = edge - right + 28 + (r.lane ?? 0) * 16;
	}
	// Make room right of the spine for the fast lane.
	let width = 0,
		height = 0;
	for (const p of nodes.values()) {
		width = Math.max(width, p.x + p.w);
		height = Math.max(height, p.y + p.h);
	}
	width = Math.max(width, right + Math.max(0, ...[...routes.values()].map((r) => r.offset ?? 0)) + 20);
	return { nodes, edges: routes, width: width + 20, height: height + 20, key: shapeKey(g) };
}

/**
 * Hand-route every feeder family as nested elbows so no two edges of a family cross or overlap and
 * none passes through a node box:
 * - listeners (one row above their stage) drop to staggered bus levels and enter the stage top at
 *   distinct x, outermost on the lowest level;
 * - side stacks (one column beside the stage) run to their own trunk x and enter the stage side at
 *   distinct y; nodes above the entry band go down, those below go up, the trunk nearest the stage
 *   belongs to the node nearest the entry band.
 */
export function routeFeeders(g: Graph, routes: Map<string, Routed>, nodes: Map<string, Placed>, kind: Map<string, Kind>, spine: string[]) {
	const TRUNK = 10;
	const spineSet = new Set(spine);
	for (const s of spine) {
		const st = nodes.get(s)!;
		const scx = st.x + st.w / 2;
		// Feeder edges per family slot, oriented feeder -> stage (forward zones are reversed at the end).
		const feeds: { id: string; n: string; rev: boolean }[] = [];
		for (const e of g.edges) {
			const r = routes.get(e.id);
			if (!r || r.role === 'spine' || r.role === 'fast') continue;
			const [n, hub, rev] = e.to === s && !spineSet.has(e.from) ? [e.from, e.to, false] : e.from === s && kind.get(e.to) === 'forward' ? [e.to, e.from, true] : [null, null, false];
			if (!n || !hub || !nodes.has(n)) continue;
			const k = kind.get(n);
			if (k === 'listener' || k === 'client' || k === 'source' || k === 'list' || k === 'forward') feeds.push({ id: e.id, n, rev });
		}
		const set = (id: string, pts: [number, number][], rev: boolean, label: [number, number]) => {
			const r = routes.get(id)!;
			r.pts = rev ? [...pts].reverse() : pts;
			r.label = label;
		};
		// Listeners above.
		const top = feeds.filter((f) => kind.get(f.n) === 'listener').sort((a, b) => nodes.get(a.n)!.x - nodes.get(b.n)!.x);
		if (top.length) {
			const m = top.length;
			const step = m > 1 ? Math.min(32, (st.w - 40) / (m - 1)) : 0;
			const rowBottom = Math.max(...top.map((f) => nodes.get(f.n)!.y + nodes.get(f.n)!.h));
			top.forEach((f, i) => {
				const p = nodes.get(f.n)!;
				const sx = p.x + p.w / 2;
				const ex = scx + (i - (m - 1) / 2) * step;
				const d = Math.abs(i - (m - 1) / 2);
				const by = rowBottom + 12 + Math.floor(d) * TRUNK + (d % 1 ? TRUNK / 2 : 0);
				const pts: [number, number][] = Math.abs(sx - ex) < 1 ? [[sx, p.y + p.h], [ex, st.y]] : [[sx, p.y + p.h], [sx, by], [ex, by], [ex, st.y]];
				set(f.id, pts, f.rev, [sx, (p.y + p.h + by) / 2]);
			});
		}
		// Side stacks.
		for (const sd of ['l', 'r'] as const) {
			const fs = feeds
				.filter((f) => kind.get(f.n) !== 'listener' && (nodes.get(f.n)!.x + nodes.get(f.n)!.w / 2 < scx) === (sd === 'l'))
				.sort((a, b) => nodes.get(a.n)!.y - nodes.get(b.n)!.y);
			const m = fs.length;
			if (!m) continue;
			const step = m > 1 ? Math.min(12, (st.h - 16) / (m - 1)) : 0;
			const sxEdge = sd === 'l' ? st.x : st.x + st.w;
			const dir = sd === 'l' ? -1 : 1;
			const ent = fs.map((_, i) => st.y + st.h / 2 + (i - (m - 1) / 2) * step);
			const cy = fs.map((f) => nodes.get(f.n)!.y + nodes.get(f.n)!.h / 2);
			// Nested elbows: the node farthest from the entry band takes the trunk nearest the stage
			// (rank 0), so nearer nodes' horizontals stop short of every farther node's trunk.
			const rank = new Array<number>(m);
			const down = fs.map((_, i) => i).filter((i) => cy[i] < ent[i] - 0.5);
			const up = fs.map((_, i) => i).filter((i) => cy[i] > ent[i] + 0.5);
			down.forEach((i, k) => (rank[i] = k));
			up.reverse().forEach((i, k) => (rank[i] = k));
			fs.forEach((f, i) => {
				const p = nodes.get(f.n)!;
				const nx = sd === 'l' ? p.x + p.w : p.x;
				if (rank[i] === undefined) {
					set(f.id, [[nx, cy[i]], [sxEdge, cy[i]]], f.rev, [(nx + sxEdge) / 2, cy[i]]);
					return;
				}
				const tx = sxEdge + dir * (16 + rank[i] * TRUNK);
				set(f.id, [[nx, cy[i]], [tx, cy[i]], [tx, ent[i]], [sxEdge, ent[i]]], f.rev, [(nx + tx) / 2, cy[i]]);
			});
		}
	}
}
