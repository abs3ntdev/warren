<script lang="ts">
	import { SvelteFlow, Background, BackgroundVariant, MiniMap, Position, type Edge, type Node, type Viewport } from '@xyflow/svelte';
	import '@xyflow/svelte/dist/base.css';
	import type { Graph, TracePath } from './graph';
	import { layout, shapeKey, type Layout, type Side } from './layout';
	import TopoNode from './TopoNode.svelte';
	import TopoEdge from './TopoEdge.svelte';
	import type { TopoEdgeData, TopoNodeData } from './flow';

	let {
		graph,
		selected = null,
		trace = null,
		onselect
	}: { graph: Graph; selected?: string | null; trace?: TracePath | null; onselect: (id: string) => void } = $props();

	// Re-layout (ELK, in a worker) only when the shape changes; numbers update in place.
	let lay = $state<Layout | null>(null);
	let pending = '';
	$effect(() => {
		const k = shapeKey(graph);
		if (lay?.key === k || pending === k) return;
		pending = k;
		const g = graph;
		layout(g).then((l) => {
			if (pending === l.key) lay = l;
		});
	});

	// ---- viewport: Svelte Flow pans / zooms; the fit policy (readability floor) is ours.
	let box = $state({ w: 0, h: 0 });
	let viewport = $state<Viewport>({ x: 0, y: 0, zoom: 1 });
	let fitted = '';
	let touched = false;
	/** Smallest scale fit-to-screen goes to: below this labels get too small to read (pan instead). */
	const MIN_FIT = 0.8;
	/** Fit the whole map if readable, else fit the width (never below MIN_FIT), start at the top and center the spine. */
	export function fit() {
		if (!lay || !box.w) return;
		const pad = 16;
		const kw = (box.w - pad * 2) / lay.width,
			kh = (box.h - pad * 2) / lay.height;
		const whole = Math.min(1.25, kw, kh);
		const k = whole >= MIN_FIT ? whole : Math.max(MIN_FIT, Math.min(1.25, kw));
		const y = lay.height * k <= box.h - pad * 2 ? (box.h - lay.height * k) / 2 : pad;
		const acl = lay.nodes.get('acl');
		const spine = acl ? acl.x + acl.w / 2 : lay.width / 2;
		const x = lay.width * k <= box.w - pad * 2 ? (box.w - lay.width * k) / 2 : Math.min(pad, Math.max(box.w - pad - lay.width * k, box.w / 2 - spine * k));
		viewport = { x, y, zoom: k };
	}
	export function zoom(f: number) {
		const k = Math.min(3, Math.max(0.15, viewport.zoom * f));
		const cx = box.w / 2,
			cy = box.h / 2;
		touched = true;
		viewport = { zoom: k, x: cx - ((cx - viewport.x) * k) / viewport.zoom, y: cy - ((cy - viewport.y) * k) / viewport.zoom };
	}
	$effect(() => {
		const k = `${lay?.key}@${touched ? 'u' : `${box.w}x${box.h}`}`;
		if (lay && box.w && k !== fitted) {
			fitted = k;
			fit();
		}
	});

	// ---- highlighting: trace wins, else hovered node, else selected node.
	let hover = $state<string | null>(null);
	const focus = $derived(trace ? null : (hover ?? selected));
	const near = $derived.by(() => {
		if (!focus) return null;
		const s = new Set([focus]);
		for (const e of graph.edges) if (e.from === focus || e.to === focus) s.add(e.from === focus ? e.to : e.from);
		return s;
	});
	const nodeState = (id: string): 'on' | 'dim' | undefined => (trace ? (trace.nodes.has(id) ? 'on' : 'dim') : near ? (near.has(id) ? 'on' : 'dim') : undefined);
	const edgeState = (id: string, from: string, to: string): 'on' | 'dim' | undefined =>
		trace ? (trace.edges.has(id) ? 'on' : 'dim') : focus ? (from === focus || to === focus ? 'on' : 'dim') : undefined;

	const POS: Record<Side, Position> = { t: Position.Top, b: Position.Bottom, l: Position.Left, r: Position.Right };
	void POS;

	const nodes = $derived.by((): Node[] => {
		if (!lay) return [];
		const out: Node[] = [];
		for (const n of graph.nodes) {
			const p = lay.nodes.get(n.id);
			if (!p) continue;
			const st = nodeState(n.id);
			const data: TopoNodeData = { n, w: p.w, h: p.h, sel: selected === n.id, state: st, trace: !!trace, decided: trace?.decidedBy === n.id, onselect };
			out.push({ id: n.id, type: 'topo', position: { x: p.x, y: p.y }, width: p.w, height: p.h, data, draggable: false, connectable: false, selectable: false, focusable: false });
		}
		return out;
	});

	/** Rate labels: spine edges and non-zero edges only ("0 q/s" hidden), greedily de-overlapped. */
	const labelFor = $derived.by(() => {
		const m = new Map<string, string>();
		if (!lay) return m;
		const boxes: [number, number, number, number][] = [];
		for (const e of graph.edges) {
			const r = lay.edges.get(e.id);
			// Zero-rate labels ("0 q/s", "0.0 q/m") never show.
			if (!r || !e.label || (e.rate !== undefined && e.rate < 0.001) || /(^|\s)0(\.0)? q\/[sm]$/.test(e.label)) continue;
			const st = edgeState(e.id, e.from, e.to);
			if (r.role === 'fast' && st !== 'on') continue;
			if (r.role !== 'spine' && !((e.rate ?? 0) > 0) && st !== 'on') continue;
			const a = lay.nodes.get(e.from)!,
				b = lay.nodes.get(e.to)!;
			const cx = (a.x + a.w / 2 + b.x + b.w / 2) / 2,
				cy = (a.y + a.h + b.y) / 2;
			const w = e.label.length * 7 + 8;
			const bx: [number, number, number, number] = [cx - w / 2, cy - 9, cx + w / 2, cy + 9];
			if (st !== 'on' && boxes.some((o) => bx[0] < o[2] && o[0] < bx[2] && bx[1] < o[3] && o[1] < bx[3])) continue;
			boxes.push(bx);
			m.set(e.id, e.label);
		}
		return m;
	});

	const edges = $derived.by((): Edge[] => {
		if (!lay) return [];
		const out: Edge[] = [];
		for (const e of graph.edges) {
			const r = lay.edges.get(e.id);
			if (!r) continue;
			const st = edgeState(e.id, e.from, e.to);
			// Short-circuit answers live in the right-hand lane and only show when relevant.
			if (r.role === 'fast' && st !== 'on') continue;
			const data: TopoEdgeData = { e, r, state: st, trace: !!trace, label: labelFor.get(e.id) };
			out.push({ id: e.id, source: e.from, target: e.to, sourceHandle: `s${r.from}`, targetHandle: `t${r.to}`, type: 'topo', data, selectable: false, focusable: false, zIndex: st === 'on' ? 1 : 0 });
		}
		return out;
	});

	const nodeTypes = { topo: TopoNode };
	const edgeTypes = { topo: TopoEdge };
	const HC: Record<string, string> = { ok: 'var(--color-accent)', warn: 'var(--color-warn)', error: 'var(--color-block)', idle: 'var(--color-muted)', off: 'var(--color-line)' };
</script>

<div class="topo absolute inset-0" data-testid="topo-svg" role="application" aria-label="DNS topology map" bind:clientWidth={box.w} bind:clientHeight={box.h}>
	<svg width="0" height="0" class="absolute" aria-hidden="true">
		<defs>
			<marker id="topo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
				<path d="M0,0 L10,5 L0,10 z" fill="var(--color-line)" />
			</marker>
			<marker id="topo-arrow-hl" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
				<path d="M0,0 L10,5 L0,10 z" fill="var(--color-accent)" />
			</marker>
		</defs>
	</svg>
	{#if lay}
		<SvelteFlow
			{nodes}
			{edges}
			{nodeTypes}
			{edgeTypes}
			bind:viewport
			minZoom={0.15}
			maxZoom={3}
			nodesDraggable={false}
			nodesConnectable={false}
			elementsSelectable={false}
			zoomOnDoubleClick={false}
			proOptions={{ hideAttribution: true }}
			onmovestart={(ev) => ev && (touched = true)}
			onnodepointerenter={({ node }) => (hover = node.id)}
			onnodepointerleave={({ node }) => hover === node.id && (hover = null)}
		>
			<Background variant={BackgroundVariant.Dots} gap={24} size={1} patternColor="var(--color-line)" />
			<MiniMap position="top-right" pannable zoomable width={120} height={90} bgColor="var(--color-panel)" maskColor="rgba(0,0,0,0.35)" nodeColor={(n) => HC[(n.data as TopoNodeData).n.health]} nodeStrokeWidth={0} class="max-sm:!hidden" />
		</SvelteFlow>
	{/if}
</div>

<style>
	.topo :global(.svelte-flow) {
		--xy-background-color: transparent;
		--xy-node-background-color: transparent;
		--xy-node-border: none;
		--xy-node-boxshadow-hover: none;
		--xy-node-boxshadow-selected: none;
		background: transparent;
	}
	.topo :global(.svelte-flow__node) {
		padding: 0;
		border: 0;
		background: transparent;
		box-shadow: none;
	}
</style>
