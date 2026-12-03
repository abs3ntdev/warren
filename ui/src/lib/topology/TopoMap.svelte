<script lang="ts">
	import type { Graph, Health, TNode, TracePath } from './graph';
	import { layout, pathD, shapeKey, type Layout } from './layout';

	let {
		graph,
		selected = null,
		trace = null,
		onselect
	}: { graph: Graph; selected?: string | null; trace?: TracePath | null; onselect: (id: string) => void } = $props();

	// Re-layout only when the shape changes; numbers update in place.
	let lay = $state<Layout | null>(null);
	$effect(() => {
		const k = shapeKey(graph);
		if (lay?.key !== k) lay = layout(graph);
	});

	// ---- pan / zoom (viewBox transform)
	let svg = $state<SVGSVGElement>();
	let box = $state({ w: 0, h: 0 });
	let view = $state({ x: 0, y: 0, k: 1 });
	let fitted = '';
	let touched = false;

	/** Smallest scale fit-to-screen goes to: below this labels get too small to read (pan instead). */
	const MIN_FIT = 0.8;
	/**
	 * Fit the map, but never below MIN_FIT. The pipeline runs top to bottom, so fit the width and
	 * let the rest be a vertical pan. Overflow starts at the top (where clients and listeners are)
	 * and is reached by dragging / wheel.
	 */
	export function fit() {
		if (!lay) return;
		const pad = 16;
		const kw = (box.w - pad * 2) / lay.width,
			kh = (box.h - pad * 2) / lay.height;
		// Whole map if it stays readable, else fit the width (never below MIN_FIT) and pan vertically.
		const whole = Math.min(1.25, kw, kh);
		const k = whole >= MIN_FIT ? whole : Math.max(MIN_FIT, Math.min(1.25, kw));
		const y = lay.height * k <= box.h - pad * 2 ? (box.h - lay.height * k) / 2 : pad;
		// Wider than the card: center the pipeline spine (where queries flow), clamped to the map.
		const spine = lay.nodes.get('acl')?.x ?? lay.width / 2;
		const x = lay.width * k <= box.w - pad * 2 ? (box.w - lay.width * k) / 2 : Math.min(pad, Math.max(box.w - pad - lay.width * k, box.w / 2 - spine * k));
		view = { k, x, y };
	}
	export function zoom(f: number, cx = box.w / 2, cy = box.h / 2) {
		const k = Math.min(3, Math.max(0.15, view.k * f));
		view = { k, x: cx - ((cx - view.x) * k) / view.k, y: cy - ((cy - view.y) * k) / view.k };
	}
	$effect(() => {
		if (!svg) return;
		const ro = new ResizeObserver(([e]) => {
			box = { w: e.contentRect.width, h: e.contentRect.height };
		});
		ro.observe(svg);
		return () => ro.disconnect();
	});
	$effect(() => {
		// Auto-fit on first layout and whenever the shape changes.
		// Also refit when the real size arrives, until the user moves the map.
		const k = `${lay?.key}@${touched ? 'u' : `${box.w}x${box.h}`}`;
		if (lay && box.w && k !== fitted) {
			fitted = k;
			fit();
		}
	});

	let drag: { x: number; y: number; vx: number; vy: number; moved: boolean } | null = null;
	const pointers = new Map<number, { x: number; y: number }>();
	let pinch: { d: number; k: number } | null = null;
	function down(e: PointerEvent) {
		pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
		if (pointers.size === 2) {
			const [a, b] = [...pointers.values()];
			pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), k: view.k };
		}
		drag = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false };
	}
	function move(e: PointerEvent) {
		if (!pointers.has(e.pointerId)) return;
		pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
		if (pinch && pointers.size === 2) {
			const [a, b] = [...pointers.values()];
			const r = svg!.getBoundingClientRect();
			zoom((pinch.k * Math.hypot(a.x - b.x, a.y - b.y)) / pinch.d / view.k, (a.x + b.x) / 2 - r.left, (a.y + b.y) / 2 - r.top);
			return;
		}
		if (!drag) return;
		const dx = e.clientX - drag.x,
			dy = e.clientY - drag.y;
		if (!drag.moved && Math.hypot(dx, dy) < 4) return;
		if (!drag.moved) svg?.setPointerCapture(e.pointerId);
		drag.moved = touched = true;
		view = { ...view, x: drag.vx + dx, y: drag.vy + dy };
	}
	function up(e: PointerEvent) {
		pointers.delete(e.pointerId);
		if (pointers.size < 2) pinch = null;
		if (!pointers.size) drag = null;
	}
	function wheel(e: WheelEvent) {
		e.preventDefault();
		touched = true;
		const r = svg!.getBoundingClientRect();
		zoom(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top);
	}
	function click(id: string) {
		if (drag?.moved) return;
		onselect(id);
	}

	const HC: Record<Health, string> = { ok: 'var(--color-accent)', warn: 'var(--color-warn)', error: 'var(--color-block)', idle: 'var(--color-muted)', off: 'var(--color-line)' };
	const ICON: Record<string, string> = {
		client: 'M4 5h16v10H4zM8 19h8M12 15v4',
		listener: 'M5 12a7 7 0 0 1 14 0M8.5 12a3.5 3.5 0 0 1 7 0M12 12v.01',
		stage: 'M4 6h16M7 12h10M10 18h4',
		source: 'M4 7h12l-3-3M20 17H8l3 3',
		list: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z',
		forward: 'M5 12h14M13 6l6 6-6 6',
		upstream: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
		answer: 'M5 13l4 4L19 7',
		sink: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'
	};
	const STAGE_ICON: Record<string, string> = {
		acl: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7zM9 12l2 2 4-4',
		group: 'M16 11a4 4 0 1 0-8 0M3 20a9 9 0 0 1 18 0',
		temp_rules: 'M12 8v4l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z',
		rewrite: 'M4 7h12l-3-3M20 17H8l3 3',
		forwarder: 'M5 12h14M13 6l6 6-6 6',
		blocking: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8',
		cache: 'M13 2L4 14h7l-1 8 9-12h-7z',
		upstream: 'M12 3v18M5 10l7-7 7 7'
	};
	const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
	const dur = (r: number | undefined) => (r ? Math.max(0.6, Math.min(6, 6 / Math.log2(2 + r))) : 0);
	const hl = (id: string) => (trace ? trace.nodes.has(id) : true);
	const nodeById = $derived(new Map(graph.nodes.map((n) => [n.id, n])));
	const nodeFor = (id: string): TNode | undefined => nodeById.get(id);
</script>

<svg
	bind:this={svg}
	class="h-full w-full touch-none select-none"
	role="application"
	aria-label="DNS topology map"
	data-testid="topo-svg"
	onpointerdown={down}
	onpointermove={move}
	onpointerup={up}
	onpointercancel={up}
	onwheel={wheel}
>
	<defs>
		<marker id="topo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
			<path d="M0,0 L10,5 L0,10 z" fill="var(--color-line)" />
		</marker>
		<marker id="topo-arrow-hl" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
			<path d="M0,0 L10,5 L0,10 z" fill="var(--color-accent)" />
		</marker>
		<pattern id="topo-grid" width="24" height="24" patternUnits="userSpaceOnUse">
			<circle cx="1" cy="1" r="1" fill="var(--color-line)" opacity="0.6" />
		</pattern>
	</defs>
	<rect width="100%" height="100%" fill="url(#topo-grid)" />
	{#if lay}
		<g transform="translate({view.x},{view.y}) scale({view.k})">
			{#each graph.edges as e (e.id)}
				{@const pts = lay.edges.get(e.id)}
				{#if pts}
					{@const on = trace?.edges.has(e.id)}
					{@const d = pathD(pts)}
					<g class="transition-opacity duration-300" opacity={trace && !on ? 0.15 : 1} data-edge={e.id} data-trace={on ? 'on' : undefined}>
						<path {d} fill="none" stroke={on ? 'var(--color-accent)' : 'var(--color-line)'} stroke-width={on ? 3 : 1.6} stroke-dasharray={e.dashed && !on ? '5 5' : undefined} marker-end="url(#{on ? 'topo-arrow-hl' : 'topo-arrow'})" />
						{#if (e.rate ?? 0) > 0 || on}
							<path {d} fill="none" class="topo-flow" stroke={on ? 'var(--color-accent)' : 'var(--color-cache)'} stroke-width={on ? 3 : 2} stroke-linecap="round" stroke-dasharray="2 18" style="animation-duration: {on ? 0.9 : dur(e.rate)}s" opacity="0.85" />
						{/if}
						{#if e.label}
							{@const m = pts[Math.floor(pts.length / 2)]}
							<text x={m.x} y={m.y - 5} text-anchor="middle" class="fill-muted text-[12px] tabular-nums" paint-order="stroke" stroke="var(--color-bg)" stroke-width="3">{e.label}</text>
						{/if}
					</g>
				{/if}
			{/each}
			{#each graph.nodes as n (n.id)}
				{@const p = lay.nodes.get(n.id)}
				{#if p}
					{@const sel = selected === n.id}
					{@const on = hl(n.id)}
					<g
						transform="translate({p.x - p.w / 2},{p.y - p.h / 2})"
						class="cursor-pointer transition-opacity duration-300"
						opacity={on ? 1 : 0.25}
						role="button"
						tabindex="0"
						aria-label="{n.title}: {n.sub}"
						data-node={n.id}
						data-health={n.health}
						data-hl={trace && on ? 'on' : undefined}
						onclick={() => click(n.id)}
						onkeydown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), onselect(n.id))}
					>
						<rect
							width={p.w}
							height={p.h}
							rx={n.kind === 'stage' || n.kind === 'answer' ? 14 : 10}
							class={n.kind === 'stage' || n.kind === 'answer' ? 'fill-panel2' : 'fill-panel'}
							stroke={sel || (trace && on && n.kind === 'stage' && trace.decidedBy === n.id) ? 'var(--color-accent)' : trace && on ? 'var(--color-accent)' : 'var(--color-line)'}
							stroke-width={sel ? 2.5 : trace && on ? 2 : 1}
						/>
						<rect x="0" y="8" width="3" height={p.h - 16} rx="1.5" fill={HC[n.health]} />
						<svg x="11" y={p.h / 2 - 11} width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="text-muted">
							<path d={n.kind === 'stage' ? (STAGE_ICON[n.id] ?? ICON.stage) : ICON[n.kind]} />
						</svg>
						<circle cx={p.w - 10} cy="10" r="4" fill={HC[n.health]} class={n.health === 'error' ? 'topo-pulse' : ''}><title>{n.health}</title></circle>
						<text x="40" y={p.h / 2 - 4} class="fill-fg text-[15px] font-semibold" data-label="title">{clip(n.title, n.badge ? 14 : 19)}</text>
						<text x="40" y={p.h / 2 + 15} class="fill-muted text-[13px]">{clip(n.sub, Math.floor((p.w - 48) / 7.2))}</text>
						{#if n.badge}
							<text x={p.w - 18} y={p.h / 2 - 4} text-anchor="end" class="fill-muted text-[12px] font-medium tabular-nums">{n.badge}</text>
						{/if}
					</g>
				{/if}
			{/each}
		</g>
	{/if}
</svg>
{#if trace && lay}
	<span class="sr-only" data-testid="trace-nodes">{[...trace.nodes].filter((id) => nodeFor(id)).join(',')}</span>
{/if}

<style>
	.topo-flow {
		animation: topo-dash linear infinite;
	}
	@keyframes topo-dash {
		to {
			stroke-dashoffset: -40;
		}
	}
	.topo-pulse {
		animation: topo-pulse 1.6s ease-in-out infinite;
	}
	@keyframes topo-pulse {
		50% {
			opacity: 0.3;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.topo-flow,
		.topo-pulse {
			animation: none;
		}
	}
</style>
