<script lang="ts">
	import { BaseEdge, EdgeLabel, getSmoothStepPath, type EdgeProps } from '@xyflow/svelte';
	import type { TopoEdgeData } from './flow';

	let { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data: raw }: EdgeProps = $props();
	const data = $derived(raw as TopoEdgeData);

	const lit = $derived(data.state === 'on');
	/** Orthogonal polyline with rounded corners (feeder buses routed in layout.ts). */
	function poly(pts: [number, number][], rad = 8): string {
		let d = `M${pts[0][0]},${pts[0][1]}`;
		for (let i = 1; i < pts.length - 1; i++) {
			const [px, py] = pts[i - 1],
				[x, y] = pts[i],
				[nx, ny] = pts[i + 1];
			const r = Math.min(rad, Math.hypot(x - px, y - py) / 2, Math.hypot(nx - x, ny - y) / 2);
			const ax = x - Math.sign(x - px) * r,
				ay = y - Math.sign(y - py) * r;
			const bx = x + Math.sign(nx - x) * r,
				by = y + Math.sign(ny - y) * r;
			d += ` L${ax},${ay} Q${x},${y} ${bx},${by}`;
		}
		const last = pts[pts.length - 1];
		return d + ` L${last[0]},${last[1]}`;
	}
	const geo = $derived(
		data.r.pts && data.r.pts.length > 1 ? ([poly(data.r.pts), data.r.label?.[0] ?? 0, data.r.label?.[1] ?? 0] as const) : getSmoothStepPath({
			sourceX,
			sourceY,
			targetX,
			targetY,
			sourcePosition,
			targetPosition,
			borderRadius: 10,
			// Fast lanes: nested elbows right of the spine.
			offset: data.r.role === 'fast' ? (data.r.offset ?? 36) : 16
		})
	);
	const dur = (r: number | undefined) => (r ? Math.max(0.6, Math.min(6, 6 / Math.log2(2 + r))) : 0);
	const stroke = $derived(lit ? 'var(--color-accent)' : 'var(--color-line)');
	const op = $derived(data.state === 'dim' ? 0.15 : 1);
</script>

<g data-pts={data.r.pts ? JSON.stringify(data.r.pts) : undefined} class="transition-opacity duration-200" opacity={op} data-edge={data.e.id} data-role={data.r.role} data-trace={data.trace && lit ? 'on' : undefined}>
	<BaseEdge
		{id}
		path={geo[0]}
		markerEnd={lit ? 'url(#topo-arrow-hl)' : 'url(#topo-arrow)'}
		style="stroke:{stroke};stroke-width:{lit ? (data.trace ? 3 : 2.4) : 1.6}px;{data.e.dashed && !lit ? 'stroke-dasharray:5 5;' : ''}"
	/>
	{#if (data.e.rate ?? 0) > 0 || (data.trace && lit)}
		<path d={geo[0]} fill="none" class="topo-flow" stroke={data.trace && lit ? 'var(--color-accent)' : 'var(--color-cache)'} stroke-width={lit ? 3 : 2} stroke-linecap="round" stroke-dasharray="2 18" style="animation-duration: {data.trace && lit ? 0.9 : dur(data.e.rate)}s" opacity="0.85" />
	{/if}
</g>
{#if data.label}
	<EdgeLabel x={geo[1]} y={geo[2]} class="topo-elabel" style="opacity:{op}">
		<span data-edge-label={data.e.id}>{data.label}</span>
	</EdgeLabel>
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
	:global(.svelte-flow .topo-elabel) {
		background: var(--color-bg);
		color: var(--color-muted);
		font-size: 12px;
		font-variant-numeric: tabular-nums;
		padding: 0 4px;
		border-radius: 4px;
		pointer-events: none;
	}
	@media (prefers-reduced-motion: reduce) {
		.topo-flow {
			animation: none;
		}
	}
</style>
