<script lang="ts">
	import uPlot from 'uplot';
	import 'uplot/dist/uPlot.min.css';
	import { onMount } from 'svelte';

	interface Series {
		label: string;
		color: string;
		fill?: boolean;
	}
	let { x, ys, series, height = 220, stacked = false }: { x: number[]; ys: number[][]; series: Series[]; height?: number; stacked?: boolean } = $props();

	let el: HTMLDivElement;
	let plot: uPlot | null = null;

	function css(v: string) {
		return getComputedStyle(document.documentElement).getPropertyValue(v).trim() || '#888';
	}

	function data(): uPlot.AlignedData {
		return [x.map((t) => t / 1000), ...ys];
	}

	function build() {
		plot?.destroy();
		const muted = css('--color-muted');
		const grid = css('--color-line');
		const axis = { stroke: muted, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid, width: 1 }, font: '11px ui-sans-serif, system-ui' };
		plot = new uPlot(
			{
				width: el.clientWidth || 600,
				height,
				legend: { show: true, live: true },
				cursor: { points: { size: 6 } },
				scales: { x: { time: true } },
				axes: [axis, { ...axis, size: 48 }],
				series: [
					{},
					...series.map((s) => ({
						label: s.label,
						stroke: s.color,
						width: 1.6,
						fill: s.fill ? s.color + '26' : undefined,
						points: { show: false },
						paths: stacked ? undefined : undefined
					}))
				]
			},
			data(),
			el
		);
	}

	onMount(() => {
		build();
		const ro = new ResizeObserver(() => plot?.setSize({ width: el.clientWidth, height }));
		ro.observe(el);
		const mo = new MutationObserver(build);
		mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
		return () => {
			ro.disconnect();
			mo.disconnect();
			plot?.destroy();
		};
	});

	$effect(() => {
		const d = data();
		plot?.setData(d);
	});
</script>

<div bind:this={el} class="w-full"></div>
