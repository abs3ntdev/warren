<script lang="ts">
	import uPlot from 'uplot';
	import 'uplot/dist/uPlot.min.css';
	import { onMount, untrack } from 'svelte';

	interface Series {
		label: string;
		color: string;
		fill?: boolean;
	}
	let { x, ys, series, height = 220 }: { x: number[]; ys: number[][]; series: Series[]; height?: number } = $props();

	let el: HTMLDivElement;
	let plot: uPlot | null = null;
	const seriesKey = $derived(JSON.stringify(series));

	function css(v: string, fallback = '#888') {
		return getComputedStyle(document.documentElement).getPropertyValue(v).trim() || fallback;
	}

	function resolveColor(color: string) {
		const m = /^var\((--[^)]+)\)$/.exec(color.trim());
		return m ? css(m[1], color) : color;
	}

	function fillColor(color: string) {
		if (color.startsWith('#') && color.length === 7) return `${color}24`;
		return `color-mix(in srgb, ${color} 14%, transparent)`;
	}

	function data(): uPlot.AlignedData {
		return [x.map((t) => t / 1000), ...ys];
	}

	function showLatest(u: uPlot) {
		const n = u.data[0]?.length ?? 0;
		if (n) u.setLegend({ idx: n - 1 });
	}

	function build() {
		if (!el) return;
		plot?.destroy();
		plot = null;
		const muted = css('--color-muted', '#8c8c86');
		const grid = css('--color-line', 'rgba(255, 255, 255, 0.085)');
		const mono = css('--font-mono', "'IBM Plex Mono', ui-monospace, monospace");
		const axis = {
			stroke: muted,
			grid: { stroke: grid, width: 1 },
			ticks: { stroke: grid, width: 1, size: 4 },
			font: `11px ${mono}`,
			labelFont: `11px ${mono}`
		};
		plot = new uPlot(
			{
				width: el.clientWidth || 600,
				height,
				legend: { show: true, live: true },
				hooks: {
					// With no cursor over the plot, show the latest point instead of "--".
					setCursor: [(u) => u.cursor.idx == null && showLatest(u)],
					ready: [showLatest],
					setData: [(u) => u.cursor.idx == null && showLatest(u)]
				},
				cursor: { points: { size: 6 } },
				scales: { x: { time: true } },
				axes: [axis, { ...axis, size: 48 }],
				series: [
					{},
					...series.map((s) => {
						const stroke = resolveColor(s.color);
						return {
							label: s.label,
							stroke,
							width: 1.6,
							fill: s.fill ? fillColor(stroke) : undefined,
							points: { show: false }
						};
					})
				]
			},
			untrack(() => data()),
			el
		);
	}

	onMount(() => {
		const ro = new ResizeObserver(() => {
			const width = el?.clientWidth ?? 0;
			if (width > 0) plot?.setSize({ width, height });
		});
		ro.observe(el);
		const mo = new MutationObserver(() => build());
		mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
		return () => {
			ro.disconnect();
			mo.disconnect();
			plot?.destroy();
			plot = null;
		};
	});

	$effect(() => {
		if (!el) return;
		void seriesKey;
		void height;
		build();
	});

	$effect(() => {
		const d = data();
		plot?.setData(d);
	});
</script>

<div bind:this={el} class="w-full"></div>
