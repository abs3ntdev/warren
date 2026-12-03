<script lang="ts">
	import { Handle, Position } from '@xyflow/svelte';
	import type { Health } from './graph';
	import type { TopoNodeData } from './flow';

	let { data }: { data: TopoNodeData } = $props();
	const n = $derived(data.n);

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
	const big = $derived(n.kind === 'stage' || n.kind === 'answer');
	const border = $derived(data.sel || data.state === 'on' ? 'var(--color-accent)' : 'var(--color-line)');
	const sides = [
		['t', Position.Top],
		['b', Position.Bottom],
		['l', Position.Left],
		['r', Position.Right]
	] as const;
</script>

{#each sides as [id, pos] (id)}
	<Handle type="source" id="s{id}" position={pos} isConnectable={false} class="topo-handle" />
	<Handle type="target" id="t{id}" position={pos} isConnectable={false} class="topo-handle" />
{/each}
<div
	class="relative flex cursor-pointer items-center gap-2 overflow-hidden border pl-[11px] pr-3 transition-opacity duration-200 {big ? 'rounded-[14px] bg-panel2' : 'rounded-[10px] bg-panel'}"
	style="width:{data.w}px;height:{data.h}px;border-color:{border};border-width:{data.sel ? 2.5 : data.trace && data.state === 'on' ? 2 : 1}px;opacity:{data.state === 'dim' ? (data.trace ? 0.25 : 0.4) : 1}"
	role="button"
	tabindex="0"
	aria-label="{n.title}: {n.sub}"
	data-node={n.id}
	data-health={n.health}
	data-hl={data.trace && data.state === 'on' ? 'on' : undefined}
	onclick={() => data.onselect(n.id)}
	onkeydown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), data.onselect(n.id))}
>
	<span class="absolute left-0 top-2 bottom-2 w-[3px] rounded" style="background:{HC[n.health]}"></span>
	<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="shrink-0 text-muted">
		<path d={n.kind === 'stage' ? (STAGE_ICON[n.id] ?? ICON.stage) : ICON[n.kind]} />
	</svg>
	<span class="absolute right-[6px] top-[6px] h-2 w-2 rounded-full {n.health === 'error' ? 'topo-pulse' : ''}" style="background:{HC[n.health]}" title={n.health}></span>
	<span class="flex min-w-0 flex-1 flex-col leading-tight">
		<span class="flex items-baseline gap-2">
			<span class="truncate text-[15px] font-semibold text-fg" data-label="title">{n.title}</span>
			{#if n.badge}<span class="ml-auto shrink-0 pr-2 text-[12px] font-medium tabular-nums text-muted">{n.badge}</span>{/if}
		</span>
		<span class="mt-1 truncate text-[13px] text-muted">{n.sub}</span>
	</span>
</div>

<style>
	:global(.svelte-flow .topo-handle) {
		opacity: 0;
		width: 1px;
		height: 1px;
		min-width: 0;
		min-height: 0;
		border: 0;
		pointer-events: none;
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
		.topo-pulse {
			animation: none;
		}
	}
</style>
