<script lang="ts">
	import type { TopEntry } from '#lib/types.ts';
	import { fmtInt } from '#lib/format.ts';

	const TONES: Record<string, { fill: string; bar: string }> = {
		'bg-fg': { fill: 'bg-fg/6', bar: 'bg-fg/25' },
		'bg-block': { fill: 'bg-block/12', bar: 'bg-block/65' },
		'bg-cache': { fill: 'bg-cache/12', bar: 'bg-cache/65' },
		'bg-ok': { fill: 'bg-ok/12', bar: 'bg-ok/65' },
		'bg-warn': { fill: 'bg-warn/12', bar: 'bg-warn/65' },
		'bg-accent': { fill: 'bg-accent/12', bar: 'bg-accent/65' }
	};

	let {
		title,
		items,
		color = 'bg-fg',
		label = (k: string | null) => k ?? '(none)',
		href
	}: { title: string; items: TopEntry[]; color?: string; label?: (k: string | null) => string; href?: (k: string) => string } = $props();
	const max = $derived(Math.max(1, ...items.map((i) => i.count)));
	const tone = $derived(TONES[color] ?? { fill: `${color} opacity-12`, bar: `${color} opacity-65` });
</script>

<div class="card">
	<h3 class="label mb-3">{title}</h3>
	{#if items.length === 0}
		<p class="text-sm text-muted">No data</p>
	{:else}
		<ul class="space-y-1">
			{#each items as it (it.key)}
				{@const pct = (it.count / max) * 100}
				<li class="relative overflow-hidden rounded px-2.5 py-1.5 transition-colors hover:bg-panel2/60">
					<div class="pointer-events-none absolute inset-y-0 left-0 {tone.fill}" style="width: {pct}%"></div>
					<div class="pointer-events-none absolute bottom-0 left-0 h-[2px] {tone.bar}" style="width: {pct}%"></div>
					<div class="relative flex items-center justify-between gap-3">
						{#if href && it.key}
							<a class="truncate font-mono text-[12.5px] text-fg hover:underline" href={href(it.key)}>{label(it.key)}</a>
						{:else}
							<span class="truncate font-mono text-[12.5px] text-fg">{label(it.key)}</span>
						{/if}
						<span class="shrink-0 font-mono text-xs text-muted tabular-nums">{fmtInt(it.count)}</span>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
