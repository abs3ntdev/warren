<script lang="ts">
	import type { TopEntry } from '#lib/types.ts';
	import { fmtInt } from '#lib/format.ts';

	let {
		title,
		items,
		color = 'bg-accent',
		label = (k: string | null) => k ?? '(none)',
		href
	}: { title: string; items: TopEntry[]; color?: string; label?: (k: string | null) => string; href?: (k: string) => string } = $props();
	const max = $derived(Math.max(1, ...items.map((i) => i.count)));
</script>

<div class="card">
	<h3 class="label mb-3">{title}</h3>
	{#if items.length === 0}
		<p class="text-sm text-muted">No data</p>
	{:else}
		<ul class="space-y-1.5">
			{#each items as it (it.key)}
				<li class="relative overflow-hidden rounded-md px-2 py-1 text-sm">
					<div class="absolute inset-y-0 left-0 {color} opacity-15" style="width: {(it.count / max) * 100}%"></div>
					<div class="relative flex items-center justify-between gap-3">
						{#if href && it.key}
							<a class="truncate font-mono text-xs hover:underline" href={href(it.key)}>{label(it.key)}</a>
						{:else}
							<span class="truncate font-mono text-xs">{label(it.key)}</span>
						{/if}
						<span class="shrink-0 text-xs text-muted tabular-nums">{fmtInt(it.count)}</span>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
