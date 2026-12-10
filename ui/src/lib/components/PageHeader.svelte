<script lang="ts">
	import type { Snippet } from 'svelte';
	let { title, sub = '', actions }: { title: string; sub?: string; actions?: Snippet } = $props();
</script>

<div class="mb-6 flex flex-wrap items-end justify-between gap-3">
	<div class="min-w-0">
		<h1 class="text-[20px] leading-tight font-semibold tracking-[-0.02em] text-fg">{title}</h1>
		{#if sub}<p class="mt-1 text-[13px] text-muted">{sub}</p>{/if}
	</div>
	{#if actions}<div class="flex flex-wrap items-center gap-2">{@render actions()}</div>{/if}
</div>
