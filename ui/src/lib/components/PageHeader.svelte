<script lang="ts">
	import type { Snippet } from 'svelte';
	let { title, sub = '', actions }: { title: string; sub?: string; actions?: Snippet } = $props();
</script>

<div class="mb-5 flex flex-wrap items-end justify-between gap-3">
	<div>
		<h1 class="text-xl font-semibold tracking-tight">{title}</h1>
		{#if sub}<p class="mt-0.5 text-sm text-muted">{sub}</p>{/if}
	</div>
	{#if actions}<div class="flex flex-wrap gap-2">{@render actions()}</div>{/if}
</div>
