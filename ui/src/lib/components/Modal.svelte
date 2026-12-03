<script lang="ts">
	import type { Snippet } from 'svelte';
	let { open = $bindable(false), title, children, wide = false }: { open: boolean; title: string; children: Snippet; wide?: boolean } = $props();
</script>

{#if open}
	<div class="fixed inset-0 z-40 flex items-end justify-center bg-black/60 p-0 sm:items-center sm:p-4" role="presentation" onclick={(e) => e.target === e.currentTarget && (open = false)}>
		<div class="max-h-[92vh] w-full min-w-0 overflow-y-auto rounded-t-2xl border border-line bg-panel p-5 sm:rounded-2xl {wide ? 'sm:max-w-3xl' : 'sm:max-w-lg'}" role="dialog" aria-modal="true" aria-label={title}>
			<div class="mb-4 flex items-center justify-between">
				<h2 class="text-lg font-semibold">{title}</h2>
				<button class="text-muted hover:text-fg" aria-label="Close" onclick={() => (open = false)}>✕</button>
			</div>
			{@render children()}
		</div>
	</div>
{/if}
