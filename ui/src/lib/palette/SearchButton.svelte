<script lang="ts">
	import { openPalette } from './CommandPalette.svelte';
	let { compact = false }: { compact?: boolean } = $props();
	const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);
</script>

{#if compact}
	<button class="btn" aria-label="Search" aria-haspopup="dialog" onclick={() => openPalette()}>
		<svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
	</button>
{:else}
	<button class="flex w-full items-center gap-2 rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-muted hover:border-accent" aria-haspopup="dialog" onclick={() => openPalette()}>
		<svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
		<span class="flex-1 text-left">Search</span>
		<kbd class="font-sans text-xs">{mac ? '⌘' : 'Ctrl '}K</kbd>
	</button>
{/if}
