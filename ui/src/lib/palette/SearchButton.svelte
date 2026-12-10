<script lang="ts">
	import { Search } from '@lucide/svelte';
	import { openPalette } from './CommandPalette.svelte';

	let { compact = false }: { compact?: boolean } = $props();
	const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);
</script>

{#if compact}
	<button class="btn h-8 w-8 px-0" aria-label="Search" aria-haspopup="dialog" onclick={() => openPalette()}>
		<Search size={14} strokeWidth={1.75} aria-hidden="true" />
	</button>
{:else}
	<button
		class="flex h-8 w-full cursor-pointer items-center gap-2 rounded-md border border-line bg-panel px-2.5 text-xs text-muted transition-colors duration-100 hover:border-line-strong hover:text-fg"
		aria-haspopup="dialog"
		onclick={() => openPalette()}
	>
		<Search size={14} strokeWidth={1.75} class="shrink-0 text-muted" aria-hidden="true" />
		<span class="flex-1 truncate text-left">Search…</span>
		<kbd class="rounded border border-line bg-panel2 px-1.5 py-0.5 font-mono text-[10px] leading-none text-muted">{mac ? '⌘K' : 'Ctrl K'}</kbd>
	</button>
{/if}
