<script lang="ts">
	import { app } from '../stores.svelte';
	import { PAUSE_OPTIONS, fmtCountdown } from './api';
	import { pauseStore, undoToast } from './state.svelte';

	let open = $state(false);
	$effect(() => {
		pauseStore.start();
		return () => pauseStore.stop();
	});
	const p = $derived(pauseStore.pause);
</script>

<!-- Global pause: header control (fixed top-right on desktop, under the mobile bar), countdown banner, undo toast. -->
{#if p}
	<div class="sticky top-[57px] z-20 flex flex-wrap items-center justify-center gap-x-3 gap-y-1 border-b border-warn/40 bg-warn/15 px-4 py-2 text-sm text-warn md:top-0" role="alert" data-testid="pause-banner">
		<span class="font-medium">Blocking paused</span>
		<span class="tabular-nums" data-testid="pause-countdown">{p.forever ? 'until resumed' : `${fmtCountdown(p.expires_at, pauseStore.now)} left`}</span>
		{#if !app.readOnly}<button class="btn py-0.5" onclick={() => pauseStore.resume()}>Resume now</button>{/if}
	</div>
{/if}

<div class="fixed top-2.5 right-16 z-40 md:top-3 md:right-4">
	{#if p}
		<button class="btn border-warn/60 text-warn" disabled={app.readOnly} onclick={() => pauseStore.resume()} title={app.readOnly ? 'read-only token' : ''}>▶ Resume</button>
	{:else}
		<button class="btn" aria-haspopup="menu" aria-expanded={open} disabled={app.readOnly} title={app.readOnly ? 'read-only token' : 'Pause blocking'} onclick={() => (open = !open)}>⏸ Pause blocking</button>
		{#if open}
			<div class="absolute right-0 mt-1 w-44 rounded-lg border border-line bg-panel p-1 shadow-lg" role="menu">
				{#each PAUSE_OPTIONS as o (o.label)}
					<button
						class="block w-full rounded-md px-3 py-1.5 text-left text-sm hover:bg-panel2"
						role="menuitem"
						onclick={() => {
							open = false;
							pauseStore.set(o.secs);
						}}>{o.label}</button
					>
				{/each}
			</div>
		{/if}
	{/if}
</div>

{#if undoToast.item}
	<div class="fixed bottom-16 left-1/2 z-50 flex -translate-x-1/2 items-center gap-3 rounded-lg border border-accent/40 bg-panel px-4 py-2 text-sm shadow-lg" role="status" data-testid="undo-toast">
		<span>{undoToast.item.text}</span>
		<button class="font-medium text-accent hover:underline" onclick={() => undoToast.run()}>Undo</button>
	</div>
{/if}
