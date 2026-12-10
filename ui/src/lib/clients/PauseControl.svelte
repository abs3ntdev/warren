<script lang="ts">
	import { Pause, Play } from '@lucide/svelte';
	import { app } from '../stores.svelte';
	import { PAUSE_OPTIONS, fmtCountdown } from './api';
	import { pauseStore, undoToast } from './state.svelte';

	let { part = 'all' }: { part?: 'all' | 'control' | 'overlays' } = $props();

	let open = $state(false);
	let container = $state<HTMLDivElement>();

	const showControl = $derived(part === 'all' || part === 'control');
	const showOverlays = $derived(part === 'all' || part === 'overlays');

	$effect(() => {
		if (!showControl) return;
		pauseStore.start();
		return () => pauseStore.stop();
	});

	$effect(() => {
		if (!open) return;
		function onPointerDown(e: MouseEvent) {
			if (container && !container.contains(e.target as Node)) open = false;
		}
		function onKeyDown(e: KeyboardEvent) {
			if (e.key === 'Escape') open = false;
		}
		document.addEventListener('mousedown', onPointerDown);
		window.addEventListener('keydown', onKeyDown);
		return () => {
			document.removeEventListener('mousedown', onPointerDown);
			window.removeEventListener('keydown', onKeyDown);
		};
	});

	const p = $derived(pauseStore.pause);
</script>

<!-- Global pause: docked header control, full-width countdown banner, floating undo toast. -->
{#if showOverlays && p}
	<div
		class="sticky top-12 z-20 flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 border-b border-warn/35 bg-warn/12 px-4 py-2 text-[13px] text-warn backdrop-blur-sm"
		role="alert"
		data-testid="pause-banner"
	>
		<span class="inline-flex items-center gap-2 font-medium"><span class="led bg-warn"></span>Blocking paused</span>
		<span class="font-mono text-xs tabular-nums" data-testid="pause-countdown">{p.forever ? 'until resumed' : `${fmtCountdown(p.expires_at, pauseStore.now)} left`}</span>
		{#if !app.readOnly}
			<button class="btn h-7 border-warn/40 bg-panel px-2.5 text-xs text-fg hover:border-warn/70" onclick={() => pauseStore.resume()}>Resume now</button>
		{/if}
	</div>
{/if}

{#if showControl}
	<div
		bind:this={container}
		class={part === 'control' ? 'relative' : 'fixed bottom-4 left-4 z-40 md:top-3 md:right-4 md:bottom-auto md:left-auto'}
	>
		{#if p}
			<button
				class="btn h-8 border-warn/50 bg-warn/10 px-2.5 text-xs text-warn hover:border-warn/70 hover:bg-warn/15"
				disabled={app.readOnly}
				onclick={() => pauseStore.resume()}
				title={app.readOnly ? 'read-only token' : 'Resume blocking'}
			>
				<Play size={13} strokeWidth={1.75} aria-hidden="true" />
				<span>Resume</span>
			</button>
		{:else}
			<button
				class="btn h-8 px-2.5 text-xs whitespace-nowrap"
				aria-haspopup="menu"
				aria-expanded={open}
				disabled={app.readOnly}
				title={app.readOnly ? 'read-only token' : 'Pause blocking'}
				onclick={() => (open = !open)}
			>
				<Pause size={13} strokeWidth={1.75} aria-hidden="true" />
				<span>Pause blocking</span>
			</button>
			{#if open}
				<div
					class={part === 'control'
						? 'absolute top-full right-0 z-50 mt-1.5 w-44 rounded-lg border border-line-strong bg-panel p-1 shadow-xl'
						: 'absolute bottom-full left-0 z-50 mb-1 w-44 rounded-lg border border-line-strong bg-panel p-1 shadow-xl md:top-full md:right-0 md:bottom-auto md:left-auto md:mt-1 md:mb-0'}
					role="menu"
				>
					{#each PAUSE_OPTIONS as o (o.label)}
						<button
							class="block w-full cursor-pointer rounded-md px-2.5 py-1.5 text-left text-[13px] text-fg transition-colors hover:bg-panel2"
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
{/if}

{#if showOverlays && undoToast.item}
	<div
		class="fixed bottom-5 left-1/2 z-50 flex -translate-x-1/2 items-center gap-3 rounded-lg border border-line-strong border-l-2 border-l-accent bg-panel px-4 py-2.5 text-[13px] text-fg shadow-xl"
		role="status"
		data-testid="undo-toast"
	>
		<span>{undoToast.item.text}</span>
		<button class="cursor-pointer font-medium text-accent hover:underline" onclick={() => undoToast.run()}>Undo</button>
	</div>
{/if}
