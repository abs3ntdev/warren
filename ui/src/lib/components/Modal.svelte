<script module lang="ts">
	const modalStack: symbol[] = [];
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';
	let { open = $bindable(false), title, children, wide = false }: { open: boolean; title: string; children: Snippet; wide?: boolean } = $props();

	let dialog = $state<HTMLDivElement | null>(null);
	const id = Symbol('modal');
	const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

	function focusables(): HTMLElement[] {
		if (!dialog) return [];
		return [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null || el.getClientRects().length > 0);
	}

	$effect(() => {
		if (!open || !dialog) return;
		const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		modalStack.push(id);

		if (!dialog.contains(document.activeElement)) {
			const items = focusables();
			const target = items.find((el) => el.hasAttribute('autofocus')) ?? items[0] ?? dialog;
			target.focus();
		}

		function onKeydown(e: KeyboardEvent) {
			if (modalStack[modalStack.length - 1] !== id) return;
			if (e.key === 'Escape') {
				e.preventDefault();
				e.stopPropagation();
				open = false;
				return;
			}
			if (e.key === 'Tab') {
				const items = focusables();
				if (!items.length) {
					e.preventDefault();
					dialog?.focus();
					return;
				}
				const first = items[0];
				const last = items[items.length - 1];
				const active = document.activeElement;
				if (e.shiftKey) {
					if (active === first || !dialog?.contains(active)) {
						e.preventDefault();
						last.focus();
					}
				} else if (active === last || !dialog?.contains(active)) {
					e.preventDefault();
					first.focus();
				}
			}
		}

		window.addEventListener('keydown', onKeydown, true);
		return () => {
			window.removeEventListener('keydown', onKeydown, true);
			const idx = modalStack.lastIndexOf(id);
			if (idx >= 0) modalStack.splice(idx, 1);
			if (prev && prev.isConnected) prev.focus();
		};
	});
</script>

{#if open}
	<div class="fixed inset-0 z-40 flex items-end justify-center bg-black/60 p-0 sm:items-center sm:p-4" role="presentation" onclick={(e) => e.target === e.currentTarget && (open = false)}>
		<div bind:this={dialog} tabindex="-1" class="max-h-[92vh] w-full min-w-0 overflow-y-auto rounded-t-2xl border border-line bg-panel p-5 outline-none sm:rounded-2xl {wide ? 'sm:max-w-3xl' : 'sm:max-w-lg'}" role="dialog" aria-modal="true" aria-label={title}>
			<div class="mb-4 flex items-center justify-between">
				<h2 class="text-lg font-semibold">{title}</h2>
				<button type="button" class="text-muted hover:text-fg" aria-label="Close" onclick={() => (open = false)}>✕</button>
			</div>
			{@render children()}
		</div>
	</div>
{/if}
