<script lang="ts">
	import { X } from '@lucide/svelte';
	let { values = $bindable([]), placeholder = 'add…', suggestions = [] }: { values: string[]; placeholder?: string; suggestions?: string[] } = $props();
	let draft = $state('');
	const id = `dl-${Math.random().toString(36).slice(2)}`;
	function add() {
		const v = draft.trim();
		if (v && !values.includes(v)) values = [...values, v];
		draft = '';
	}
</script>

<div class="flex flex-wrap items-center gap-1.5 rounded-lg border border-line bg-bg p-1.5">
	{#each values as v (v)}
		<span class="chip gap-1 border border-line bg-panel font-mono">
			{v}
			<button class="inline-flex cursor-pointer items-center text-muted transition-colors hover:text-block" aria-label="remove {v}" onclick={() => (values = values.filter((x) => x !== v))}><X size={11} strokeWidth={2} aria-hidden="true" /></button>
		</span>
	{/each}
	<input
		class="min-w-24 flex-1 bg-transparent px-1 py-0.5 text-sm outline-none"
		list={suggestions.length ? id : undefined}
		{placeholder}
		bind:value={draft}
		onkeydown={(e) => {
			if (e.key === 'Enter' || e.key === ',') {
				e.preventDefault();
				add();
			} else if (e.key === 'Backspace' && !draft && values.length) values = values.slice(0, -1);
		}}
		onblur={add}
	/>
	{#if suggestions.length}
		<datalist {id}>
			{#each suggestions.filter((s) => !values.includes(s)) as s (s)}<option value={s}></option>{/each}
		</datalist>
	{/if}
</div>
