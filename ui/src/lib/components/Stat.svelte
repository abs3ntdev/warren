<script lang="ts">
	const TONES: Record<string, string> = {
		fg: 'text-fg',
		accent: 'text-accent',
		ok: 'text-ok',
		block: 'text-block',
		cache: 'text-cache',
		warn: 'text-warn',
		muted: 'text-muted'
	};

	let { label, value, sub = '', tone = 'text-fg' }: { label: string; value: string; sub?: string; tone?: string } = $props();
	const toneClass = $derived(TONES[tone] ?? tone);
</script>

<div class="card">
	<div class="label">{label}</div>
	<div class="mt-1.5 font-mono text-2xl leading-none font-semibold tracking-tight tabular-nums {toneClass}">{value}</div>
	{#if sub}<div class="mt-1.5 text-xs text-muted">{sub}</div>{/if}
</div>
