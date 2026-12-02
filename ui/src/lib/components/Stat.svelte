<script lang="ts">
	let { label, value, sub = '', tone = 'text-fg' }: { label: string; value: string; sub?: string; tone?: string } = $props();
</script>

<div class="card">
	<div class="label">{label}</div>
	<div class="mt-1 text-2xl font-semibold tabular-nums {tone}">{value}</div>
	{#if sub}<div class="mt-0.5 text-xs text-muted">{sub}</div>{/if}
</div>
