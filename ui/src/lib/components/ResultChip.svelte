<script lang="ts">
	import { RESULT_STYLE } from '#lib/format.ts';
	import type { QueryResult } from '#lib/types.ts';
	let { result }: { result: QueryResult } = $props();
</script>

<span class="chip {RESULT_STYLE[result].cls}">{RESULT_STYLE[result].label}</span>
