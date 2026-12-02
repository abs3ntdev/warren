<script lang="ts">
	import type { Schedule } from '#lib/types.ts';

	let { schedules, onpick }: { schedules: Schedule[]; onpick?: (i: number) => void } = $props();
	const days = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;
	const colors = ['#f87171', '#60a5fa', '#fbbf24', '#c084fc', '#34d399', '#f472b6'];
	const mins = (t: string) => Number(t.slice(0, 2)) * 60 + Number(t.slice(3, 5));

	/** Segments [dayIndex, startMin, endMin] for one schedule, splitting overnight windows. */
	function segments(s: Schedule): [number, number, number][] {
		const on = s.days.length ? s.days.map((d) => days.indexOf(d)) : [0, 1, 2, 3, 4, 5, 6];
		const a = mins(s.start),
			b = mins(s.end);
		const out: [number, number, number][] = [];
		for (const d of on) {
			if (a === b) out.push([d, 0, 1440]);
			else if (a < b) out.push([d, a, b]);
			else {
				out.push([d, a, 1440]);
				out.push([(d + 1) % 7, 0, b]);
			}
		}
		return out;
	}
	const now = new Date();
	const nowDay = (now.getDay() + 6) % 7;
	const nowMin = now.getHours() * 60 + now.getMinutes();
</script>

<div class="select-none">
	<div class="ml-10 grid grid-cols-[repeat(8,1fr)] text-[10px] text-muted">
		{#each [0, 3, 6, 9, 12, 15, 18, 21] as h (h)}<span>{String(h).padStart(2, '0')}</span>{/each}
	</div>
	{#each days as d, di (d)}
		<div class="flex items-center gap-2 py-0.5">
			<span class="w-8 text-xs text-muted uppercase">{d}</span>
			<div class="relative h-5 flex-1 rounded bg-panel2">
				{#each [6, 12, 18] as h (h)}<div class="absolute inset-y-0 w-px bg-line/70" style="left: {(h / 24) * 100}%"></div>{/each}
				{#each schedules as s, si (si)}
					{#each segments(s).filter((x) => x[0] === di) as [, a, b], k (k)}
						<button
							class="absolute top-0.5 bottom-0.5 rounded-sm opacity-80 hover:opacity-100"
							style="left: {(a / 1440) * 100}%; width: {((b - a) / 1440) * 100}%; background: {colors[si % colors.length]}"
							title="{s.name} {s.start}–{s.end}"
							aria-label="{s.name} {d} {s.start}–{s.end}"
							onclick={() => onpick?.(si)}
						></button>
					{/each}
				{/each}
				{#if di === nowDay}<div class="absolute -top-0.5 -bottom-0.5 w-0.5 bg-fg" style="left: {(nowMin / 1440) * 100}%" title="now"></div>{/if}
			</div>
		</div>
	{/each}
	<div class="mt-2 ml-10 flex flex-wrap gap-3 text-xs">
		{#each schedules as s, si (si)}
			<button class="flex items-center gap-1.5 hover:underline" onclick={() => onpick?.(si)}>
				<span class="h-2.5 w-2.5 rounded-sm" style="background: {colors[si % colors.length]}"></span>{s.name}
			</button>
		{/each}
	</div>
</div>
