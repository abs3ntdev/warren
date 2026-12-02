<script lang="ts">
	import { app, errText } from '../stores.svelte';
	import type { QueryRow } from '../types';
	import { clientsApi, type Scope } from './api';
	import { describeRule, undoToast } from './state.svelte';

	// One-click Allow (blocked rows) / Block (others) on a query-log row, with a small scope + duration menu.
	let { row }: { row: QueryRow } = $props();
	const action = $derived<'allow' | 'block'>(row.result === 'blocked' ? 'allow' : 'block');
	let open = $state(false);
	let busy = $state(false);

	const presets: { label: string; scope: Scope; ttl: number | null }[] = $derived([
		{ label: 'this client · 1h', scope: 'client', ttl: 3600 },
		{ label: 'this client · 24h', scope: 'client', ttl: 86400 },
		...(row.group
			? [
					{ label: `group ${row.group} · 1h`, scope: 'group' as Scope, ttl: 3600 },
					{ label: `group ${row.group} · permanent`, scope: 'group' as Scope, ttl: null }
				]
			: []),
		{ label: 'everyone · 1h', scope: 'everyone', ttl: 3600 },
		{ label: 'everyone · permanent', scope: 'everyone', ttl: null }
	]);

	async function go(scope: Scope, ttl: number | null) {
		open = false;
		busy = true;
		try {
			const r = await clientsApi.addRule({ domain: row.name, action, scope, client: row.client, group: scope === 'group' ? row.group : null, ttl_secs: ttl, reason: 'ui: query log' });
			const who = scope === 'client' ? `for ${app.deviceName(row.client) ?? row.client}` : scope === 'group' ? `for group ${row.group}` : 'for everyone';
			undoToast.show(describeRule(r, who, ttl), async () => {
				await clientsApi.undoRule(r);
			});
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
</script>

{#if !app.readOnly}
	<div class="absolute top-1.5 right-2 z-10 flex items-center">
		<button
			class="rounded-l-md border px-2 py-0.5 text-xs {action === 'allow' ? 'border-accent/50 text-accent hover:bg-accent/10' : 'border-block/40 text-block hover:bg-block/10'}"
			disabled={busy}
			title={`${action === 'allow' ? 'Allow' : 'Block'} ${row.name} for this client for 1 hour`}
			onclick={() => go('client', 3600)}>{action === 'allow' ? 'Allow' : 'Block'}</button
		>
		<button
			class="rounded-r-md border border-l-0 px-1.5 py-0.5 text-xs text-muted hover:text-fg {action === 'allow' ? 'border-accent/50' : 'border-block/40'}"
			aria-label={`${action} options`}
			aria-haspopup="menu"
			aria-expanded={open}
			onclick={() => (open = !open)}>▾</button
		>
		{#if open}
			<div class="absolute top-full right-0 z-20 mt-1 w-52 rounded-lg border border-line bg-panel p-1 shadow-lg" role="menu">
				<div class="px-3 py-1 text-[11px] text-muted uppercase">{action} {row.name}</div>
				{#each presets as p (p.label)}
					<button class="block w-full rounded-md px-3 py-1.5 text-left text-sm hover:bg-panel2" role="menuitem" onclick={() => go(p.scope, p.ttl)}>{p.label}</button>
				{/each}
			</div>
		{/if}
	</div>
{/if}
