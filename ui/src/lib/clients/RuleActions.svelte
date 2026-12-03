<script lang="ts">
	import { app, errText } from '../stores.svelte';
	import { clientsApi, type Scope } from './api';
	import { describeRule, undoToast } from './state.svelte';
	import ImpactPreview from '../components/ImpactPreview.svelte';
	import { applyExceptions, type ImpactReq } from '../impact';

	let {
		domain,
		client,
		group,
		action: initial = 'allow',
		compact = false,
		onDone
	}: { domain: string; client: string; group: string | null; action?: 'allow' | 'block'; compact?: boolean; onDone?: () => void } = $props();

	let scope = $state<Scope>('client');
	// seconds; 0 = permanent
	let ttl = $state(3600);
	let busy = $state(false);
	const durations: [string, number][] = [
		['5m', 300],
		['1h', 3600],
		['24h', 86400],
		['forever', 0]
	];
	// Permanent rules go to the group config, so "this client" can only be temporary.
	$effect(() => {
		if (scope === 'client' && ttl === 0) ttl = 3600;
	});
	const scopeLabel = (s: Scope) => (s === 'client' ? `for ${app.deviceName(client) ?? client}` : s === 'group' ? `for group ${group ?? '?'}` : 'for everyone');

	async function go(action: 'allow' | 'block') {
		busy = true;
		try {
			const r = await clientsApi.addRule({ domain, action, scope, client, group: scope === 'group' ? group : null, ttl_secs: ttl || null, reason: 'ui' });
			undoToast.show(describeRule(r, scopeLabel(scope), ttl || null), async () => {
				await clientsApi.undoRule(r);
			});
			onDone?.();
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}

	// "Preview impact": replay history for this rule (group scope = that group, client scope = the client's group).
	let previewOpen = $state(false);
	let previewAction = $state<'allow' | 'block'>('block');
	const previewReq = $derived<ImpactReq>({ rule: { domain, action: previewAction }, groups: scope === 'everyone' || !group ? null : [group] });
	function preview() {
		previewAction = compact ? initial : 'block';
		previewOpen = true;
	}
</script>

{#if app.readOnly}
	<span class="text-xs text-muted">read-only</span>
{:else}
	<div class="flex flex-wrap items-center gap-1.5" data-testid="rule-actions">
		<select class="input py-1 text-xs" bind:value={scope} aria-label="scope">
			<option value="client">this client</option>
			<option value="group" disabled={!group}>group{group ? ` ${group}` : ''}</option>
			<option value="everyone">everyone</option>
		</select>
		<select class="input py-1 text-xs" bind:value={ttl} aria-label="duration">
			{#each durations as [l, s] (l)}<option value={s} disabled={s === 0 && scope === 'client'}>{l}</option>{/each}
		</select>
		{#if compact}
			<button class="btn-primary py-1 text-xs" disabled={busy} onclick={() => go(initial)}>{initial === 'allow' ? 'Allow' : 'Block'}</button>
		{:else}
			<button class="btn-primary py-1 text-xs" disabled={busy} onclick={() => go('allow')}>Allow</button>
			<button class="btn-danger py-1 text-xs" disabled={busy} onclick={() => go('block')}>Block</button>
		{/if}
		<button class="btn py-1 text-xs" onclick={preview}>Preview impact</button>
	</div>
	<ImpactPreview bind:open={previewOpen} req={previewReq} applyLabel={previewAction === 'allow' ? 'Allow' : 'Block'} onapply={async (exc) => (await go(previewAction), await applyExceptions(exc))} />
{/if}
