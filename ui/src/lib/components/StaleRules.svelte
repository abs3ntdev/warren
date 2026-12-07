<script lang="ts">
	import { ApiError } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { kindLabel, ref, ruleKey, staleApi, type StaleResp, type StaleRule } from '#lib/stale.ts';

	let { onchange }: { onchange?: () => void } = $props();

	let days = $state(30);
	let showAll = $state(false);
	let data = $state<StaleResp | null>(null);
	let unavailable = $state<string | null>(null);
	let loading = $state(false);
	let selected = $state<Record<string, boolean>>({});
	let confirm = $state<StaleRule[]>([]);
	let confirmOpen = $state(false);
	let busy = $state(false);

	async function load() {
		loading = true;
		try {
			data = await staleApi.list(days, showAll);
			unavailable = null;
			const keys = new Set(data.rules.map(ruleKey));
			selected = Object.fromEntries(Object.entries(selected).filter(([k, v]) => v && keys.has(k)));
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) unavailable = e.message;
			else app.notify(errText(e), 'err');
		} finally {
			loading = false;
		}
	}
	$effect(() => {
		void days;
		void showAll;
		load();
	});

	const rows = $derived(data?.rules ?? []);
	const removable = $derived(rows.filter((r) => r.status !== 'active'));
	const picked = $derived(rows.filter((r) => selected[ruleKey(r)]));
	const allPicked = $derived(removable.length > 0 && removable.every((r) => selected[ruleKey(r)]));

	function toggleAll() {
		const v = !allPicked;
		selected = Object.fromEntries(removable.map((r) => [ruleKey(r), v]));
	}
	function ask(rs: StaleRule[]) {
		confirm = rs;
		confirmOpen = true;
	}
	async function removeRules(rs: StaleRule[]) {
		busy = true;
		try {
			const out = await staleApi.remove(rs.map(ref), data?.hash);
			app.notify(`Removed ${out.removed.length} rule${out.removed.length === 1 ? '' : 's'} and reloaded`);
			confirmOpen = false;
			selected = {};
			await load();
			onchange?.();
		} catch (e) {
			app.notify(errText(e), 'err');
			if (e instanceof ApiError && e.status === 409) await load();
		} finally {
			busy = false;
		}
	}
	function quick(r: StaleRule) {
		removeRules([r]);
	}

	const statusText = (r: StaleRule) => (r.status === 'never_matched_within_retention' ? 'never matched within retention' : r.status === 'stale' ? `no hits in ${data?.days}d` : 'active');
	const statusTone = (r: StaleRule) => (r.status === 'active' ? 'bg-accent/15 text-accent' : r.status === 'stale' ? 'bg-warn/15 text-warn' : 'bg-block/15 text-block');
	const target = (r: StaleRule) => (r.schedule ? `${r.group} / ${r.schedule}` : (r.group ?? ''));
</script>

<section class="mt-8" data-testid="stale-rules">
	<div class="mb-3 flex flex-wrap items-end justify-between gap-3">
		<div>
			<h2 class="text-lg font-semibold">Unused rules</h2>
			<p class="text-sm text-muted">Config rewrites, group allow / block rules and forwarder zones with no matching queries in the window. Provider rules are not listed.</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<label class="flex items-center gap-1.5 text-sm">Unused for
				<select class="input" bind:value={days} aria-label="window in days">
					{#each [7, 14, 30, 60, 90] as d (d)}<option value={d}>{d} days</option>{/each}
				</select>
			</label>
			<label class="flex items-center gap-1.5 text-sm"><input type="checkbox" bind:checked={showAll} /> show active</label>
			{#if app.isAdmin && picked.length}<button class="btn-danger" onclick={() => ask(picked)}>Remove {picked.length} selected…</button>{/if}
		</div>
	</div>

	{#if unavailable}
		<p class="card text-sm text-muted" data-testid="stale-unavailable">Needs query history: {unavailable}</p>
	{:else if data}
		<p class="mb-2 text-xs text-muted" data-testid="stale-retention">
			Hits come from the query log ({data.querylog_plugin}), retention {data.retention_days ? `${data.retention_days} days` : 'unlimited'}{#if data.history_start_ms}, history since {fmtDateTime(data.history_start_ms)}{/if}. "Never matched" means never within that history, not never.
			{#if data.history_shorter_than_window}<span class="text-warn" data-testid="stale-short-history">History is shorter than the {data.days}-day window, so "unused" here only covers the time since history started.</span>{/if}
		</p>
		<div class="card overflow-x-auto p-0">
			<table class="tbl">
				<thead>
					<tr>
						<th class="w-8">{#if app.isAdmin}<input type="checkbox" aria-label="select all unused" checked={allPicked} onchange={toggleAll} disabled={!removable.length} />{/if}</th>
						<th>Rule</th><th>Kind</th><th>Group</th><th>Last matched</th><th class="text-right">Hits</th><th>Source</th><th></th>
					</tr>
				</thead>
				<tbody>
					{#each rows as r (ruleKey(r))}
						<tr data-testid="stale-row">
							<td>{#if app.isAdmin && r.status !== 'active'}<input type="checkbox" aria-label="select {r.name}" bind:checked={selected[ruleKey(r)]} />{/if}</td>
							<td class="font-mono text-xs">{r.name}<div class="font-sans text-muted">{r.detail}{#if r.approximate}<span class="ml-1" title="Matched by name, not by the logged rule">· approx.</span>{/if}</div></td>
							<td><span class="chip bg-panel2">{kindLabel[r.kind]}</span></td>
							<td class="text-xs">{target(r)}</td>
							<td class="text-xs">
								<span class="chip {statusTone(r)}">{statusText(r)}</span>
								{#if r.last_hit_ms}<div class="mt-0.5 text-muted" title={fmtDateTime(r.last_hit_ms)}>{fmtAgo(r.last_hit_ms)}</div>{/if}
							</td>
							<td class="text-right text-xs tabular-nums" title="{r.hits_in_window} in the last {data.days} days">{r.hits.toLocaleString()}</td>
							<td class="text-xs"><span class="chip bg-panel2">{r.source}</span>{#if r.file}<div class="mt-0.5 text-muted">{r.file}</div>{/if}</td>
							<td class="text-right">{#if app.isAdmin && r.status !== 'active'}<button class="text-xs text-muted hover:text-block" disabled={busy} onclick={() => quick(r)}>remove</button>{/if}</td>
						</tr>
					{:else}
						<tr><td colspan="8" class="py-6 text-center text-sm text-muted">{loading ? 'Loading…' : `Every one of ${data.checked} rules matched in the last ${data.days} days.`}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	{:else if loading}
		<p class="text-sm text-muted">Loading…</p>
	{/if}
</section>

<Modal bind:open={confirmOpen} title="Remove {confirm.length} unused rule{confirm.length === 1 ? '' : 's'}?">
	<p class="mb-3 text-sm text-muted">Each rule is removed from its config file in place (comments elsewhere are kept), then the config is reloaded. A snapshot is taken, so this can be rolled back.</p>
	<ul class="mb-4 max-h-64 space-y-1 overflow-y-auto text-sm" data-testid="stale-confirm-list">
		{#each confirm as r (ruleKey(r))}<li><span class="chip bg-panel2">{kindLabel[r.kind]}</span> <span class="font-mono text-xs">{r.name}</span>{#if r.group}<span class="text-muted"> ({target(r)})</span>{/if}</li>{/each}
	</ul>
	<div class="flex justify-end gap-2">
		<button class="btn" onclick={() => (confirmOpen = false)}>Cancel</button>
		<button class="btn-danger" disabled={busy || !app.isAdmin} onclick={() => removeRules(confirm)}>Remove {confirm.length}</button>
	</div>
</Modal>
