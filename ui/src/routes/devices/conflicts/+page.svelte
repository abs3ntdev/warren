<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { pluginsApi } from '#lib/plugins.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo } from '#lib/format.ts';
	import type { Rewrite } from '#lib/types.ts';
	import type { RewritesDocument } from '#lib/rewrites.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	interface Conflict {
		name: string;
		owner: string;
		losers: { mac: string; alternative: string | null }[];
	}
	interface Plan {
		configured: boolean;
		suffix: string;
		records: { name: string; mac: string; kind: string; ips: string[]; stale: boolean }[];
		conflicts: Conflict[];
	}
	interface Inventory {
		configured: boolean;
		error: string | null;
		polled_at: number | null;
		clients: { mac: string; name: string | null; online: boolean; ips: string[]; fixed_ip?: string }[];
	}
	const names = () => pluginsApi.call('devices', 'names', {}) as Promise<Plan>;
	const inventory = () => pluginsApi.call('devices', 'unifi', {}) as Promise<Inventory>;
	const normalize = (name: string) => name.trim().toLowerCase().replace(/\.$/, '');
	const validLabel = (s: string) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s);
	const claimants = (c: Conflict) => [{ mac: c.owner, alternative: null }, ...c.losers];
	function addresses(inv: Inventory, mac: string) {
		const d = inv.clients.find((d) => d.mac === mac);
		if (!d) return [];
		return [...new Set([...(d.fixed_ip ? [d.fixed_ip] : []), ...(d.online ? d.ips : [])])].filter((ip) =>
			ip && !inv.clients.some((other) => other.mac !== mac && (other.fixed_ip === ip || (other.online && other.ips.includes(ip))))
		);
	}

	let plan = $state.raw<Plan>();
	let snapshot = $state.raw<Inventory>();
	let rules = $state.raw<Rewrite[]>([]);
	let busy = $state(false);
	let needsRefresh = $state(false);
	let error = $state('');
	let selected = $state<{ conflict: Conflict; mac: string; ip: string }>();
	let alias = $state('');
	let mode = $state<'alias' | 'pin'>('alias');
	let review = $state.raw<{ doc: RewritesDocument; name: string }>();
	const suffix = $derived(normalize(plan?.suffix ?? '').replace(/^\./, ''));
	const blocked = $derived(needsRefresh || !snapshot?.configured || !snapshot.polled_at || !!snapshot.error);

	function reset() {
		selected = review = undefined;
		mode = 'alias';
		alias = error = '';
	}
	async function load() {
		reset();
		plan = snapshot = undefined;
		rules = [];
		needsRefresh = false;
		busy = true;
		try {
			plan = await names();
			if (plan.configured && plan.conflicts.length) {
				[rules, snapshot] = await Promise.all([api.rewrites(), inventory()]);
			}
		} catch (e) {
			error = `Cannot load conflict evidence: ${errText(e)}. Check access to devices.names and devices.unifi.`;
		} finally {
			busy = false;
		}
	}
	onMount(() => { void load(); });

	async function preview() {
		if (!app.isAdmin || !selected || busy || blocked) return;
		error = '';
		const label = alias.trim().toLowerCase();
		const name = mode === 'alias' ? `${label}.${suffix}` : selected.conflict.name;
		if (!suffix || !name.endsWith(`.${suffix}`) || name.length > 253 || !name.split('.').every(validLabel) || (mode === 'alias' && !validLabel(label))) {
			error = 'Enter one DNS label (1–63 letters, digits or interior hyphens).';
			return;
		}
		busy = true;
		try {
			const doc = await api.rewriteConfig();
			if (!doc.hash?.trim()) throw new Error('Missing config revision. Refresh before editing.');
			if (doc.rewrites.some((r) => normalize(r.name) === name) || rules.some((r) => normalize(r.name) === name && (r.source === 'config' || mode === 'alias'))) {
				throw new Error('This name already has a rewrite. Choose another label or edit it in Rewrites.');
			}
			if (mode === 'alias' && plan?.records.some((r) => r.name === name)) throw new Error('UniFi already publishes this name. Choose another label.');
			review = { doc, name };
		} catch (e) {
			error = errText(e);
		} finally {
			busy = false;
		}
	}

	async function save() {
		if (!app.isAdmin || !selected || !review || busy || blocked) return;
		const { doc, name } = review;
		const { ip, mac, conflict } = selected;
		busy = true;
		try {
			// Config revisions don't guard against a new DHCP lease or a provider refresh.
			const [latest, inv, active] = await Promise.all([names(), inventory(), api.rewrites()]);
			const current = latest.conflicts.find((c) => c.name === conflict.name);
			const sameClaim = latest.configured && latest.suffix === plan?.suffix && current?.owner === conflict.owner && claimants(current).some((d) => d.mac === mac);
			const sameAddress = inv.configured && !inv.error && inv.polled_at && addresses(inv, mac).includes(ip);
			const targets = (list: Rewrite[]) => list.filter((r) => normalize(r.name) === name);
			const changed = mode === 'alias'
				? latest.records.some((r) => r.name === name) || targets(active).length > 0
				: JSON.stringify(targets(active)) !== JSON.stringify(targets(rules));
			if (!sameClaim || !sameAddress || changed) {
				needsRefresh = true;
				throw new Error('UniFi or rewrite evidence changed. Refresh before choosing again.');
			}
			if (!app.isAdmin || !doc.hash.trim()) return;
			await api.saveRewrites({ hash: doc.hash, rewrites: [...doc.rewrites, { name, answer: ip }] });
			app.notify(`Saved ${name} → ${ip}`);
			await load();
		} catch (e) {
			review = undefined;
			if (e instanceof ApiError && e.conflict) {
				needsRefresh = true;
				error = 'Config conflict. Refresh and review again. Nothing was overwritten.';
			} else error = errText(e);
			if (needsRefresh) selected = undefined;
		} finally {
			busy = false;
		}
	}
</script>

<PageHeader title="UniFi name conflicts" sub="Compare UniFi claims with published rewrites. Static answers take precedence over generated names.">
	{#snippet actions()}
		<a class="btn" href="/devices">Devices</a>
		<a class="btn" href="/rewrites">Rewrites</a>
		<button class="btn" disabled={busy} onclick={load}>Refresh</button>
	{/snippet}
</PageHeader>

{#if !selected && error}<p role="alert" class="mb-3 text-sm text-warn">{error}</p>{/if}
{#if !plan}
	{#if busy}<p>Loading names…</p>{/if}
{:else if !plan.configured}
	<p>UniFi name sync is off. Check unifi.records in the <a class="underline" href="/plugins">devices plugin</a>.</p>
{:else if !plan.conflicts.length}
	<p>No conflicts reported for {suffix}.</p>
{:else}
	<p class="mb-3 text-sm text-muted">Last UniFi poll: {fmtAgo(snapshot?.polled_at)}. Only unambiguous online or reserved addresses can be selected.
		{#if snapshot?.error}<span class="text-warn">Poll failed: {snapshot.error}. Refresh before editing.</span>{/if}
		{#if app.readOnly}Read-only access. An admin can add a rewrite.{/if}
	</p>
	{#each plan.conflicts as c (c.name)}
		{@const matches = rules.filter((r) => normalize(r.name) === c.name)}
		<section class="card mb-4 break-words text-sm" aria-label={c.name}>
			<h2 class="font-mono text-lg font-semibold">{c.name}</h2>
			{#each matches as rule}
				<p class="text-muted">{rule.source}: {rule.answer.join(', ') || rule.cname || rule.action}{rule.shadowed_by ? ` · overridden by ${rule.shadowed_by}` : ''}</p>
			{/each}
			{#each claimants(c) as d}
				{@const device = snapshot?.clients.find((x) => x.mac === d.mac)}
				{@const record = plan.records.find((r) => r.mac === d.mac && (r.name === c.name || r.name === d.alternative))}
				<div class="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
					<div>
						<strong>{d.mac === c.owner ? 'UniFi owner' : 'Contender'}</strong> · {device?.name ?? 'unnamed'} · <span class="font-mono">{d.mac}</span>
						<p class="text-muted">{d.alternative ? `Alternative: ${d.alternative}` : d.mac !== c.owner ? 'No alternative' : ''}
							{#if record}{record.kind} · {record.ips.join(', ')}{record.stale ? ' · stale' : ''}{/if}
						</p>
					</div>
					{#each snapshot ? addresses(snapshot, d.mac) : [] as ip}
						<div class="flex flex-wrap items-center gap-2">
							<a class="font-mono underline" href={`/clients/${encodeURIComponent(ip)}`}>{ip}</a> {device?.fixed_ip === ip ? 'reserved' : 'online'}
							{#if app.isAdmin}<button class="btn" disabled={busy || blocked} onclick={() => { reset(); selected = { conflict: c, mac: d.mac, ip }; }}>Choose {ip}</button>{/if}
						</div>
					{/each}
				</div>
			{/each}
			{#if app.isAdmin && selected?.conflict.name === c.name}
				<div class="mt-4 space-y-3 border-t border-line pt-3">
					<p>Selected {selected.mac} · <strong>{selected.ip}</strong></p>
					{#if review}
						<p class="font-mono">Add {selected.ip.includes(':') ? 'AAAA' : 'A'} {review.name} → {selected.ip}</p>
						<p class="text-warn">This pins one address in all views and won’t follow DHCP changes. {mode === 'pin' ? 'It overrides the generated answer for this name.' : 'The contested name stays unchanged.'} UniFi still reports the conflict. Remove the entry in Rewrites to undo.</p>
						<button class="btn-primary" disabled={busy} onclick={save}>Save static rewrite</button>
					{:else}
						<label class="block"><input type="radio" bind:group={mode} value="alias" disabled={busy} /> Add an alias</label>
						{#if mode === 'alias'}<label><input class="input max-w-full" aria-label="Alias label" disabled={busy} bind:value={alias} />.{suffix}</label>{/if}
						<label class="block"><input type="radio" bind:group={mode} value="pin" disabled={busy || matches.some((r) => r.source === 'config')} /> Pin {c.name} to this IP</label>
						{#if error}<p role="alert" class="text-warn">{error}</p>{/if}
						<button class="btn" disabled={busy} onclick={preview}>Review rewrite</button>
					{/if}
					<button class="btn" disabled={busy} onclick={reset}>Cancel</button>
				</div>
			{/if}
		</section>
	{/each}
{/if}
