<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { fmtAgo } from '#lib/format.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { TsigKeyMeta, ZoneDetailResp, ZoneSummary } from '#lib/types.ts';
	import { kindBadgeClass, kindLabel, normalizeZoneName } from '#lib/zones.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import CreateZoneModal from '#lib/zones/CreateZoneModal.svelte';
	import TsigKeysPanel from '#lib/zones/TsigKeysPanel.svelte';
	import ZoneDnssecTab from '#lib/zones/ZoneDnssecTab.svelte';
	import ZoneRecordsTab from '#lib/zones/ZoneRecordsTab.svelte';
	import ZoneSettingsTab from '#lib/zones/ZoneSettingsTab.svelte';

	type TopTab = 'zones' | 'tsig';
	type DetailTab = 'records' | 'settings' | 'dnssec';

	const topTab = $derived<TopTab>(page.url.searchParams.get('tab') === 'tsig' ? 'tsig' : 'zones');
	const canWrite = $derived(app.isAdmin && !app.readOnly);

	let zones = $state<ZoneSummary[]>([]);
	let tsigKeys = $state<TsigKeyMeta[]>([]);
	let zonesHash = $state('');
	let tsigHash = $state('');

	let loading = $state(true);
	let loadError = $state('');
	let zoneFilter = $state('');

	let selectedName = $state<string | null>(null);
	let detail = $state<ZoneDetailResp | null>(null);
	let detailLoading = $state(false);
	let detailError = $state('');
	let detailTab = $state<DetailTab>('records');

	let createOpen = $state(false);
	let quickBusy = $state<Record<string, boolean>>({});

	const filteredZones = $derived.by(() => {
		const q = zoneFilter.trim().toLowerCase();
		if (!q) return zones;
		return zones.filter(
			(z) =>
				z.name.toLowerCase().includes(q) ||
				z.kind.includes(q) ||
				(z.views ?? []).some((v) => v.toLowerCase().includes(q)) ||
				(z.clients ?? []).some((c) => c.toLowerCase().includes(q))
		);
	});

	function scopeBadge(z: { views?: string[]; clients?: string[] }): { label: string; title: string } | null {
		const views = z.views ?? [];
		const clients = z.clients ?? [];
		if (!views.length && !clients.length) return null;
		const parts: string[] = [];
		if (views.length === 1) parts.push(views[0]);
		else if (views.length > 1) parts.push(`${views.length} views`);
		if (clients.length === 1) parts.push(clients[0]);
		else if (clients.length > 1) parts.push(`${clients.length} CIDRs`);
		const titleParts: string[] = [];
		if (views.length) titleParts.push(`Views: ${views.join(', ')}`);
		if (clients.length) titleParts.push(`Clients: ${clients.join(', ')}`);
		return { label: parts.join(' · '), title: titleParts.join(' | ') };
	}

	function setTopTab(t: TopTab) {
		const params = new URLSearchParams(page.url.search);
		if (t === 'tsig') params.set('tab', 'tsig');
		else params.delete('tab');
		const q = params.toString();
		goto(q ? `?${q}` : '?', { replaceState: true });
	}

	async function loadList() {
		loading = true;
		loadError = '';
		try {
			const [zRes, tRes] = await Promise.all([api.zones(), api.tsigKeys()]);
			zones = zRes.zones;
			zonesHash = zRes.hash;
			tsigKeys = tRes.keys;
			tsigHash = tRes.hash;

			const urlZone = page.url.searchParams.get('zone');
			if (urlZone) {
				const match = zones.find((z) => normalizeZoneName(z.name) === normalizeZoneName(urlZone));
				if (match && selectedName !== match.name) {
					await selectZone(match.name);
					return;
				}
			}

			if (selectedName && zones.some((z) => z.name === selectedName)) {
				await loadDetail(selectedName);
			} else if (zones.length) {
				await selectZone(zones[0].name);
			} else {
				selectedName = null;
				detail = null;
			}
		} catch (err) {
			loadError = errText(err);
			app.notify(loadError, 'err');
		} finally {
			loading = false;
		}
	}

	async function loadDetail(name: string) {
		detailLoading = true;
		detailError = '';
		try {
			const res = await api.zone(name);
			detail = res;
			zonesHash = res.hash;
			if (res.config.kind !== 'primary' && detailTab === 'dnssec') {
				detailTab = 'records';
			}
		} catch (err) {
			detailError = errText(err);
			app.notify(detailError, 'err');
		} finally {
			detailLoading = false;
		}
	}

	async function selectZone(name: string) {
		selectedName = name;
		await loadDetail(name);
	}

	async function refreshSummaryOnly() {
		try {
			const [zRes, tRes] = await Promise.all([api.zones(), api.tsigKeys()]);
			zones = zRes.zones;
			zonesHash = zRes.hash;
			tsigKeys = tRes.keys;
			tsigHash = tRes.hash;
		} catch {
			// non-fatal background summary refresh
		}
	}

	async function handleDetailUpdated(next: ZoneDetailResp) {
		detail = next;
		selectedName = next.config.name;
		zonesHash = next.hash;
		await refreshSummaryOnly();
	}

	async function handleZoneCreated(created: ZoneDetailResp) {
		setTopTab('zones');
		detail = created;
		selectedName = created.config.name;
		detailTab = 'records';
		zonesHash = created.hash;
		await refreshSummaryOnly();
	}

	async function reloadCurrentZone() {
		if (!selectedName) return;
		await loadDetail(selectedName);
		await refreshSummaryOnly();
	}

	async function quickTransfer(z: ZoneSummary, e?: MouseEvent) {
		e?.stopPropagation();
		if (!canWrite) return;
		quickBusy = { ...quickBusy, [z.name]: true };
		try {
			const res = await api.transferZone(z.name);
			app.notify(`Transferred ${z.name} (serial ${res.serial})`);
			await refreshSummaryOnly();
			if (selectedName === z.name) await loadDetail(z.name);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			quickBusy = { ...quickBusy, [z.name]: false };
		}
	}

	async function quickNotify(z: ZoneSummary, e?: MouseEvent) {
		e?.stopPropagation();
		if (!canWrite) return;
		quickBusy = { ...quickBusy, [z.name]: true };
		try {
			const res = await api.notifyZone(z.name);
			const failed = res.sent.filter((s) => !s.ok).length;
			app.notify(
				res.sent.length === 0
					? `No notify targets on ${z.name}`
					: failed
						? `NOTIFY ${z.name}: ${res.sent.length - failed}/${res.sent.length} succeeded`
						: `NOTIFY sent for ${z.name} (${res.sent.length} target${res.sent.length === 1 ? '' : 's'})`,
				failed ? 'err' : 'ok'
			);
			if (selectedName === z.name) await loadDetail(z.name);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			quickBusy = { ...quickBusy, [z.name]: false };
		}
	}

	async function deleteZone(name: string, e?: MouseEvent) {
		e?.stopPropagation();
		if (!canWrite) return;
		if (!confirm(`Delete zone "${name}"? Warren will stop serving authoritative answers for this zone.`)) return;
		quickBusy = { ...quickBusy, [name]: true };
		try {
			const res = await api.deleteZone(name);
			zonesHash = res.hash;
			app.notify(`Deleted zone ${name}`);
			if (selectedName === name) {
				selectedName = null;
				detail = null;
			}
			await loadList();
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			quickBusy = { ...quickBusy, [name]: false };
		}
	}

	let initialLoaded = false;
	$effect(() => {
		if (!initialLoaded) {
			initialLoaded = true;
			void loadList();
		}
	});
</script>

<PageHeader title="Zones" sub="Authoritative Primary, Secondary & Stub zones, DDNS, transfers, TSIG & DNSSEC">
	{#snippet actions()}
		<button type="button" class="btn" onclick={loadList} disabled={loading}>
			{loading ? 'Loading…' : '↻ Refresh'}
		</button>
		{#if canWrite}
			<button type="button" class="btn-primary" onclick={() => (createOpen = true)} data-testid="new-zone-btn">
				+ New zone
			</button>
		{/if}
	{/snippet}
</PageHeader>

{#if app.readOnly}
	<div class="mb-4 rounded-lg border border-line bg-panel2/60 px-3 py-2 text-xs text-muted" role="status">
		Read-only session: zone records, transfers, DNSSEC, and TSIG keys can be inspected, but write actions require an admin role.
	</div>
{/if}

{#if loadError}
	<div class="mb-4 rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-sm text-block" role="alert">
		Could not load authoritative zones: {loadError}
	</div>
{/if}

<!-- Top-level tabs: Zones | TSIG keys -->
<div class="mb-5 flex gap-1 border-b border-line" role="tablist" aria-label="Authoritative DNS sections">
	<button
		type="button"
		role="tab"
		aria-selected={topTab === 'zones'}
		class="-mb-px border-b-2 px-3 py-2 text-sm {topTab === 'zones' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
		onclick={() => setTopTab('zones')}
	>
		Zones <span class="ml-1 text-xs text-muted">({zones.length})</span>
	</button>
	<button
		type="button"
		role="tab"
		aria-selected={topTab === 'tsig'}
		class="-mb-px border-b-2 px-3 py-2 text-sm {topTab === 'tsig' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
		onclick={() => setTopTab('tsig')}
	>
		TSIG keys <span class="ml-1 text-xs text-muted">({tsigKeys.length})</span>
	</button>
</div>

{#if topTab === 'tsig'}
	<TsigKeysPanel keys={tsigKeys} configHash={tsigHash} {canWrite} onchanged={refreshSummaryOnly} />
{:else}
	<div class="grid gap-4 lg:grid-cols-[21rem_1fr] lg:items-start">
		<!-- Left: Zones list -->
		<section class="space-y-3" aria-label="Configured zones">
			<input
				class="input w-full text-xs"
				placeholder="Filter zones…"
				aria-label="Filter zones"
				bind:value={zoneFilter}
			/>

			{#if loading && !zones.length}
				<div class="card text-sm text-muted">Loading zones…</div>
			{:else if filteredZones.length}
				<div class="space-y-2">
					{#each filteredZones as z (z.name)}
						{@const isSelected = selectedName === z.name}
						{@const isBusy = !!quickBusy[z.name]}
						<div
							role="button"
							tabindex="0"
							aria-pressed={isSelected}
							onclick={() => selectZone(z.name)}
							onkeydown={(e) => {
								if (e.key === 'Enter' || e.key === ' ') {
									e.preventDefault();
									selectZone(z.name);
								}
							}}
							class="w-full cursor-pointer rounded-xl border p-3.5 text-left transition {isSelected
								? 'border-accent bg-accent/5'
								: 'border-line bg-panel hover:border-accent/50'}"
							data-testid="zone-card"
						>
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0">
									<div class="truncate font-mono text-sm font-semibold text-fg">{z.name}</div>
									<div class="mt-1 flex flex-wrap items-center gap-1.5">
										<span class="chip {kindBadgeClass(z.kind)}">{kindLabel(z.kind)}</span>
										{#if !z.enabled}
											<span class="chip bg-panel2 text-muted">Disabled</span>
										{/if}
										{#if z.kind === 'primary'}
											<span class="chip {z.dnssec_signed ? 'bg-accent/15 text-accent' : z.dnssec_enabled ? 'bg-warn/15 text-warn' : 'bg-panel2 text-muted'}">
												{z.dnssec_signed ? 'DNSSEC Signed' : z.dnssec_enabled ? 'DNSSEC Pending' : 'DNSSEC Off'}
											</span>
										{/if}
										{#if scopeBadge(z)}
											{@const scope = scopeBadge(z)!}
											<span class="chip bg-purple-500/15 text-purple-400 font-mono" title={scope.title} data-testid="zone-scope-chip">
												{scope.label}
											</span>
										{/if}
									</div>
								</div>
								<span class="shrink-0 font-mono text-[11px] tabular-nums text-muted" title="SOA serial">
									#{z.serial}
								</span>
							</div>

							<div class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
								<span>{z.record_count} record{z.record_count === 1 ? '' : 's'}</span>
								{#if z.kind !== 'primary'}
									<span>{z.last_sync_unix ? `synced ${fmtAgo(z.last_sync_unix)}` : 'not synced'}</span>
								{:else if z.allow_update_count > 0}
									<span>DDNS ({z.allow_update_count})</span>
								{/if}
							</div>

							{#if z.last_error}
								<p class="mt-1.5 truncate text-xs text-block" title={z.last_error}>⚠ {z.last_error}</p>
							{/if}

							{#if canWrite}
								<div class="mt-2.5 flex flex-wrap items-center gap-2 border-t border-line/60 pt-2">
									{#if z.kind === 'secondary' || z.kind === 'stub'}
										<button
											type="button"
											class="text-xs text-accent hover:underline disabled:opacity-50"
											disabled={isBusy}
											onclick={(e) => quickTransfer(z, e)}
										>
											{isBusy ? 'Transferring…' : 'Transfer'}
										</button>
									{/if}
									{#if z.kind === 'primary' && z.also_notify_count > 0}
										<button
											type="button"
											class="text-xs text-accent hover:underline disabled:opacity-50"
											disabled={isBusy}
											onclick={(e) => quickNotify(z, e)}
										>
											{isBusy ? 'Sending…' : 'Notify'}
										</button>
									{/if}
									<button
										type="button"
										class="ml-auto text-xs text-muted hover:text-block disabled:opacity-50"
										disabled={isBusy}
										onclick={(e) => deleteZone(z.name, e)}
									>
										Delete
									</button>
								</div>
							{/if}
						</div>
					{/each}
				</div>
			{:else}
				<div class="card space-y-2 text-center py-8">
					<p class="text-sm text-muted">
						{zoneFilter ? 'No zones match that filter.' : 'No authoritative zones configured yet.'}
					</p>
					{#if canWrite && !zoneFilter}
						<button type="button" class="btn-primary text-xs" onclick={() => (createOpen = true)}>+ Create your first zone</button>
					{/if}
				</div>
			{/if}
		</section>

		<!-- Right: Selected zone detail panel -->
		<section class="min-w-0" aria-label="Zone details">
			{#if detailLoading && !detail}
				<div class="card py-12 text-center text-sm text-muted">Loading zone details…</div>
			{:else if detailError && !detail}
				<div class="card border-block/50 text-sm text-block">{detailError}</div>
			{:else if detail}
				{@const summary = zones.find((z) => z.name === detail?.config.name)}
				<div class="card space-y-4">
					<!-- Zone detail header -->
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<h2 class="truncate font-mono text-lg font-semibold">{detail.config.name}</h2>
								<span class="chip {kindBadgeClass(detail.config.kind)}">{kindLabel(detail.config.kind)}</span>
								{#if !detail.config.enabled}
									<span class="chip bg-panel2 text-muted">Disabled</span>
								{/if}
								{#if detail.config.kind === 'primary' && detail.dnssec?.enabled}
									<span class="chip {detail.dnssec.needs_resign ? 'bg-warn/15 text-warn' : 'bg-accent/15 text-accent'}">
										{detail.dnssec.needs_resign ? 'DNSSEC · Re-sign needed' : 'DNSSEC Signed'}
									</span>
								{/if}
								{#if scopeBadge(detail.config)}
									{@const scope = scopeBadge(detail.config)!}
									<span class="chip bg-purple-500/15 text-purple-400 font-mono" title={scope.title}>
										{scope.label}
									</span>
								{/if}
							</div>
							<p class="text-xs text-muted">
								Serial <span class="font-mono text-fg">{detail.serial}</span> ·
								{detail.record_count} live record{detail.record_count === 1 ? '' : 's'} ·
								Default TTL <span class="font-mono text-fg">{detail.config.default_ttl}s</span>
								{#if detail.config.file}
									· File <span class="font-mono text-fg">{detail.config.file}</span>
								{/if}
							</p>
						</div>

						{#if canWrite}
							<div class="flex flex-wrap items-center gap-2">
								{#if detail.config.kind !== 'primary' && summary}
									<button
										type="button"
										class="btn text-xs"
										disabled={!!quickBusy[detail.config.name]}
										onclick={() => quickTransfer(summary)}
									>
										↻ Pull now
									</button>
								{/if}
								{#if detail.config.kind === 'primary' && detail.config.also_notify.length && summary}
									<button
										type="button"
										class="btn text-xs"
										disabled={!!quickBusy[detail.config.name]}
										onclick={() => quickNotify(summary)}
									>
										Send NOTIFY
									</button>
								{/if}
								<button
									type="button"
									class="btn-danger text-xs"
									disabled={!!quickBusy[detail.config.name]}
									onclick={() => detail && deleteZone(detail.config.name)}
								>
									Delete
								</button>
							</div>
						{/if}
					</div>

					<!-- Detail inner tab bar -->
					<div class="flex flex-wrap gap-1 border-b border-line" role="tablist" aria-label="Zone sections">
						<button
							type="button"
							role="tab"
							aria-selected={detailTab === 'records'}
							class="-mb-px border-b-2 px-3 py-1.5 text-sm {detailTab === 'records' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
							onclick={() => (detailTab = 'records')}
						>
							Records ({detail.live_records.length})
						</button>
						<button
							type="button"
							role="tab"
							aria-selected={detailTab === 'settings'}
							class="-mb-px border-b-2 px-3 py-1.5 text-sm {detailTab === 'settings' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
							onclick={() => (detailTab = 'settings')}
						>
							Settings &amp; Transfers
						</button>
						{#if detail.config.kind === 'primary'}
							<button
								type="button"
								role="tab"
								aria-selected={detailTab === 'dnssec'}
								class="-mb-px border-b-2 px-3 py-1.5 text-sm {detailTab === 'dnssec' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
								onclick={() => (detailTab = 'dnssec')}
							>
								DNSSEC
							</button>
						{/if}
					</div>

					{#if detailTab === 'records'}
						<ZoneRecordsTab {detail} {canWrite} onupdate={handleDetailUpdated} />
					{:else if detailTab === 'settings'}
						<ZoneSettingsTab {detail} {tsigKeys} {canWrite} onupdate={handleDetailUpdated} onreload={reloadCurrentZone} />
					{:else if detailTab === 'dnssec' && detail.config.kind === 'primary'}
						<ZoneDnssecTab {detail} {canWrite} onupdate={handleDetailUpdated} onreload={reloadCurrentZone} />
					{/if}
				</div>
			{:else}
				<div class="card py-12 text-center text-sm text-muted">
					Select a zone from the list or create a new authoritative zone to get started.
				</div>
			{/if}
		</section>
	</div>
{/if}

<CreateZoneModal bind:open={createOpen} configHash={zonesHash} {tsigKeys} oncreated={handleZoneCreated} />
