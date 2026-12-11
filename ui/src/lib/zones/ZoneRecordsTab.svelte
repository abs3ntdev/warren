<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { ZoneDetailResp, ZoneRecordView } from '#lib/types.ts';
	import { copyText, downloadText, RECORD_TYPE_MAP, RECORD_TYPES, zoneLabel } from '#lib/zones.ts';
	import Modal from '#lib/components/Modal.svelte';

	let {
		detail,
		canWrite = false,
		onupdate
	}: {
		detail: ZoneDetailResp;
		canWrite?: boolean;
		onupdate: (next: ZoneDetailResp) => void;
	} = $props();

	const AUTO_TYPES = new Set(['SOA', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY']);

	let filter = $state('');
	let typeFilter = $state('');
	let busy = $state(false);
	let formError = $state('');

	let recName = $state('@');
	let recType = $state('A');
	let recValue = $state('');
	let recTtl = $state('');

	const isPrimary = $derived(detail.config.kind === 'primary');
	const editable = $derived(isPrimary && canWrite);
	const activeSpec = $derived(RECORD_TYPE_MAP[recType] ?? RECORD_TYPES[0]);

	const presentTypes = $derived([...new Set(detail.live_records.map((r) => r.rtype.toUpperCase()))].sort());

	const shown = $derived.by(() => {
		const q = filter.trim().toLowerCase();
		const tf = typeFilter.trim().toUpperCase();
		return detail.live_records.filter((r) => {
			if (tf && r.rtype.toUpperCase() !== tf) return false;
			if (!q) return true;
			return (
				r.name.toLowerCase().includes(q) ||
				r.rtype.toLowerCase().includes(q) ||
				r.value.toLowerCase().includes(q)
			);
		});
	});

	function rtypeBadgeClass(rtype: string): string {
		const up = rtype.toUpperCase();
		if (up === 'ANAME') return 'bg-violet/12 text-violet';
		if (AUTO_TYPES.has(up)) return 'bg-panel2 text-muted';
		return 'bg-accent/12 text-accent';
	}

	function canDelete(r: ZoneRecordView): boolean {
		return editable && !AUTO_TYPES.has(r.rtype.toUpperCase());
	}

	async function addRecord(e: SubmitEvent) {
		e.preventDefault();
		if (!editable) return;
		formError = '';
		const name = recName.trim() || '@';
		const value = recValue.trim();
		if (!value) {
			formError = 'Record value is required.';
			return;
		}
		let ttl: number | null = null;
		if (recTtl.trim() !== '') {
			const parsed = Number(recTtl.trim());
			if (!Number.isInteger(parsed) || parsed < 0) {
				formError = 'TTL must be a non-negative integer.';
				return;
			}
			ttl = parsed;
		}
		busy = true;
		try {
			const next = await api.addZoneRecord(detail.config, {
				name,
				rtype: recType,
				ttl,
				value
			});
			onupdate(next);
			recValue = '';
			recTtl = '';
			app.notify(`Added ${recType} record for ${name}`);
		} catch (err) {
			formError = errText(err);
			app.notify(formError, 'err');
		} finally {
			busy = false;
		}
	}

	async function removeRecord(r: ZoneRecordView) {
		if (!canDelete(r)) return;
		if (!confirm(`Delete ${r.name} ${r.rtype} ${r.value} from ${zoneLabel(detail.config)}?`)) return;
		busy = true;
		try {
			const next = await api.deleteZoneRecord(detail.config, {
				name: r.name,
				rtype: r.rtype,
				value: r.value
			});
			onupdate(next);
			app.notify(`Deleted ${r.rtype} record for ${r.name}`);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			busy = false;
		}
	}

	// ---- Export BIND modal ----
	let exportOpen = $state(false);
	let exportLoading = $state(false);
	let exportBind = $state('');
	let exportSerial = $state(0);

	async function openExport() {
		exportOpen = true;
		exportLoading = true;
		exportBind = '';
		try {
			const res = await api.exportZone(detail.config);
			exportBind = res.bind;
			exportSerial = res.serial;
		} catch (err) {
			app.notify(errText(err), 'err');
			exportOpen = false;
		} finally {
			exportLoading = false;
		}
	}

	async function copyExport() {
		const ok = await copyText(exportBind);
		app.notify(ok ? 'BIND zone copied to clipboard' : 'Could not copy to clipboard', ok ? 'ok' : 'err');
	}

	function downloadExport() {
		downloadText(`${detail.config.name}.zone`, exportBind);
	}

	// ---- Import BIND modal ----
	let importOpen = $state(false);
	let importBind = $state('');
	let importReplace = $state(false);
	let importError = $state('');
	let importBusy = $state(false);

	function openImport() {
		importBind = '';
		importReplace = false;
		importError = '';
		importOpen = true;
	}

	async function submitImport(e: SubmitEvent) {
		e.preventDefault();
		if (!importBind.trim()) {
			importError = 'Paste BIND zone records to import.';
			return;
		}
		importBusy = true;
		importError = '';
		try {
			const next = await api.importZone(detail.config, importBind, importReplace);
			onupdate(next);
			importOpen = false;
			app.notify(`Imported BIND records into ${detail.config.name} (serial ${next.serial})`);
		} catch (err) {
			importError = errText(err);
		} finally {
			importBusy = false;
		}
	}
</script>

<div class="space-y-4">
	{#if !isPrimary}
		<div class="rounded-lg border border-line bg-panel2/60 px-3 py-2 text-xs text-muted">
			This is a <span class="font-medium text-fg">{detail.config.kind}</span> zone. Records are synced from the configured primary server{detail.config.primaries.length === 1 ? '' : 's'} and cannot be edited locally.
		</div>
	{/if}

	{#if editable}
		<form class="rounded-xl border border-line bg-panel2/40 p-3 space-y-2.5" onsubmit={addRecord} data-testid="zone-add-record">
			<div class="flex items-center justify-between">
				<span class="label">Quick add record</span>
				<span class="text-xs text-muted">{activeSpec.hint}</span>
			</div>
			<div class="grid gap-2 sm:grid-cols-[1fr_6.5rem_1.8fr_5.5rem_auto]">
				<input
					class="input font-mono text-xs"
					aria-label="Record name"
					placeholder={activeSpec.namePlaceholder ?? '@ or host'}
					bind:value={recName}
					disabled={busy}
				/>
				<select class="input font-mono text-xs" aria-label="Record type" bind:value={recType} disabled={busy}>
					{#each RECORD_TYPES as rt (rt.type)}
						<option value={rt.type}>{rt.type}</option>
					{/each}
				</select>
				<input
					class="input font-mono text-xs"
					aria-label="Record value"
					placeholder={activeSpec.placeholder}
					bind:value={recValue}
					disabled={busy}
					required
				/>
				<input
					class="input font-mono text-xs"
					aria-label="Record TTL"
					placeholder={String(detail.config.default_ttl)}
					inputmode="numeric"
					bind:value={recTtl}
					disabled={busy}
				/>
				<button type="submit" class="btn-primary justify-center" disabled={busy}>+ Add</button>
			</div>
			{#if formError}
				<p class="text-xs text-block" role="alert">{formError}</p>
			{/if}
		</form>
	{/if}

	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex flex-wrap items-center gap-2">
			<input class="input w-56 text-xs" placeholder="Filter name, type, value…" aria-label="Filter records" bind:value={filter} />
			<select class="input text-xs" aria-label="Filter by record type" bind:value={typeFilter}>
				<option value="">All types ({detail.live_records.length})</option>
				{#each presentTypes as t (t)}
					<option value={t}>{t}</option>
				{/each}
			</select>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if editable}
				<button type="button" class="btn text-xs" onclick={openImport}>Import BIND</button>
			{/if}
			<button type="button" class="btn text-xs" onclick={openExport}>Export BIND</button>
		</div>
	</div>

	<div class="overflow-x-auto rounded-xl border border-line bg-panel">
		<table class="tbl">
			<thead>
				<tr>
					<th>Name</th>
					<th>Type</th>
					<th class="text-right">TTL</th>
					<th>Value</th>
					{#if editable}<th></th>{/if}
				</tr>
			</thead>
			<tbody>
				{#each shown as r, i (`${r.name}|${r.rtype}|${r.value}|${i}`)}
					<tr>
						<td class="font-mono text-xs whitespace-nowrap">{r.name}</td>
						<td>
							<span
								class="chip font-mono {rtypeBadgeClass(r.rtype)}"
								title={r.rtype.toUpperCase() === 'ANAME' ? 'Apex alias / CNAME flattening (A/AAAA)' : undefined}
							>
								{r.rtype}
							</span>
						</td>
						<td class="text-right font-mono text-xs tabular-nums text-muted">{r.ttl}</td>
						<td class="max-w-md break-all font-mono text-xs">{r.value}</td>
						{#if editable}
							<td class="text-right whitespace-nowrap">
								{#if canDelete(r)}
									<button
										type="button"
										class="text-xs text-muted hover:text-block disabled:opacity-40"
										disabled={busy}
										onclick={() => removeRecord(r)}
									>
										delete
									</button>
								{:else}
									<span class="text-[11px] text-muted" title="Managed automatically">auto</span>
								{/if}
							</td>
						{/if}
					</tr>
				{:else}
					<tr>
						<td colspan={editable ? 5 : 4} class="py-6 text-center text-sm text-muted">
							{filter || typeFilter ? 'No records match the current filter.' : 'No records in this zone yet.'}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>

<Modal bind:open={exportOpen} title="Export BIND — {zoneLabel(detail.config)}" wide>
	{#if exportLoading}
		<p class="text-sm text-muted">Exporting zone…</p>
	{:else}
		<div class="space-y-3">
			<div class="flex items-center justify-between text-xs text-muted">
				<span>Serial <span class="font-mono text-fg">{exportSerial}</span></span>
				<div class="flex gap-2">
					<button type="button" class="btn text-xs" onclick={copyExport}>Copy</button>
					<button type="button" class="btn-primary text-xs" onclick={downloadExport}>Download .zone</button>
				</div>
			</div>
			<pre class="max-h-[55vh] overflow-auto rounded-lg border border-line bg-panel2 p-3 font-mono text-xs whitespace-pre">{exportBind}</pre>
		</div>
	{/if}
</Modal>

<Modal bind:open={importOpen} title="Import BIND — {zoneLabel(detail.config)}" wide>
	<form class="space-y-3" onsubmit={submitImport}>
		<p class="text-xs text-muted">
			Paste BIND zone-file records (supports <span class="font-mono">$ORIGIN</span>, <span class="font-mono">$TTL</span>, relative or FQDN owner names).
		</p>
		<textarea
			class="input w-full font-mono text-xs"
			rows="12"
			placeholder={'$TTL 300\nwww    IN A     192.168.0.80\nmail   IN A     192.168.0.85\n@      IN MX    10 mail.' + detail.config.name + '.'}
			bind:value={importBind}
			disabled={importBusy}
			required
		></textarea>
		<label class="flex items-center gap-2 text-sm">
			<input type="checkbox" bind:checked={importReplace} disabled={importBusy} />
			<span>Replace all existing non-SOA records (unchecked merges into existing records)</span>
		</label>
		{#if importError}
			<p class="rounded-lg border border-block/40 bg-block/10 px-3 py-2 text-xs text-block" role="alert">{importError}</p>
		{/if}
		<div class="flex justify-end gap-2 pt-1">
			<button type="button" class="btn" onclick={() => (importOpen = false)} disabled={importBusy}>Cancel</button>
			<button type="submit" class="btn-primary" disabled={importBusy}>{importBusy ? 'Importing…' : 'Import records'}</button>
		</div>
	</form>
</Modal>
