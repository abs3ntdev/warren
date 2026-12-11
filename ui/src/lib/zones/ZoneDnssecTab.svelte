<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { DnssecAlgorithm, DnssecKeyRole, ZoneConfig, ZoneDetailResp, ZoneDnssecStatus } from '#lib/types.ts';
	import { copyText, digestTypeLabel, DNSSEC_ALGORITHMS, dnssecAlgorithmLabel, zoneKey, zoneLabel } from '#lib/zones.ts';
	import Modal from '#lib/components/Modal.svelte';

	let {
		detail,
		canWrite = false,
		onupdate,
		onreload
	}: {
		detail: ZoneDetailResp;
		canWrite?: boolean;
		onupdate: (next: ZoneDetailResp) => void;
		onreload: () => Promise<void>;
	} = $props();

	let enabled = $state(false);
	let algorithm = $state<DnssecAlgorithm>('ecdsa-p256-sha256');
	let nsec3 = $state(true);
	let nsec3Iterations = $state(0);
	let nsec3SaltLen = $state(8);
	let sigValidityDays = $state(30);
	let resignBeforeDays = $state(7);
	let keyDir = $state('');

	let saving = $state(false);
	let actionBusy = $state(false);
	let saveError = $state('');
	let conflict = $state(false);
	let dirty = $state(false);

	let rolloverModalOpen = $state(false);
	let rolloverKind = $state<DnssecKeyRole>('zsk');

	const disabled = $derived(!canWrite || saving);
	const status = $derived<ZoneDnssecStatus | null>(detail.dnssec);

	function hydrate(d: ZoneDetailResp) {
		const c = d.config.dnssec;
		enabled = c.enabled;
		algorithm = c.algorithm;
		nsec3 = c.nsec3;
		nsec3Iterations = c.nsec3_iterations;
		nsec3SaltLen = c.nsec3_salt_len;
		sigValidityDays = c.sig_validity_days;
		resignBeforeDays = c.resign_before_days;
		keyDir = c.key_dir ?? '';
		saveError = '';
		conflict = false;
		dirty = false;
	}

	let syncedKey = $state('');
	$effect(() => {
		const key = `${zoneKey(detail.config)}|${detail.hash}|${detail.config.dnssec.enabled}|${detail.config.dnssec.algorithm}`;
		if (key !== syncedKey) {
			syncedKey = key;
			hydrate(detail);
		}
	});

	function markDirty() {
		dirty = true;
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!canWrite) return;
		saveError = '';
		conflict = false;
		if (sigValidityDays < 1 || resignBeforeDays < 0 || resignBeforeDays >= sigValidityDays) {
			saveError = 'Re-sign threshold must be less than signature validity days.';
			return;
		}
		const nextZone: ZoneConfig = {
			...structuredClone($state.snapshot(detail.config)),
			dnssec: {
				enabled,
				algorithm,
				nsec3,
				nsec3_iterations: Number(nsec3Iterations),
				nsec3_salt_len: Number(nsec3SaltLen),
				sig_validity_days: Number(sigValidityDays),
				resign_before_days: Number(resignBeforeDays),
				key_dir: keyDir.trim() || null
			}
		};
		saving = true;
		try {
			const updated = await api.updateZone(detail.config, {
				hash: detail.hash,
				zone: nextZone
			});
			syncedKey = `${zoneKey(updated.config)}|${updated.hash}|${updated.config.dnssec.enabled}|${updated.config.dnssec.algorithm}`;
			hydrate(updated);
			onupdate(updated);
			app.notify(
				updated.config.dnssec.enabled
					? `DNSSEC saved for ${updated.config.name}`
					: `DNSSEC disabled for ${updated.config.name}`
			);
		} catch (err) {
			if (err instanceof ApiError && err.conflict) conflict = true;
			saveError = errText(err);
			app.notify(saveError, 'err');
		} finally {
			saving = false;
		}
	}

	async function resignNow() {
		if (!canWrite) return;
		actionBusy = true;
		try {
			const nextStatus = await api.signZone(detail.config);
			onupdate({ ...detail, dnssec: nextStatus });
			await onreload();
			app.notify(`Re-signed ${detail.config.name}`);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			actionBusy = false;
		}
	}

	function promptRollover(kind: DnssecKeyRole) {
		rolloverKind = kind;
		rolloverModalOpen = true;
	}

	async function confirmRollover() {
		if (!canWrite) return;
		actionBusy = true;
		try {
			const nextStatus = await api.rolloverZoneDnssec(detail.config, rolloverKind);
			onupdate({ ...detail, dnssec: nextStatus });
			rolloverModalOpen = false;
			await onreload();
			app.notify(
				rolloverKind === 'ksk'
					? `KSK rollover started for ${detail.config.name}. Copy the new DS record to your registrar.`
					: `ZSK rollover completed for ${detail.config.name}.`
			);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			actionBusy = false;
		}
	}

	async function copyDs(text: string, label: string) {
		const ok = await copyText(text);
		app.notify(ok ? `Copied ${label}` : 'Could not copy to clipboard', ok ? 'ok' : 'err');
	}

	function keyStateClass(state: string): string {
		if (state === 'active') return 'bg-ok/12 text-ok';
		if (state === 'published') return 'bg-cache/12 text-cache';
		return 'bg-warn/12 text-warn';
	}
</script>

<div class="space-y-6">
	<!-- DNSSEC configuration form -->
	<form class="space-y-4" onsubmit={save}>
		{#if conflict}
			<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
				<span>Configuration changed since this zone was loaded. Reload before saving DNSSEC changes.</span>
				<button type="button" class="btn py-1 text-xs" onclick={onreload}>Reload zone</button>
			</div>
		{:else if saveError}
			<div class="rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-xs text-block" role="alert">
				{saveError}
			</div>
		{/if}

		<div class="flex flex-wrap items-center justify-between gap-3">
			<label class="flex items-center gap-2.5 text-sm font-medium">
				<input type="checkbox" bind:checked={enabled} onchange={markDirty} {disabled} />
				<span>Enable DNSSEC online signing</span>
			</label>
			{#if status?.enabled}
				<span class="chip {status.needs_resign ? 'bg-warn/12 text-warn' : 'bg-ok/12 text-ok'}">
					{status.needs_resign ? 'Re-sign needed' : status.sig_expiration ? 'Signed' : 'Enabled (unsigned)'}
				</span>
			{:else}
				<span class="chip bg-panel2 text-muted">DNSSEC off</span>
			{/if}
		</div>

		<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
			<label class="block space-y-1">
				<span class="label">Algorithm</span>
				<select class="input w-full text-xs" bind:value={algorithm} onchange={markDirty} {disabled}>
					{#each DNSSEC_ALGORITHMS as alg (alg.value)}
						<option value={alg.value}>{alg.label} · {alg.rfc}</option>
					{/each}
				</select>
			</label>
			<label class="block space-y-1">
				<span class="label">Denial of existence</span>
				<select
					class="input w-full text-xs"
					value={nsec3 ? 'nsec3' : 'nsec'}
					onchange={(e) => {
						nsec3 = e.currentTarget.value === 'nsec3';
						markDirty();
					}}
					{disabled}
				>
					<option value="nsec3">NSEC3 (hashed, prevents zone walking)</option>
					<option value="nsec">NSEC (classic)</option>
				</select>
			</label>
			<label class="block space-y-1">
				<span class="label">Key directory (optional)</span>
				<input class="input w-full font-mono text-xs" placeholder="state_dir/dnssec/<zone>" bind:value={keyDir} oninput={markDirty} {disabled} />
			</label>
		</div>

		<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
			{#if nsec3}
				<label class="block space-y-1">
					<span class="label">NSEC3 iterations</span>
					<input class="input w-full font-mono text-xs" type="number" min="0" max="150" bind:value={nsec3Iterations} oninput={markDirty} {disabled} />
				</label>
				<label class="block space-y-1">
					<span class="label">NSEC3 salt length (bytes)</span>
					<input class="input w-full font-mono text-xs" type="number" min="0" max="64" bind:value={nsec3SaltLen} oninput={markDirty} {disabled} />
				</label>
			{/if}
			<label class="block space-y-1">
				<span class="label">Signature validity (days)</span>
				<input class="input w-full font-mono text-xs" type="number" min="1" max="365" bind:value={sigValidityDays} oninput={markDirty} {disabled} />
			</label>
			<label class="block space-y-1">
				<span class="label">Re-sign before expiry (days)</span>
				<input class="input w-full font-mono text-xs" type="number" min="0" max="180" bind:value={resignBeforeDays} oninput={markDirty} {disabled} />
			</label>
		</div>

		{#if canWrite}
			<div class="flex items-center justify-end gap-2">
				{#if dirty}
					<button type="button" class="btn" onclick={() => hydrate(detail)} disabled={saving}>Discard</button>
				{/if}
				<button type="submit" class="btn-primary" disabled={saving || !dirty}>
					{saving ? 'Saving…' : 'Save DNSSEC settings'}
				</button>
			</div>
		{/if}
	</form>

	<!-- Live signing status, DS records, keys & rollover actions -->
	{#if status && status.enabled}
		<div class="space-y-5 border-t border-line pt-5">
			<!-- Signature validity + actions -->
			<div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-panel2/40 p-3.5">
				<div class="space-y-1">
					<div class="flex items-center gap-2">
						<span class="label">Signature validity window</span>
						{#if status.needs_resign}
							<span class="chip bg-warn/15 text-warn">Needs re-sign</span>
						{/if}
					</div>
					{#if status.sig_inception && status.sig_expiration}
						<p class="font-mono text-xs text-fg">
							{fmtDateTime(status.sig_inception)} → {fmtDateTime(status.sig_expiration)}
							<span class="ml-1.5 font-sans text-muted">(expires {fmtAgo(status.sig_expiration)})</span>
						</p>
					{:else}
						<p class="text-xs text-muted">Zone has not been signed yet.</p>
					{/if}
				</div>
				{#if canWrite}
					<div class="flex flex-wrap gap-2">
						<button type="button" class="btn text-xs" disabled={actionBusy} onclick={resignNow}>
							{actionBusy ? 'Working…' : 'Re-sign now'}
						</button>
						<button type="button" class="btn text-xs" disabled={actionBusy} onclick={() => promptRollover('zsk')}>
							Roll ZSK
						</button>
						<button type="button" class="btn text-xs" disabled={actionBusy} onclick={() => promptRollover('ksk')}>
							Roll KSK
						</button>
					</div>
				{/if}
			</div>

			<!-- Registrar DS records -->
			<section class="space-y-2.5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h3 class="label">Registrar DS records</h3>
						<p class="text-xs text-muted">Publish at your parent zone / domain registrar to establish the DNSSEC chain of trust.</p>
					</div>
					{#if status.ds_records.length > 1}
						<button
							type="button"
							class="btn py-1 text-xs"
							onclick={() => copyDs(status.ds_records.map((d) => d.bind_record).join('\n'), 'all DS records')}
						>
							Copy all DS
						</button>
					{/if}
				</div>

				{#if status.ds_records.length}
					<div class="space-y-2">
						{#each status.ds_records as ds (`${ds.key_tag}-${ds.digest_type}-${ds.digest_hex}`)}
							<div class="rounded-lg border border-line bg-panel2/50 p-3 space-y-1.5">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="flex flex-wrap items-center gap-2 text-xs">
										<span class="chip bg-accent/15 text-accent">{digestTypeLabel(ds.digest_type)}</span>
										<span class="font-mono text-muted">Key tag {ds.key_tag}</span>
										<span class="font-mono text-muted">{dnssecAlgorithmLabel(ds.algorithm)}</span>
									</div>
									<button
										type="button"
										class="btn py-1 text-xs"
										onclick={() => copyDs(ds.bind_record, `DS (${digestTypeLabel(ds.digest_type)})`)}
									>
										Copy DS
									</button>
								</div>
								<pre class="overflow-x-auto font-mono text-xs text-fg whitespace-pre-wrap break-all">{ds.bind_record}</pre>
							</div>
						{/each}
					</div>
				{:else}
					<p class="text-xs text-muted">No DS records generated yet. Click Re-sign now to generate keys and DS records.</p>
				{/if}
			</section>

			<!-- Keys table -->
			<section class="space-y-2.5">
				<h3 class="label">Signing keys ({status.keys.length})</h3>
				<div class="overflow-x-auto rounded-xl border border-line bg-panel">
					<table class="tbl">
						<thead>
							<tr>
								<th>Key Tag</th>
								<th>Role</th>
								<th>State</th>
								<th>Algorithm</th>
								<th class="text-right">Flags</th>
								<th>Created</th>
							</tr>
						</thead>
						<tbody>
							{#each status.keys as k (`${k.key_tag}-${k.role}-${k.created_at_unix}`)}
								<tr>
									<td class="font-mono text-xs font-medium">{k.key_tag}</td>
									<td>
										<span class="chip uppercase {k.role === 'ksk' ? 'bg-violet/12 text-violet' : 'bg-panel2 text-fg'}">
											{k.role}
										</span>
									</td>
									<td>
										<span class="chip {keyStateClass(k.state)}">{k.state}</span>
									</td>
									<td class="font-mono text-xs text-muted">{dnssecAlgorithmLabel(k.algorithm)}</td>
									<td class="text-right font-mono text-xs tabular-nums text-muted">{k.flags}</td>
									<td class="text-xs text-muted">{fmtAgo(k.created_at_unix)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="6" class="py-4 text-center text-xs text-muted">No keys created yet.</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</section>
		</div>
	{/if}
</div>

<Modal bind:open={rolloverModalOpen} title="Confirm {rolloverKind.toUpperCase()} rollover">
	<div class="space-y-3 text-sm">
		{#if rolloverKind === 'zsk'}
			<p>
				Rolling the <strong>ZSK (Zone Signing Key)</strong> generates a new ZSK for
				<span class="font-mono">{zoneLabel(detail.config)}</span>, moves the previous active ZSK to <span class="font-mono">retiring</span>,
				and re-signs the zone.
			</p>
			<p class="text-xs text-muted">No registrar DS record update is required for a ZSK rollover.</p>
		{:else}
			<p>
				Rolling the <strong>KSK (Key Signing Key)</strong> generates a new KSK for
				<span class="font-mono">{zoneLabel(detail.config)}</span>, marks the previous KSK as <span class="font-mono">retiring</span>,
				and publishes new <span class="font-mono">DS</span> records.
			</p>
			<p class="rounded-lg border border-warn/50 bg-warn/10 p-2.5 text-xs text-warn">
				Important: After rolling the KSK, copy the new DS record to your domain registrar before removing the old DS record to prevent DNSSEC validation failures.
			</p>
		{/if}
		<div class="flex justify-end gap-2 pt-2">
			<button type="button" class="btn" onclick={() => (rolloverModalOpen = false)} disabled={actionBusy}>Cancel</button>
			<button type="button" class="btn-primary" onclick={confirmRollover} disabled={actionBusy}>
				{actionBusy ? 'Rolling…' : `Roll ${rolloverKind.toUpperCase()}`}
			</button>
		</div>
	</div>
</Modal>
