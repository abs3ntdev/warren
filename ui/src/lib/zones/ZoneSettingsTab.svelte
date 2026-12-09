<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type {
		ReplicatePeerResp,
		TsigKeyMeta,
		ZoneAclEntry,
		ZoneConfig,
		ZoneDetailResp,
		ZoneNotifyResult,
		ZoneNotifyTarget,
		ZoneSoaConfig
	} from '#lib/types.ts';
	import { defaultSoa } from '#lib/zones.ts';

	let {
		detail,
		tsigKeys = [],
		canWrite = false,
		onupdate,
		onreload
	}: {
		detail: ZoneDetailResp;
		tsigKeys?: TsigKeyMeta[];
		canWrite?: boolean;
		onupdate: (next: ZoneDetailResp) => void;
		onreload: () => Promise<void>;
	} = $props();

	let enabled = $state(true);
	let defaultTtl = $state(300);
	let filePath = $state('');
	let soa = $state<ZoneSoaConfig>(defaultSoa(''));
	let soaTtlStr = $state('');
	let primaries = $state<string[]>([]);
	let primaryTsig = $state('');
	let allowTransfer = $state<{ cidr: string; tsig_key: string }[]>([]);
	let allowUpdate = $state<{ cidr: string; tsig_key: string }[]>([]);
	let alsoNotify = $state<{ addr: string; tsig_key: string }[]>([]);
	let viewsText = $state('');
	let clientsText = $state('');

	let saving = $state(false);
	let transferring = $state(false);
	let notifying = $state(false);
	let notifyResults = $state<ZoneNotifyResult[] | null>(null);
	let saveError = $state('');
	let conflict = $state(false);
	let dirty = $state(false);

	// Replicate to HA peer state (Primary zones)
	let repUseTls = $state(false);
	let repPrimaryAddr = $state('');
	let replicating = $state(false);
	let replicateResult = $state<ReplicatePeerResp | null>(null);
	let replicateError = $state('');

	const isPrimary = $derived(detail.config.kind === 'primary');
	const isSecondary = $derived(detail.config.kind === 'secondary');
	const disabled = $derived(!canWrite || saving);

	function hydrate(d: ZoneDetailResp) {
		const c = d.config;
		enabled = c.enabled;
		defaultTtl = c.default_ttl;
		filePath = c.file ?? '';
		const baseSoa = c.soa ? { ...c.soa } : defaultSoa(c.name);
		soa = baseSoa;
		soaTtlStr = baseSoa.ttl != null ? String(baseSoa.ttl) : '';
		primaries = c.primaries.length ? [...c.primaries] : [''];
		primaryTsig = c.primary_tsig ?? '';
		allowTransfer = c.allow_transfer.map((e) => ({ cidr: e.cidr ?? '', tsig_key: e.tsig_key ?? '' }));
		allowUpdate = c.allow_update.map((e) => ({ cidr: e.cidr ?? '', tsig_key: e.tsig_key ?? '' }));
		alsoNotify = c.also_notify.map((t) => ({ addr: t.addr, tsig_key: t.tsig_key ?? '' }));
		viewsText = (c.views ?? []).join(', ');
		clientsText = (c.clients ?? []).join(', ');
		saveError = '';
		conflict = false;
		dirty = false;
	}

	let syncedKey = $state('');
	let syncedZoneName = $state('');
	$effect(() => {
		const key = `${detail.config.name}|${detail.hash}|${detail.serial}`;
		if (key !== syncedKey) {
			const zoneChanged = detail.config.name !== syncedZoneName;
			syncedKey = key;
			syncedZoneName = detail.config.name;
			notifyResults = null;
			if (zoneChanged) {
				replicateResult = null;
				replicateError = '';
				repUseTls = false;
				repPrimaryAddr = '';
			}
			hydrate(detail);
		}
	});

	function parseCsvList(raw: string): string[] {
		const seen = new Set<string>();
		const out: string[] = [];
		for (const item of raw.split(/[,\r\n]+/)) {
			const trimmed = item.trim();
			if (!trimmed || seen.has(trimmed)) continue;
			seen.add(trimmed);
			out.push(trimmed);
		}
		return out;
	}

	const parsedViews = $derived(parseCsvList(viewsText));
	const parsedClients = $derived(parseCsvList(clientsText));

	function markDirty() {
		dirty = true;
	}

	function cleanAcl(rows: { cidr: string; tsig_key: string }[]): ZoneAclEntry[] {
		return rows
			.map((r) => ({
				cidr: r.cidr.trim() || null,
				tsig_key: r.tsig_key.trim() || null
			}))
			.filter((r) => r.cidr || r.tsig_key);
	}

	function cleanNotify(rows: { addr: string; tsig_key: string }[]): ZoneNotifyTarget[] {
		return rows
			.map((r) => ({
				addr: r.addr.trim(),
				tsig_key: r.tsig_key.trim() || null
			}))
			.filter((r) => r.addr);
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!canWrite) return;
		saveError = '';
		conflict = false;

		if (!Number.isInteger(Number(defaultTtl)) || Number(defaultTtl) < 0) {
			saveError = 'Default TTL must be a non-negative integer.';
			return;
		}
		let parsedSoaTtl: number | null = null;
		if (soaTtlStr.trim() !== '') {
			const n = Number(soaTtlStr.trim());
			if (!Number.isInteger(n) || n < 0) {
				saveError = 'SOA TTL must be a non-negative integer.';
				return;
			}
			parsedSoaTtl = n;
		}

		const cleanPrimaries = primaries.map((p) => p.trim()).filter(Boolean);
		if (!isPrimary && !cleanPrimaries.length) {
			saveError = 'At least one primary server address is required.';
			return;
		}

		const nextZone: ZoneConfig = {
			...structuredClone($state.snapshot(detail.config)),
			enabled,
			default_ttl: Number(defaultTtl),
			file: filePath.trim() || null,
			soa: isPrimary
				? {
						mname: soa.mname.trim(),
						rname: soa.rname.trim(),
						serial: Number(soa.serial),
						refresh: Number(soa.refresh),
						retry: Number(soa.retry),
						expire: Number(soa.expire),
						minimum: Number(soa.minimum),
						ttl: parsedSoaTtl
					}
				: null,
			primaries: isPrimary ? [] : cleanPrimaries,
			primary_tsig: isSecondary ? primaryTsig.trim() || null : null,
			allow_transfer: isPrimary || isSecondary ? cleanAcl(allowTransfer) : [],
			allow_update: isPrimary ? cleanAcl(allowUpdate) : [],
			also_notify: isPrimary ? cleanNotify(alsoNotify) : [],
			views: parseCsvList(viewsText),
			clients: parseCsvList(clientsText)
		};

		saving = true;
		try {
			const updated = await api.updateZone(detail.config.name, {
				hash: detail.hash,
				zone: nextZone
			});
			syncedKey = `${updated.config.name}|${updated.hash}|${updated.serial}`;
			hydrate(updated);
			onupdate(updated);
			app.notify(`Saved settings for ${updated.config.name}`);
		} catch (err) {
			if (err instanceof ApiError && err.conflict) {
				conflict = true;
			}
			saveError = errText(err);
			app.notify(saveError, 'err');
		} finally {
			saving = false;
		}
	}

	async function triggerTransfer() {
		transferring = true;
		try {
			const res = await api.transferZone(detail.config.name);
			app.notify(`Transfer succeeded (serial ${res.serial})`);
			await onreload();
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			transferring = false;
		}
	}

	async function triggerNotify() {
		notifying = true;
		notifyResults = null;
		try {
			const res = await api.notifyZone(detail.config.name);
			notifyResults = res.sent;
			const failed = res.sent.filter((s) => !s.ok).length;
			app.notify(
				res.sent.length === 0
					? 'No also_notify targets configured'
					: failed
						? `NOTIFY sent to ${res.sent.length} target(s), ${failed} failed`
						: `NOTIFY acknowledged by ${res.sent.length} target(s)`,
				failed ? 'err' : 'ok'
			);
			await onreload();
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			notifying = false;
		}
	}

	async function replicateToPeer() {
		if (!canWrite || !isPrimary) return;
		replicating = true;
		replicateError = '';
		replicateResult = null;
		try {
			const primaryAddr = repPrimaryAddr.trim();
			const res = await api.replicateZoneToPeer(detail.config.name, {
				use_tls: repUseTls,
				...(primaryAddr ? { primary_addr: primaryAddr } : {})
			});
			replicateResult = res;
			app.notify(`Replicated ${detail.config.name} to ${res.peer}`);
			await onreload();
		} catch (err) {
			replicateError = errText(err);
			app.notify(replicateError, 'err');
		} finally {
			replicating = false;
		}
	}
</script>

<form class="space-y-5" onsubmit={save}>
	{#if conflict}
		<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
			<span>Configuration changed on the server since this zone was loaded. Reload to fetch the latest state before saving.</span>
			<button type="button" class="btn py-1 text-xs" onclick={onreload}>Reload zone</button>
		</div>
	{:else if saveError}
		<div class="rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-xs text-block" role="alert">
			{saveError}
		</div>
	{/if}

	<!-- General -->
	<section class="space-y-3">
		<h3 class="label">General</h3>
		<div class="grid gap-3 sm:grid-cols-3">
			<label class="flex items-center gap-2 rounded-lg border border-line bg-panel2/40 px-3 py-2 text-sm">
				<input type="checkbox" bind:checked={enabled} onchange={markDirty} {disabled} />
				<span>Zone enabled</span>
			</label>
			<label class="block space-y-1">
				<span class="label">Default TTL (seconds)</span>
				<input class="input w-full font-mono text-xs" type="number" min="0" bind:value={defaultTtl} oninput={markDirty} {disabled} required />
			</label>
			<label class="block space-y-1">
				<span class="label">BIND file path (optional)</span>
				<input class="input w-full font-mono text-xs" placeholder="/etc/warren/zones/example.zone" bind:value={filePath} oninput={markDirty} {disabled} />
			</label>
		</div>
	</section>

	<!-- Split-Horizon Scope (Views & Client CIDRs) -->
	<section class="space-y-3 border-t border-line pt-4" data-testid="zone-scope">
		<div>
			<h3 class="label">Split-horizon scope (Views &amp; Client CIDRs)</h3>
			<p class="text-xs text-muted">
				Limit this zone to specific DNS views or client subnets (e.g. LAN vs VPN). Leave both empty to serve all clients.
			</p>
		</div>
		<div class="grid gap-3 sm:grid-cols-2">
			<label class="block space-y-1">
				<span class="label">Views (comma-separated)</span>
				<input
					class="input w-full font-mono text-xs"
					placeholder="lan, vpn"
					aria-label="Zone views"
					bind:value={viewsText}
					oninput={markDirty}
					{disabled}
				/>
			</label>
			<label class="block space-y-1">
				<span class="label">Client CIDRs (comma-separated)</span>
				<input
					class="input w-full font-mono text-xs"
					placeholder="192.168.0.0/16, 10.8.0.0/24"
					aria-label="Zone client CIDRs"
					bind:value={clientsText}
					oninput={markDirty}
					{disabled}
				/>
			</label>
		</div>
		{#if parsedViews.length || parsedClients.length}
			<div class="flex flex-wrap items-center gap-1.5">
				{#each parsedViews as v (v)}
					<span class="chip bg-purple-500/15 text-purple-400">view:{v}</span>
				{/each}
				{#each parsedClients as cidr (cidr)}
					<span class="chip font-mono bg-cache/15 text-cache">{cidr}</span>
				{/each}
			</div>
		{/if}
	</section>

	{#if isPrimary}
		<!-- SOA -->
		<section class="space-y-3 border-t border-line pt-4">
			<div class="flex items-center justify-between">
				<h3 class="label">SOA (Start of Authority)</h3>
				<span class="text-xs text-muted">Serial auto-increments on record changes</span>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="block space-y-1">
					<span class="label">Primary NS (MNAME)</span>
					<input class="input w-full font-mono text-xs" placeholder="ns1.example.com." bind:value={soa.mname} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Hostmaster (RNAME)</span>
					<input class="input w-full font-mono text-xs" placeholder="hostmaster.example.com." bind:value={soa.rname} oninput={markDirty} {disabled} required />
				</label>
			</div>
			<div class="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
				<label class="block space-y-1">
					<span class="label">Serial</span>
					<input class="input w-full font-mono text-xs" type="number" min="1" bind:value={soa.serial} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Refresh (s)</span>
					<input class="input w-full font-mono text-xs" type="number" min="1" bind:value={soa.refresh} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Retry (s)</span>
					<input class="input w-full font-mono text-xs" type="number" min="1" bind:value={soa.retry} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Expire (s)</span>
					<input class="input w-full font-mono text-xs" type="number" min="1" bind:value={soa.expire} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Minimum (s)</span>
					<input class="input w-full font-mono text-xs" type="number" min="0" bind:value={soa.minimum} oninput={markDirty} {disabled} required />
				</label>
				<label class="block space-y-1">
					<span class="label">SOA TTL (s)</span>
					<input class="input w-full font-mono text-xs" placeholder="default" inputmode="numeric" bind:value={soaTtlStr} oninput={markDirty} {disabled} />
				</label>
			</div>
		</section>
	{:else}
		<!-- Secondary / Stub primaries & sync -->
		<section class="space-y-3 border-t border-line pt-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<h3 class="label">Primary servers</h3>
					<p class="text-xs text-muted">
						Supports <span class="font-mono">ip[:53]</span>, <span class="font-mono">tcp://ip[:53]</span>, or RFC 9103 XoT <span class="font-mono">tls://ip[:853][#sni]</span>.
						{#if detail.sync?.last_sync_unix}
							· Last synced {fmtAgo(detail.sync.last_sync_unix)} ({fmtDateTime(detail.sync.last_sync_unix)})
						{:else}
							· Not synced yet
						{/if}
					</p>
				</div>
				{#if canWrite}
					<button type="button" class="btn text-xs" disabled={transferring} onclick={triggerTransfer}>
						{transferring ? 'Pulling…' : '↻ Pull now (AXFR/IXFR)'}
					</button>
				{/if}
			</div>

			{#if detail.sync?.last_error}
				<div class="rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-xs text-block">
					Last sync error: {detail.sync.last_error}
				</div>
			{/if}

			<div class="space-y-2">
				{#each primaries as _, i (i)}
					<div class="flex gap-2">
						<input
							class="input flex-1 font-mono text-xs"
							placeholder="192.168.0.10:53 or tls://192.168.0.10:853#ns1.example.com (XoT)"
							aria-label="Primary server {i + 1}"
							bind:value={primaries[i]}
							oninput={markDirty}
							{disabled}
						/>
						{#if canWrite && primaries.length > 1}
							<button
								type="button"
								class="btn px-2 text-xs text-muted hover:text-block"
								aria-label="Remove primary server"
								onclick={() => {
									primaries = primaries.filter((_, idx) => idx !== i);
									markDirty();
								}}
								{disabled}
							>
								×
							</button>
						{/if}
					</div>
				{/each}
				{#if canWrite}
					<button
						type="button"
						class="btn py-1 text-xs"
						onclick={() => {
							primaries = [...primaries, ''];
							markDirty();
						}}
						{disabled}
					>
						+ Add primary
					</button>
				{/if}
			</div>

			{#if isSecondary}
				<label class="block max-w-sm space-y-1 pt-1">
					<span class="label">Primary transfer TSIG key (optional)</span>
					<select class="input w-full text-xs" bind:value={primaryTsig} onchange={markDirty} {disabled}>
						<option value="">None (IP-only authentication)</option>
						{#each tsigKeys as k (k.name)}
							<option value={k.name}>{k.name} ({k.algorithm})</option>
						{/each}
						{#if primaryTsig && !tsigKeys.some((k) => k.name === primaryTsig)}
							<option value={primaryTsig}>{primaryTsig} (missing)</option>
						{/if}
					</select>
				</label>
			{/if}
		</section>
	{/if}

	{#if isPrimary || isSecondary}
		<!-- allow_transfer -->
		<section class="space-y-2.5 border-t border-line pt-4">
			<div class="flex items-center justify-between gap-2">
				<div>
					<h3 class="label">Allow transfer (AXFR / IXFR ACL)</h3>
					<p class="text-xs text-muted">Authorize secondaries by client CIDR and/or TSIG key.</p>
				</div>
				{#if canWrite}
					<button
						type="button"
						class="btn py-1 text-xs"
						onclick={() => {
							allowTransfer = [...allowTransfer, { cidr: '', tsig_key: '' }];
							markDirty();
						}}
						{disabled}
					>
						+ Add rule
					</button>
				{/if}
			</div>
			{#if allowTransfer.length}
				<div class="space-y-2">
					{#each allowTransfer as row, i (i)}
						<div class="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
							<input
								class="input font-mono text-xs"
								placeholder="CIDR (e.g. 192.168.0.54/32)"
								aria-label="Allow transfer CIDR"
								bind:value={row.cidr}
								oninput={markDirty}
								{disabled}
							/>
							<select class="input text-xs" aria-label="Allow transfer TSIG key" bind:value={row.tsig_key} onchange={markDirty} {disabled}>
								<option value="">Any / no TSIG key</option>
								{#each tsigKeys as k (k.name)}
									<option value={k.name}>{k.name} ({k.algorithm})</option>
								{/each}
								{#if row.tsig_key && !tsigKeys.some((k) => k.name === row.tsig_key)}
									<option value={row.tsig_key}>{row.tsig_key}</option>
								{/if}
							</select>
							{#if canWrite}
								<button
									type="button"
									class="btn px-2 text-xs text-muted hover:text-block"
									aria-label="Remove allow_transfer rule"
									onclick={() => {
										allowTransfer = allowTransfer.filter((_, idx) => idx !== i);
										markDirty();
									}}
									{disabled}
								>
									×
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else}
				<p class="text-xs text-muted">Zone transfers disabled (no ACL entries).</p>
			{/if}
		</section>
	{/if}

	{#if isPrimary}
		<!-- allow_update (RFC 2136 DDNS) -->
		<section class="space-y-2.5 border-t border-line pt-4">
			<div class="flex items-center justify-between gap-2">
				<div>
					<h3 class="label">Allow dynamic updates (RFC 2136 DDNS)</h3>
					<p class="text-xs text-muted">Permit DHCP servers, certbot, or ExternalDNS to push live updates.</p>
				</div>
				{#if canWrite}
					<button
						type="button"
						class="btn py-1 text-xs"
						onclick={() => {
							allowUpdate = [...allowUpdate, { cidr: '', tsig_key: '' }];
							markDirty();
						}}
						{disabled}
					>
						+ Add rule
					</button>
				{/if}
			</div>
			{#if allowUpdate.length}
				<div class="space-y-2">
					{#each allowUpdate as row, i (i)}
						<div class="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
							<input
								class="input font-mono text-xs"
								placeholder="CIDR (e.g. 192.168.0.1/32)"
								aria-label="Allow update CIDR"
								bind:value={row.cidr}
								oninput={markDirty}
								{disabled}
							/>
							<select class="input text-xs" aria-label="Allow update TSIG key" bind:value={row.tsig_key} onchange={markDirty} {disabled}>
								<option value="">Any / no TSIG key</option>
								{#each tsigKeys as k (k.name)}
									<option value={k.name}>{k.name} ({k.algorithm})</option>
								{/each}
								{#if row.tsig_key && !tsigKeys.some((k) => k.name === row.tsig_key)}
									<option value={row.tsig_key}>{row.tsig_key}</option>
								{/if}
							</select>
							{#if canWrite}
								<button
									type="button"
									class="btn px-2 text-xs text-muted hover:text-block"
									aria-label="Remove allow_update rule"
									onclick={() => {
										allowUpdate = allowUpdate.filter((_, idx) => idx !== i);
										markDirty();
									}}
									{disabled}
								>
									×
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else}
				<p class="text-xs text-muted">Dynamic updates disabled (no ACL entries).</p>
			{/if}
		</section>

		<!-- also_notify -->
		<section class="space-y-2.5 border-t border-line pt-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<h3 class="label">Also notify (RFC 1996)</h3>
					<p class="text-xs text-muted">
						Secondaries notified when the zone serial changes.
						{#if detail.sync?.last_notify_unix}
							Last notified {fmtAgo(detail.sync.last_notify_unix)}.
						{/if}
					</p>
				</div>
				<div class="flex gap-2">
					{#if canWrite && detail.config.also_notify.length}
						<button type="button" class="btn py-1 text-xs" disabled={notifying} onclick={triggerNotify}>
							{notifying ? 'Sending…' : 'Send NOTIFY'}
						</button>
					{/if}
					{#if canWrite}
						<button
							type="button"
							class="btn py-1 text-xs"
							onclick={() => {
								alsoNotify = [...alsoNotify, { addr: '', tsig_key: '' }];
								markDirty();
							}}
							{disabled}
						>
							+ Add target
						</button>
					{/if}
				</div>
			</div>
			{#if alsoNotify.length}
				<div class="space-y-2">
					{#each alsoNotify as row, i (i)}
						<div class="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
							<input
								class="input font-mono text-xs"
								placeholder="192.168.0.54:53"
								aria-label="Notify target address"
								bind:value={row.addr}
								oninput={markDirty}
								{disabled}
							/>
							<select class="input text-xs" aria-label="Notify TSIG key" bind:value={row.tsig_key} onchange={markDirty} {disabled}>
								<option value="">No TSIG key</option>
								{#each tsigKeys as k (k.name)}
									<option value={k.name}>{k.name} ({k.algorithm})</option>
								{/each}
								{#if row.tsig_key && !tsigKeys.some((k) => k.name === row.tsig_key)}
									<option value={row.tsig_key}>{row.tsig_key}</option>
								{/if}
							</select>
							{#if canWrite}
								<button
									type="button"
									class="btn px-2 text-xs text-muted hover:text-block"
									aria-label="Remove notify target"
									onclick={() => {
										alsoNotify = alsoNotify.filter((_, idx) => idx !== i);
										markDirty();
									}}
									{disabled}
								>
									×
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else}
				<p class="text-xs text-muted">No notify targets configured.</p>
			{/if}

			{#if notifyResults}
				<div class="rounded-lg border border-line bg-panel2/50 p-2.5 text-xs space-y-1">
					<div class="font-medium text-fg">NOTIFY results</div>
					{#each notifyResults as nr (nr.addr)}
						<div class="flex items-center justify-between gap-2 font-mono">
							<span>{nr.addr}</span>
							<span class="chip {nr.ok ? 'bg-accent/15 text-accent' : 'bg-block/15 text-block'}">
								{nr.ok ? 'ACK' : (nr.error ?? 'failed')}
							</span>
						</div>
					{/each}
				</div>
			{/if}
		</section>
	{/if}

	{#if canWrite}
		<div class="flex items-center justify-end gap-2 border-t border-line pt-4">
			{#if dirty}
				<button type="button" class="btn" onclick={() => hydrate(detail)} disabled={saving}>Discard</button>
			{/if}
			<button type="submit" class="btn-primary" disabled={saving || !dirty}>
				{saving ? 'Saving…' : 'Save settings'}
			</button>
		</div>
	{/if}
</form>

{#if isPrimary}
	<section class="mt-5 rounded-xl border border-line bg-panel2/40 p-4 space-y-3" data-testid="zone-replicate-peer">
		<div class="flex flex-wrap items-start justify-between gap-2">
			<div>
				<h3 class="label">Replicate to HA peer</h3>
				<p class="text-xs text-muted">
					Provisions a secondary copy of <span class="font-mono text-fg">{detail.config.name}</span> on your HA cluster peer using a shared <span class="font-mono">ha-zone-sync</span> TSIG key, updates transfer ACLs, and triggers NOTIFY.
				</p>
			</div>
			{#if canWrite}
				<button type="button" class="btn-primary text-xs shrink-0" disabled={replicating || saving} onclick={replicateToPeer}>
					{replicating ? 'Replicating…' : 'Replicate to HA peer'}
				</button>
			{/if}
		</div>

		{#if canWrite}
			<div class="grid gap-3 sm:grid-cols-[auto_1fr] sm:items-end">
				<label class="flex items-center gap-2 rounded-lg border border-line bg-panel px-3 py-2 text-xs">
					<input type="checkbox" bind:checked={repUseTls} disabled={replicating} />
					<span>Use TLS (XoT port 853)</span>
				</label>
				<label class="block space-y-1">
					<span class="label">Primary address override (optional)</span>
					<input
						class="input w-full font-mono text-xs"
						placeholder={repUseTls ? `tls://192.168.0.10:853#ns1.${detail.config.name}` : '192.168.0.10:53'}
						aria-label="Replicate primary address override"
						bind:value={repPrimaryAddr}
						disabled={replicating}
					/>
				</label>
			</div>
		{/if}

		{#if replicateError}
			<p class="rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-xs text-block" role="alert">
				{replicateError}
			</p>
		{/if}

		{#if replicateResult}
			<div class="rounded-lg border border-accent/40 bg-accent/5 p-3 text-xs space-y-1.5" data-testid="replicate-peer-result">
				<div class="flex flex-wrap items-center gap-2">
					<span class="font-medium text-fg">Replicated to <span class="font-mono">{replicateResult.peer}</span></span>
					<span class="chip bg-accent/15 text-accent">TSIG: {replicateResult.tsig_key}</span>
					<span class="chip {replicateResult.secondary_created ? 'bg-cache/15 text-cache' : 'bg-panel2 text-muted'}">
						{replicateResult.secondary_created ? 'Secondary created' : 'Secondary updated'}
					</span>
					<span class="chip {replicateResult.notified ? 'bg-accent/15 text-accent' : 'bg-warn/15 text-warn'}">
						{replicateResult.notified ? 'Notified' : 'Notify pending'}
					</span>
				</div>
				<div class="text-muted">
					Primary address: <span class="font-mono text-fg">{replicateResult.primary_addr}</span>
				</div>
			</div>
		{/if}
	</section>
{/if}
