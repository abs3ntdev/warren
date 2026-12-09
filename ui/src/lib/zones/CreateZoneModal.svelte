<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { DnssecAlgorithm, TsigKeyMeta, ZoneDetailResp, ZoneKind } from '#lib/types.ts';
	import { defaultDnssecConfig, defaultSoa, defaultZoneConfig, DNSSEC_ALGORITHMS, normalizeZoneName } from '#lib/zones.ts';
	import Modal from '#lib/components/Modal.svelte';

	let {
		open = $bindable(false),
		configHash = '',
		tsigKeys = [],
		oncreated
	}: {
		open: boolean;
		configHash?: string;
		tsigKeys?: TsigKeyMeta[];
		oncreated: (detail: ZoneDetailResp) => void;
	} = $props();

	let name = $state('');
	let kind = $state<ZoneKind>('primary');
	let defaultTtl = $state(300);
	let mname = $state('');
	let rname = $state('');
	let mnameTouched = $state(false);
	let rnameTouched = $state(false);
	let primariesText = $state('');
	let primaryTsig = $state('');
	let viewsText = $state('');
	let clientsText = $state('');
	let dnssecEnabled = $state(false);
	let dnssecAlgorithm = $state<DnssecAlgorithm>('ecdsa-p256-sha256');
	let initialBind = $state('');
	let formError = $state('');
	let busy = $state(false);

	function reset() {
		name = '';
		kind = 'primary';
		defaultTtl = 300;
		mname = '';
		rname = '';
		mnameTouched = false;
		rnameTouched = false;
		primariesText = '';
		primaryTsig = '';
		viewsText = '';
		clientsText = '';
		dnssecEnabled = false;
		dnssecAlgorithm = 'ecdsa-p256-sha256';
		initialBind = '';
		formError = '';
		busy = false;
	}

	let wasOpen = false;
	$effect(() => {
		if (open && !wasOpen) {
			reset();
		}
		wasOpen = open;
	});

	function onNameInput(val: string) {
		name = val;
		const clean = normalizeZoneName(val);
		if (!mnameTouched) mname = clean ? `ns1.${clean}.` : '';
		if (!rnameTouched) rname = clean ? `hostmaster.${clean}.` : '';
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const clean = normalizeZoneName(name);
		if (!clean) {
			formError = 'Zone name is required (e.g. home.example.com).';
			return;
		}
		const ttl = Number(defaultTtl);
		if (!Number.isInteger(ttl) || ttl < 0) {
			formError = 'Default TTL must be a non-negative integer.';
			return;
		}

		const zone = defaultZoneConfig(clean, kind);
		zone.default_ttl = ttl;
		zone.views = [...new Set(viewsText.split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean))];
		zone.clients = [...new Set(clientsText.split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean))];

		if (kind === 'primary') {
			const soa = defaultSoa(clean);
			soa.mname = mname.trim() || `ns1.${clean}.`;
			soa.rname = rname.trim() || `hostmaster.${clean}.`;
			zone.soa = soa;
			zone.dnssec = {
				...defaultDnssecConfig(),
				enabled: dnssecEnabled,
				algorithm: dnssecAlgorithm
			};
		} else {
			const primaries = primariesText
				.split(/[\r\n,]+/)
				.map((s) => s.trim())
				.filter(Boolean);
			if (!primaries.length) {
				formError = 'Enter at least one primary server IP[:port].';
				return;
			}
			zone.primaries = primaries;
			zone.primary_tsig = kind === 'secondary' ? primaryTsig.trim() || null : null;
		}

		busy = true;
		try {
			let created = await api.createZone({
				...(configHash ? { hash: configHash } : {}),
				zone
			});
			if (kind === 'primary' && initialBind.trim()) {
				try {
					created = await api.importZone(created.config.name, initialBind, false);
				} catch (impErr) {
					app.notify(`Zone created, but initial BIND import failed: ${errText(impErr)}`, 'err');
					open = false;
					oncreated(created);
					return;
				}
			}
			app.notify(`Created ${kind} zone ${created.config.name}`);
			open = false;
			oncreated(created);
		} catch (err) {
			formError = errText(err);
		} finally {
			busy = false;
		}
	}
</script>

<Modal bind:open title="New authoritative zone" wide>
	<form class="space-y-4" onsubmit={submit}>
		<div class="grid gap-3 sm:grid-cols-[1.5fr_1fr_7rem]">
			<label class="block space-y-1">
				<span class="label">Zone name</span>
				<input
					class="input w-full font-mono text-xs"
					placeholder="home.example.com"
					value={name}
					oninput={(e) => onNameInput(e.currentTarget.value)}
					disabled={busy}
					required
				/>
			</label>
			<label class="block space-y-1">
				<span class="label">Kind</span>
				<select class="input w-full text-xs" bind:value={kind} disabled={busy}>
					<option value="primary">Primary (authoritative)</option>
					<option value="secondary">Secondary (AXFR / IXFR)</option>
					<option value="stub">Stub (NS / SOA delegation)</option>
				</select>
			</label>
			<label class="block space-y-1">
				<span class="label">Default TTL</span>
				<input class="input w-full font-mono text-xs" type="number" min="0" bind:value={defaultTtl} disabled={busy} required />
			</label>
		</div>

		{#if kind === 'primary'}
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="block space-y-1">
					<span class="label">SOA primary NS (MNAME)</span>
					<input
						class="input w-full font-mono text-xs"
						placeholder="ns1.home.example.com."
						bind:value={mname}
						oninput={() => (mnameTouched = true)}
						disabled={busy}
					/>
				</label>
				<label class="block space-y-1">
					<span class="label">SOA hostmaster (RNAME)</span>
					<input
						class="input w-full font-mono text-xs"
						placeholder="hostmaster.home.example.com."
						bind:value={rname}
						oninput={() => (rnameTouched = true)}
						disabled={busy}
					/>
				</label>
			</div>

			<div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-panel2/40 p-3">
				<label class="flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={dnssecEnabled} disabled={busy} />
					<span>Enable DNSSEC signing immediately</span>
				</label>
				{#if dnssecEnabled}
					<select class="input text-xs" aria-label="DNSSEC algorithm" bind:value={dnssecAlgorithm} disabled={busy}>
						{#each DNSSEC_ALGORITHMS as alg (alg.value)}
							<option value={alg.value}>{alg.label}</option>
						{/each}
					</select>
				{/if}
			</div>

			<label class="block space-y-1">
				<span class="label">Initial BIND records (optional)</span>
				<textarea
					class="input w-full font-mono text-xs"
					rows="5"
					placeholder={'@     IN NS  ns1.' + (normalizeZoneName(name) || 'example.com') + '.\nns1   IN A   192.168.0.53\nwww   IN A   192.168.0.80'}
					bind:value={initialBind}
					disabled={busy}
				></textarea>
			</label>
		{:else}
			<label class="block space-y-1">
				<span class="label">Primary servers (one per line: ip[:53] or tls://ip[:853][#sni])</span>
				<textarea
					class="input w-full font-mono text-xs"
					rows="3"
					placeholder={'192.168.0.10:53\ntls://192.168.0.10:853#ns1.example.com'}
					bind:value={primariesText}
					disabled={busy}
					required
				></textarea>
			</label>

			{#if kind === 'secondary'}
				<label class="block space-y-1">
					<span class="label">Primary transfer TSIG key (optional)</span>
					<select class="input w-full text-xs" bind:value={primaryTsig} disabled={busy}>
						<option value="">None</option>
						{#each tsigKeys as k (k.name)}
							<option value={k.name}>{k.name} ({k.algorithm})</option>
						{/each}
					</select>
				</label>
			{/if}
		{/if}

		<div class="grid gap-3 sm:grid-cols-2 border-t border-line pt-3">
			<label class="block space-y-1">
				<span class="label">Views (optional, comma-separated)</span>
				<input
					class="input w-full font-mono text-xs"
					placeholder="lan, vpn"
					bind:value={viewsText}
					disabled={busy}
				/>
			</label>
			<label class="block space-y-1">
				<span class="label">Client CIDRs (optional, comma-separated)</span>
				<input
					class="input w-full font-mono text-xs"
					placeholder="192.168.0.0/16, 10.8.0.0/24"
					bind:value={clientsText}
					disabled={busy}
				/>
			</label>
		</div>

		{#if formError}
			<p class="rounded-lg border border-block/40 bg-block/10 px-3 py-2 text-xs text-block" role="alert">{formError}</p>
		{/if}

		<div class="flex justify-end gap-2 pt-1">
			<button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>Cancel</button>
			<button type="submit" class="btn-primary" disabled={busy}>
				{busy ? 'Creating…' : 'Create zone'}
			</button>
		</div>
	</form>
</Modal>
