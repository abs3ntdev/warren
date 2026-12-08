<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { CreateTsigKeyReq, TsigAlgorithm, TsigKeyMeta } from '#lib/types.ts';
	import { copyText, TSIG_ALGORITHMS } from '#lib/zones.ts';

	let {
		keys = [],
		configHash = '',
		canWrite = false,
		onchanged
	}: {
		keys: TsigKeyMeta[];
		configHash?: string;
		canWrite?: boolean;
		onchanged: () => Promise<void>;
	} = $props();

	type SecretMode = 'generate' | 'secret' | 'env' | 'file';

	let name = $state('');
	let algorithm = $state<TsigAlgorithm>('hmac-sha256');
	let mode = $state<SecretMode>('generate');
	let secret = $state('');
	let secretEnv = $state('');
	let secretFile = $state('');

	let busy = $state(false);
	let formError = $state('');
	let conflict = $state(false);
	let generatedBanner = $state<{ name: string; algorithm: string; secret: string } | null>(null);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		if (!canWrite) return;
		formError = '';
		conflict = false;
		const cleanName = name.trim();
		if (!cleanName) {
			formError = 'Key name is required.';
			return;
		}
		const req: CreateTsigKeyReq = {
			...(configHash ? { hash: configHash } : {}),
			name: cleanName,
			algorithm
		};
		if (mode === 'generate') {
			req.generate = true;
		} else if (mode === 'secret') {
			if (!secret.trim()) {
				formError = 'Base64 secret is required.';
				return;
			}
			req.secret = secret.trim();
		} else if (mode === 'env') {
			if (!secretEnv.trim()) {
				formError = 'Environment variable name is required.';
				return;
			}
			req.secret_env = secretEnv.trim();
		} else {
			if (!secretFile.trim()) {
				formError = 'Secret file path is required.';
				return;
			}
			req.secret_file = secretFile.trim();
		}

		busy = true;
		try {
			const res = await api.createTsigKey(req);
			if (res.generated_secret) {
				generatedBanner = {
					name: res.key.name,
					algorithm: res.key.algorithm,
					secret: res.generated_secret
				};
			}
			name = '';
			secret = '';
			secretEnv = '';
			secretFile = '';
			await onchanged();
			app.notify(`Created TSIG key ${res.key.name}`);
		} catch (err) {
			if (err instanceof ApiError && err.conflict) conflict = true;
			formError = errText(err);
			app.notify(formError, 'err');
		} finally {
			busy = false;
		}
	}

	async function remove(k: TsigKeyMeta) {
		if (!canWrite) return;
		if (!confirm(`Delete TSIG key "${k.name}"? Zones referencing it will fail authenticated transfers or updates until updated.`)) return;
		busy = true;
		try {
			await api.deleteTsigKey(k.name);
			if (generatedBanner?.name === k.name) generatedBanner = null;
			await onchanged();
			app.notify(`Deleted TSIG key ${k.name}`);
		} catch (err) {
			app.notify(errText(err), 'err');
		} finally {
			busy = false;
		}
	}

	async function copySecret(text: string) {
		const ok = await copyText(text);
		app.notify(ok ? 'TSIG secret copied to clipboard' : 'Could not copy to clipboard', ok ? 'ok' : 'err');
	}
</script>

<div class="space-y-4">
	{#if generatedBanner}
		<div class="rounded-xl border border-accent/50 bg-accent/10 p-4 space-y-2.5" role="status" data-testid="tsig-generated-banner">
			<div class="flex flex-wrap items-start justify-between gap-2">
				<div>
					<h3 class="text-sm font-semibold text-fg">One-time generated TSIG secret — <span class="font-mono">{generatedBanner.name}</span></h3>
					<p class="text-xs text-muted">
						Copy this base64 secret now to configure your secondary server or DDNS client ({generatedBanner.algorithm}). Secrets are never shown again.
					</p>
				</div>
				<button type="button" class="text-xs text-muted hover:text-fg" onclick={() => (generatedBanner = null)}>Dismiss</button>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<code class="flex-1 overflow-x-auto rounded-lg border border-line bg-panel px-3 py-2 font-mono text-xs text-fg select-all">
					{generatedBanner.secret}
				</code>
				<button type="button" class="btn-primary text-xs" onclick={() => generatedBanner && copySecret(generatedBanner.secret)}>
					Copy secret
				</button>
			</div>
		</div>
	{/if}

	{#if canWrite}
		<form class="card space-y-3" onsubmit={create} data-testid="tsig-create-form">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<h2 class="text-sm font-semibold">Create / generate TSIG key</h2>
					<p class="text-xs text-muted">Used to authenticate AXFR/IXFR transfers, NOTIFY messages, and RFC 2136 dynamic updates.</p>
				</div>
			</div>

			{#if conflict}
				<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
					<span>Configuration changed on disk. Reload before creating a key.</span>
					<button type="button" class="btn py-1 text-xs" onclick={onchanged}>Reload</button>
				</div>
			{:else if formError}
				<p class="rounded-lg border border-block/50 bg-block/10 px-3 py-2 text-xs text-block" role="alert">{formError}</p>
			{/if}

			<div class="grid gap-3 sm:grid-cols-3">
				<label class="block space-y-1">
					<span class="label">Key name</span>
					<input class="input w-full font-mono text-xs" placeholder="secondary-xfer" bind:value={name} disabled={busy} required />
				</label>
				<label class="block space-y-1">
					<span class="label">Algorithm</span>
					<select class="input w-full text-xs" bind:value={algorithm} disabled={busy}>
						{#each TSIG_ALGORITHMS as alg (alg.value)}
							<option value={alg.value}>{alg.label}</option>
						{/each}
					</select>
				</label>
				<label class="block space-y-1">
					<span class="label">Secret source</span>
					<select class="input w-full text-xs" bind:value={mode} disabled={busy}>
						<option value="generate">Auto-generate random 256-bit key</option>
						<option value="secret">Paste base64 secret</option>
						<option value="env">Environment variable</option>
						<option value="file">Secret file path</option>
					</select>
				</label>
			</div>

			{#if mode === 'secret'}
				<label class="block space-y-1">
					<span class="label">Base64 secret</span>
					<input class="input w-full font-mono text-xs" type="password" autocomplete="off" placeholder="Base64-encoded HMAC secret" bind:value={secret} disabled={busy} required />
				</label>
			{:else if mode === 'env'}
				<label class="block space-y-1">
					<span class="label">Environment variable name</span>
					<input class="input w-full font-mono text-xs" placeholder="WARREN_TSIG_XFER_SECRET" bind:value={secretEnv} disabled={busy} required />
				</label>
			{:else if mode === 'file'}
				<label class="block space-y-1">
					<span class="label">Secret file path (0600, base64 contents)</span>
					<input class="input w-full font-mono text-xs" placeholder="/etc/warren/secrets/tsig-xfer.key" bind:value={secretFile} disabled={busy} required />
				</label>
			{:else}
				<p class="text-xs text-muted">
					Warren will generate a cryptographically random 256-bit secret and display it once after creation.
				</p>
			{/if}

			<div class="flex justify-end">
				<button type="submit" class="btn-primary" disabled={busy}>
					{busy ? 'Creating…' : mode === 'generate' ? '+ Generate TSIG key' : '+ Create TSIG key'}
				</button>
			</div>
		</form>
	{/if}

	<div class="card overflow-x-auto p-0">
		<table class="tbl">
			<thead>
				<tr>
					<th>Name</th>
					<th>Algorithm</th>
					<th>Source</th>
					{#if canWrite}<th></th>{/if}
				</tr>
			</thead>
			<tbody>
				{#each keys as k (k.name)}
					<tr>
						<td class="font-mono text-xs font-medium">{k.name}</td>
						<td><span class="chip font-mono bg-panel2 text-fg">{k.algorithm}</span></td>
						<td class="font-mono text-xs text-muted">{k.source}</td>
						{#if canWrite}
							<td class="text-right whitespace-nowrap">
								<button
									type="button"
									class="text-xs text-muted hover:text-block disabled:opacity-40"
									disabled={busy}
									onclick={() => remove(k)}
								>
									delete
								</button>
							</td>
						{/if}
					</tr>
				{:else}
					<tr>
						<td colspan={canWrite ? 4 : 3} class="py-6 text-center text-sm text-muted">
							No TSIG keys configured yet.
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
