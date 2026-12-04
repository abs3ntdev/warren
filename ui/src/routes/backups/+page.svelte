<script lang="ts">
	import { ApiError, mockEnabled } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { downloadBackup, previewBackup, readBackup, restoreBackup, type BackupPreview, type PortableBackup } from '#lib/backups.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let backup = $state<PortableBackup | null>(null);
	let preview = $state<BackupPreview | null>(null);
	let filename = $state('');
	let busy = $state(false);
	let confirmed = $state(false);
	let error = $state('');
	let restored = $state(false);
	let stale = $state(false);
	const admin = $derived(app.role === 'admin');

	async function download() {
		if (!admin || busy) return;
		busy = true;
		error = '';
		try { await downloadBackup(); app.notify('Configuration backup downloaded'); }
		catch (e) { error = errText(e); }
		finally { busy = false; }
	}
	async function choose(event: Event) {
		if (!admin || busy) return;
		const file = (event.target as HTMLInputElement).files?.[0];
		backup = preview = null;
		confirmed = restored = stale = false;
		error = '';
		filename = file?.name ?? '';
		if (!file) return;
		busy = true;
		try { backup = await readBackup(file); preview = await previewBackup(backup); }
		catch (e) { error = errText(e); }
		finally { busy = false; }
	}
	async function refreshPreview() {
		if (!admin || busy || !backup) return;
		busy = true;
		error = '';
		confirmed = false;
		try { preview = await previewBackup(backup); stale = false; }
		catch (e) { preview = null; error = errText(e); }
		finally { busy = false; }
	}
	async function restore() {
		if (!admin || busy || !backup || !preview || !confirmed || stale) return;
		busy = true;
		error = '';
		try {
			await restoreBackup(backup, preview.hash, preview.candidate_hash);
			restored = true;
			confirmed = false;
			preview = null;
			app.notify('Configuration restored. Existing synchronization policy applies');
		} catch (e) {
			if (e instanceof ApiError && e.conflict) {
				stale = true;
				confirmed = false;
				error = `${errText(e)} Review a fresh preview before trying again.`;
			} else { error = errText(e); }
		} finally { busy = false; }
	}
</script>

<PageHeader title="Backups" sub="Recover portable DNS configuration without replacing this node’s identity. Preview every change before restoring." />

<div class="backup-scope panel">
	<div class="scope-label">Configuration-only · version 1 · JSON</div>
	<h2>Portable configuration, not a full recovery image</h2>
	<p>Includes resolver and cache policies, upstreams, forwarders, rewrites and views, complete group definitions with client networks and schedules, and reviewed HTTP(S) list definitions. Arrays and selected settings are replaced, not appended. Portable lists merge by name.</p>
	<div class="scope-grid">
		<div><h3>Stays on this node</h3><p>Authentication, listeners, TLS identity, paths, cluster settings and local.jsonc overrides.</p></div>
		<div><h3>Back up separately</h3><p>Plugin modules and pins, plugin settings and secrets, provider connections, alerts, local list/service/catalog files, databases, cache contents and history.</p></div>
	</div>
	<p class="muted">Restore follows your existing cluster synchronization policy. In automatic mode, shared changes may propagate to peers. Review this network’s IP ranges, resolver destinations and schedules before confirming.</p>
	<p class="muted">Backups contain hostnames, IP addresses and URL paths that may be sensitive. Store them securely. List URLs with credentials, query strings or fragments and file-backed lists are omitted. Group references to omitted lists or plugins require those dependencies on the destination.</p>
</div>

{#if mockEnabled()}
	<p class="notice">Demo mode: backup actions are unavailable and never contact the real server. Turn off demo mode to export or restore configuration.</p>
{/if}
{#if !admin}
	<p class="notice" role="status">Administrator access is required to export, preview or restore backups. Read-only access cannot download configuration.</p>
{/if}
{#if error}<div class="error" role="alert">{error}</div>{/if}
{#if restored}<div class="notice" role="status">Configuration restored. Existing cluster synchronization policy applies and may propagate shared changes to peers. For rollback, use the existing configuration snapshots in Operations.</div>{/if}

<div class="backup-columns">
	<section class="panel" aria-labelledby="export-heading">
		<h2 id="export-heading">Export configuration</h2>
		<p>Download a versioned JSON file. Authentication, plugin secrets and node-local settings are excluded. Review the included destinations and private network data before sharing.</p>
		<button class="btn" disabled={!admin || busy} onclick={download}>Download configuration backup</button>
	</section>
	<section class="panel" aria-labelledby="upload-heading">
		<h2 id="upload-heading">1. Choose a backup</h2>
		<p>JSON only, up to 1 MiB. Choosing a file validates it and builds a preview. It never applies changes.</p>
		<label for="backup-file">Configuration backup file</label>
		<input id="backup-file" type="file" accept="application/json,.json" disabled={!admin || busy} onchange={choose} />
		{#if filename}<p class="filename">{filename}</p>{/if}
		{#if busy}<p role="status">Processing backup…</p>{/if}
	</section>
</div>

{#if preview}
	<section class="panel preview" aria-labelledby="preview-heading">
		<h2 id="preview-heading">2. Review changes</h2>
		<p>Preview revision <code>{preview.hash}</code>. No changes have been applied.</p>
		<ul class="warnings">{#each preview.warnings as warning}<li>{warning}</li>{/each}</ul>
		<div class="scope-grid">
			<div><h3>Included</h3><ul>{#each preview.included as item}<li>{item}</li>{/each}</ul></div>
			<div><h3>Excluded and preserved</h3><ul>{#each preview.excluded as item}<li>{item}</li>{/each}</ul></div>
		</div>
		{#if preview.changes.length === 0}<p class="notice">No shared configuration changes. Nothing needs restoring.</p>{/if}
		{#each preview.changes as change}
			<article class="section-diff">
				<h3>{change.section}</h3>
				<div class="scope-grid">
					<div><h4>Current</h4><textarea readonly rows="12" aria-label={`Current ${change.section}`} value={JSON.stringify(change.before, null, 2)}></textarea></div>
					<div><h4>After restore</h4><textarea readonly rows="12" aria-label={`After restore ${change.section}`} value={JSON.stringify(change.after, null, 2)}></textarea></div>
				</div>
			</article>
		{/each}
		<div class="confirm-area">
			<h2>3. Confirm restore</h2>
			<p>Existing revision snapshots remain available for rollback. Your configured cluster synchronization may propagate these shared changes to peers.</p>
			<label class="confirm-label"><input type="checkbox" bind:checked={confirmed} disabled={!admin || busy || stale || preview.changes.length === 0} /> I reviewed the changes, exclusions and possible peer propagation and want to replace the included configuration.</label>
			<div class="restore-actions">
				<button class="btn-danger" disabled={!admin || busy || !confirmed || stale || preview.changes.length === 0} onclick={restore}>Restore configuration</button>
				<button class="btn" disabled={!admin || busy} onclick={refreshPreview}>Refresh preview</button>
			</div>
		</div>
	</section>
{/if}

<style>
	.panel { background: var(--color-panel); padding: 1.25rem; border: 1px solid var(--color-line); border-radius: .75rem; min-width: 0; }
	.backup-scope { border-top: 3px solid var(--color-accent); margin-bottom: 1.25rem; }
	.scope-label { font-family: var(--font-mono, monospace); font-size: .75rem; color: var(--color-muted); margin-bottom: .65rem; }
	h2 { font-size: 1.1rem; font-weight: 650; margin: 0 0 .65rem; }
	h3, h4 { font-weight: 600; margin-bottom: .45rem; }
	h3 { font-size: .9rem; }
	h4 { font-size: .8rem; color: var(--color-muted); }
	p { font-size: .875rem; line-height: 1.6; margin: .5rem 0 1rem; }
	.scope-grid, .backup-columns { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.25rem; }
	.scope-grid > div { min-width: 0; }
	.backup-columns { margin-bottom: 1.25rem; }
	.muted { color: var(--color-muted); }
	.notice, .error { padding: .9rem 1rem; border: 1px solid var(--color-line); border-radius: .5rem; margin: 1rem 0; font-size: .875rem; }
	.error { color: var(--color-block); border-color: var(--color-block); overflow-wrap: anywhere; }
	label { display: block; font-size: .875rem; font-weight: 500; margin-bottom: .5rem; }
	input[type=file] { max-width: 100%; font-size: .875rem; }
	.filename { overflow-wrap: anywhere; font-family: var(--font-mono, monospace); }
	ul { font-size: .85rem; line-height: 1.65; padding-left: 1.15rem; list-style: disc; }
	.warnings { border-left: 3px solid var(--color-accent); padding-left: 1.5rem; margin: 1rem 0 1.5rem; }
	.section-diff { border-top: 1px solid var(--color-line); margin-top: 1.25rem; padding-top: 1rem; }
	textarea { width: 100%; font-family: var(--font-mono); resize: vertical; font-size: .75rem; line-height: 1.6; max-height: 22rem; overflow: auto; padding: .8rem; border: 1px solid var(--color-line); border-radius: .4rem; }
	code { overflow-wrap: anywhere; }
	.confirm-area { border-top: 1px solid var(--color-line); margin-top: 1.5rem; padding-top: 1.25rem; }
	.confirm-label { display: flex; align-items: flex-start; gap: .6rem; line-height: 1.6; }
	.confirm-label input { margin-top: .3rem; flex-shrink: 0; }
	.restore-actions { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: 1rem; }
	button:disabled { opacity: .5; cursor: not-allowed; }
	@media (max-width: 700px) { .scope-grid, .backup-columns { grid-template-columns: minmax(0, 1fr); } .panel { padding: 1rem; } .preview, .backup-columns { margin-bottom: 6rem; } }
</style>
