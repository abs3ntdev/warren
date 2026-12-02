<script lang="ts">
	import { app, errText } from '#lib/stores.svelte.ts';
	import { mockEnabled } from '#lib/api.ts';
	let username = $state(mockEnabled() ? 'admin' : '');
	let password = $state(mockEnabled() ? 'demo' : '');
	let error = $state('');
	let busy = $state(false);
	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			await app.login(username, password);
		} catch (err) {
			error = errText(err);
		} finally {
			busy = false;
		}
	}
</script>

<div class="flex min-h-screen items-center justify-center p-4">
	<form class="card w-full max-w-sm space-y-4 p-6" onsubmit={submit}>
		<div class="flex items-center gap-3">
			<img src="/favicon.svg" alt="" class="h-9 w-9" />
			<div>
				<h1 class="text-lg font-semibold">warren</h1>
				<p class="text-xs text-muted">Sign in with an API token</p>
			</div>
		</div>
		<label class="block space-y-1"><span class="label">Token name</span><input class="input w-full" autocomplete="username" bind:value={username} required /></label>
		<label class="block space-y-1"><span class="label">Token</span><input class="input w-full" type="password" autocomplete="current-password" bind:value={password} required /></label>
		{#if error}<p class="text-sm text-block">{error}</p>{/if}
		<button class="btn-primary w-full justify-center" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
		{#if mockEnabled()}<p class="text-center text-xs text-muted">Demo mode: any credentials work (token name 'read' is read-only).</p>{/if}
	</form>
</div>
