<script lang="ts">
	import { app, errText } from '#lib/stores.svelte.ts';
	import { mockEnabled } from '#lib/api.ts';
	let mode = $state<'login' | 'token'>('login');
	let username = $state(mockEnabled() ? 'admin' : '');
	let password = $state(mockEnabled() ? 'demo' : '');
	let token = $state('');
	let error = $state('');
	let busy = $state(false);
	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			if (mode === 'login') await app.login(username, password);
			else await app.useToken(token);
		} catch (err) {
			error = errText(err);
		} finally {
			busy = false;
		}
	}
	function switchMode(m: 'login' | 'token') {
		mode = m;
		error = '';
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
		<div class="grid grid-cols-2 gap-1 rounded-lg border border-line p-1 text-sm" role="tablist">
			<button type="button" role="tab" aria-selected={mode === 'login'} class="rounded-md py-1 {mode === 'login' ? 'bg-panel2 font-medium' : 'text-muted'}" onclick={() => switchMode('login')}>Session login</button>
			<button type="button" role="tab" aria-selected={mode === 'token'} class="rounded-md py-1 {mode === 'token' ? 'bg-panel2 font-medium' : 'text-muted'}" onclick={() => switchMode('token')}>Paste API token</button>
		</div>
		{#if mode === 'login'}
			<label class="block space-y-1"><span class="label">Token name</span><input class="input w-full" autocomplete="username" bind:value={username} required /></label>
			<label class="block space-y-1"><span class="label">Token</span><input class="input w-full" type="password" autocomplete="current-password" bind:value={password} required /></label>
		{:else}
			<label class="block space-y-1"
				><span class="label">API token</span><input class="input w-full font-mono" type="password" autocomplete="off" placeholder="sent as Authorization: Bearer …" bind:value={token} required /></label
			>
			<p class="text-xs text-muted">Used directly as the bearer (no session, no expiry). Kept in this browser until you sign out.</p>
		{/if}
		{#if error}<p class="text-sm text-block">{error}</p>{/if}
		<button class="btn-primary w-full justify-center" disabled={busy}>{busy ? 'Signing in…' : mode === 'login' ? 'Sign in' : 'Use token'}</button>
		{#if mockEnabled()}<p class="text-center text-xs text-muted">Demo mode: any credentials work (token name 'read' is read-only).</p>{/if}
	</form>
</div>
