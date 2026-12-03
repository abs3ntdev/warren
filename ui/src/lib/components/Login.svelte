<script lang="ts">
	import { app, errText } from '#lib/stores.svelte.ts';
	import { api, mockEnabled } from '#lib/api.ts';
	import type { AuthConfig } from '#lib/types.ts';

	const OIDC_ERRORS: Record<string, string> = {
		access_denied: 'Your account is not allowed to use warren (check your groups).',
		state_mismatch: 'The sign-in link expired or was opened in another browser. Try again.',
		expired: 'Sign-in took too long. Try again.',
		discovery: 'The identity provider is unreachable.',
		token_exchange: 'The identity provider refused the sign-in. Try again.',
		invalid_id_token: 'The identity provider returned an invalid token.',
		provider_error: 'The identity provider reported an error.',
		not_configured: 'Single sign-on is not configured.'
	};

	let cfg = $state<AuthConfig | null>(null);
	let showToken = $state(false);
	let username = $state(mockEnabled() ? 'admin' : '');
	let password = $state(mockEnabled() ? 'demo' : '');
	let token = $state('');
	let error = $state('');
	let busy = $state(false);

	$effect(() => {
		api.authConfig().then(
			(c) => (cfg = c),
			() => (cfg = { password: true, oidc: null, shared_sessions: false })
		);
		// Back from the OIDC provider: `/?oidc=ok` -> pick up the session; `/?oidc_error=code`.
		const q = new URLSearchParams(location.search);
		const clean = () => history.replaceState(history.state, '', location.pathname);
		if (q.get('oidc') === 'ok') {
			clean();
			busy = true;
			app.finishOidc().then(
				() => (busy = false),
				(e) => ((error = errText(e)), (busy = false))
			);
		} else if (q.has('oidc_error')) {
			const c = q.get('oidc_error') ?? '';
			error = OIDC_ERRORS[c] ?? `Sign-in failed (${c}).`;
			clean();
		}
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			if (showToken) await app.useToken(token);
			else await app.login(username, password);
		} catch (err) {
			error = errText(err);
		} finally {
			busy = false;
		}
	}
	function oidc() {
		if (!cfg?.oidc) return;
		busy = true;
		location.assign(cfg.oidc.start);
	}
</script>

<div class="flex min-h-screen items-center justify-center p-4">
	<div class="card w-full max-w-sm space-y-4 p-6">
		<div class="flex items-center gap-3">
			<img src="/favicon.svg" alt="" class="h-9 w-9" />
			<div>
				<h1 class="text-lg font-semibold">warren</h1>
				<p class="text-xs text-muted">Sign in to manage DNS</p>
			</div>
		</div>

		{#if cfg?.oidc && !showToken}
			<button type="button" class="btn-primary w-full justify-center" disabled={busy} onclick={oidc}>Sign in with {cfg.oidc.name}</button>
			{#if cfg.password}<div class="flex items-center gap-2 text-xs text-muted"><span class="h-px flex-1 bg-line"></span>or<span class="h-px flex-1 bg-line"></span></div>{/if}
		{/if}

		<form class="space-y-4" onsubmit={submit} data-testid={showToken ? 'token-form' : 'login-form'}>
			{#if showToken}
				<label class="block space-y-1"
					><span class="label">API token</span><input class="input w-full font-mono" type="password" autocomplete="off" placeholder="sent as Authorization: Bearer …" bind:value={token} required /></label
				>
				<p class="text-xs text-muted">For automation tokens from <code>api.tokens</code>. Used directly as the bearer (no expiry), kept in this browser until you sign out.</p>
			{:else if !cfg || cfg.password}
				<label class="block space-y-1"><span class="label">Username</span><input class="input w-full" name="username" autocomplete="username" bind:value={username} required /></label>
				<label class="block space-y-1"><span class="label">Password</span><input class="input w-full" name="password" type="password" autocomplete="current-password" bind:value={password} required /></label>
			{/if}
			{#if error}<p class="text-sm text-block" role="alert">{error}</p>{/if}
			{#if showToken || !cfg || cfg.password}
				<button class="{cfg?.oidc && !showToken ? 'btn' : 'btn-primary'} w-full justify-center" disabled={busy}>{busy ? 'Signing in…' : showToken ? 'Use token' : 'Sign in'}</button>
			{/if}
		</form>

		<div class="text-center text-xs">
			<button type="button" class="text-muted hover:text-fg" onclick={() => ((showToken = !showToken), (error = ''))}>{showToken ? '← Back to sign in' : 'Use an API token instead'}</button>
		</div>
		{#if mockEnabled()}<p class="text-center text-xs text-muted">Demo mode: any credentials work (user 'read' is read-only).</p>{/if}
	</div>
</div>
