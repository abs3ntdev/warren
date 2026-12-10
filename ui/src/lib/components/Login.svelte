<script lang="ts">
	import { ArrowLeft, KeyRound, ShieldCheck } from '@lucide/svelte';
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

<div
	class="relative flex min-h-screen items-center justify-center bg-bg p-4"
	style="background-image: radial-gradient(var(--color-line-strong) 1px, transparent 1px); background-size: 20px 20px;"
>
	<div class="w-full max-w-sm overflow-hidden rounded-lg border border-line-strong bg-panel shadow-xl">
		<div class="flex items-center justify-between gap-3 border-b border-line px-6 py-4">
			<div class="flex items-center gap-3">
				<div class="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-line-strong bg-bg">
					<img src="/favicon.svg" alt="" class="h-7 w-7" />
				</div>
				<div>
					<h1 class="text-[16px] leading-tight font-semibold tracking-[-0.02em] text-fg">warren</h1>
					<p class="mt-0.5 text-xs text-muted">DNS control console</p>
				</div>
			</div>
			<span class="inline-flex items-center gap-1.5 rounded border border-line bg-bg px-2 py-0.5 font-mono text-[10px] tracking-wider text-muted uppercase">
				<span class="led bg-accent" aria-hidden="true"></span>
				{showToken ? 'token' : 'auth'}
			</span>
		</div>

		<div class="space-y-4 p-6">
			{#if cfg?.oidc && !showToken}
				<button
					type="button"
					class="{cfg.password ? 'btn' : 'btn-primary'} w-full justify-center py-2"
					disabled={busy}
					onclick={oidc}
				>
					<ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
					<span>Sign in with {cfg.oidc.name}</span>
				</button>
				{#if cfg.password}
					<div class="flex items-center gap-3 text-[11px] font-medium tracking-wider text-muted uppercase">
						<span class="h-px flex-1 bg-line"></span>
						<span>or</span>
						<span class="h-px flex-1 bg-line"></span>
					</div>
				{/if}
			{/if}

			<form class="space-y-4" onsubmit={submit} data-testid={showToken ? 'token-form' : 'login-form'}>
				{#if showToken}
					<label class="block space-y-1.5">
						<span class="label">API token</span>
						<input
							class="input w-full py-2 font-mono text-xs"
							type="password"
							autocomplete="off"
							placeholder="Bearer token from api.tokens"
							bind:value={token}
							required
						/>
					</label>
					<p class="text-xs leading-relaxed text-muted">
						For automation tokens from <code class="font-mono text-fg">api.tokens</code>. Used directly as the bearer (no expiry) until you sign out.
					</p>
				{:else if !cfg || cfg.password}
					<label class="block space-y-1.5">
						<span class="label">Username</span>
						<input
							class="input w-full py-2"
							name="username"
							autocomplete="username"
							bind:value={username}
							required
						/>
					</label>
					<label class="block space-y-1.5">
						<span class="label">Password</span>
						<input
							class="input w-full py-2"
							name="password"
							type="password"
							autocomplete="current-password"
							bind:value={password}
							required
						/>
					</label>
				{/if}

				{#if error}
					<div class="rounded-md border border-block/35 bg-block/10 px-3 py-2 text-xs text-block" role="alert">
						{error}
					</div>
				{/if}

				{#if showToken || !cfg || cfg.password}
					<button class="btn-primary w-full justify-center py-2" disabled={busy}>
						{busy ? 'Signing in…' : showToken ? 'Use token' : 'Sign in'}
					</button>
				{/if}
			</form>
		</div>

		<div class="space-y-2 border-t border-line bg-panel2/30 px-6 py-3 text-center">
			<button
				type="button"
				class="inline-flex cursor-pointer items-center justify-center gap-1.5 text-xs text-muted transition-colors hover:text-fg"
				onclick={() => ((showToken = !showToken), (error = ''))}
			>
				{#if showToken}
					<ArrowLeft size={13} strokeWidth={1.75} aria-hidden="true" />
					<span>Back to sign in</span>
				{:else}
					<KeyRound size={13} strokeWidth={1.75} aria-hidden="true" />
					<span>Use an API token instead</span>
				{/if}
			</button>
			{#if mockEnabled()}
				<p class="font-mono text-[11px] text-muted">Demo mode: any credentials work (user 'read' is read-only).</p>
			{/if}
		</div>
	</div>
</div>
