<script lang="ts">
	// Version / drift banner: peers on a different binary, commit or plugin module, a UI bundle
	// built from another commit than the server, or the mock API in front of a real server.
	import { TriangleExclamationPoint, X } from '@lucide/svelte';
	import { api, BASE, getToken, mockEnabled } from '#lib/api.ts';
	import type { Status } from '#lib/types.ts';

	const uiCommit = __WARREN_UI_COMMIT__;
	const uiVersion = __WARREN_UI_VERSION__;
	let status = $state<Status | null>(null);
	let realServer = $state<Status | null>(null);
	let dismissed = $state(typeof sessionStorage !== 'undefined' && sessionStorage.getItem('warren.driftDismissed') === '1');

	async function load() {
		status = await api.status().catch(() => null);
		if (mockEnabled() && (import.meta.env.VITE_MOCK !== '1' || localStorage.getItem('warren.mock.probe') === '1')) {
			// Real build switched to the mock via localStorage: is a real warren answering behind it?
			// (The mock never hits the network. Skipped in mock-only builds, which have no server.)
			try {
				const headers: Record<string, string> = { Accept: 'application/json' };
				const t = getToken();
				if (t && !t.startsWith('mock')) headers.Authorization = `Bearer ${t}`;
				const r = await fetch(`${BASE}/status`, { headers });
				const v = r.ok && (r.headers.get('content-type') ?? '').includes('json') ? await r.json() : null;
				realServer = v && typeof v.version === 'string' && typeof v.config_hash === 'string' ? v : null;
			} catch {
				realServer = null;
			}
		}
	}
	$effect(() => {
		load();
		const t = setInterval(() => {
			if (!document.hidden) load();
		}, 60_000);
		const onVis = () => {
			if (!document.hidden) load();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});

	const known = (c: string | undefined | null) => !!c && c !== 'unknown';
	const short = (s: string | null | undefined) => (s ? s.slice(0, 12) : 'none');
	const peerName = (u: string) => u.replace(/^https?:\/\//, '').replace(/[:/].*$/, '');

	const items = $derived.by(() => {
		const out: { key: string; text: string }[] = [];
		if (mockEnabled() && realServer) out.push({ key: 'mock', text: `This UI is showing demo data (mock API) but a real warren ${realServer.version} answers at ${BASE}. Clear localStorage "warren.mock" to use it.` });
		const s = status;
		if (!s) return out;
		// UI bundle vs server (the mock has no real build to compare with).
		if (!mockEnabled()) {
			if (s.version !== uiVersion) out.push({ key: 'ui-version', text: `UI built for ${uiVersion}, server runs ${s.version}. Rebuild/redeploy the UI.` });
			else if (known(uiCommit) && known(s.commit) && uiCommit !== s.commit) out.push({ key: 'ui-commit', text: `UI built from ${short(uiCommit)}, server built from ${short(s.commit)}.` });
		}
		for (const d of s.build_drift ?? []) {
			const peer = peerName(d.peer);
			if (d.kind === 'plugin') out.push({ key: `${d.peer}:${d.plugin}`, text: `Plugin ${d.plugin}: this node ${short(d.ours)}, ${peer} ${short(d.theirs)}.` });
			else out.push({ key: `${d.peer}:${d.kind}`, text: `${d.kind === 'version' ? 'Version' : 'Commit'}: this node ${d.ours}, ${peer} ${d.theirs}.` });
		}
		return out;
	});

	function dismiss() {
		dismissed = true;
		sessionStorage.setItem('warren.driftDismissed', '1');
	}
</script>

{#if items.length && !dismissed}
	<div class="mb-5 rounded-lg border border-warn/35 bg-warn/10 px-4 py-2.5 text-[13px]" role="alert" data-testid="drift-banner">
		<div class="flex items-start justify-between gap-3">
			<div class="flex min-w-0 items-start gap-2.5">
				<TriangleExclamationPoint size={15} strokeWidth={1.75} class="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
				<div class="min-w-0">
					<div class="font-medium text-warn">Version drift</div>
					<ul class="mt-1 space-y-0.5 text-xs text-fg/90">
						{#each items as i (i.key)}<li data-testid="drift-item">{i.text}</li>{/each}
					</ul>
				</div>
			</div>
			<button
				class="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded text-muted transition-colors hover:bg-warn/15 hover:text-fg"
				onclick={dismiss}
				aria-label="dismiss drift banner"
				title="Dismiss"
			>
				<X size={14} strokeWidth={1.75} aria-hidden="true" />
			</button>
		</div>
	</div>
{/if}
