<script lang="ts">
	import '../app.css';
	import { beforeNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { app } from '#lib/stores.svelte.ts';
	import { api, mockEnabled } from '#lib/api.ts';
	import type { SyncStatus } from '#lib/types.ts';
	import Login from '#lib/components/Login.svelte';
	import CommandPalette from '#lib/palette/CommandPalette.svelte';
	import SearchButton from '#lib/palette/SearchButton.svelte';
	import PauseControl from '#lib/clients/PauseControl.svelte';
	import DriftBanner from '#lib/components/DriftBanner.svelte';

	let { children } = $props();
	let menu = $state(false);
	let menuButton = $state<HTMLButtonElement>();
	let dark = $state(document.documentElement.classList.contains('dark'));

	const nav = [
		{ href: '/', label: 'Dashboard', icon: 'M3 13h8V3H3zm0 8h8v-6H3zm10 0h8V11h-8zm0-18v6h8V3z' },
		{ href: '/querylog', label: 'Query log', icon: 'M4 6h16M4 12h16M4 18h10' },
		{ href: '/topology', label: 'Topology', icon: 'M5 6a2 2 0 1 0 0-.01M19 6a2 2 0 1 0 0-.01M12 18a2 2 0 1 0 0-.01M7 6h10M6 8l5 8M18 8l-5 8' },
		{ href: '/trends', label: 'Trends', icon: 'M3 17l6-6 4 4 8-8M15 7h6v6' },
		{ href: '/insights/new-domains', label: 'New domains', icon: 'M12 5v14M5 12h14' },
		{ href: '/insights/search-leaks', label: 'Search leaks', icon: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5' },
		{ href: '/devices', label: 'Devices', icon: 'M4 5h16v10H4zM8 19h8M12 15v4' },
		{ href: '/connect', label: 'Connect a device', icon: 'M7 3h10v18H7zM11 18h2M12 7a3 3 0 0 1 3 3M12 4a6 6 0 0 1 6 6' },
		{ href: '/bypass', label: 'Bypass', icon: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7zM9 12l2 2 4-4' },
		{ href: '/broken', label: 'Fix a site', icon: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z' },
		{ href: '/groups', label: 'Groups', icon: 'M16 11a4 4 0 1 0-8 0M3 20a9 9 0 0 1 18 0' },
		{ href: '/blocklists', label: 'Blocklists', icon: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z' },
		{ href: '/rewrites', label: 'Rewrites', icon: 'M4 7h12l-3-3M20 17H8l3 3' },
		{ href: '/zones', label: 'Zones', icon: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' },
		{ href: '/history', label: 'History', icon: 'M12 8v4l3 2M3 12a9 9 0 1 0 3-6.7M3 4v4h4' },
		{ href: '/cache', label: 'Cache', icon: 'M4 4h16v6H4zM4 14h16v6H4zM7 7h.01M7 17h.01' },
		{ href: '/upstreams', label: 'Upstreams', icon: 'M12 3v18M5 10l7-7 7 7' },
		{ href: '/tools/dns', label: 'DNS workbench', icon: 'M4 4h16v16H4zM7 8l3 3-3 3M12 15h5' },
		{ href: '/backups', label: 'Backups', icon: 'M5 4h14v16H5zM8 4v6h8V4M8 20v-6h8v6' },
		{ href: '/plugins', label: 'Plugins', icon: 'M9 3v4M15 3v4M7 7h10v5a5 5 0 0 1-10 0zM12 17v4' },
		{ href: '/settings', label: 'Settings', icon: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.9 1.2V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-2.9-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.7 1.7 0 0 0 3 15H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.2-2.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.7 1.7 0 0 0 9 4.6V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 2.9 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1A1.7 1.7 0 0 0 21 9h.1a2 2 0 1 1 0 4H21a1.7 1.7 0 0 0-1.6 2z' }
	];
	const active = (href: string) => (href === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(href));

	function toggleTheme() {
		dark = !dark;
		document.documentElement.classList.toggle('dark', dark);
		localStorage.setItem('warren.theme', dark ? 'dark' : 'light');
	}

	$effect(() => {
		if (app.authed) {
			app.loadDevices();
			app.loadAttribution();
		}
	});
	// Small cluster-sync indicator (hidden when no peers or the API lacks the route).
	let sync = $state<SyncStatus | null>(null);
	$effect(() => {
		void page.url.pathname;
		if (app.authed) api.syncStatus().then((s) => (sync = s), () => (sync = null));
	});
	const syncLabel = $derived(
		!sync || !sync.peers.length
			? null
			: sync.conflicts.length
				? { t: 'sync conflict', c: 'bg-block' }
				: sync.mode === 'off'
					? { t: 'sync off', c: 'bg-muted' }
					: sync.peers.every((p) => p.status === 'in_sync')
						? { t: `in sync (${sync.mode})`, c: 'bg-accent' }
						: { t: `sync ${sync.pending ? 'pending' : 'unknown'}`, c: 'bg-warn' }
	);
	// Close when navigation starts, not in a deferred pathname effect that can
	// overwrite a menu opened immediately after a route finishes rendering.
	beforeNavigate(() => (menu = false));

	function dismissMenu(event: KeyboardEvent) {
		if (event.key === 'Escape' && menu) {
			menu = false;
			menuButton?.focus();
		}
	}
</script>

<svelte:window onkeydown={dismissMenu} />

{#if !app.authed}
	<Login />
{:else}
	<div class="min-h-screen md:flex">
		<!-- mobile top bar -->
		<header class="sticky top-0 z-30 flex items-center justify-between border-b border-line bg-panel/90 px-4 py-3 backdrop-blur md:hidden">
			<a href="/" class="flex items-center gap-2 font-semibold"><img src="/favicon.svg" alt="" class="h-6 w-6" />warren</a>
			<div class="flex gap-2"><SearchButton compact /><button bind:this={menuButton} class="btn" aria-label="Menu" aria-expanded={menu} aria-controls="primary-sidebar" onclick={() => (menu = !menu)}>☰</button></div>
		</header>

		<aside id="primary-sidebar" class="{menu ? 'flex' : 'hidden'} fixed inset-x-0 top-[57px] bottom-0 z-20 min-h-0 flex-col overflow-hidden border-r border-line bg-panel p-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] md:sticky md:top-0 md:flex md:h-dvh md:w-56 md:shrink-0">
			<a href="/" class="mb-6 hidden items-center gap-2 px-2 pt-2 text-lg font-semibold md:flex"><img src="/favicon.svg" alt="" class="h-7 w-7" />warren</a>
			<div class="mb-3 hidden md:block"><SearchButton /></div>
			<nav aria-label="Primary" class="min-h-0 flex-1 space-y-0.5 overflow-y-auto overscroll-contain">
				{#each nav as n (n.href)}
					<a
						href={n.href}
						aria-current={active(n.href) ? 'page' : undefined}
						class="flex items-center gap-3 rounded-lg px-3 py-2 text-sm {active(n.href) ? 'bg-accent/15 font-medium text-accent' : 'text-muted hover:bg-panel2 hover:text-fg'}"
					>
						<svg viewBox="0 0 24 24" class="h-4 w-4 shrink-0" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d={n.icon} /></svg>
						{n.label}
					</a>
				{/each}
			</nav>
			<div class="mt-3 shrink-0 space-y-2 text-xs text-muted">
				{#if mockEnabled()}<div class="rounded-md bg-warn/15 px-2 py-1 text-warn">demo data (mock API)</div>{/if}
				{#if syncLabel}<a href="/settings" class="flex items-center gap-2 hover:text-fg" data-testid="sync-indicator"><span class="h-2 w-2 rounded-full {syncLabel.c}"></span>{syncLabel.t}</a>{/if}
				{#if app.user}
					<div class="flex items-center gap-2 text-fg" data-testid="whoami" title={app.method === 'token' ? 'static API token' : app.method === 'oidc' ? 'signed in via SSO' : 'signed in'}>
						<span class="truncate font-medium">{app.user}</span>
						<span class="rounded px-1.5 py-0.5 text-[10px] uppercase {app.role === 'admin' ? 'bg-accent/15 text-accent' : 'bg-panel2 text-muted'}">{app.role}</span>
					</div>
				{/if}
				<div class="truncate font-mono text-[10px]" data-testid="ui-build" title="UI build (git commit)">ui {__WARREN_UI_VERSION__} · {__WARREN_UI_COMMIT__}</div>
				<div class="flex items-center justify-between">
					<button class="hover:text-fg" onclick={toggleTheme}>{dark ? '☀ light' : '☾ dark'}</button>
					<button class="hover:text-fg" onclick={() => { menu = false; app.logout(); }}>sign out</button>
				</div>
			</div>
		</aside>

		<CommandPalette />
		<main class="min-w-0 flex-1 p-4 md:p-8">
			<DriftBanner />
			<PauseControl />
			<div class="mx-auto max-w-7xl">{@render children()}</div>
		</main>
	</div>
{/if}

{#if app.toast}
	<div class="fixed right-4 bottom-4 z-50 rounded-lg border px-4 py-2 text-sm shadow-lg {app.toast.kind === 'ok' ? 'border-accent/40 bg-panel text-fg' : 'border-block/50 bg-panel text-block'}" role="status">
		{app.toast.text}
	</div>
{/if}
