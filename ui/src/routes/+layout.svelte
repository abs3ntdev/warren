<script lang="ts">
	import '../app.css';
	import type { Component } from 'svelte';
	import {
		Activity,
		Archive,
		ArrowLeftRight,
		Blocks,
		Database,
		Globe,
		Laptop,
		LayoutDashboard,
		Menu,
		Moon,
		Network,
		Radar,
		RotateCcwClock,
		ScrollText,
		Server,
		Settings,
		ShieldBan,
		ShieldExclamationPoint,
		Sparkles,
		Sun,
		Terminal,
		TrendingUp,
		Users,
		Wifi,
		Wrench,
		X
	} from '@lucide/svelte';
	import { beforeNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { app } from '#lib/stores.svelte.ts';
	import { mockEnabled } from '#lib/api.ts';
	import Login from '#lib/components/Login.svelte';
	import CommandPalette from '#lib/palette/CommandPalette.svelte';
	import SearchButton from '#lib/palette/SearchButton.svelte';
	import PauseControl from '#lib/clients/PauseControl.svelte';
	import DriftBanner from '#lib/components/DriftBanner.svelte';

	let { children } = $props();
	let menu = $state(false);
	let menuButton = $state<HTMLButtonElement>();
	let dark = $state(document.documentElement.classList.contains('dark'));

	type NavIcon = Component<{ size?: number; strokeWidth?: number; class?: string; 'aria-hidden'?: boolean }>;
	interface NavItem {
		href: string;
		label: string;
		icon: NavIcon;
	}
	interface NavSection {
		title: string;
		items: NavItem[];
	}

	const navSections: NavSection[] = [
		{
			title: 'Observe',
			items: [
				{ href: '/', label: 'Dashboard', icon: LayoutDashboard },
				{ href: '/querylog', label: 'Query log', icon: ScrollText },
				{ href: '/trends', label: 'Trends', icon: TrendingUp },
				{ href: '/topology', label: 'Topology', icon: Network },
				{ href: '/readiness', label: 'Readiness', icon: Activity },
				{ href: '/insights/new-domains', label: 'New domains', icon: Sparkles },
				{ href: '/insights/search-leaks', label: 'Search leaks', icon: ShieldExclamationPoint }
			]
		},
		{
			title: 'Control',
			items: [
				{ href: '/devices', label: 'Devices', icon: Laptop },
				{ href: '/groups', label: 'Groups', icon: Users },
				{ href: '/blocklists', label: 'Blocklists', icon: ShieldBan },
				{ href: '/rewrites', label: 'Rewrites', icon: ArrowLeftRight },
				{ href: '/bypass', label: 'Bypass', icon: Radar },
				{ href: '/broken', label: 'Fix a site', icon: Wrench }
			]
		},
		{
			title: 'DNS',
			items: [
				{ href: '/upstreams', label: 'Upstreams', icon: Server },
				{ href: '/zones', label: 'Zones', icon: Globe },
				{ href: '/cache', label: 'Cache', icon: Database },
				{ href: '/tools/dns', label: 'DNS workbench', icon: Terminal }
			]
		},
		{
			title: 'System',
			items: [
				{ href: '/connect', label: 'Connect a device', icon: Wifi },
				{ href: '/history', label: 'History', icon: RotateCcwClock },
				{ href: '/backups', label: 'Backups', icon: Archive },
				{ href: '/plugins', label: 'Plugins', icon: Blocks },
				{ href: '/settings', label: 'Settings', icon: Settings }
			]
		}
	];

	const active = (href: string) => (href === '/' ? page.url.pathname === '/' : page.url.pathname.startsWith(href));

	const currentRoute = $derived.by(() => {
		for (const section of navSections) {
			for (const item of section.items) {
				if (active(item.href)) return { section: section.title, label: item.label };
			}
		}
		if (page.url.pathname.startsWith('/clients/')) return { section: 'Control', label: 'Client' };
		return null;
	});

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
	$effect(() => {
		void page.url.pathname;
		void app.loadSync();
	});
	const syncLabel = $derived.by(() => {
		const sync = app.sync;
		if (sync?.missing_peers) return { t: 'missing peers', c: 'bg-block' };
		if (!sync?.peers.length) return null;
		const states = new Set(sync.peers.map((p) => p.status));
		if (sync.conflicts.length || states.has('conflict')) return { t: 'sync conflict', c: 'bg-block' };
		if (sync.mode === 'off') return { t: 'sync off', c: 'bg-muted' };
		for (const state of ['drift', 'error', 'stale'] as const) {
			if (states.has(state)) return { t: `sync ${state}`, c: 'bg-warn' };
		}
		if (sync.pending) return { t: 'sync pending', c: 'bg-warn' };
		if (states.size === 1 && states.has('in_sync')) return { t: `in sync (${sync.mode})`, c: 'bg-ok' };
		return { t: 'sync unknown', c: 'bg-warn' };
	});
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
		<aside
			id="primary-sidebar"
			class="{menu ? 'flex' : 'hidden'} fixed inset-x-0 top-12 bottom-0 z-30 min-h-0 flex-col overflow-hidden border-r border-line bg-panel pb-[max(0.75rem,env(safe-area-inset-bottom))] md:sticky md:top-0 md:flex md:h-dvh md:w-56 md:shrink-0 md:pb-0"
		>
			<div class="hidden h-12 shrink-0 items-center gap-2.5 border-b border-line px-4 md:flex">
				<a href="/" class="flex items-center gap-2.5 text-[15px] font-semibold tracking-tight text-fg">
					<img src="/favicon.svg" alt="" class="h-6 w-6" />
					<span>warren</span>
				</a>
			</div>

			<nav aria-label="Primary" class="min-h-0 flex-1 overflow-y-auto overscroll-contain px-2.5 py-1.5">
				{#each navSections as section, idx (section.title)}
					<div class={idx === 0 ? '' : 'mt-2'}>
						<div class="px-2.5 pt-0.5 pb-0.5 text-[11px] font-medium text-muted/75">{section.title}</div>
						<div class="space-y-px">
							{#each section.items as n (n.href)}
								{@const isActive = active(n.href)}
								<a
									href={n.href}
									aria-current={isActive ? 'page' : undefined}
									class="group flex items-center gap-2.5 rounded-md px-2.5 py-1 text-[13px] transition-colors duration-100 {isActive ? 'bg-panel2 font-medium text-fg' : 'text-muted hover:bg-panel2/60 hover:text-fg'}"
								>
									<n.icon size={15} strokeWidth={1.65} class="shrink-0 {isActive ? 'text-accent' : 'text-muted group-hover:text-fg'}" aria-hidden={true} />
									<span class="min-w-0 flex-1 truncate">{n.label}</span>
									{#if isActive}<span class="led bg-accent" aria-hidden="true"></span>{/if}
								</a>
							{/each}
						</div>
					</div>
				{/each}
			</nav>

			<div class="shrink-0 space-y-2 border-t border-line px-3.5 py-2.5 text-xs text-muted">
				{#if mockEnabled()}<div class="rounded border border-warn/30 bg-warn/10 px-2 py-1 text-[11px] text-warn">demo data (mock API)</div>{/if}
				{#if syncLabel}
					<a href="/settings" class="flex items-center gap-2 transition-colors hover:text-fg" data-testid="sync-indicator">
						<span class="led {syncLabel.c}"></span>
						<span class="truncate">{syncLabel.t}</span>
					</a>
				{/if}
				{#if app.user}
					<div class="flex items-center gap-2 text-fg" data-testid="whoami" title={app.method === 'token' ? 'static API token' : app.method === 'oidc' ? 'signed in via SSO' : 'signed in'}>
						<span class="truncate text-xs font-medium">{app.user}</span>
						<span class="rounded px-1.5 py-0.5 font-mono text-[10px] uppercase {app.role === 'admin' ? 'bg-accent/15 text-accent' : 'bg-panel2 text-muted'}">{app.role}</span>
					</div>
				{/if}
				<div class="truncate font-mono text-[10px] text-muted/80" data-testid="ui-build" title="UI build (git commit)">ui {__WARREN_UI_VERSION__} · {__WARREN_UI_COMMIT__}</div>
				<div class="flex items-center justify-between pt-0.5">
					<button class="inline-flex cursor-pointer items-center gap-1.5 transition-colors hover:text-fg" onclick={toggleTheme}>
						{#if dark}
							<Sun size={13} strokeWidth={1.75} aria-hidden="true" />
							<span>light</span>
						{:else}
							<Moon size={13} strokeWidth={1.75} aria-hidden="true" />
							<span>dark</span>
						{/if}
					</button>
					<button
						class="cursor-pointer transition-colors hover:text-fg"
						onclick={() => {
							menu = false;
							app.logout();
						}}>sign out</button
					>
				</div>
			</div>
		</aside>

		<div class="flex min-w-0 flex-1 flex-col">
			<header class="sticky top-0 z-30 flex h-12 shrink-0 items-center justify-between gap-2 border-b border-line bg-bg/90 px-3 backdrop-blur-sm md:gap-4 md:px-6">
				<div class="flex min-w-0 items-center gap-2 md:hidden">
					<button
						bind:this={menuButton}
						class="btn h-8 w-8 px-0"
						aria-label="Menu"
						aria-expanded={menu}
						aria-controls="primary-sidebar"
						onclick={() => (menu = !menu)}
					>
						{#if menu}
							<X size={16} strokeWidth={1.75} aria-hidden="true" />
						{:else}
							<Menu size={16} strokeWidth={1.75} aria-hidden="true" />
						{/if}
					</button>
					<a href="/" class="flex items-center gap-2 text-sm font-semibold tracking-tight text-fg">
						<img src="/favicon.svg" alt="" class="h-5 w-5 shrink-0" />
						<span>warren</span>
					</a>
				</div>

				<div class="hidden min-w-0 items-center gap-4 md:flex">
					{#if currentRoute}
						<div class="flex min-w-0 items-center gap-1.5 text-xs">
							<span class="text-muted">{currentRoute.section}</span>
							<span class="font-mono text-line-strong" aria-hidden="true">/</span>
							<span class="truncate font-medium text-fg">{currentRoute.label}</span>
						</div>
					{/if}
					<div class="w-56 lg:w-64"><SearchButton /></div>
				</div>

				<div class="flex shrink-0 items-center gap-2">
					<PauseControl part="control" />
					<button
						class="btn hidden h-8 w-8 px-0 md:inline-flex"
						aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
						title={dark ? 'Switch to light theme' : 'Switch to dark theme'}
						onclick={toggleTheme}
					>
						{#if dark}
							<Sun size={14} strokeWidth={1.75} aria-hidden="true" />
						{:else}
							<Moon size={14} strokeWidth={1.75} aria-hidden="true" />
						{/if}
					</button>
					<div class="md:hidden"><SearchButton compact /></div>
				</div>
			</header>

			<PauseControl part="overlays" />

			<main class="min-w-0 flex-1 px-4 py-5 md:px-8 md:py-7">
				<div class="mx-auto max-w-7xl">
					<DriftBanner />
					{@render children()}
				</div>
			</main>
		</div>

		<CommandPalette />
	</div>
{/if}

{#if app.toast}
	<div
		class="fixed right-4 bottom-4 z-50 rounded-lg border border-line-strong border-l-2 bg-panel px-4 py-2.5 text-[13px] shadow-xl {app.toast.kind === 'ok' ? 'border-l-ok text-fg' : 'border-l-block text-block'}"
		role="status"
	>
		{app.toast.text}
	</div>
{/if}
