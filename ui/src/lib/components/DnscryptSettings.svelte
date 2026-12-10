<script lang="ts">
	import { Check, Copy, Play, Plus, RefreshCw, Search, ShieldCheck, X } from '@lucide/svelte';
	import { api } from '#lib/api.ts';
	import {
		DEFAULT_DNSCRYPT_CONFIG,
		fmtCertExpiry,
		isDnscryptProtocol,
		isRelayProtocol,
		isStamp,
		normalizeProtocol,
		protocolBadgeClass,
		protocolBadgeLabel,
		shortStamp
	} from '#lib/dnscrypt.ts';
	import type { DnscryptConfig } from '#lib/dns-settings.ts';
	import { fmtAgo, fmtDateTime } from '#lib/format.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type {
		CatalogRelay,
		CatalogResolver,
		DnscryptCatalog,
		DnscryptProbeResp,
		StampInfo
	} from '#lib/types.ts';

	type TabId = 'directory' | 'relays' | 'inspector';
	type ProtocolFilter = 'all' | 'dnscrypt' | 'doh' | 'dot' | 'doq';
	type RouteMode = 'global' | 'direct' | 'custom';

	const SWITCH_CLS =
		"relative h-4.5 w-8 shrink-0 cursor-pointer appearance-none rounded-full border border-line-strong bg-panel2 transition-colors checked:border-accent checked:bg-accent before:absolute before:top-0.5 before:left-0.5 before:h-3 before:w-3 before:rounded-full before:bg-fg/65 before:transition-transform before:content-[''] checked:before:translate-x-3.5 checked:before:bg-accent-fg disabled:cursor-not-allowed disabled:opacity-50";

	let {
		servers,
		fallbackServers,
		dnscrypt,
		disabled = false,
		onUpdateServers,
		onUpdateFallbackServers,
		onUpdateDnscrypt
	}: {
		servers: string[];
		fallbackServers: string[];
		dnscrypt: DnscryptConfig;
		disabled?: boolean;
		onUpdateServers: (next: string[]) => void;
		onUpdateFallbackServers: (next: string[]) => void;
		onUpdateDnscrypt: (next: DnscryptConfig) => void;
	} = $props();

	let activeTab = $state<TabId>('directory');

	// Catalog state
	let catalog = $state<DnscryptCatalog | null>(null);
	let catalogLoading = $state(false);
	let catalogError = $state('');
	let syncing = $state(false);
	let syncNotice = $state<{ kind: 'ok' | 'err'; text: string } | null>(null);

	// Directory search & filters
	let resolverQuery = $state('');
	let protocolFilter = $state<ProtocolFilter>('all');
	let filterNoLog = $state(false);
	let filterNoFilter = $state(false);
	let filterDnssec = $state(false);
	let filterIpv4 = $state(false);
	let filterIpv6 = $state(false);

	// Relay picker & custom relay input
	let relayQuery = $state('');
	let relayIpFilter = $state<'all' | 'ipv4' | 'ipv6'>('all');
	let customRelayInput = $state('');
	let customRelayInfo = $state<StampInfo | null>(null);
	let customRelayError = $state('');
	let customRelayChecking = $state(false);

	// Per-resolver route override editing
	let customRouteEditing = $state<Record<string, boolean>>({});
	let customRouteInputs = $state<Record<string, string>>({});

	// Decoded stamp cache for configured servers/relays not in catalog
	let decodedCache = $state<Record<string, StampInfo>>({});
	const pendingDecodes = new Set<string>();

	// Stamp inspector & live tester
	let inspectInput = $state('');
	let inspectInfo = $state<StampInfo | null>(null);
	let inspectError = $state('');
	let inspectDecoding = $state(false);
	let probeUseGlobalRelays = $state(true);
	let probeBusy = $state(false);
	let probeResult = $state<DnscryptProbeResp | null>(null);
	let probeError = $state('');
	let copiedStamp = $state(false);

	// Load catalog once on mount
	$effect(() => {
		void loadCatalog();
	});

	async function loadCatalog() {
		catalogLoading = true;
		catalogError = '';
		try {
			catalog = await api.dnscryptCatalog();
		} catch (e) {
			catalogError = errText(e);
		} finally {
			catalogLoading = false;
		}
	}

	async function syncCatalog() {
		if (syncing || !app.isAdmin) return;
		syncing = true;
		syncNotice = null;
		try {
			catalog = await api.dnscryptSyncCatalog();
			const msg = `Synced ${catalog.resolvers.length} resolvers and ${catalog.relays.length} relays${catalog.verified ? ' (Minisign verified)' : ''}`;
			syncNotice = { kind: 'ok', text: msg };
			app.notify(msg);
		} catch (e) {
			const msg = errText(e);
			syncNotice = { kind: 'err', text: msg };
			app.notify(msg, 'err');
		} finally {
			syncing = false;
		}
	}

	// Catalog lookup maps
	const resolverByStamp = $derived.by(() => {
		const map = new Map<string, CatalogResolver>();
		for (const r of catalog?.resolvers ?? []) map.set(r.stamp, r);
		return map;
	});

	const relayByStamp = $derived.by(() => {
		const map = new Map<string, CatalogRelay>();
		for (const r of catalog?.relays ?? []) map.set(r.stamp, r);
		return map;
	});

	// Background-decode any configured sdns:// stamps not present in the catalog so names & protocols stay human-readable.
	$effect(() => {
		const toDecode = new Set<string>();
		for (const s of [...servers, ...fallbackServers, ...dnscrypt.relays, ...Object.keys(dnscrypt.routes ?? {})]) {
			if (isStamp(s) && !resolverByStamp.has(s) && !relayByStamp.has(s) && !decodedCache[s] && !pendingDecodes.has(s)) {
				toDecode.add(s);
			}
		}
		for (const rlist of Object.values(dnscrypt.routes ?? {})) {
			for (const r of rlist) {
				if (isStamp(r) && !relayByStamp.has(r) && !decodedCache[r] && !pendingDecodes.has(r)) {
					toDecode.add(r);
				}
			}
		}
		for (const stamp of toDecode) {
			pendingDecodes.add(stamp);
			api.dnscryptDecode(stamp)
				.then((info) => {
					decodedCache = { ...decodedCache, [stamp]: info };
				})
				.catch(() => {
					// Keep raw stamp fallback if invalid
				})
				.finally(() => {
					pendingDecodes.delete(stamp);
				});
		}
	});

	// Filtered resolver catalog
	const hasActiveFilters = $derived(
		Boolean(resolverQuery.trim()) ||
			protocolFilter !== 'all' ||
			filterNoLog ||
			filterNoFilter ||
			filterDnssec ||
			filterIpv4 ||
			filterIpv6
	);

	const filteredResolvers = $derived.by(() => {
		const list = catalog?.resolvers ?? [];
		const q = resolverQuery.trim().toLowerCase();
		return list.filter((r) => {
			if (protocolFilter !== 'all' && normalizeProtocol(r.protocol) !== protocolFilter) return false;
			if (filterNoLog && !r.no_log) return false;
			if (filterNoFilter && !r.no_filter) return false;
			if (filterDnssec && !r.dnssec) return false;
			if (filterIpv4 && !filterIpv6 && r.ipv6) return false;
			if (filterIpv6 && !filterIpv4 && !r.ipv6) return false;
			if (q) {
				const hay = `${r.name} ${r.description} ${r.addr ?? ''} ${r.provider_name ?? ''} ${r.protocol}`.toLowerCase();
				if (!hay.includes(q)) return false;
			}
			return true;
		});
	});

	function clearResolverFilters() {
		resolverQuery = '';
		protocolFilter = 'all';
		filterNoLog = false;
		filterNoFilter = false;
		filterDnssec = false;
		filterIpv4 = false;
		filterIpv6 = false;
	}

	function resolverMeta(r: CatalogResolver): string {
		const parts: string[] = [];
		if (r.addr) parts.push(r.addr);
		if (r.no_log) parts.push('No-Log');
		if (r.no_filter) parts.push('No-Filter');
		if (r.dnssec) parts.push('DNSSEC');
		if (r.has_pins) parts.push('Pinned');
		if (r.ipv6) parts.push('IPv6');
		if (r.provider_name && r.provider_name !== r.name) parts.push(r.provider_name);
		return parts.join(' · ');
	}

	// Filtered relay catalog
	const filteredRelays = $derived.by(() => {
		const list = catalog?.relays ?? [];
		const q = relayQuery.trim().toLowerCase();
		return list.filter((r) => {
			if (relayIpFilter === 'ipv4' && r.ipv6) return false;
			if (relayIpFilter === 'ipv6' && !r.ipv6) return false;
			if (q) {
				const hay = `${r.name} ${r.description} ${r.addr ?? ''}`.toLowerCase();
				if (!hay.includes(q)) return false;
			}
			return true;
		});
	});

	// Summary stats
	const configuredStampCount = $derived(
		new Set([...servers, ...fallbackServers].filter(isStamp)).size
	);

	// Helper to update dnscrypt config cleanly
	function patchDnscrypt(patch: Partial<DnscryptConfig>) {
		const next: DnscryptConfig = {
			...DEFAULT_DNSCRYPT_CONFIG,
			...dnscrypt,
			...patch
		};
		onUpdateDnscrypt(next);
	}

	// Server list helpers
	function togglePrimary(stamp: string) {
		if (disabled) return;
		if (servers.includes(stamp)) {
			onUpdateServers(servers.filter((s) => s !== stamp));
		} else {
			onUpdateServers([...servers, stamp]);
		}
	}

	function toggleFallback(stamp: string) {
		if (disabled) return;
		if (fallbackServers.includes(stamp)) {
			onUpdateFallbackServers(fallbackServers.filter((s) => s !== stamp));
		} else {
			onUpdateFallbackServers([...fallbackServers, stamp]);
		}
	}

	function toggleGlobalRelay(stamp: string) {
		if (disabled) return;
		const relays = dnscrypt.relays ?? [];
		if (relays.includes(stamp)) {
			patchDnscrypt({ relays: relays.filter((r) => r !== stamp) });
		} else {
			patchDnscrypt({ relays: [...relays, stamp] });
		}
	}

	function addCustomRelay() {
		if (disabled) return;
		const stamp = customRelayInput.trim();
		if (!stamp || !customRelayInfo || !isRelayProtocol(customRelayInfo.protocol)) return;
		const relays = dnscrypt.relays ?? [];
		if (!relays.includes(stamp)) {
			patchDnscrypt({ relays: [...relays, stamp] });
		}
		customRelayInput = '';
		customRelayInfo = null;
		customRelayError = '';
	}

	// Debounced custom relay stamp validation
	let customRelaySeq = 0;
	$effect(() => {
		const raw = customRelayInput.trim();
		const my = ++customRelaySeq;
		if (!raw) {
			customRelayInfo = null;
			customRelayError = '';
			customRelayChecking = false;
			return;
		}
		if (!isStamp(raw)) {
			customRelayInfo = null;
			customRelayError = 'Relay stamp must start with sdns://';
			customRelayChecking = false;
			return;
		}
		customRelayChecking = true;
		customRelayError = '';
		const timer = setTimeout(() => {
			api.dnscryptDecode(raw)
				.then((info) => {
					if (my !== customRelaySeq) return;
					if (!isRelayProtocol(info.protocol)) {
						customRelayInfo = null;
						customRelayError = `Decoded as ${protocolBadgeLabel(info.protocol)}, not a DNSCrypt relay stamp (0x81).`;
					} else {
						customRelayInfo = info;
						customRelayError = '';
					}
				})
				.catch((e) => {
					if (my !== customRelaySeq) return;
					customRelayInfo = null;
					customRelayError = errText(e);
				})
				.finally(() => {
					if (my === customRelaySeq) customRelayChecking = false;
				});
		}, 250);
		return () => clearTimeout(timer);
	});

	// Describe a relay stamp nicely
	function describeRelay(stamp: string): { title: string; addr: string | null } {
		const cat = relayByStamp.get(stamp);
		if (cat) return { title: cat.name, addr: cat.addr };
		const dec = decodedCache[stamp];
		if (dec) return { title: dec.display_name || shortStamp(stamp), addr: dec.addr };
		return { title: shortStamp(stamp), addr: null };
	}

	// Configured DNSCrypt resolvers for per-resolver route overrides
	interface RouteTarget {
		stamp: string;
		name: string;
		addr: string | null;
		roles: ('primary' | 'fallback')[];
		orphaned: boolean;
	}

	const routeTargets = $derived.by((): RouteTarget[] => {
		const map = new Map<string, RouteTarget>();
		const consider = (stamp: string, role: 'primary' | 'fallback') => {
			if (!isStamp(stamp)) return;
			const cat = resolverByStamp.get(stamp);
			const dec = decodedCache[stamp];
			const proto = cat?.protocol ?? dec?.protocol;
			// Only show DNSCrypt (0x01) stamps (or undecoded stamps that might still be DNSCrypt).
			if (proto && !isDnscryptProtocol(proto)) return;
			const existing = map.get(stamp);
			if (existing) {
				if (!existing.roles.includes(role)) existing.roles.push(role);
				return;
			}
			map.set(stamp, {
				stamp,
				name: cat?.name ?? dec?.display_name ?? shortStamp(stamp),
				addr: cat?.addr ?? dec?.addr ?? null,
				roles: [role],
				orphaned: false
			});
		};
		for (const s of servers) consider(s, 'primary');
		for (const s of fallbackServers) consider(s, 'fallback');
		for (const stamp of Object.keys(dnscrypt.routes ?? {})) {
			if (!map.has(stamp)) {
				const cat = resolverByStamp.get(stamp);
				const dec = decodedCache[stamp];
				map.set(stamp, {
					stamp,
					name: cat?.name ?? dec?.display_name ?? shortStamp(stamp),
					addr: cat?.addr ?? dec?.addr ?? null,
					roles: [],
					orphaned: true
				});
			}
		}
		return [...map.values()];
	});

	function routeModeFor(stamp: string): RouteMode {
		const routes = dnscrypt.routes ?? {};
		if (!(stamp in routes)) return customRouteEditing[stamp] ? 'custom' : 'global';
		const list = routes[stamp] ?? [];
		if (list.length > 0) return 'custom';
		return customRouteEditing[stamp] ? 'custom' : 'direct';
	}

	function setRouteMode(stamp: string, mode: RouteMode) {
		if (disabled) return;
		const routes = { ...(dnscrypt.routes ?? {}) };
		if (mode === 'global') {
			delete routes[stamp];
			const nextEdit = { ...customRouteEditing };
			delete nextEdit[stamp];
			customRouteEditing = nextEdit;
			patchDnscrypt({ routes });
		} else if (mode === 'direct') {
			routes[stamp] = [];
			const nextEdit = { ...customRouteEditing };
			delete nextEdit[stamp];
			customRouteEditing = nextEdit;
			patchDnscrypt({ routes });
		} else {
			customRouteEditing = { ...customRouteEditing, [stamp]: true };
			if (!routes[stamp]?.length && (dnscrypt.relays?.length ?? 0) > 0) {
				routes[stamp] = [dnscrypt.relays[0]];
				patchDnscrypt({ routes });
			}
		}
	}

	function addRouteRelay(resolverStamp: string, relayStamp: string) {
		if (disabled) return;
		const trimmed = relayStamp.trim();
		if (!isStamp(trimmed)) return;
		const routes = { ...(dnscrypt.routes ?? {}) };
		const cur = routes[resolverStamp] ?? [];
		if (!cur.includes(trimmed)) {
			routes[resolverStamp] = [...cur, trimmed];
			patchDnscrypt({ routes });
		}
		customRouteInputs = { ...customRouteInputs, [resolverStamp]: '' };
	}

	function removeRouteRelay(resolverStamp: string, relayStamp: string) {
		if (disabled) return;
		const routes = { ...(dnscrypt.routes ?? {}) };
		const nextList = (routes[resolverStamp] ?? []).filter((r) => r !== relayStamp);
		if (nextList.length === 0) {
			customRouteEditing = { ...customRouteEditing, [resolverStamp]: true };
		}
		routes[resolverStamp] = nextList;
		patchDnscrypt({ routes });
	}

	// Available relay choices for custom route dropdowns
	const knownRelayOptions = $derived.by(() => {
		const seen = new Set<string>();
		const out: { stamp: string; label: string }[] = [];
		for (const r of dnscrypt.relays ?? []) {
			if (seen.has(r)) continue;
			seen.add(r);
			const d = describeRelay(r);
			out.push({ stamp: r, label: d.addr && d.addr !== d.title ? `${d.title} (${d.addr})` : d.title });
		}
		for (const r of catalog?.relays ?? []) {
			if (seen.has(r.stamp)) continue;
			seen.add(r.stamp);
			out.push({ stamp: r.stamp, label: r.addr ? `${r.name} (${r.addr})` : r.name });
		}
		return out;
	});

	// Stamp Inspector debounced decode
	let inspectSeq = 0;
	let skipNextDebounce = false;

	$effect(() => {
		const raw = inspectInput.trim();
		if (skipNextDebounce) {
			skipNextDebounce = false;
			return;
		}
		const my = ++inspectSeq;
		probeResult = null;
		probeError = '';
		if (!raw) {
			inspectInfo = null;
			inspectError = '';
			inspectDecoding = false;
			return;
		}
		if (!isStamp(raw)) {
			inspectInfo = null;
			inspectError = 'Enter a DNS stamp beginning with sdns://';
			inspectDecoding = false;
			return;
		}
		inspectDecoding = true;
		inspectError = '';
		const timer = setTimeout(() => {
			api.dnscryptDecode(raw)
				.then((info) => {
					if (my !== inspectSeq) return;
					inspectInfo = info;
					inspectError = '';
				})
				.catch((e) => {
					if (my !== inspectSeq) return;
					inspectInfo = null;
					inspectError = errText(e);
				})
				.finally(() => {
					if (my === inspectSeq) inspectDecoding = false;
				});
		}, 250);
		return () => clearTimeout(timer);
	});

	async function runHandshakeProbe(overrideStamp?: string) {
		const stamp = (overrideStamp ?? inspectInput).trim();
		if (!stamp || !isStamp(stamp)) return;
		probeBusy = true;
		probeError = '';
		probeResult = null;
		try {
			const useRelays = probeUseGlobalRelays && (dnscrypt.relays?.length ?? 0) > 0;
			const resp = await api.dnscryptProbe({
				stamp,
				relays: useRelays ? dnscrypt.relays : [],
				require_anonymized: useRelays ? dnscrypt.require_anonymized : false
			});
			probeResult = resp;
			inspectInfo = resp.info;
			inspectError = '';
		} catch (e) {
			probeError = errText(e);
		} finally {
			probeBusy = false;
		}
	}

	async function openAndTestStamp(stamp: string) {
		activeTab = 'inspector';
		skipNextDebounce = true;
		inspectInput = stamp;
		inspectError = '';
		inspectDecoding = true;
		probeUseGlobalRelays = (dnscrypt.relays?.length ?? 0) > 0;
		const my = ++inspectSeq;
		try {
			const info = await api.dnscryptDecode(stamp);
			if (my !== inspectSeq) return;
			inspectInfo = info;
			inspectDecoding = false;
			if (isDnscryptProtocol(info.protocol)) {
				await runHandshakeProbe(stamp);
			}
		} catch (e) {
			if (my !== inspectSeq) return;
			inspectInfo = null;
			inspectError = errText(e);
			inspectDecoding = false;
		}
	}

	async function copyInspectStamp() {
		const raw = inspectInput.trim();
		if (!raw) return;
		try {
			await navigator.clipboard.writeText(raw);
			copiedStamp = true;
			setTimeout(() => (copiedStamp = false), 1500);
		} catch {
			app.notify('Clipboard unavailable', 'err');
		}
	}
</script>

<div class="space-y-4" data-testid="dnscrypt-settings">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div class="space-y-1">
			<div class="flex flex-wrap items-center gap-2">
				<h3 class="text-[13px] font-semibold text-fg">DNSCrypt &amp; Anonymized Relays</h3>
				<span class="chip bg-panel2 font-mono text-[10px] text-muted">reload</span>
			</div>
			<p class="text-xs text-muted">
				Browse verified DNS stamps, configure anonymized DNSCrypt relays and per-resolver routes, or inspect and test any <code class="font-mono text-fg/80">sdns://</code> stamp.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1.5">
			{#if configuredStampCount > 0}
				<span class="chip bg-cache/12 font-mono text-cache">
					{configuredStampCount} {configuredStampCount === 1 ? 'stamp' : 'stamps'}
				</span>
			{/if}
			{#if dnscrypt.relays.length > 0}
				<span class="chip bg-ok/12 text-ok">
					<span class="led bg-ok" aria-hidden="true"></span>
					{dnscrypt.relays.length} {dnscrypt.relays.length === 1 ? 'relay' : 'relays'}{dnscrypt.require_anonymized ? ' · fail-closed' : ''}
				</span>
			{:else}
				<span class="chip bg-panel2 text-muted">Direct (no relays)</span>
			{/if}
		</div>
	</div>

	<div class="flex flex-wrap gap-5 border-b border-line" role="tablist" aria-label="DNSCrypt configuration">
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'directory'}
			class="-mb-px inline-flex cursor-pointer items-center gap-1.5 border-b-2 pb-2 text-xs transition-colors {activeTab === 'directory' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
			onclick={() => (activeTab = 'directory')}
		>
			<span>Resolver Directory</span>
			{#if catalog}
				<span class="font-mono text-[10px] text-muted tabular-nums">{catalog.resolvers.length}</span>
			{/if}
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'relays'}
			class="-mb-px inline-flex cursor-pointer items-center gap-1.5 border-b-2 pb-2 text-xs transition-colors {activeTab === 'relays' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
			onclick={() => (activeTab = 'relays')}
		>
			<span>Anonymized Relays &amp; Routing</span>
			{#if dnscrypt.relays.length > 0}
				<span class="rounded bg-ok/12 px-1.5 py-0.25 font-mono text-[10px] text-ok tabular-nums">{dnscrypt.relays.length}</span>
			{/if}
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'inspector'}
			class="-mb-px inline-flex cursor-pointer items-center gap-1.5 border-b-2 pb-2 text-xs transition-colors {activeTab === 'inspector' ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}"
			onclick={() => (activeTab = 'inspector')}
		>
			<span>Stamp Inspector &amp; Live Tester</span>
		</button>
	</div>

	{#if syncNotice}
		<div
			class="flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs {syncNotice.kind === 'ok' ? 'border-ok/35 bg-ok/10 text-ok' : 'border-warn/40 bg-warn/10 text-warn'}"
			role="status"
		>
			<span>{syncNotice.text}</span>
			<button
				type="button"
				class="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded text-muted transition-colors hover:text-fg"
				onclick={() => (syncNotice = null)}
				aria-label="Dismiss notice"
			>
				<X size={13} strokeWidth={1.75} aria-hidden="true" />
			</button>
		</div>
	{/if}

	<!-- TAB 1: RESOLVER DIRECTORY -->
	{#if activeTab === 'directory'}
		<div class="space-y-3">
			<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
				<div class="flex flex-wrap items-center gap-2">
					{#if catalogLoading && !catalog}
						<span class="text-muted">Loading resolver directory…</span>
					{:else if catalog}
						{#if catalog.source === 'synced'}
							<span class="chip bg-ok/12 text-ok">
								<span class="led bg-ok" aria-hidden="true"></span>
								{catalog.verified ? 'Official synced · Minisign verified' : 'Official synced'}
							</span>
							{#if catalog.synced_at_unix}
								<span class="text-muted" title={fmtDateTime(catalog.synced_at_unix)}>
									synced {fmtAgo(catalog.synced_at_unix)}
								</span>
							{/if}
						{:else}
							<span class="chip bg-panel2 text-muted">Built-in starter</span>
						{/if}
						<span class="font-mono text-[11px] text-muted tabular-nums">
							{catalog.resolvers.length} resolvers · {catalog.relays.length} relays
						</span>
					{:else if catalogError}
						<span class="text-warn">{catalogError}</span>
					{/if}
				</div>
				<button
					type="button"
					class="btn py-1 text-xs"
					disabled={syncing || !app.isAdmin}
					title={!app.isAdmin ? 'Admin role required to sync the official DNSCrypt directory' : 'Fetch & verify official resolvers and relays list'}
					onclick={syncCatalog}
				>
					<RefreshCw size={12} strokeWidth={1.75} class={syncing ? 'animate-spin' : ''} aria-hidden="true" />
					<span>{syncing ? 'Syncing…' : 'Sync Official Directory'}</span>
				</button>
			</div>

			<div class="space-y-2.5">
				<div class="flex flex-wrap items-center gap-2">
					<div class="relative min-w-52 flex-1">
						<Search size={13} strokeWidth={1.75} class="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden="true" />
						<input
							type="search"
							class="input w-full pl-8 text-xs"
							aria-label="Search DNSCrypt resolver directory"
							placeholder="Search by name, description, IP, or provider…"
							bind:value={resolverQuery}
						/>
					</div>
					<div class="seg" role="group" aria-label="Filter by protocol">
						{#each [['all', 'All'], ['dnscrypt', 'DNSCrypt'], ['doh', 'DoH'], ['dot', 'DoT'], ['doq', 'DoQ']] as [id, label] (id)}
							<button
								type="button"
								class="seg-btn {protocolFilter === id ? 'seg-btn-active' : ''}"
								aria-pressed={protocolFilter === id}
								onclick={() => (protocolFilter = id as ProtocolFilter)}
							>
								{label}
							</button>
						{/each}
					</div>
				</div>

				<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
					<div class="flex flex-wrap items-center gap-1.5">
						<button
							type="button"
							class="chip cursor-pointer border transition-colors {filterNoLog ? 'border-accent/45 bg-accent/12 text-accent' : 'border-line bg-bg text-muted hover:text-fg'}"
							aria-pressed={filterNoLog}
							onclick={() => (filterNoLog = !filterNoLog)}
						>
							No-Log
						</button>
						<button
							type="button"
							class="chip cursor-pointer border transition-colors {filterNoFilter ? 'border-accent/45 bg-accent/12 text-accent' : 'border-line bg-bg text-muted hover:text-fg'}"
							aria-pressed={filterNoFilter}
							onclick={() => (filterNoFilter = !filterNoFilter)}
						>
							No-Filter
						</button>
						<button
							type="button"
							class="chip cursor-pointer border transition-colors {filterDnssec ? 'border-accent/45 bg-accent/12 text-accent' : 'border-line bg-bg text-muted hover:text-fg'}"
							aria-pressed={filterDnssec}
							onclick={() => (filterDnssec = !filterDnssec)}
						>
							DNSSEC
						</button>
						<button
							type="button"
							class="chip cursor-pointer border transition-colors {filterIpv4 ? 'border-accent/45 bg-accent/12 text-accent' : 'border-line bg-bg text-muted hover:text-fg'}"
							aria-pressed={filterIpv4}
							onclick={() => (filterIpv4 = !filterIpv4)}
						>
							IPv4
						</button>
						<button
							type="button"
							class="chip cursor-pointer border transition-colors {filterIpv6 ? 'border-accent/45 bg-accent/12 text-accent' : 'border-line bg-bg text-muted hover:text-fg'}"
							aria-pressed={filterIpv6}
							onclick={() => (filterIpv6 = !filterIpv6)}
						>
							IPv6
						</button>
					</div>
					<div class="flex items-center gap-2 font-mono text-[11px] text-muted tabular-nums">
						<span>{filteredResolvers.length} of {catalog?.resolvers.length ?? 0}</span>
						{#if hasActiveFilters}
							<button type="button" class="cursor-pointer font-sans text-xs text-accent hover:underline" onclick={clearResolverFilters}>Clear</button>
						{/if}
					</div>
				</div>
			</div>

			{#if catalogLoading && !catalog}
				<div class="h-32 animate-pulse rounded-lg bg-panel2"></div>
			{:else if filteredResolvers.length === 0}
				<div class="rounded-lg border border-line bg-bg/40 p-5 text-center text-xs text-muted">
					No resolvers match the current filters.
					{#if hasActiveFilters}
						<button type="button" class="ml-1 cursor-pointer text-accent hover:underline" onclick={clearResolverFilters}>Reset filters</button>
					{/if}
				</div>
			{:else}
				<div class="max-h-96 divide-y divide-line overflow-y-auto rounded-lg border border-line bg-bg/40">
					{#each filteredResolvers as r (r.stamp + r.name)}
						{@const inPrimary = servers.includes(r.stamp)}
						{@const inFallback = fallbackServers.includes(r.stamp)}
						{@const meta = resolverMeta(r)}
						<div class="flex flex-col gap-2 px-3 py-2.5 transition-colors hover:bg-panel2/40 sm:flex-row sm:items-center sm:justify-between">
							<div class="min-w-0 space-y-0.5">
								<div class="flex flex-wrap items-center gap-2">
									<span class="font-mono text-xs font-semibold text-fg">{r.name}</span>
									<span class="chip {protocolBadgeClass(r.protocol)}">{protocolBadgeLabel(r.protocol)}</span>
								</div>
								{#if r.description}
									<p class="truncate text-xs text-muted" title={r.description}>{r.description}</p>
								{/if}
								{#if meta}
									<div class="truncate font-mono text-[11px] text-muted/90">{meta}</div>
								{/if}
							</div>
							<div class="flex shrink-0 flex-wrap items-center gap-1.5">
								<button
									type="button"
									class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {inPrimary ? 'border-ok/40 bg-ok/12 text-ok' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
									disabled={disabled}
									onclick={() => togglePrimary(r.stamp)}
								>
									{#if inPrimary}
										<Check size={12} strokeWidth={2} aria-hidden="true" />
									{:else}
										<Plus size={12} strokeWidth={2} aria-hidden="true" />
									{/if}
									<span>Primary</span>
								</button>
								<button
									type="button"
									class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {inFallback ? 'border-warn/40 bg-warn/12 text-warn' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
									disabled={disabled}
									onclick={() => toggleFallback(r.stamp)}
								>
									{#if inFallback}
										<Check size={12} strokeWidth={2} aria-hidden="true" />
									{:else}
										<Plus size={12} strokeWidth={2} aria-hidden="true" />
									{/if}
									<span>Fallback</span>
								</button>
								{#if isDnscryptProtocol(r.protocol)}
									<button
										type="button"
										class="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-panel px-2 py-1 text-xs text-muted transition-colors hover:border-line-strong hover:text-fg"
										title="Inspect stamp and test live DNSCrypt handshake"
										onclick={() => openAndTestStamp(r.stamp)}
									>
										<Play size={11} strokeWidth={2} aria-hidden="true" />
										<span>Test</span>
									</button>
								{/if}
							</div>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	{/if}

	<!-- TAB 2: ANONYMIZED RELAYS & ROUTING -->
	{#if activeTab === 'relays'}
		<div class="divide-y divide-line">
			<div class="flex items-start gap-2.5 pb-4 text-xs text-muted">
				<ShieldCheck size={15} strokeWidth={1.75} class="mt-0.5 shrink-0 text-ok" aria-hidden="true" />
				<p class="leading-relaxed">
					<strong class="font-medium text-fg">Anonymized DNSCrypt</strong> encrypts to the resolver and forwards through a third-party relay: your ISP sees encrypted traffic, the relay sees only your IP, and the resolver sees only your query.
				</p>
			</div>

			<div class="grid gap-4 py-4 sm:grid-cols-2">
				<div class="space-y-1">
					<label class="flex items-center gap-2.5 text-[13px] text-fg">
						<input
							type="checkbox"
							class={SWITCH_CLS}
							checked={Boolean(dnscrypt.require_anonymized)}
							disabled={disabled}
							onchange={(e) => patchDnscrypt({ require_anonymized: e.currentTarget.checked })}
						/>
						<span>Require anonymized routing (fail closed)</span>
					</label>
					<p class="pl-10.5 text-xs text-muted">
						Never fall back to direct resolver connections if no valid relay is reachable or distinct from the resolver IP.
					</p>
				</div>
				<div class="space-y-1">
					<label class="block text-xs font-medium text-fg">
						Certificate refresh interval (seconds)
						<input
							class="input mt-1 w-full font-mono"
							type="number"
							min="60"
							disabled={disabled}
							value={dnscrypt.cert_refresh_secs ?? 14400}
							oninput={(e) => {
								const v = e.currentTarget.valueAsNumber;
								if (!Number.isNaN(v)) patchDnscrypt({ cert_refresh_secs: v });
							}}
						/>
					</label>
					<p class="text-xs text-muted">Default 14400 s (4 hours). Rotates DNSCrypt resolver certificates automatically.</p>
				</div>
			</div>

			<!-- Active Global Relays -->
			<div class="space-y-2.5 py-4">
				<div class="flex items-center justify-between gap-2">
					<h4 class="text-xs font-semibold text-fg">Active global relays</h4>
					<span class="font-mono text-[11px] text-muted tabular-nums">{dnscrypt.relays.length} configured</span>
				</div>
				{#if dnscrypt.relays.length === 0}
					<p class="rounded-lg border border-dashed border-line bg-bg/30 px-3 py-3 text-xs text-muted">
						No global relays configured. DNSCrypt resolvers connect directly unless overridden per resolver below.
					</p>
				{:else}
					<ul class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40">
						{#each dnscrypt.relays as relay (relay)}
							{@const info = describeRelay(relay)}
							<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="min-w-0">
									<div class="flex flex-wrap items-center gap-2">
										<span class="led bg-ok" aria-hidden="true"></span>
										<span class="font-mono font-medium text-fg">{info.title}</span>
										{#if info.addr && info.addr !== info.title}
											<span class="font-mono text-muted">{info.addr}</span>
										{/if}
									</div>
									<div class="pl-3.5 font-mono text-[11px] text-muted" title={relay}>{shortStamp(relay, 20, 8)}</div>
								</div>
								<button
									type="button"
									class="btn-danger py-1 text-xs"
									disabled={disabled}
									onclick={() => toggleGlobalRelay(relay)}
								>
									Remove
								</button>
							</li>
						{/each}
					</ul>
				{/if}

				<!-- Custom relay input -->
				<div class="space-y-1.5 pt-1">
					<div class="flex flex-wrap gap-2">
						<input
							type="text"
							class="input min-w-52 flex-1 font-mono text-xs"
							aria-label="Custom DNSCrypt relay stamp"
							placeholder="Paste custom relay stamp (sdns://g...)"
							disabled={disabled}
							bind:value={customRelayInput}
						/>
						<button
							type="button"
							class="btn text-xs"
							disabled={disabled || !customRelayInfo || !isRelayProtocol(customRelayInfo.protocol)}
							onclick={addCustomRelay}
						>
							<Plus size={13} strokeWidth={1.75} aria-hidden="true" />
							<span>Add relay</span>
						</button>
					</div>
					{#if customRelayChecking}
						<p class="text-xs text-muted">Validating relay stamp…</p>
					{:else if customRelayError}
						<p class="text-xs text-warn">{customRelayError}</p>
					{:else if customRelayInfo}
						<p class="text-xs text-ok">
							Valid DNSCrypt relay: <span class="font-mono">{customRelayInfo.addr ?? customRelayInfo.display_name}</span>
						</p>
					{/if}
				</div>
			</div>

			<!-- Relay Directory Picker -->
			<div class="space-y-2.5 py-4">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h4 class="text-xs font-semibold text-fg">Relay directory picker</h4>
					{#if catalog && catalog.relays.length > 0}
						<span class="font-mono text-[11px] text-muted tabular-nums">{filteredRelays.length} of {catalog.relays.length} relays</span>
					{/if}
				</div>
				{#if !catalog || catalog.relays.length === 0}
					<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-bg/40 p-3 text-xs">
						<span class="text-muted">
							Sync the official Minisign-verified DNSCrypt directory to browse public anonymized relays.
						</span>
						<button
							type="button"
							class="btn py-1 text-xs"
							disabled={syncing || !app.isAdmin}
							title={!app.isAdmin ? 'Admin role required to sync directory' : undefined}
							onclick={syncCatalog}
						>
							<RefreshCw size={12} strokeWidth={1.75} class={syncing ? 'animate-spin' : ''} aria-hidden="true" />
							<span>{syncing ? 'Syncing…' : 'Sync relays list'}</span>
						</button>
					</div>
				{:else}
					<div class="flex flex-wrap items-center gap-2">
						<div class="relative min-w-48 flex-1">
							<Search size={13} strokeWidth={1.75} class="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden="true" />
							<input
								type="search"
								class="input w-full pl-8 text-xs"
								aria-label="Search relay directory"
								placeholder="Search relays by name, location, or IP…"
								bind:value={relayQuery}
							/>
						</div>
						<div class="seg" role="group" aria-label="Filter relays by IP version">
							{#each [['all', 'All'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6']] as [id, label] (id)}
								<button
									type="button"
									class="seg-btn {relayIpFilter === id ? 'seg-btn-active' : ''}"
									aria-pressed={relayIpFilter === id}
									onclick={() => (relayIpFilter = id as typeof relayIpFilter)}
								>
									{label}
								</button>
							{/each}
						</div>
					</div>
					{#if filteredRelays.length === 0}
						<p class="rounded-lg border border-line bg-bg/40 p-4 text-center text-xs text-muted">No relays match your search.</p>
					{:else}
						<div class="max-h-56 divide-y divide-line overflow-y-auto rounded-lg border border-line bg-bg/40">
							{#each filteredRelays as relay (relay.stamp + relay.name)}
								{@const active = dnscrypt.relays.includes(relay.stamp)}
								<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs transition-colors hover:bg-panel2/40">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-2">
											<span class="font-mono font-medium text-fg">{relay.name}</span>
											{#if relay.addr || relay.ipv6}
												<span class="font-mono text-[11px] text-muted">{[relay.addr, relay.ipv6 ? 'IPv6' : null].filter(Boolean).join(' · ')}</span>
											{/if}
										</div>
										{#if relay.description}
											<p class="truncate text-muted" title={relay.description}>{relay.description}</p>
										{/if}
									</div>
									<button
										type="button"
										class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {active ? 'border-ok/40 bg-ok/12 text-ok' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
										disabled={disabled}
										onclick={() => toggleGlobalRelay(relay.stamp)}
									>
										{#if active}
											<Check size={12} strokeWidth={2} aria-hidden="true" />
											<span>Active</span>
										{:else}
											<Plus size={12} strokeWidth={2} aria-hidden="true" />
											<span>Add relay</span>
										{/if}
									</button>
								</div>
							{/each}
						</div>
					{/if}
				{/if}
			</div>

			<!-- Per-Resolver Route Overrides -->
			<div class="space-y-2.5 pt-4">
				<div>
					<h4 class="text-xs font-semibold text-fg">Per-resolver route overrides</h4>
					<p class="mt-0.5 text-xs text-muted">
						Override how individual DNSCrypt resolvers route through relays (global relays by default, direct bypass, or custom relays).
					</p>
				</div>
				{#if routeTargets.length === 0}
					<p class="rounded-lg border border-dashed border-line bg-bg/30 p-3 text-xs text-muted">
						Add a DNSCrypt stamp to Primary or Fallback servers (from the Resolver Directory or Upstream servers box) to configure per-resolver relay routes.
					</p>
				{:else}
					<div class="divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40">
						{#each routeTargets as target (target.stamp)}
							{@const mode = routeModeFor(target.stamp)}
							{@const customList = dnscrypt.routes?.[target.stamp] ?? []}
							<div class="space-y-2.5 px-3 py-2.5">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-1.5 text-xs">
											<span class="font-mono font-medium text-fg">{target.name}</span>
											{#each target.roles as role (role)}
												<span class="chip {role === 'primary' ? 'bg-ok/12 text-ok' : 'bg-warn/12 text-warn'}">{role}</span>
											{/each}
											{#if target.orphaned}
												<span class="chip bg-panel2 text-muted">not in server list</span>
											{/if}
										</div>
										<div class="font-mono text-[11px] text-muted" title={target.stamp}>
											{target.addr ? `${target.addr} · ` : ''}{shortStamp(target.stamp, 14, 6)}
										</div>
									</div>
									<select
										class="input text-xs"
										aria-label={`Relay routing for ${target.name}`}
										disabled={disabled}
										value={mode}
										onchange={(e) => setRouteMode(target.stamp, e.currentTarget.value as RouteMode)}
									>
										<option value="global">Use global relays</option>
										<option value="direct">Direct (bypass relays)</option>
										<option value="custom">Custom relays</option>
									</select>
								</div>

								{#if mode === 'custom'}
									<div class="space-y-2 border-t border-line/70 pt-2">
										{#if customList.length > 0}
											<div class="flex flex-wrap gap-1.5">
												{#each customList as r (r)}
													{@const rd = describeRelay(r)}
													<span class="chip gap-1 border border-line bg-panel text-fg" title={r}>
														<span class="font-mono">{rd.title}</span>
														<button
															type="button"
															class="ml-0.5 inline-flex cursor-pointer items-center text-muted transition-colors hover:text-block disabled:opacity-50"
															aria-label={`Remove ${rd.title}`}
															disabled={disabled}
															onclick={() => removeRouteRelay(target.stamp, r)}
														>
															<X size={11} strokeWidth={2} aria-hidden="true" />
														</button>
													</span>
												{/each}
											</div>
										{:else}
											<p class="text-xs text-warn">Select or paste at least one relay below (an empty list bypasses relays).</p>
										{/if}
										<div class="flex flex-wrap gap-2">
											{#if knownRelayOptions.length > 0}
												<select
													class="input min-w-44 flex-1 text-xs"
													aria-label={`Pick relay for ${target.name}`}
													disabled={disabled}
													value=""
													onchange={(e) => {
														const v = e.currentTarget.value;
														if (v) {
															addRouteRelay(target.stamp, v);
															e.currentTarget.value = '';
														}
													}}
												>
													<option value="">Add from known relays…</option>
													{#each knownRelayOptions as opt (opt.stamp)}
														<option value={opt.stamp} disabled={customList.includes(opt.stamp)}>{opt.label}</option>
													{/each}
												</select>
											{/if}
											<div class="flex min-w-48 flex-1 gap-1.5">
												<input
													type="text"
													class="input min-w-0 flex-1 font-mono text-xs"
													aria-label={`Custom relay stamp for ${target.name}`}
													placeholder="sdns://g..."
													disabled={disabled}
													value={customRouteInputs[target.stamp] ?? ''}
													oninput={(e) => (customRouteInputs = { ...customRouteInputs, [target.stamp]: e.currentTarget.value })}
												/>
												<button
													type="button"
													class="btn py-1 text-xs"
													disabled={disabled || !isStamp(customRouteInputs[target.stamp] ?? '')}
													onclick={() => addRouteRelay(target.stamp, customRouteInputs[target.stamp] ?? '')}
												>
													Add
												</button>
											</div>
										</div>
									</div>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>
	{/if}

	<!-- TAB 3: STAMP INSPECTOR & LIVE TESTER -->
	{#if activeTab === 'inspector'}
		<div class="space-y-4">
			<div class="space-y-1.5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<label class="text-xs font-medium text-muted" for="dnscrypt-stamp-inspector">
						Paste any <code class="font-mono text-fg/80">sdns://</code> DNS stamp to decode and verify
					</label>
					{#if inspectInput}
						<div class="flex items-center gap-3">
							<button
								type="button"
								class="inline-flex cursor-pointer items-center gap-1 text-xs text-muted transition-colors hover:text-fg"
								onclick={copyInspectStamp}
							>
								{#if copiedStamp}
									<Check size={12} strokeWidth={2} class="text-ok" aria-hidden="true" />
									<span class="text-ok">Copied</span>
								{:else}
									<Copy size={12} strokeWidth={1.75} aria-hidden="true" />
									<span>Copy</span>
								{/if}
							</button>
							<button
								type="button"
								class="cursor-pointer text-xs text-muted transition-colors hover:text-fg"
								onclick={() => {
									inspectInput = '';
									inspectInfo = null;
									inspectError = '';
									probeResult = null;
									probeError = '';
								}}
							>
								Clear
							</button>
						</div>
					{/if}
				</div>
				<textarea
					id="dnscrypt-stamp-inspector"
					rows="2"
					class="input w-full font-mono text-xs"
					placeholder="sdns://AQcAAAAAAAAAE..."
					bind:value={inspectInput}
				></textarea>
				{#if catalog && catalog.resolvers.length > 0 && !inspectInput}
					<div class="flex flex-wrap items-center gap-1.5 text-xs text-muted">
						<span>Try a sample:</span>
						{#each catalog.resolvers.slice(0, 3) as sample (sample.name)}
							<button
								type="button"
								class="cursor-pointer rounded border border-line bg-bg px-2 py-0.5 font-mono text-[11px] text-fg/80 transition-colors hover:border-accent hover:text-accent"
								onclick={() => (inspectInput = sample.stamp)}
							>
								{sample.name}
							</button>
						{/each}
					</div>
				{/if}
			</div>

			{#if inspectDecoding}
				<p class="text-xs text-muted">Decoding DNS stamp…</p>
			{:else if inspectError}
				<div class="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
					{inspectError}
				</div>
			{:else if inspectInfo}
				{@const trimmedStamp = inspectInput.trim()}
				{@const inPrimary = servers.includes(trimmedStamp)}
				{@const inFallback = fallbackServers.includes(trimmedStamp)}
				{@const inRelays = dnscrypt.relays.includes(trimmedStamp)}
				{@const inspectAttrs = [
					inspectInfo.dnssec ? 'DNSSEC' : null,
					inspectInfo.no_log ? 'No-Log' : null,
					inspectInfo.no_filter ? 'No-Filter' : null,
					inspectInfo.has_pins ? `Pinned (${inspectInfo.pin_count} ${inspectInfo.pin_count === 1 ? 'hash' : 'hashes'})` : null
				].filter(Boolean).join(' · ')}
				<div class="space-y-4 border-t border-line pt-4">
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="chip {protocolBadgeClass(inspectInfo.protocol)}">
									{protocolBadgeLabel(inspectInfo.protocol)}
								</span>
								<span class="font-mono text-sm font-semibold break-all text-fg">
									{inspectInfo.display_name}
								</span>
							</div>
							{#if inspectAttrs}
								<p class="font-mono text-[11px] text-muted">{inspectAttrs}</p>
							{/if}
						</div>

						<div class="flex flex-wrap items-center gap-1.5">
							{#if isRelayProtocol(inspectInfo.protocol)}
								<button
									type="button"
									class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {inRelays ? 'border-ok/40 bg-ok/12 text-ok' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
									disabled={disabled}
									onclick={() => toggleGlobalRelay(trimmedStamp)}
								>
									{#if inRelays}
										<Check size={12} strokeWidth={2} aria-hidden="true" />
										<span>Active Relay</span>
									{:else}
										<Plus size={12} strokeWidth={2} aria-hidden="true" />
										<span>Add as Relay</span>
									{/if}
								</button>
							{:else}
								<button
									type="button"
									class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {inPrimary ? 'border-ok/40 bg-ok/12 text-ok' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
									disabled={disabled}
									onclick={() => togglePrimary(trimmedStamp)}
								>
									{#if inPrimary}
										<Check size={12} strokeWidth={2} aria-hidden="true" />
										<span>Primary</span>
									{:else}
										<Plus size={12} strokeWidth={2} aria-hidden="true" />
										<span>Add to Primary</span>
									{/if}
								</button>
								<button
									type="button"
									class="inline-flex cursor-pointer items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 {inFallback ? 'border-warn/40 bg-warn/12 text-warn' : 'border-line bg-panel text-fg hover:border-line-strong hover:bg-panel2'}"
									disabled={disabled}
									onclick={() => toggleFallback(trimmedStamp)}
								>
									{#if inFallback}
										<Check size={12} strokeWidth={2} aria-hidden="true" />
										<span>Fallback</span>
									{:else}
										<Plus size={12} strokeWidth={2} aria-hidden="true" />
										<span>Add to Fallback</span>
									{/if}
								</button>
							{/if}
						</div>
					</div>

					<dl class="grid divide-y divide-line overflow-hidden rounded-lg border border-line bg-bg/40 text-xs sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
						<div class="px-3 py-2">
							<dt class="text-[11px] text-muted">Protocol</dt>
							<dd class="mt-0.5 font-mono text-fg">{inspectInfo.protocol}</dd>
						</div>
						<div class="px-3 py-2">
							<dt class="text-[11px] text-muted">Provider / Host</dt>
							<dd class="mt-0.5 font-mono break-all text-fg">{inspectInfo.provider_name ?? '–'}</dd>
						</div>
						<div class="px-3 py-2">
							<dt class="text-[11px] text-muted">Address (IP:port)</dt>
							<dd class="mt-0.5 font-mono break-all text-fg">{inspectInfo.addr ?? '–'}</dd>
						</div>
						<div class="px-3 py-2">
							<dt class="text-[11px] text-muted">{inspectInfo.path ? 'HTTP Path' : 'TLS Pins'}</dt>
							<dd class="mt-0.5 font-mono break-all text-fg">
								{inspectInfo.path ?? (inspectInfo.has_pins ? `${inspectInfo.pin_count} pin(s)` : 'none')}
							</dd>
						</div>
					</dl>

					{#if isDnscryptProtocol(inspectInfo.protocol)}
						<div class="space-y-3 border-t border-line pt-3">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<label class="flex items-center gap-2.5 text-xs text-muted">
									<input
										type="checkbox"
										class={SWITCH_CLS}
										bind:checked={probeUseGlobalRelays}
										disabled={dnscrypt.relays.length === 0}
									/>
									<span>
										Route test through configured global relays
										{#if dnscrypt.relays.length > 0}
											<span class="font-mono text-fg">({dnscrypt.relays.length} configured)</span>
										{:else}
											<span>(none configured)</span>
										{/if}
									</span>
								</label>
								<button
									type="button"
									class="btn-primary py-1 text-xs"
									disabled={probeBusy}
									onclick={() => runHandshakeProbe()}
								>
									{#if probeBusy}
										<RefreshCw size={12} strokeWidth={2} class="animate-spin" aria-hidden="true" />
										<span>Testing handshake…</span>
									{:else}
										<Play size={12} strokeWidth={2} aria-hidden="true" />
										<span>Test Handshake</span>
									{/if}
								</button>
							</div>

							{#if probeError}
								<div class="rounded-md border border-block/35 bg-block/10 px-3 py-2 text-xs text-block" role="alert">
									{probeError}
								</div>
							{:else if probeResult}
								{@const st = probeResult.status}
								{@const expiry = fmtCertExpiry(st.cert_ts_end)}
								{#if st.last_error}
									<div class="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn" role="alert">
										<span class="font-medium">Handshake failed:</span> {st.last_error}
									</div>
								{:else}
									<div class="overflow-hidden rounded-lg border border-ok/35 bg-bg/40">
										<div class="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-ok/8 px-3 py-2 text-xs">
											<span class="inline-flex items-center gap-2 font-medium text-ok">
												<span class="led bg-ok" aria-hidden="true"></span>
												<span>DNSCrypt certificate verified</span>
											</span>
											<span class="font-mono font-semibold text-fg tabular-nums">
												{probeResult.latency_ms.toFixed(1)} ms
											</span>
										</div>
										<dl class="grid divide-y divide-line text-xs sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
											<div class="px-3 py-2">
												<dt class="text-[11px] text-muted">Route</dt>
												<dd class="mt-0.5 font-mono text-fg">
													{#if st.anonymized && st.active_relay}
														<span class="text-ok">via {st.active_relay}</span>
													{:else}
														Direct ({st.resolver_addr})
													{/if}
												</dd>
											</div>
											<div class="px-3 py-2">
												<dt class="text-[11px] text-muted">Cipher suite</dt>
												<dd class="mt-0.5 font-mono text-fg">{st.cipher_suite ?? '–'}</dd>
											</div>
											<div class="px-3 py-2">
												<dt class="text-[11px] text-muted">Cert serial</dt>
												<dd class="mt-0.5 font-mono text-fg tabular-nums">
													{st.cert_serial != null ? `#${st.cert_serial}` : '–'}
												</dd>
											</div>
											<div class="px-3 py-2">
												<dt class="text-[11px] text-muted">Certificate expiry</dt>
												<dd class="mt-0.5 font-mono tabular-nums {expiry?.expired ? 'text-block' : expiry?.soon ? 'text-warn' : 'text-fg'}">
													{#if st.cert_ts_end}
														{fmtDateTime(st.cert_ts_end)}{expiry ? ` (${expiry.text})` : ''}
													{:else}
														–
													{/if}
												</dd>
											</div>
										</dl>
									</div>
								{/if}
							{/if}
						</div>
					{/if}
				</div>
			{/if}
		</div>
	{/if}
</div>
