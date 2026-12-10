<script lang="ts">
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
</script>

<div class="rounded-lg border border-line p-3 space-y-3" data-testid="dnscrypt-settings">
	<div class="flex flex-wrap items-start justify-between gap-2">
		<div>
			<h3 class="label">DNSCrypt &amp; Anonymized Relays · reload</h3>
			<p class="text-xs text-muted">
				Browse verified DNS stamps, configure anonymized DNSCrypt relays and per-resolver routes, or inspect and test any <code class="font-mono">sdns://</code> stamp.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1.5">
			{#if configuredStampCount > 0}
				<span class="chip bg-cache/15 text-cache">
					{configuredStampCount} {configuredStampCount === 1 ? 'stamp' : 'stamps'}
				</span>
			{/if}
			{#if dnscrypt.relays.length > 0}
				<span class="chip bg-accent/15 text-accent">
					{dnscrypt.relays.length} {dnscrypt.relays.length === 1 ? 'relay' : 'relays'}{dnscrypt.require_anonymized ? ' · fail-closed' : ''}
				</span>
			{:else}
				<span class="chip bg-panel2 text-muted">Direct (no relays)</span>
			{/if}
		</div>
	</div>

	<div class="flex flex-wrap gap-1 border-b border-line pb-2" role="tablist" aria-label="DNSCrypt configuration">
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'directory'}
			class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'directory' ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2 hover:text-fg'}"
			onclick={() => (activeTab = 'directory')}
		>
			Resolver Directory
			{#if catalog}
				<span class="ml-1 rounded bg-panel2 px-1.5 py-0.25 text-[10px] tabular-nums text-muted">{catalog.resolvers.length}</span>
			{/if}
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'relays'}
			class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'relays' ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2 hover:text-fg'}"
			onclick={() => (activeTab = 'relays')}
		>
			Anonymized Relays &amp; Routing
			{#if dnscrypt.relays.length > 0}
				<span class="ml-1 rounded bg-accent/20 px-1.5 py-0.25 text-[10px] tabular-nums text-accent">{dnscrypt.relays.length}</span>
			{/if}
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'inspector'}
			class="rounded-lg px-3 py-1.5 text-xs font-medium transition-colors {activeTab === 'inspector' ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-panel2 hover:text-fg'}"
			onclick={() => (activeTab = 'inspector')}
		>
			Stamp Inspector &amp; Live Tester
		</button>
	</div>

	{#if syncNotice}
		<div
			class="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs {syncNotice.kind === 'ok' ? 'border-accent/40 bg-accent/10 text-accent' : 'border-warn/40 bg-warn/10 text-warn'}"
			role="status"
		>
			<span>{syncNotice.text}</span>
			<button type="button" class="text-muted hover:text-fg" onclick={() => (syncNotice = null)} aria-label="Dismiss notice">✕</button>
		</div>
	{/if}

	<!-- TAB 1: RESOLVER DIRECTORY -->
	{#if activeTab === 'directory'}
		<div class="space-y-3">
			<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-panel2/30 px-3 py-2 text-xs">
				<div class="flex flex-wrap items-center gap-2">
					{#if catalogLoading && !catalog}
						<span class="text-muted">Loading resolver directory…</span>
					{:else if catalog}
						{#if catalog.source === 'synced'}
							<span class="chip bg-accent/15 text-accent">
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
						<span class="text-muted tabular-nums">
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
					{#if syncing}
						<span class="inline-block h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden="true"></span>
						Syncing…
					{:else}
						Sync Official Directory
					{/if}
				</button>
			</div>

			<div class="space-y-2">
				<div class="flex flex-wrap items-center gap-2">
					<input
						type="search"
						class="input min-w-52 flex-1 text-xs"
						aria-label="Search DNSCrypt resolver directory"
						placeholder="Search by name, description, IP, or provider…"
						bind:value={resolverQuery}
					/>
					<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="Filter by protocol">
						{#each [['all', 'All'], ['dnscrypt', 'DNSCrypt'], ['doh', 'DoH'], ['dot', 'DoT'], ['doq', 'DoQ']] as [id, label] (id)}
							<button
								type="button"
								class="px-2.5 py-1 text-xs {protocolFilter === id ? 'bg-accent/15 text-accent font-medium' : 'text-muted hover:bg-panel2'}"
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
							class="chip border transition-colors {filterNoLog ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2/50 text-muted hover:text-fg'}"
							aria-pressed={filterNoLog}
							onclick={() => (filterNoLog = !filterNoLog)}
						>
							No-Log
						</button>
						<button
							type="button"
							class="chip border transition-colors {filterNoFilter ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2/50 text-muted hover:text-fg'}"
							aria-pressed={filterNoFilter}
							onclick={() => (filterNoFilter = !filterNoFilter)}
						>
							No-Filter
						</button>
						<button
							type="button"
							class="chip border transition-colors {filterDnssec ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2/50 text-muted hover:text-fg'}"
							aria-pressed={filterDnssec}
							onclick={() => (filterDnssec = !filterDnssec)}
						>
							DNSSEC
						</button>
						<button
							type="button"
							class="chip border transition-colors {filterIpv4 ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2/50 text-muted hover:text-fg'}"
							aria-pressed={filterIpv4}
							onclick={() => (filterIpv4 = !filterIpv4)}
						>
							IPv4
						</button>
						<button
							type="button"
							class="chip border transition-colors {filterIpv6 ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2/50 text-muted hover:text-fg'}"
							aria-pressed={filterIpv6}
							onclick={() => (filterIpv6 = !filterIpv6)}
						>
							IPv6
						</button>
					</div>
					<div class="flex items-center gap-2 text-muted tabular-nums">
						<span>{filteredResolvers.length} of {catalog?.resolvers.length ?? 0}</span>
						{#if hasActiveFilters}
							<button type="button" class="text-accent hover:underline" onclick={clearResolverFilters}>Clear</button>
						{/if}
					</div>
				</div>
			</div>

			{#if catalogLoading && !catalog}
				<div class="h-32 animate-pulse rounded-lg bg-panel2"></div>
			{:else if filteredResolvers.length === 0}
				<div class="rounded-lg border border-line p-4 text-center text-xs text-muted">
					No resolvers match the current filters.
					{#if hasActiveFilters}
						<button type="button" class="ml-1 text-accent hover:underline" onclick={clearResolverFilters}>Reset filters</button>
					{/if}
				</div>
			{:else}
				<div class="max-h-96 divide-y divide-line overflow-y-auto rounded-lg border border-line">
					{#each filteredResolvers as r (r.stamp + r.name)}
						{@const inPrimary = servers.includes(r.stamp)}
						{@const inFallback = fallbackServers.includes(r.stamp)}
						<div class="flex flex-col gap-2 p-2.5 sm:flex-row sm:items-center sm:justify-between">
							<div class="min-w-0 space-y-1">
								<div class="flex flex-wrap items-center gap-1.5">
									<span class="font-mono text-xs font-semibold text-fg">{r.name}</span>
									<span class="chip {protocolBadgeClass(r.protocol)}">{protocolBadgeLabel(r.protocol)}</span>
									{#if r.no_log}<span class="chip bg-panel2 text-muted">No-Log</span>{/if}
									{#if r.no_filter}<span class="chip bg-panel2 text-muted">No-Filter</span>{/if}
									{#if r.dnssec}<span class="chip bg-panel2 text-muted">DNSSEC</span>{/if}
									{#if r.has_pins}<span class="chip bg-panel2 text-muted">Pinned</span>{/if}
									{#if r.ipv6}<span class="chip bg-panel2 text-muted">IPv6</span>{/if}
								</div>
								{#if r.description}
									<p class="text-xs text-muted">{r.description}</p>
								{/if}
								<div class="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] text-muted">
									{#if r.addr}<span>{r.addr}</span>{/if}
									{#if r.provider_name && r.provider_name !== r.name}
										<span class="truncate">{r.provider_name}</span>
									{/if}
								</div>
							</div>
							<div class="flex shrink-0 flex-wrap items-center gap-1.5">
								<button
									type="button"
									class="rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:opacity-50 {inPrimary ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2 text-fg hover:border-accent'}"
									disabled={disabled}
									onclick={() => togglePrimary(r.stamp)}
								>
									{inPrimary ? '✓ Primary' : '+ Primary'}
								</button>
								<button
									type="button"
									class="rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:opacity-50 {inFallback ? 'border-warn/50 bg-warn/15 text-warn' : 'border-line bg-panel2 text-fg hover:border-accent'}"
									disabled={disabled}
									onclick={() => toggleFallback(r.stamp)}
								>
									{inFallback ? '✓ Fallback' : '+ Fallback'}
								</button>
								{#if isDnscryptProtocol(r.protocol)}
									<button
										type="button"
										class="rounded-md border border-line bg-panel2 px-2 py-1 text-xs text-muted hover:border-accent hover:text-fg"
										title="Inspect stamp and test live DNSCrypt handshake"
										onclick={() => openAndTestStamp(r.stamp)}
									>
										Test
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
		<div class="space-y-4">
			<div class="flex items-start gap-2.5 rounded-lg border border-accent/30 bg-accent/5 p-3 text-xs">
				<svg class="mt-0.5 h-4 w-4 shrink-0 text-accent" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
				<p class="text-muted">
					<strong class="font-medium text-fg">Anonymized DNSCrypt</strong> encrypts to the resolver and forwards through a third-party relay — your ISP sees encrypted noise, the relay sees only your IP, and the resolver sees only your query.
				</p>
			</div>

			<div class="grid gap-3 sm:grid-cols-2">
				<div class="rounded-lg border border-line p-2.5 space-y-1">
					<label class="flex items-center gap-2 text-sm">
						<input
							type="checkbox"
							checked={Boolean(dnscrypt.require_anonymized)}
							disabled={disabled}
							onchange={(e) => patchDnscrypt({ require_anonymized: e.currentTarget.checked })}
						/>
						Require anonymized routing (fail closed)
					</label>
					<p class="text-xs text-muted">
						Never fall back to direct resolver connections if no valid relay is reachable or distinct from the resolver IP.
					</p>
				</div>
				<div class="rounded-lg border border-line p-2.5 space-y-1">
					<label class="block text-sm">
						Certificate refresh interval (seconds)
						<input
							class="input mt-1 w-full"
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
			<div class="space-y-2">
				<div class="flex items-center justify-between gap-2">
					<h4 class="label">Active Global Relays</h4>
					<span class="text-xs text-muted tabular-nums">{dnscrypt.relays.length} configured</span>
				</div>
				{#if dnscrypt.relays.length === 0}
					<p class="rounded-lg border border-dashed border-line p-3 text-xs text-muted">
						No global relays configured. DNSCrypt resolvers connect directly unless overridden per resolver below.
					</p>
				{:else}
					<ul class="divide-y divide-line rounded-lg border border-line">
						{#each dnscrypt.relays as relay (relay)}
							{@const info = describeRelay(relay)}
							<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="min-w-0">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-mono font-medium text-fg">{info.title}</span>
										{#if info.addr && info.addr !== info.title}
											<span class="font-mono text-muted">{info.addr}</span>
										{/if}
									</div>
									<div class="font-mono text-[11px] text-muted" title={relay}>{shortStamp(relay, 20, 8)}</div>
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
							Add relay
						</button>
					</div>
					{#if customRelayChecking}
						<p class="text-xs text-muted">Validating relay stamp…</p>
					{:else if customRelayError}
						<p class="text-xs text-warn">{customRelayError}</p>
					{:else if customRelayInfo}
						<p class="text-xs text-accent">
							Valid DNSCrypt relay: <span class="font-mono">{customRelayInfo.addr ?? customRelayInfo.display_name}</span>
						</p>
					{/if}
				</div>
			</div>

			<!-- Relay Directory Picker -->
			<div class="space-y-2 border-t border-line pt-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h4 class="label">Relay Directory Picker</h4>
					{#if catalog && catalog.relays.length > 0}
						<span class="text-xs text-muted tabular-nums">{filteredRelays.length} of {catalog.relays.length} relays</span>
					{/if}
				</div>
				{#if !catalog || catalog.relays.length === 0}
					<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-panel2/30 p-3 text-xs">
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
							{syncing ? 'Syncing…' : 'Sync relays list'}
						</button>
					</div>
				{:else}
					<div class="flex flex-wrap items-center gap-2">
						<input
							type="search"
							class="input min-w-48 flex-1 text-xs"
							aria-label="Search relay directory"
							placeholder="Search relays by name, location, or IP…"
							bind:value={relayQuery}
						/>
						<div class="flex overflow-hidden rounded-lg border border-line" role="group" aria-label="Filter relays by IP version">
							{#each [['all', 'All'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6']] as [id, label] (id)}
								<button
									type="button"
									class="px-2.5 py-1 text-xs {relayIpFilter === id ? 'bg-accent/15 text-accent font-medium' : 'text-muted hover:bg-panel2'}"
									aria-pressed={relayIpFilter === id}
									onclick={() => (relayIpFilter = id as typeof relayIpFilter)}
								>
									{label}
								</button>
							{/each}
						</div>
					</div>
					{#if filteredRelays.length === 0}
						<p class="rounded-lg border border-line p-3 text-center text-xs text-muted">No relays match your search.</p>
					{:else}
						<div class="max-h-56 divide-y divide-line overflow-y-auto rounded-lg border border-line">
							{#each filteredRelays as relay (relay.stamp + relay.name)}
								{@const active = dnscrypt.relays.includes(relay.stamp)}
								<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="font-mono font-medium text-fg">{relay.name}</span>
											{#if relay.addr}<span class="font-mono text-muted">{relay.addr}</span>{/if}
											{#if relay.ipv6}<span class="chip bg-panel2 text-muted">IPv6</span>{/if}
										</div>
										{#if relay.description}
											<p class="text-muted">{relay.description}</p>
										{/if}
									</div>
									<button
										type="button"
										class="rounded-md border px-2 py-1 text-xs font-medium transition-colors disabled:opacity-50 {active ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2 text-fg hover:border-accent'}"
										disabled={disabled}
										onclick={() => toggleGlobalRelay(relay.stamp)}
									>
										{active ? '✓ Active' : '+ Add relay'}
									</button>
								</div>
							{/each}
						</div>
					{/if}
				{/if}
			</div>

			<!-- Per-Resolver Route Overrides -->
			<div class="space-y-2 border-t border-line pt-3">
				<div>
					<h4 class="label">Per-Resolver Route Overrides</h4>
					<p class="text-xs text-muted">
						Override how individual DNSCrypt resolvers route through relays (global relays by default, direct bypass, or custom relays).
					</p>
				</div>
				{#if routeTargets.length === 0}
					<p class="rounded-lg border border-dashed border-line p-3 text-xs text-muted">
						Add a DNSCrypt stamp to Primary or Fallback servers (from the Resolver Directory or Upstream servers box) to configure per-resolver relay routes.
					</p>
				{:else}
					<div class="space-y-2">
						{#each routeTargets as target (target.stamp)}
							{@const mode = routeModeFor(target.stamp)}
							{@const customList = dnscrypt.routes?.[target.stamp] ?? []}
							<div class="rounded-lg border border-line p-2.5 space-y-2">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-1.5 text-xs">
											<span class="font-mono font-medium text-fg">{target.name}</span>
											{#each target.roles as role (role)}
												<span class="chip {role === 'primary' ? 'bg-accent/15 text-accent' : 'bg-warn/15 text-warn'}">{role}</span>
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
									<div class="space-y-2 border-t border-line/60 pt-2">
										{#if customList.length > 0}
											<div class="flex flex-wrap gap-1.5">
												{#each customList as r (r)}
													{@const rd = describeRelay(r)}
													<span class="chip gap-1 border border-line bg-panel2 text-fg" title={r}>
														<span class="font-mono">{rd.title}</span>
														<button
															type="button"
															class="ml-0.5 text-muted hover:text-block disabled:opacity-50"
															aria-label={`Remove ${rd.title}`}
															disabled={disabled}
															onclick={() => removeRouteRelay(target.stamp, r)}
														>
															✕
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
		<div class="space-y-3">
			<div class="space-y-1.5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<label class="text-xs font-medium text-muted" for="dnscrypt-stamp-inspector">
						Paste any <code class="font-mono">sdns://</code> DNS stamp to decode and verify
					</label>
					{#if inspectInput}
						<button
							type="button"
							class="text-xs text-muted hover:text-fg"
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
								class="rounded border border-line bg-panel2/60 px-2 py-0.5 font-mono text-[11px] text-fg/80 hover:border-accent hover:text-accent"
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
				<div class="rounded-lg border border-warn/40 bg-warn/10 p-3 text-xs text-warn" role="alert">
					{inspectError}
				</div>
			{:else if inspectInfo}
				{@const trimmedStamp = inspectInput.trim()}
				{@const inPrimary = servers.includes(trimmedStamp)}
				{@const inFallback = fallbackServers.includes(trimmedStamp)}
				{@const inRelays = dnscrypt.relays.includes(trimmedStamp)}
				<div class="rounded-lg border border-line bg-panel2/20 p-3 space-y-3">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="chip {protocolBadgeClass(inspectInfo.protocol)}">
									{protocolBadgeLabel(inspectInfo.protocol)}
								</span>
								<span class="font-mono text-sm font-semibold text-fg break-all">
									{inspectInfo.display_name}
								</span>
							</div>
							<div class="flex flex-wrap items-center gap-1.5">
								{#if inspectInfo.dnssec}<span class="chip bg-accent/15 text-accent">DNSSEC</span>{/if}
								{#if inspectInfo.no_log}<span class="chip bg-accent/15 text-accent">No-Log</span>{/if}
								{#if inspectInfo.no_filter}<span class="chip bg-accent/15 text-accent">No-Filter</span>{/if}
								{#if inspectInfo.has_pins}
									<span class="chip bg-cache/15 text-cache">
										Pinned ({inspectInfo.pin_count} {inspectInfo.pin_count === 1 ? 'hash' : 'hashes'})
									</span>
								{/if}
							</div>
						</div>

						<div class="flex flex-wrap items-center gap-1.5">
							{#if isRelayProtocol(inspectInfo.protocol)}
								<button
									type="button"
									class="rounded-md border px-2.5 py-1 text-xs font-medium disabled:opacity-50 {inRelays ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2 text-fg hover:border-accent'}"
									disabled={disabled}
									onclick={() => toggleGlobalRelay(trimmedStamp)}
								>
									{inRelays ? '✓ Active Relay' : '+ Add as Relay'}
								</button>
							{:else}
								<button
									type="button"
									class="rounded-md border px-2.5 py-1 text-xs font-medium disabled:opacity-50 {inPrimary ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line bg-panel2 text-fg hover:border-accent'}"
									disabled={disabled}
									onclick={() => togglePrimary(trimmedStamp)}
								>
									{inPrimary ? '✓ Primary' : '+ Add to Primary'}
								</button>
								<button
									type="button"
									class="rounded-md border px-2.5 py-1 text-xs font-medium disabled:opacity-50 {inFallback ? 'border-warn/50 bg-warn/15 text-warn' : 'border-line bg-panel2 text-fg hover:border-accent'}"
									disabled={disabled}
									onclick={() => toggleFallback(trimmedStamp)}
								>
									{inFallback ? '✓ Fallback' : '+ Add to Fallback'}
								</button>
							{/if}
						</div>
					</div>

					<dl class="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
						<div class="rounded bg-panel2/50 px-2.5 py-1.5">
							<dt class="text-muted">Protocol</dt>
							<dd class="mt-0.5 font-mono text-fg">{inspectInfo.protocol}</dd>
						</div>
						<div class="rounded bg-panel2/50 px-2.5 py-1.5">
							<dt class="text-muted">Provider / Host</dt>
							<dd class="mt-0.5 font-mono text-fg break-all">{inspectInfo.provider_name ?? '–'}</dd>
						</div>
						<div class="rounded bg-panel2/50 px-2.5 py-1.5">
							<dt class="text-muted">Address (IP:port)</dt>
							<dd class="mt-0.5 font-mono text-fg break-all">{inspectInfo.addr ?? '–'}</dd>
						</div>
						<div class="rounded bg-panel2/50 px-2.5 py-1.5">
							<dt class="text-muted">{inspectInfo.path ? 'HTTP Path' : 'TLS Pins'}</dt>
							<dd class="mt-0.5 font-mono text-fg break-all">
								{inspectInfo.path ?? (inspectInfo.has_pins ? `${inspectInfo.pin_count} pin(s)` : 'none')}
							</dd>
						</div>
					</dl>

					{#if isDnscryptProtocol(inspectInfo.protocol)}
						<div class="border-t border-line pt-3 space-y-2.5">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<label class="flex items-center gap-2 text-xs text-muted">
									<input
										type="checkbox"
										bind:checked={probeUseGlobalRelays}
										disabled={dnscrypt.relays.length === 0}
									/>
									<span>
										Route test through configured global relays
										{#if dnscrypt.relays.length > 0}
											<span class="text-fg">({dnscrypt.relays.length} configured)</span>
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
										<span class="inline-block h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden="true"></span>
										Testing handshake…
									{:else}
										Test Handshake
									{/if}
								</button>
							</div>

							{#if probeError}
								<div class="rounded-lg border border-block/40 bg-block/10 p-2.5 text-xs text-block" role="alert">
									{probeError}
								</div>
							{:else if probeResult}
								{@const st = probeResult.status}
								{@const expiry = fmtCertExpiry(st.cert_ts_end)}
								{#if st.last_error}
									<div class="rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-xs text-warn" role="alert">
										<span class="font-medium">Handshake failed:</span> {st.last_error}
									</div>
								{:else}
									<div class="rounded-lg border border-accent/40 bg-accent/5 p-3 space-y-2">
										<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
											<span class="font-medium text-accent">
												✓ DNSCrypt certificate verified
											</span>
											<span class="font-mono font-semibold tabular-nums text-fg">
												{probeResult.latency_ms.toFixed(1)} ms
											</span>
										</div>
										<dl class="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
											<div>
												<dt class="text-muted">Route</dt>
												<dd class="mt-0.5 font-mono text-fg">
													{#if st.anonymized && st.active_relay}
														<span class="text-accent">via {st.active_relay}</span>
													{:else}
														Direct ({st.resolver_addr})
													{/if}
												</dd>
											</div>
											<div>
												<dt class="text-muted">Cipher suite</dt>
												<dd class="mt-0.5 font-mono text-fg">{st.cipher_suite ?? '–'}</dd>
											</div>
											<div>
												<dt class="text-muted">Cert serial</dt>
												<dd class="mt-0.5 font-mono tabular-nums text-fg">
													{st.cert_serial != null ? `#${st.cert_serial}` : '–'}
												</dd>
											</div>
											<div>
												<dt class="text-muted">Certificate expiry</dt>
												<dd class="mt-0.5 tabular-nums {expiry?.expired ? 'text-block' : expiry?.soon ? 'text-warn' : 'text-fg'}">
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
