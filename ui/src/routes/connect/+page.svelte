<script lang="ts">
	import { Check } from '@lucide/svelte';
	import { renderSVG } from 'uqr';
	import { api, downloadFile } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import { fmtAgo, fmtInt } from '#lib/format.ts';
	import type { AppleProfileReq, AppleProtocol, DeviceCheck, DownloadToken, OnDemand, OnboardingEndpoints, RecentClient } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import TagInput from '#lib/components/TagInput.svelte';

	type Tab = 'apple' | 'android' | 'browsers' | 'windows' | 'linux';
	const tabs: [Tab, string][] = [
		['apple', 'iPhone, iPad & Mac'],
		['android', 'Android'],
		['browsers', 'Browsers'],
		['windows', 'Windows 11'],
		['linux', 'Linux']
	];
	let tab = $state<Tab>('apple');
	let ep = $state<OnboardingEndpoints | null>(null);
	let loadErr = $state('');

	$effect(() => {
		api.onboarding().then(
			(e) => (ep = e),
			(e) => (loadErr = errText(e))
		);
	});

	// ---- copy
	let copied = $state('');
	async function copy(text: string, what: string) {
		try {
			await navigator.clipboard.writeText(text);
		} catch {
			// Clipboard API needs a secure context; fall back to a hidden textarea.
			const t = document.createElement('textarea');
			t.value = text;
			document.body.append(t);
			t.select();
			document.execCommand('copy');
			t.remove();
		}
		copied = what;
		setTimeout(() => copied === what && (copied = ''), 1500);
	}

	// ---- Apple profile
	let protocol = $state<AppleProtocol>('doh');
	let onDemand = $state<OnDemand>('none');
	let ssids = $state<string[]>([]);
	let signed = $state(false);
	let includeAddrs = $state(false);
	let qr = $state<{ tok: DownloadToken; url: string; svg: string } | null>(null);
	let busy = $state(false);
	const req = $derived<AppleProfileReq>({ protocol, on_demand: onDemand, ssids: onDemand === 'except_ssids' ? ssids : [], signed, include_addresses: includeAddrs });
	const dotOk = $derived(ep?.dot?.port === 853);
	const reqErr = $derived(onDemand === 'except_ssids' && ssids.length === 0 ? 'Add at least one trusted Wi-Fi name.' : protocol === 'dot' && !dotOk ? 'Apple devices only use DoT on port 853.' : protocol === 'doh' && !ep?.doh_url ? 'DoH is not configured.' : '');
	// Options changed after generating: the old QR code describes a different profile.
	$effect(() => {
		void req;
		qr = null;
	});
	const localOrigin = $derived(typeof location !== 'undefined' && /^(localhost|127\.|\[::1\])/.test(location.hostname));
	let now = $state(Date.now() / 1000);
	$effect(() => {
		if (!qr) return;
		now = Date.now() / 1000;
		const t = setInterval(() => {
			if (!document.hidden) now = Date.now() / 1000;
		}, 1000);
		const onVis = () => {
			if (!document.hidden) now = Date.now() / 1000;
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});
	const left = $derived(qr ? Math.max(0, Math.round(qr.tok.expires_at - now)) : 0);

	async function download() {
		busy = true;
		try {
			await downloadFile('/onboarding/apple/profile', { protocol, on_demand: onDemand, ssids: req.ssids?.join(','), signed, include_addresses: includeAddrs });
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}
	async function makeQr() {
		busy = true;
		try {
			const tok = await api.appleToken(req);
			const url = `${location.origin}${tok.path}`;
			qr = { tok, url, svg: renderSVG(url, { ecc: 'M', border: 2 }) };
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			busy = false;
		}
	}

	// ---- device check
	let client = $state('');
	let check = $state<DeviceCheck | null>(null);
	let recent = $state<RecentClient[]>([]);
	let checking = $state(false);
	let watch = $state(false);
	async function runCheck() {
		const c = client.trim();
		if (!c) return;
		checking = true;
		try {
			check = await api.deviceCheck(c);
		} catch (e) {
			check = null;
			app.notify(errText(e), 'err');
			watch = false;
		} finally {
			checking = false;
		}
	}
	$effect(() => {
		api.recentEncrypted().then((r) => (recent = r), () => {});
	});
	$effect(() => {
		if (!watch) return;
		const t = setInterval(() => {
			if (!document.hidden) runCheck();
		}, 5000);
		const onVis = () => {
			if (!document.hidden) runCheck();
		};
		document.addEventListener('visibilitychange', onVis);
		return () => {
			clearInterval(t);
			document.removeEventListener('visibilitychange', onVis);
		};
	});
	const protoName: Record<string, string> = { doh: 'DNS-over-HTTPS', dot: 'DNS-over-TLS', doq: 'DNS-over-QUIC', plain: 'plain DNS (UDP/TCP 53)' };

	// ---- snippets
	const dotHost = $derived(ep?.dot?.host ?? ep?.hostname ?? '');
	const resolved = $derived(
		ep
			? `# /etc/systemd/resolved.conf.d/warren.conf\n[Resolve]\nDNS=${(ep.plain.length ? ep.plain : ['<server-ip>']).map((a) => `${a}${ep!.dot && ep!.dot.port !== 853 ? `:${ep!.dot.port}` : ''}#${dotHost}`).join(' ')}\nDNSOverTLS=yes\nDomains=~.\n`
			: ''
	);
	const nmcli = $derived(ep ? `nmcli connection modify "<connection>" ipv4.dns "${ep.plain.filter((a) => !a.includes(':')).join(' ') || '<server-ip>'}" ipv4.ignore-auto-dns yes${ep.plain.some((a) => a.includes(':')) ? ` ipv6.dns "${ep.plain.filter((a) => a.includes(':')).join(' ')}" ipv6.ignore-auto-dns yes` : ''} connection.dns-over-tls yes\nnmcli connection up "<connection>"` : '');
	const winPs = $derived(
		ep && ep.doh_url
			? ep.plain
					.map((a) => `Add-DnsClientDohServerAddress -ServerAddress '${a}' -DohTemplate '${ep!.doh_url}' -AllowFallbackToUdp $False -AutoUpgrade $True`)
					.join('\n') || `Add-DnsClientDohServerAddress -ServerAddress '<server-ip>' -DohTemplate '${ep.doh_url}' -AllowFallbackToUdp $False -AutoUpgrade $True`
			: ''
	);
	const browsers = [
		{ name: 'Chrome', path: 'Settings → Privacy and security → Security → Use secure DNS', steps: 'Turn it on, choose "Add custom DNS service provider" and paste the URL.' },
		{ name: 'Helium', path: 'Settings → Privacy and security → Security → Use secure DNS', steps: 'Helium is Chromium based: same switch as Chrome. Pick the custom provider and paste the URL.' },
		{ name: 'Brave', path: 'brave://settings/security → Use secure DNS', steps: 'Select "With Custom" and paste the URL.' },
		{ name: 'Edge', path: 'edge://settings/privacy → Security → Use secure DNS', steps: 'Choose "Choose a service provider", then enter the URL in the custom field.' },
		{ name: 'Firefox', path: 'Settings → Privacy & Security → DNS over HTTPS', steps: 'Pick "Max Protection" (or Increased), choose "Custom" as provider and paste the URL.' }
	];
</script>

<PageHeader title="Connect a device" sub="Point phones, laptops and browsers at warren over encrypted DNS." />

{#if loadErr}
	<div class="card text-sm text-block" role="alert">{loadErr}</div>
{:else if !ep}
	<div class="card text-sm text-muted">Loading endpoints…</div>
{:else}
	<section class="card mb-4" data-testid="endpoints">
		<h2 class="label mb-3">Endpoints</h2>
		{#if !ep.hostname}
			<p class="mb-3 rounded-lg border border-warn/40 bg-warn/10 p-2 text-sm">Encrypted DNS is off. Configure <code>server.tls</code> (ACME domains or a certificate) to enable DoH, DoT and DoQ.</p>
		{/if}
		<dl class="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
			{#if ep.doh_url}
				<dt class="text-muted">DNS-over-HTTPS</dt>
				<dd class="flex min-w-0 items-center gap-2"><code class="truncate" data-testid="doh-url">{ep.doh_url}</code><button class="btn shrink-0 px-2 py-0.5 text-xs" onclick={() => copy(ep!.doh_url!, 'doh')}>{copied === 'doh' ? 'Copied' : 'Copy'}</button></dd>
			{/if}
			{#if ep.dot}
				<dt class="text-muted">DNS-over-TLS</dt>
				<dd><code data-testid="dot-host">{ep.dot.host}:{ep.dot.port}</code></dd>
			{/if}
			{#if ep.doq}
				<dt class="text-muted">DNS-over-QUIC</dt>
				<dd><code>quic://{ep.doq.host}{ep.doq.port === 853 ? '' : `:${ep.doq.port}`}</code></dd>
			{/if}
			<dt class="text-muted">Plain DNS</dt>
			<dd data-testid="plain">
				{#each ep.plain as a (a)}<code class="mr-3">{a}</code>{:else}<span class="text-muted">{ep.plain_wildcard ? 'listening on all addresses; set api.advertise_addresses to show them here' : 'none'}</span>{/each}
			</dd>
		</dl>
	</section>

	<div class="mb-3 flex gap-1 overflow-x-auto border-b border-line" role="tablist">
		{#each tabs as [id, label] (id)}
			<button role="tab" aria-selected={tab === id} class="-mb-px shrink-0 border-b-2 px-3 py-2 text-sm {tab === id ? 'border-accent font-medium text-fg' : 'border-transparent text-muted hover:text-fg'}" onclick={() => (tab = id)}>{label}</button>
		{/each}
	</div>

	<section class="card mb-4" role="tabpanel">
		{#if tab === 'apple'}
			<div class="grid gap-6 lg:grid-cols-[1fr_auto]">
				<div class="space-y-4 text-sm">
					<p class="text-muted">A configuration profile sets system-wide encrypted DNS on iOS, iPadOS and macOS. Install it, then enable it under Settings → General → VPN & Device Management (iOS) or System Settings → Privacy & Security → Profiles (macOS).</p>
					<fieldset>
						<legend class="label mb-1.5">Protocol</legend>
						<div class="flex flex-wrap gap-4">
							<label class="flex items-center gap-2"><input type="radio" bind:group={protocol} value="doh" disabled={!ep.doh_url} /> DNS-over-HTTPS</label>
							<label class="flex items-center gap-2"><input type="radio" bind:group={protocol} value="dot" disabled={!ep.dot} /> DNS-over-TLS</label>
						</div>
					</fieldset>
					<fieldset>
						<legend class="label mb-1.5">When to use it</legend>
						<div class="space-y-1.5">
							<label class="flex items-center gap-2"><input type="radio" bind:group={onDemand} value="none" /> Always (no rules)</label>
							<label class="flex items-center gap-2"><input type="radio" bind:group={onDemand} value="always" /> Always, with an explicit on-demand rule</label>
							<label class="flex items-center gap-2"><input type="radio" bind:group={onDemand} value="except_ssids" /> Everywhere except trusted Wi-Fi</label>
						</div>
						{#if onDemand === 'except_ssids'}
							<div class="mt-2" data-testid="ssids">
								<TagInput bind:values={ssids} placeholder="Wi-Fi name, Enter to add" />
								<p class="mt-1 text-xs text-muted">On these networks the phone uses the Wi-Fi's DNS (e.g. warren over plain DNS at home).</p>
							</div>
						{/if}
					</fieldset>
					<fieldset class="space-y-1.5">
						<legend class="label mb-1.5">Options</legend>
						<label class="flex items-center gap-2"><input type="checkbox" bind:checked={signed} disabled={!ep.can_sign} /> Sign with the server's TLS certificate {#if !ep.can_sign}<span class="text-xs text-muted">(no usable certificate)</span>{/if}</label>
						<label class="flex items-center gap-2"><input type="checkbox" bind:checked={includeAddrs} disabled={!ep.plain.length} /> Include server IPs (skip the hostname lookup)</label>
					</fieldset>
					{#if reqErr}<p class="text-sm text-block" role="alert">{reqErr}</p>{/if}
					<div class="flex flex-wrap gap-2">
						<button class="btn-primary" disabled={busy || !!reqErr || app.readOnly} onclick={download}>Download .mobileconfig</button>
						<button class="btn" disabled={busy || !!reqErr || app.readOnly} onclick={makeQr}>Show QR code for a phone</button>
					</div>
					{#if app.readOnly}<p class="text-xs text-muted">Generating profiles needs an admin token.</p>{/if}
				</div>
				<div class="flex flex-col items-center justify-start gap-2 lg:w-64">
					{#if qr}
						<div class="w-56 rounded-lg bg-white p-2 [&_svg]:h-full [&_svg]:w-full" data-testid="qr" aria-label="QR code for the profile download link" role="img">{@html qr.svg}</div>
						<p class="text-center text-xs text-muted" data-testid="qr-expiry">{left > 0 ? `Link valid for ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : 'Link expired, generate a new one'}</p>
						<a class="max-w-56 truncate text-xs text-accent" href={qr.url} data-testid="qr-link">{qr.url}</a>
						{#if localOrigin}<p class="text-center text-xs text-warn">This page is open on localhost, so a phone can't reach the link. Open the UI by its LAN name.</p>{/if}
					{:else}
						<div class="flex h-56 w-56 items-center justify-center rounded-lg border border-dashed border-line p-4 text-center text-xs text-muted">Scan with the phone's camera to download the profile. Links expire after 10 minutes.</div>
					{/if}
				</div>
			</div>
		{:else if tab === 'android'}
			<div class="space-y-3 text-sm">
				{#if ep.dot && ep.dot.port === 853}
					<div class="flex flex-wrap items-center gap-2">
						<span class="label">Private DNS hostname</span>
						<code class="rounded bg-panel2 px-2 py-1 text-base" data-testid="android-host">{ep.dot.host}</code>
						<button class="btn" onclick={() => copy(ep!.dot!.host, 'android')}>{copied === 'android' ? 'Copied' : 'Copy'}</button>
					</div>
					<ol class="list-decimal space-y-1 pl-5">
						<li>Open <b>Settings → Network & internet</b> (Samsung: <b>Connections → More connection settings</b>).</li>
						<li>Tap <b>Private DNS</b>.</li>
						<li>Choose <b>Private DNS provider hostname</b>, paste <code>{ep.dot.host}</code> and tap <b>Save</b>.</li>
						<li>Browse a little, then use the device check below. It should show DNS-over-TLS.</li>
					</ol>
					<p class="text-xs text-muted">Android 9+ uses DoT on port 853. Private DNS applies on every network, mobile data included.</p>
				{:else}
					<p class="text-warn">Android Private DNS needs DoT on port 853{ep.dot ? ` (dot_listen is on ${ep.dot.port})` : ''}.</p>
				{/if}
			</div>
		{:else if tab === 'browsers'}
			<div class="space-y-3 text-sm">
				{#if ep.doh_url}
					<div class="flex flex-wrap items-center gap-2">
						<span class="label">DoH URL</span>
						<code class="min-w-0 truncate rounded bg-panel2 px-2 py-1" data-testid="browser-doh">{ep.doh_url}</code>
						<button class="btn" onclick={() => copy(ep!.doh_url!, 'browser')}>{copied === 'browser' ? 'Copied' : 'Copy'}</button>
					</div>
					<p class="text-xs text-muted">Browser DoH only covers that browser. Other apps keep the system resolver.</p>
					<div class="grid gap-3 md:grid-cols-2">
						{#each browsers as b (b.name)}
							<div class="rounded-lg border border-line p-3" data-testid="browser-{b.name.toLowerCase()}">
								<h3 class="font-medium">{b.name}</h3>
								<p class="mt-1 text-xs"><code>{b.path}</code></p>
								<p class="mt-1 text-muted">{b.steps}</p>
							</div>
						{/each}
					</div>
				{:else}
					<p class="text-warn">DoH is not configured (<code>server.tls.doh_listen</code>).</p>
				{/if}
			</div>
		{:else if tab === 'windows'}
			<div class="space-y-3 text-sm">
				<ol class="list-decimal space-y-1 pl-5">
					<li>Open <b>Settings → Network & internet</b>, select Wi-Fi or Ethernet, then the connection's <b>Hardware properties</b>.</li>
					<li>Next to <b>DNS server assignment</b> choose <b>Edit → Manual</b>, turn on IPv4 (and IPv6).</li>
					<li>Preferred DNS: <code>{ep.plain.find((a) => !a.includes(':')) ?? '<server-ip>'}</code>{#if ep.plain.some((a) => a.includes(':'))}, IPv6: <code>{ep.plain.find((a) => a.includes(':'))}</code>{/if}.</li>
					<li>Set <b>DNS over HTTPS</b> to <b>On (manual template)</b> and paste <code>{ep.doh_url ?? '(DoH not configured)'}</code>. Turn off fallback to plaintext.</li>
				</ol>
				{#if winPs}
					<p class="label">Or register the template in an admin PowerShell first</p>
					<div class="relative"><pre class="overflow-x-auto rounded-lg bg-panel2 p-3 text-xs" data-testid="win-ps">{winPs}</pre><button class="btn absolute top-2 right-2 px-2 py-0.5 text-xs" onclick={() => copy(winPs, 'win')}>{copied === 'win' ? 'Copied' : 'Copy'}</button></div>
				{/if}
			</div>
		{:else if tab === 'linux'}
			<div class="space-y-3 text-sm">
				{#if ep.dot}
					<p>systemd-resolved speaks DNS-over-TLS. Drop this in and run <code>sudo systemctl restart systemd-resolved</code>:</p>
					<div class="relative"><pre class="overflow-x-auto rounded-lg bg-panel2 p-3 text-xs" data-testid="resolved">{resolved}</pre><button class="btn absolute top-2 right-2 px-2 py-0.5 text-xs" onclick={() => copy(resolved, 'resolved')}>{copied === 'resolved' ? 'Copied' : 'Copy'}</button></div>
					<p class="text-xs text-muted">The <code>#{dotHost}</code> suffix is the TLS name resolved checks the certificate against. Verify with <code>resolvectl status</code>.</p>
					<p class="label pt-2">NetworkManager</p>
					<p>NetworkManager hands per-connection DNS to resolved and can turn DoT on per connection, which overrides the global file on that link:</p>
					<div class="relative"><pre class="overflow-x-auto rounded-lg bg-panel2 p-3 text-xs" data-testid="nmcli">{nmcli}</pre><button class="btn absolute top-2 right-2 px-2 py-0.5 text-xs" onclick={() => copy(nmcli, 'nm')}>{copied === 'nm' ? 'Copied' : 'Copy'}</button></div>
					<p class="text-xs text-muted">Needs NetworkManager 1.34+ with <code>dns=systemd-resolved</code>. In the GUI, set the DNS servers manually and turn off automatic DNS.</p>
				{:else}
					<p class="text-warn">DoT is not configured (<code>server.tls.dot_listen</code>).</p>
				{/if}
			</div>
		{/if}
	</section>

	<section class="card" data-testid="device-check">
		<h2 class="label mb-2">Check a device</h2>
		<p class="mb-3 text-sm text-muted">After setup, enter the device's IP (as warren sees it) to see whether its queries arrive and over which protocol.</p>
		<form class="flex flex-wrap gap-2" onsubmit={(e) => (e.preventDefault(), runCheck())}>
			<input class="input w-56 font-mono" placeholder="192.168.0.23" aria-label="device IP" bind:value={client} />
			<button class="btn-primary" disabled={checking || !client.trim()}>Check</button>
			<label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={watch} disabled={!client.trim()} /> Keep checking</label>
		</form>
		{#if recent.length}
			<div class="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-muted">
				Recently on encrypted DNS:
				{#each recent.slice(0, 8) as r (r.client)}
					<button class="chip bg-panel2 font-mono hover:text-fg" onclick={() => ((client = r.client), runCheck())}>{r.client} · {r.protocols[0].protocol}</button>
				{/each}
			</div>
		{/if}
		{#if check}
			<div class="mt-4 rounded-lg border p-3 text-sm {check.latest && check.latest !== 'plain' ? 'border-ok/40 bg-ok/10' : check.latest === 'plain' ? 'border-warn/50 bg-warn/10' : 'border-line'}" data-testid="check-result" role="status">
				{#if check.latest && check.latest !== 'plain'}
					<p class="flex items-center gap-1.5 font-medium"><Check size={15} strokeWidth={2} class="shrink-0 text-ok" aria-hidden="true" /><span>{check.client} is using {protoName[check.latest]}.</span></p>
				{:else if check.latest === 'plain'}
					<p class="font-medium">Queries from {check.client} arrive, but over plain DNS. Encrypted DNS isn't active on it yet.</p>
				{:else}
					<p class="font-medium">Nothing seen from {check.client} in the last hour.</p>
					<p class="mt-1 text-muted">Check the IP (phones on mobile data reach warren from another address, e.g. Tailscale) and that the device has made a few lookups.</p>
				{/if}
				<ul class="mt-2 space-y-0.5 text-xs text-muted">
					{#each check.encrypted as p (p.protocol)}
						<li>{protoName[p.protocol]}: last connection {fmtAgo(p.last_seen)}, {fmtInt(p.count)} connection{p.count === 1 ? '' : 's'}</li>
					{/each}
					{#if check.queries}
						<li>Query log: {fmtInt(check.queries.total)} quer{check.queries.total === 1 ? 'y' : 'ies'} in the last hour{check.queries.last_seen ? `, latest ${fmtAgo(check.queries.last_seen)}` : ''}</li>
					{:else}
						<li>No query-log plugin, so plain DNS activity can't be checked.</li>
					{/if}
				</ul>
			</div>
		{/if}
	</section>
{/if}
