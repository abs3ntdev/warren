<script lang="ts">
	import { onMount } from 'svelte';
	import { dnsDiagnostics, type DnsMetadata, type DnsResult, type DnsProbe } from '#lib/dns-diagnostics.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';

	let metadata = $state<DnsMetadata | null>(null);
	let metadataError = $state('');
	let name = $state('');
	let recordType = $state('A');
	let selected = $state('');
	let protocol = $state('udp');
	let address = $state('');
	let port = $state(53);
	let sni = $state('');
	let timeout = $state(3000);
	let busy = $state(false);
	let error = $state('');
	let result = $state<DnsResult | null>(null);
	let submitted = $state('');
	let finished = $state('');
	const target = $derived(selected === 'custom'
		? `${protocol}://${address.includes(':') && !address.startsWith('[') ? `[${address}]` : address}:${port}${protocol === 'tls' ? `#${sni}` : ''}`
		: selected);
	const probe = $derived<DnsProbe>({ name, record_type: recordType, target, timeout_ms: timeout });
	const stale = $derived(result !== null && submitted !== JSON.stringify(probe));
	const admin = $derived(app.role === 'admin');
	const sections = $derived(result ? [
		{ heading: 'Answer', rows: result.answer },
		{ heading: 'Authority', rows: result.authority },
		{ heading: 'Additional', rows: result.additional }
	] : []);

	async function load() {
		metadataError = '';
		try {
			metadata = await dnsDiagnostics.metadata();
			if (!selected) selected = metadata.targets[0]?.target ?? 'custom';
		} catch (e) { metadataError = errText(e); }
	}
	onMount(() => { void load(); });
	async function run(event: SubmitEvent) {
		event.preventDefault();
		if (busy || !admin || !metadata) return;
		busy = true;
		error = '';
		const snapshot = { ...probe };
		try {
			result = await dnsDiagnostics.query(snapshot);
			submitted = JSON.stringify(snapshot);
			finished = new Date().toLocaleTimeString();
		} catch (e) { error = errText(e); }
		finally { busy = false; }
	}
</script>

<PageHeader title="DNS workbench" sub="Ask one resolver. Inspect the reply. No routing changes." />

<div class="grid items-start gap-5 xl:grid-cols-[minmax(17rem,22rem)_minmax(0,1fr)]">
	<section class="card min-w-0" aria-label="DNS query controls">
		<h2 class="text-base font-semibold">Query</h2>
		<p class="mt-2 text-sm text-muted">Queries run only when you select Run query. Configured and custom resolver probes bypass warren’s routing, blocking and cache. This node targets use the normal listener, including its routing, blocking and cache.</p>
		{#if metadataError}<div class="mt-3 text-sm text-block" role="alert">Could not load resolver targets: {metadataError} <button class="btn mt-2" onclick={load}>Retry targets</button></div>{/if}
		{#if !admin}<p class="mt-3 rounded border border-warn/30 bg-warn/10 p-3 text-sm" role="status">Administrator permission is required to send DNS queries. Read access can inspect the configured targets.</p>{/if}
		<form class="mt-5 grid gap-4" onsubmit={run}>
			<label class="grid gap-1 text-sm">Hostname<input class="input w-full font-mono" bind:value={name} placeholder="example.com or . for the DNS root" required maxlength="254" autocomplete="off" spellcheck="false" /></label>
			<label class="grid gap-1 text-sm">Record type<select aria-label="Record type" class="input w-full" bind:value={recordType}>{#each metadata?.types ?? ['A', 'AAAA', 'MX', 'TXT', 'SOA', 'PTR'] as t}<option value={t}>{t}</option>{/each}</select></label>
			<label class="grid gap-1 text-sm">Resolver<select aria-label="Resolver" class="input w-full" bind:value={selected} disabled={!metadata}>{#each metadata?.targets ?? [] as t}<option value={t.target}>{t.label}: {t.target}</option>{/each}<option value="custom">Custom literal IP</option></select></label>
			{#if selected === 'custom'}
				<fieldset class="grid min-w-0 gap-3 rounded border border-line p-3">
					<legend class="px-1 text-xs text-muted">Custom resolver</legend>
					<label class="grid gap-1 text-sm">Transport<select aria-label="Transport" class="input w-full" bind:value={protocol} onchange={() => { port = protocol === 'tls' ? 853 : 53; }}><option value="udp">UDP (TCP fallback)</option><option value="tcp">TCP</option><option value="tls">DNS over TLS</option></select></label>
					<label class="grid gap-1 text-sm">Resolver IP<input class="input w-full font-mono" bind:value={address} placeholder="192.0.2.53 or 2001:db8::53" required maxlength="45" spellcheck="false" /></label>
					<label class="grid gap-1 text-sm">Port<input class="input w-full" type="number" bind:value={port} min="1" max="65535" required /></label>
					{#if protocol === 'tls'}<label class="grid gap-1 text-sm">TLS server name<input class="input w-full" bind:value={sni} required maxlength="253" placeholder="Certificate DNS name" spellcheck="false" /></label><p class="text-xs text-muted">The certificate must be trusted and match this name. It is not resolved to find the server.</p>{/if}
					<p class="text-xs text-muted">Custom ports: DNS 53, TLS 853. Other ports require an exact configured endpoint. No hostnames or system resolver.</p>
				</fieldset>
			{/if}
			<label class="grid gap-1 text-sm">Timeout (ms)<input class="input w-full" type="number" bind:value={timeout} min="1" max="10000" required /></label>
			<p class="min-w-0 break-all font-mono text-xs text-muted" aria-label="Selected endpoint">{target || 'Choose a resolver'}</p>
			<button class="btn-primary w-full justify-center" type="submit" disabled={busy || !admin || !metadata}>{busy ? 'Querying…' : 'Run query'}</button>
		</form>
	</section>

	<section class="min-w-0" aria-label="DNS response" aria-busy={busy}>
		{#if error}<div class="card mb-4 border-block/30 text-block" role="alert">Query was not completed: {error}{#if result}<p class="mt-1 text-sm">The previous response remains below.</p>{/if}</div>{/if}
		{#if !result}
			<div class="card py-12 text-center"><h2 class="font-semibold">No query sent</h2><p class="mt-2 text-sm text-muted">Choose a hostname, record type and resolver, then run one query.</p></div>
		{:else}
			<div class="card min-w-0 border-l-4 {result.ok ? 'border-l-accent' : 'border-l-block'}">
				<div class="flex flex-wrap items-start justify-between gap-3"><div><p class="text-xs uppercase tracking-wider text-muted">Response · {finished}</p><h2 class="mt-1 break-all font-mono text-lg">{result.name} <span class="text-muted">{result.record_type}</span></h2></div><span class="font-mono text-xl {result.ok ? 'text-accent' : 'text-block'}">{result.rcode ?? 'No reply'}</span></div>
				<p class="mt-2 break-all font-mono text-xs text-muted">{result.target}</p>
				<div class="mt-4 flex flex-wrap gap-x-5 gap-y-2 border-t border-line pt-3 text-sm"><span><strong class="font-mono tabular-nums">{result.elapsed_ms.toFixed(1)}ms</strong> elapsed</span><span class="font-mono" title="DNS response flags">{result.flags ? Object.entries(result.flags).filter(([, on]) => on).map(([flag]) => flag.toUpperCase()).join(' · ') || 'No flags set' : 'No response flags'}</span></div>
				<p class="mt-2 text-xs text-muted">{result.transport_note}. A DNS error rcode is still a received reply, not a transport failure. AD reports the resolver’s claim, not independent validation.</p>
				{#if result.error}<p class="mt-3 break-words text-sm text-block" role="alert">{result.error.code}: {result.error.message}</p>{/if}
				{#if stale}<p class="mt-3 text-sm text-warn" role="status">Inputs changed. This response belongs to the previous query.</p>{:else}<p class="mt-3 text-xs text-muted" role="status">{busy ? 'A new query is running. Previous response shown.' : 'Query complete. Responses do not refresh automatically.'}</p>{/if}
			</div>
			{#each sections as { heading, rows }}
				<section class="card mt-4 min-w-0" aria-label={String(heading)}>
					<h3 class="mb-3 flex items-center justify-between font-semibold">{heading}<span class="font-mono text-xs text-muted">{rows.length} records</span></h3>
					{#if rows.length === 0}<p class="text-sm text-muted">No {String(heading).toLowerCase()} records in this reply.</p>{:else}
						<div class="overflow-x-auto"><table class="w-full text-left text-xs"><thead><tr class="border-b border-line text-muted"><th class="p-2">Name</th><th class="p-2">Type / class</th><th class="p-2 whitespace-nowrap">TTL (s)</th><th class="p-2">Data</th></tr></thead><tbody>{#each rows as row}<tr class="border-b border-line/50 font-mono"><td class="p-2 break-all">{row.name}</td><td class="p-2">{row.record_type} {row.class}</td><td class="p-2 tabular-nums">{row.ttl}</td><td class="min-w-36 p-2 break-all whitespace-pre-wrap">{row.data}</td></tr>{/each}</tbody></table></div>
					{/if}
				</section>
			{/each}
			{#if result.edns}<details class="card mt-4"><summary class="cursor-pointer text-sm">EDNS details</summary><pre class="mt-3 overflow-x-auto text-xs whitespace-pre-wrap break-all">{result.edns}</pre></details>{/if}
		{/if}
	</section>
</div>
