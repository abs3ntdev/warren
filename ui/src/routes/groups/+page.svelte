<script lang="ts">
	import { api } from '#lib/api.ts';
	import { app, errText } from '#lib/stores.svelte.ts';
	import type { BlockList, Group, Schedule, Weekday } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import TagInput from '#lib/components/TagInput.svelte';
	import WeekTimeline from '#lib/components/WeekTimeline.svelte';

	let groups = $state<Group[]>([]);
	let lists = $state<BlockList[]>([]);
	let services = $state<string[]>([]);
	let error = $state('');

	let editOpen = $state(false);
	let edit = $state<Group | null>(null);
	let editOrig = $state<string | undefined>(undefined);
	let schedIdx = $state<number | null>(null);
	let saving = $state(false);

	async function load() {
		try {
			[groups, lists, services] = await Promise.all([api.groups(), api.lists(), api.services()]);
		} catch (e) {
			error = errText(e);
		}
	}
	$effect(() => {
		load();
	});

	const blank = (): Group => ({ name: '', clients: [], enabled: true, lists: [], allow: [], block: [], services: [], cname_inspection: true, block_ips: [], schedules: [] });
	const blankSchedule = (): Schedule => ({ name: 'new-window', days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '21:00', end: '07:00', tz: null, block: [], services: [], lists: [], block_all: false });

	function open(g?: Group) {
		edit = g ? structuredClone($state.snapshot(g)) : blank();
		editOrig = g?.name;
		schedIdx = null;
		editOpen = true;
	}

	async function save() {
		if (!edit) return;
		saving = true;
		try {
			await api.saveGroup(edit, editOrig);
			app.notify(`Saved group ${edit.name}`);
			editOpen = false;
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		} finally {
			saving = false;
		}
	}
	async function toggle(g: Group) {
		try {
			await api.saveGroup({ ...g, enabled: !g.enabled }, g.name);
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	async function remove() {
		if (!editOrig || !confirm(`Delete group ${editOrig}?`)) return;
		try {
			await api.deleteGroup(editOrig);
			editOpen = false;
			await load();
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	const allDays: Weekday[] = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

	type ParsedIp = { v: 4 | 6; n: bigint };
	function parseIp(raw: string): ParsedIp | null {
		const s = raw.trim().split('%')[0];
		if (s.includes(':')) {
			const halves = s.split('::');
			if (halves.length > 2) return null;
			const parseHalf = (part: string): number[] | null => {
				if (!part) return [];
				const segs = part.split(':');
				const out: number[] = [];
				for (let i = 0; i < segs.length; i++) {
					const seg = segs[i];
					if (seg.includes('.')) {
						if (i !== segs.length - 1) return null;
						const v4 = parseIp(seg);
						if (!v4 || v4.v !== 4) return null;
						out.push(Number((v4.n >> 16n) & 0xffffn), Number(v4.n & 0xffffn));
					} else {
						if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null;
						out.push(parseInt(seg, 16));
					}
				}
				return out;
			};
			const a = parseHalf(halves[0]);
			const b = halves.length === 2 ? parseHalf(halves[1]) : [];
			if (!a || !b) return null;
			const pad = 8 - a.length - b.length;
			if (halves.length === 2 ? pad < 0 : a.length !== 8) return null;
			const parts = halves.length === 2 ? [...a, ...Array<number>(pad).fill(0), ...b] : a;
			let n = 0n;
			for (const p of parts) n = (n << 16n) | BigInt(p);
			return { v: 6, n };
		}
		const octs = s.split('.');
		if (octs.length !== 4) return null;
		let n = 0n;
		for (const o of octs) {
			if (!/^\d{1,3}$/.test(o)) return null;
			const v = Number(o);
			if (v > 255) return null;
			n = (n << 8n) | BigInt(v);
		}
		return { v: 4, n };
	}

	function cidrMatchLen(ip: ParsedIp, cidr: string): number | null {
		const slash = cidr.indexOf('/');
		const net = parseIp(slash >= 0 ? cidr.slice(0, slash) : cidr);
		if (!net || net.v !== ip.v) return null;
		const maxBits = ip.v === 4 ? 32 : 128;
		const prefix = slash >= 0 ? Number(cidr.slice(slash + 1)) : maxBits;
		if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) return null;
		if (prefix === 0) return 0;
		const shift = BigInt(maxBits - prefix);
		return ip.n >> shift === net.n >> shift ? prefix : null;
	}

	const memberCounts = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const d of app.devices) {
			const ip = parseIp(d.ip);
			if (!ip) continue;
			let bestGroup: string | null = null;
			let bestPrefix = -1;
			for (const g of groups) {
				for (const c of g.clients) {
					const len = cidrMatchLen(ip, c);
					if (len !== null && len >= bestPrefix) {
						bestPrefix = len;
						bestGroup = g.name;
					}
				}
			}
			if (bestGroup !== null) counts.set(bestGroup, (counts.get(bestGroup) ?? 0) + 1);
		}
		return counts;
	});
	const memberCount = (g: Group) => memberCounts.get(g.name) ?? 0;
</script>

<PageHeader title="Groups & schedules" sub="Clients are matched by longest CIDR prefix. Schedules add blocking while active.">
	{#snippet actions()}{#if app.isAdmin}<button class="btn-primary" onclick={() => open()}>+ New group</button>{/if}{/snippet}
</PageHeader>

{#if error}<div class="card mb-4 border-block/40 text-sm text-block">{error}</div>{/if}

<div class="grid items-start gap-4 lg:grid-cols-2">
	{#each groups as g (g.name)}
		<div class="card {g.enabled ? '' : 'opacity-60'}">
			<div class="flex items-start justify-between gap-3">
				<div>
					<div class="flex items-center gap-2">
						<h2 class="text-lg font-semibold">{g.name}</h2>
						{#each g.active_schedules ?? [] as a (a)}<span class="chip bg-block/15 text-block">● {a} active</span>{/each}
					</div>
					<p class="mt-0.5 font-mono text-xs text-muted">{g.clients.join(', ') || 'no clients'} · {memberCount(g)} known devices</p>
					{#if g.dynamic_clients?.length}
						<p class="mt-1 flex flex-wrap items-center gap-1 text-xs" data-testid="dynamic-members">
							<span class="text-muted">+ {g.dynamic_clients.length} by network:</span>
							{#each g.dynamic_clients.slice(0, 8) as d (d.ip)}<a class="chip bg-purple-500/15 font-mono text-purple-400" href="/clients/{encodeURIComponent(d.ip)}" title="membership source {d.source}">{d.ip} · {d.source}</a>{/each}
							{#if g.dynamic_clients.length > 8}<span class="text-muted">+{g.dynamic_clients.length - 8} more</span>{/if}
						</p>
					{/if}
				</div>
				{#if app.isAdmin}
					<div class="flex items-center gap-2">
						<label class="relative inline-flex cursor-pointer items-center" title={g.enabled ? 'enabled' : 'disabled'}>
							<input type="checkbox" class="peer sr-only" checked={g.enabled} onchange={() => toggle(g)} aria-label="enable {g.name}" />
							<span class="h-5 w-9 rounded-full bg-line peer-checked:bg-accent after:absolute after:top-0.5 after:left-0.5 after:h-4 after:w-4 after:rounded-full after:bg-white after:transition peer-checked:after:translate-x-4"></span>
						</label>
						<button class="btn" onclick={() => open(g)}>Edit</button>
					</div>
				{/if}
			</div>
			<div class="mt-3 flex flex-wrap gap-1.5 text-xs">
				{#each g.lists as l (l)}<span class="chip bg-panel2">{l}</span>{/each}
				{#each g.services as s (s)}<span class="chip bg-block/10 text-block">⛔ {s}</span>{/each}
				{#if g.allow.length}<span class="chip bg-accent/10 text-accent">{g.allow.length} allowed</span>{/if}
				{#if g.block.length}<span class="chip bg-block/10 text-block">{g.block.length} blocked</span>{/if}
				{#if g.cname_inspection}<span class="chip bg-panel2 text-muted">CNAME inspection</span>{/if}
				{#if g.blocked_ttl != null}<span class="chip bg-panel2 text-muted" data-testid="blocked-ttl-chip">blocked TTL {g.blocked_ttl}s</span>{/if}
			</div>
			{#if g.schedules.length}
				<div class="mt-4 border-t border-line pt-3">
					<WeekTimeline schedules={g.schedules} onpick={app.isAdmin ? (i) => (open(g), (schedIdx = i)) : undefined} />
				</div>
			{/if}
		</div>
	{/each}
</div>

<Modal bind:open={editOpen} title={editOrig ? `Edit ${editOrig}` : 'New group'} wide>
	{#if edit}
		<div class="space-y-4">
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="space-y-1"><span class="label">Name</span><input class="input w-full" bind:value={edit.name} /></label>
				<div class="flex items-end gap-4 text-sm">
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={edit.enabled} /> enabled</label>
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={edit.cname_inspection} /> CNAME inspection</label>
				</div>
			</div>
			<label class="block space-y-1"><span class="label">Clients (CIDR)</span><TagInput bind:values={edit.clients} placeholder="192.168.0.0/24" suggestions={app.devices.map((d) => `${d.ip}/${d.ip.includes(':') ? 128 : 32}`)} /></label>
			<label class="block space-y-1"><span class="label">Blocklists</span><TagInput bind:values={edit.lists} suggestions={lists.map((l) => l.name)} /></label>
			<label class="block space-y-1"><span class="label">Blocked services</span><TagInput bind:values={edit.services} suggestions={services} /></label>
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="block space-y-1"><span class="label">Always allow</span><TagInput bind:values={edit.allow} placeholder="example.com" /></label>
				<label class="block space-y-1"><span class="label">Always block</span><TagInput bind:values={edit.block} placeholder="example.com" /></label>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="block space-y-1"><span class="label">Block answers in CIDRs</span><TagInput bind:values={edit.block_ips} placeholder="0.0.0.0/8" /></label>
				<label class="block space-y-1" title="How long clients cache a blocked answer. Longer = fewer retries of blocked hosts.">
					<span class="label">Blocked answer TTL (s)</span>
					<input
						class="input w-full"
						type="number"
						min="0"
						data-testid="blocked-ttl"
						placeholder="default"
						value={edit.blocked_ttl ?? ''}
						oninput={(e) => edit && (edit.blocked_ttl = e.currentTarget.value === '' ? null : Math.max(0, Math.floor(Number(e.currentTarget.value))))}
					/>
				</label>
			</div>

			<div class="border-t border-line pt-4">
				<div class="mb-2 flex items-center justify-between">
					<span class="label">Schedules</span>
					<button class="btn" onclick={() => edit && ((edit.schedules = [...edit.schedules, blankSchedule()]), (schedIdx = edit.schedules.length - 1))}>+ Add window</button>
				</div>
				<WeekTimeline schedules={edit.schedules} onpick={(i) => (schedIdx = i)} />
				{#if schedIdx !== null && edit.schedules[schedIdx]}
					{@const s = edit.schedules[schedIdx]}
					<div class="mt-3 space-y-3 rounded-lg border border-line p-3">
						<div class="grid gap-3 sm:grid-cols-4">
							<label class="space-y-1 sm:col-span-2"><span class="label">Name</span><input class="input w-full" bind:value={s.name} /></label>
							<label class="space-y-1"><span class="label">Start</span><input class="input w-full" type="time" bind:value={s.start} /></label>
							<label class="space-y-1"><span class="label">End</span><input class="input w-full" type="time" bind:value={s.end} /></label>
						</div>
						<div class="flex flex-wrap gap-1.5">
							{#each allDays as d (d)}
								<button
									class="chip px-2.5 py-1 uppercase {s.days.includes(d) ? 'bg-accent/20 text-accent' : 'bg-panel2 text-muted'}"
									onclick={() => (s.days = s.days.includes(d) ? s.days.filter((x) => x !== d) : allDays.filter((x) => x === d || s.days.includes(x)))}>{d}</button
								>
							{/each}
							<span class="self-center text-xs text-muted">{s.days.length === 0 ? 'every day' : ''} {s.end <= s.start && s.end !== s.start ? '· crosses midnight' : ''}</span>
						</div>
						<label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={s.block_all} /> Block everything (except allow list)</label>
						{#if !s.block_all}
							<div class="grid gap-3 sm:grid-cols-2">
								<label class="block space-y-1"><span class="label">Services</span><TagInput bind:values={s.services} suggestions={services} /></label>
								<label class="block space-y-1"><span class="label">Extra lists</span><TagInput bind:values={s.lists} suggestions={lists.map((l) => l.name)} /></label>
							</div>
							<label class="block space-y-1"><span class="label">Extra domains</span><TagInput bind:values={s.block} /></label>
						{/if}
						<label class="block space-y-1"><span class="label">Time zone (blank = server local)</span><input class="input w-full" placeholder="America/Los_Angeles" value={s.tz ?? ''} oninput={(e) => (s.tz = e.currentTarget.value || null)} /></label>
						<button class="btn-danger" onclick={() => edit && ((edit.schedules = edit.schedules.filter((_, i) => i !== schedIdx)), (schedIdx = null))}>Remove window</button>
					</div>
				{/if}
			</div>

			<div class="flex justify-between border-t border-line pt-4">
				{#if editOrig && app.isAdmin}<button class="btn-danger" onclick={remove}>Delete group</button>{:else}<span></span>{/if}
				<div class="flex gap-2">
					<button class="btn" onclick={() => (editOpen = false)}>Cancel</button>
					<button class="btn-primary" disabled={saving || !edit.name || !app.isAdmin} onclick={save}>{saving ? 'Saving…' : 'Save & reload'}</button>
				</div>
			</div>
		</div>
	{/if}
</Modal>
