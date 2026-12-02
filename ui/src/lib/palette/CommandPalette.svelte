<script lang="ts" module>
	/** Open the palette from anywhere (e.g. a page button). */
	export const palette = $state({ open: false, query: '' });
	export function openPalette(query = '') {
		palette.query = query;
		palette.open = true;
	}
</script>

<script lang="ts">
	import fuzzysort from 'fuzzysort';
	import { tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { app, errText } from '#lib/stores.svelte.ts';
	import {
		listCommands,
		listDomainActions,
		listPages,
		listSources,
		loadSource,
		looksLikeDomain,
		normalizeDomain,
		type PaletteContext,
		type PaletteDetail,
		type PaletteItem
	} from './registry';
	import './defaults';

	const RECENT_KEY = 'warren.palette.recent';
	const MAX_RECENT = 6;
	const PER_GROUP = 6;

	let input = $state<HTMLInputElement>();
	let listEl = $state<HTMLUListElement>();
	let sourced = $state<PaletteItem[]>([]);
	let active = $state(0);
	let detail = $state<PaletteDetail | null>(null);
	let busy = $state(false);
	let returnFocus: HTMLElement | null = null;

	type Recent = Pick<PaletteItem, 'id' | 'title' | 'subtitle' | 'href'>;
	let recent = $state<Recent[]>(readRecent());
	function readRecent(): Recent[] {
		try {
			return JSON.parse(localStorage.getItem(RECENT_KEY) ?? '[]');
		} catch {
			return [];
		}
	}
	function remember(it: PaletteItem) {
		const r: Recent = { id: it.id, title: it.title, subtitle: it.subtitle, href: it.href };
		recent = [r, ...recent.filter((x) => x.id !== it.id)].slice(0, MAX_RECENT);
		localStorage.setItem(RECENT_KEY, JSON.stringify(recent));
	}

	const allowed = (it: { admin?: boolean }) => !(it.admin && app.readOnly);

	/** Static entries are always there; sources stream in as they load (cached briefly). */
	function loadAll() {
		const seen = new Set<string>();
		sourced = [];
		for (const s of listSources())
			loadSource(s).then((items) => {
				if (seen.has(s.id)) return;
				seen.add(s.id);
				sourced = [...sourced.filter((x) => x.group !== s.group), ...items];
			});
	}

	const domain = $derived(looksLikeDomain(palette.query) ? normalizeDomain(palette.query) : null);

	const results = $derived.by((): PaletteItem[] => {
		const q = palette.query.trim();
		const base = [...listPages(), ...listCommands(), ...sourced].filter(allowed);
		if (!q) {
			const byId = new Map(base.map((x) => [x.id, x]));
			const rec = recent.map((r) => ({ ...(byId.get(r.id) ?? r), group: 'Recent' }) as PaletteItem);
			return [...rec, ...listPages().map((p) => ({ ...p })), ...listCommands().filter((c) => c.group === 'Actions' && allowed(c))];
		}
		const dom: PaletteItem[] = domain
			? listDomainActions()
					.filter(allowed)
					.map((a) => ({
						id: `domain-action:${a.id}:${domain}`,
						group: `Domain · ${domain}`,
						title: a.title(domain),
						subtitle: a.subtitle,
						href: a.href?.(domain),
						run: a.run ? (ctx: PaletteContext) => a.run!(domain, ctx) : undefined
					}))
			: [];
		const hits = fuzzysort.go(q, base, {
			keys: ['title', 'subtitle', (x) => x.keywords?.join(' ') ?? ''],
			threshold: 0.3,
			limit: 60
		});
		// Keep fuzzysort's order, cap each group and order groups by their best hit.
		const groups = new Map<string, PaletteItem[]>();
		for (const h of hits) {
			const g = groups.get(h.obj.group) ?? [];
			if (g.length < PER_GROUP) g.push(h.obj);
			groups.set(h.obj.group, g);
		}
		return [...dom, ...[...groups.values()].flat()];
	});

	const grouped = $derived.by(() => {
		const out: { group: string; items: { it: PaletteItem; i: number }[] }[] = [];
		results.forEach((it, i) => {
			const last = out.at(-1);
			if (last?.group === it.group) last.items.push({ it, i });
			else out.push({ group: it.group, items: [{ it, i }] });
		});
		return out;
	});

	$effect(() => {
		void palette.query;
		active = 0;
		detail = null;
	});

	$effect(() => {
		if (!palette.open) return;
		returnFocus = document.activeElement as HTMLElement | null;
		loadAll();
		tick().then(() => input?.focus());
		return () => returnFocus?.focus?.();
	});

	const ctx: PaletteContext = {
		close,
		goto: async (href) => {
			close();
			await goto(href);
		},
		show: (d) => (detail = d),
		notify: (t, k) => app.notify(t, k)
	};

	function close() {
		palette.open = false;
		palette.query = '';
		detail = null;
	}

	async function choose(it: PaletteItem | undefined) {
		if (!it || busy) return;
		remember(it);
		if (it.run) {
			busy = true;
			try {
				await it.run(ctx);
			} catch (e) {
				app.notify(errText(e), 'err');
			} finally {
				busy = false;
			}
			if (it.href && palette.open && !detail) await ctx.goto(it.href);
		} else if (it.href) await ctx.goto(it.href);
	}

	function scrollActive() {
		tick().then(() => listEl?.querySelector(`#pal-opt-${active}`)?.scrollIntoView({ block: 'nearest' }));
	}

	function onInputKey(e: KeyboardEvent) {
		const n = results.length;
		if (e.key === 'ArrowDown' || (e.key === 'n' && e.ctrlKey)) {
			e.preventDefault();
			if (n) active = (active + 1) % n;
			scrollActive();
		} else if (e.key === 'ArrowUp' || (e.key === 'p' && e.ctrlKey)) {
			e.preventDefault();
			if (n) active = (active - 1 + n) % n;
			scrollActive();
		} else if (e.key === 'Home' && e.ctrlKey) {
			active = 0;
			scrollActive();
		} else if (e.key === 'End' && e.ctrlKey) {
			active = Math.max(n - 1, 0);
			scrollActive();
		} else if (e.key === 'Enter') {
			e.preventDefault();
			if (detail?.link) void ctx.goto(detail.link.href);
			else if (!detail) void choose(results[active]);
		} else if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			if (detail) detail = null;
			else close();
		} else if (e.key === 'Tab') {
			e.preventDefault(); // focus stays in the dialog
		}
	}

	function editable(t: EventTarget | null) {
		const el = t as HTMLElement | null;
		return !!el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
	}

	function onGlobalKey(e: KeyboardEvent) {
		if (!app.authed) return;
		if ((e.key === 'k' || e.key === 'K') && (e.metaKey || e.ctrlKey) && !e.altKey) {
			e.preventDefault();
			if (palette.open) close();
			else openPalette();
		} else if (e.key === '/' && !palette.open && !e.metaKey && !e.ctrlKey && !e.altKey && !editable(e.target)) {
			e.preventDefault();
			openPalette();
		}
	}

	const tone = { ok: 'text-accent', block: 'text-block', warn: 'text-warn', muted: 'text-muted' };
</script>

<svelte:window onkeydown={onGlobalKey} />

{#if palette.open}
	<div
		class="fixed inset-0 z-50 flex items-start justify-center bg-black/60 sm:p-4 sm:pt-[12vh]"
		role="presentation"
		onclick={(e) => e.target === e.currentTarget && close()}
	>
		<div class="flex h-full w-full flex-col overflow-hidden border-line bg-panel shadow-2xl sm:h-auto sm:max-h-[70vh] sm:max-w-xl sm:rounded-2xl sm:border" role="dialog" aria-modal="true" aria-label="Command palette">
			<div class="flex items-center gap-2 border-b border-line px-4">
				<svg viewBox="0 0 24 24" class="h-4 w-4 shrink-0 text-muted" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
				<input
					bind:this={input}
					bind:value={palette.query}
					onkeydown={onInputKey}
					class="min-w-0 flex-1 bg-transparent py-3.5 text-base outline-none sm:text-sm"
					placeholder="Search devices, domains, lists, pages, actions…"
					role="combobox"
					aria-label="Search"
					aria-expanded={!detail && results.length > 0}
					aria-controls="pal-list"
					aria-autocomplete="list"
					aria-activedescendant={!detail && results.length ? `pal-opt-${active}` : undefined}
					autocomplete="off"
					autocapitalize="off"
					spellcheck="false"
					enterkeyhint="go"
				/>
				{#if busy}<span class="text-xs text-muted" aria-live="polite">working…</span>{/if}
				<button class="rounded px-1.5 py-0.5 text-xs text-muted hover:text-fg sm:border sm:border-line" aria-label="Close" onclick={close}><span class="sm:hidden">Cancel</span><span class="hidden sm:inline">esc</span></button>
			</div>

			{#if detail}
				<div class="flex-1 overflow-y-auto p-4 text-sm" role="region" aria-label={detail.title} aria-live="polite">
					<div class="mb-3 flex items-center justify-between gap-2">
						<h2 class="font-semibold">{detail.title}</h2>
						<button class="text-xs text-muted hover:text-fg" onclick={() => (detail = null)}>← back</button>
					</div>
					<dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
						{#each detail.lines as l, i (i)}
							<dt class="text-muted">{l.label}</dt>
							<dd class="font-mono text-xs break-all {l.tone ? tone[l.tone] : ''}">{l.value}</dd>
						{/each}
					</dl>
					{#if detail.link}<button class="btn mt-4" onclick={() => ctx.goto(detail!.link!.href)}>{detail.link.label} →</button>{/if}
				</div>
			{:else}
				<ul bind:this={listEl} id="pal-list" role="listbox" aria-label="Results" class="flex-1 overflow-y-auto py-1">
					{#each grouped as g (g.group)}
						<li role="presentation" class="px-4 pt-2 pb-1 label">{g.group}</li>
						{#each g.items as { it, i } (it.id + i)}
							<li
								id="pal-opt-{i}"
								role="option"
								aria-selected={i === active}
								class="mx-2 flex cursor-pointer items-center justify-between gap-3 rounded-lg px-3 py-2 text-sm {i === active ? 'bg-accent/15 text-fg' : 'text-fg'}"
								onmousemove={() => (active = i)}
								onclick={() => choose(it)}
								onkeydown={() => {}}
							>
								<span class="min-w-0 truncate">{it.title}</span>
								{#if it.subtitle}<span class="shrink-0 truncate text-xs text-muted">{it.subtitle}</span>{/if}
							</li>
						{/each}
					{:else}
						<li role="presentation" class="px-4 py-6 text-center text-sm text-muted">No results</li>
					{/each}
				</ul>
				<div class="hidden border-t border-line px-4 py-2 text-xs text-muted sm:block">↑↓ to move · enter to open · esc to close · type a domain for actions</div>
			{/if}
		</div>
	</div>
{/if}
