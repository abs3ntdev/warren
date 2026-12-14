import { test, expect } from './fixtures';
import { mockTopology } from '../src/lib/mock/topology';
import { buildGraph } from '../src/lib/topology/graph';

const node = (id: string) => `[data-node="${id}"]`;

test.describe('topology', () => {
	test('upstream SERVFAIL totals include legacy server failure but exclude other stages and actions', async () => {
		const t = await mockTopology(async <T>(path: string) => (path === '/upstreams' ? { upstreams: [], strategy: 'race_all', divergence_total: 0 } : []) as T);
		t.decisions = [
			{ stage: 'upstream', action: 'server failure', count: 7 },
			{ stage: 'upstream', action: 'servfail', count: 3 },
			{ stage: 'plugin', action: 'servfail', count: 5 },
			{ stage: 'upstream', action: 'no error', count: 80 }
		];
		const graph = buildGraph({ t, at: Date.now() }, null, []);
		expect(graph.nodes.find((n) => n.id === 'upstream')?.stats).toContainEqual(['servfail since start', '10']);
	});

	test('renders the pipeline, sources and cluster from /topology', async ({ page, apiCalls }) => {
		const errors: string[] = [];
		page.on('pageerror', (e) => errors.push(e.message));
		page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
		await page.goto('/topology');
		await expect(page.getByRole('heading', { level: 1, name: 'Topology' })).toBeVisible();
		// Pipeline spine in real order, plus answer sink.
		for (const id of ['acl', 'group', 'temp_rules', 'rewrite', 'forwarder', 'blocking', 'cache', 'upstream', 'answer']) await expect(page.locator(node(id))).toBeVisible();
		// Listeners with ports, rewrite sources, lists, upstreams, log sinks.
		await expect(page.locator(node('listener:dot'))).toContainText('DoT :853');
		await expect(page.locator(node('src:config'))).toBeVisible();
		await expect(page.locator(node('src:docker'))).toHaveAttribute('data-health', 'idle');
		await expect(page.locator(node('src:pangolin'))).toHaveAttribute('aria-label', /7 redundant/);
		await expect(page.locator(node('list:smart-tv'))).toHaveAttribute('data-health', 'warn');
		await expect(page.locator(node('sink:pg-querylog'))).toContainText('query-log sink');
		await expect(page.locator('[data-node^="up:"]')).toHaveCount(4);
		await expect(page.locator('[data-node^="up:"][data-health="error"]')).toHaveCount(1);
		// Cluster strip: VIP + peers with sync state.
		await expect(page.getByTestId('cluster')).toContainText('VIP MASTER');
		await expect(page.locator('[data-peer="dietpi.lan"]')).toHaveAttribute('data-health', 'warn');
		// Rates appear after the second poll.
		await expect(page.getByTestId('cluster')).toContainText(/q\/[sm] in/, { timeout: 15000 });
		expect(apiCalls.length).toBeGreaterThanOrEqual(0);
		expect(errors).toEqual([]);
	});

	test('clicking a node opens the side panel with deep links', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		await page.getByRole('button', { name: 'Fit to screen' }).click();
		// Nodes can sit outside the viewport at readable zoom (pan to reach them): click via the DOM.
		await page.locator(node('src:pangolin')).dispatchEvent('click');
		const panel = page.getByTestId('topo-panel');
		await expect(panel).toBeVisible();
		await expect(panel).toContainText('suppressed as redundant');
		await expect(panel.getByRole('link', { name: /Rewrites from this source/ })).toHaveAttribute('href', '/rewrites?source=pangolin');
		await page.locator(node('blocking')).dispatchEvent('click');
		await expect(panel.getByRole('link', { name: /Blocklists/ })).toHaveAttribute('href', '/blocklists');
		await expect(panel.getByRole('link', { name: /Query log/ })).toHaveAttribute('href', '/querylog?result=blocked');
		await page.locator('[data-node^="up:"]').first().dispatchEvent('click');
		await expect(panel).toContainText('ejections');
		await expect(panel.getByRole('link', { name: 'Upstreams →' })).toHaveAttribute('href', '/upstreams');
		// The rewrites link lands on a filtered list.
		await page.locator(node('src:pangolin')).dispatchEvent('click');
		await panel.getByRole('link', { name: /Rewrites from this source/ }).click();
		await expect(page).toHaveURL(/\/rewrites\?source=pangolin/);
		await expect(page.locator('main')).toContainText('ha.lan');
		await expect(page.locator('main')).not.toContainText('grafana.lan');
	});

	test('trace a query highlights its path through the map', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		await expect(page.locator(node('rewrite'))).toBeVisible();
		await page.getByLabel('Query name').fill('grafana.lan');
		await page.getByRole('combobox', { name: 'Client', exact: true }).selectOption('192.168.0.10');
		await page.getByRole('button', { name: 'Trace' }).click();
		const res = page.getByTestId('trace-result');
		await expect(res).toContainText('rewrite: answer');
		await expect(res).toContainText('config:grafana.lan');
		await expect(page.locator(node('src:config'))).toHaveAttribute('data-hl', 'on');
		await expect(page.locator(node('rewrite'))).toHaveAttribute('data-hl', 'on');
		await expect(page.locator(node('client:lan'))).toHaveAttribute('data-hl', 'on');
		await expect(page.locator('[data-edge="rewrite>answer"]')).toHaveAttribute('data-trace', 'on');
		// Stages after the deciding one are not on the path.
		await expect(page.locator(node('cache'))).not.toHaveAttribute('data-hl', 'on');
		await expect(page.getByTestId('topo-panel')).toContainText('Rewrites');

		// A forwarded-to-upstream name walks the whole spine to an upstream.
		await page.getByLabel('Query name').fill('github.com');
		await page.getByRole('button', { name: 'Trace' }).click();
		await expect(res).toContainText(/upstream|cache/);
		await expect(page.locator(node('blocking'))).toHaveAttribute('data-hl', 'on');
		await page.getByRole('button', { name: 'Clear' }).click();
		await expect(page.locator('[data-hl="on"]')).toHaveCount(0);
	});

	test('spine is one straight column; short-circuit answers stay in a side lane', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		const spine = ['acl', 'group', 'temp_rules', 'rewrite', 'forwarder', 'blocking', 'cache', 'upstream', 'answer'];
		await expect(page.locator(node('answer'))).toBeAttached();
		const boxes = await Promise.all(spine.map((id) => page.locator(node(id)).boundingBox()));
		const xs = boxes.map((b) => b!.x + b!.width / 2);
		for (const x of xs) expect(Math.abs(x - xs[0])).toBeLessThan(1);
		for (let i = 1; i < boxes.length; i++) expect(boxes[i]!.y).toBeGreaterThan(boxes[i - 1]!.y);
		// No node at negative map coordinates (fit starts at 0,0, so nothing is clipped on the left / top).
		const pos = await page.locator('.svelte-flow__node').evaluateAll((ns) => ns.map((n) => (n as HTMLElement).style.transform.match(/translate\(([-\d.]+)px, ([-\d.]+)px/)!.slice(1).map(Number)));
		for (const [x, y] of pos) expect(Math.min(x, y)).toBeGreaterThanOrEqual(0);
		// Rows hold at most 2 nodes per side of the spine.
		const rows = new Map<number, number>();
		for (const [, y] of pos) rows.set(Math.round(y), (rows.get(Math.round(y)) ?? 0) + 1);
		expect(Math.max(...rows.values())).toBeLessThanOrEqual(5);
		// Feedback edges are not drawn; short-circuit answers are hidden until hover / selection / trace.
		await expect(page.locator('[data-edge^="sink:"][data-edge$=">group"]')).toHaveCount(0);
		await expect(page.locator('[data-role="fast"]')).toHaveCount(0);
		// Svelte Flow tracks hover on its node wrapper (the node may sit off-screen at fit zoom).
		await page.locator('.svelte-flow__node[data-id="blocking"]').dispatchEvent('pointerenter');
		const fast = page.locator('[data-edge="blocking>answer"][data-role="fast"]');
		await expect(fast).toBeAttached();
		// The fast lane runs right of every spine node: it cannot cross a spine edge.
		const fb = (await fast.boundingBox())!;
		const spineRight = Math.max(...boxes.map((b) => b!.x + b!.width));
		expect(fb.x + fb.width).toBeGreaterThan(spineRight);
		for (const id of spine.slice(0, -1)) {
			const e = page.locator(`[data-edge="${id}>${spine[spine.indexOf(id) + 1]}"]`);
			if (!(await e.count())) continue;
			const sb = (await e.boundingBox())!;
			expect(sb.x + sb.width).toBeLessThan(fb.x + fb.width - 8);
		}
		// Hover highlights in/out edges and dims the rest.
		await expect(page.locator('[data-edge="acl>group"]')).toHaveAttribute('opacity', '0.15');
		await expect(page.locator('[data-edge="cache>upstream"], [data-edge="blocking>cache"]').first()).toHaveAttribute('opacity', '1');
	});

	test('every feeder stays in its own stage band', async ({ page, apiCalls: _ }) => {
		await page.addInitScript(() => localStorage.setItem('warren.mock.topo.many', '1'));
		await page.goto('/topology');
		await expect(page.locator(node('answer'))).toBeAttached();
		// Expand the collapsed families so every feeder is drawn.
		for (const id of ['grp:src', 'grp:list', 'grp:client', 'grp:fwd']) if (await page.locator(node(id)).count()) await page.locator(node(id)).dispatchEvent('click');
		const spine = ['acl', 'group', 'temp_rules', 'rewrite', 'forwarder', 'blocking', 'cache', 'upstream', 'answer'];
		// Flow coordinates (unaffected by pan/zoom): [top, bottom] per node.
		const ys = await page.locator('.svelte-flow__node').evaluateAll((ns) =>
			Object.fromEntries(ns.map((n) => [n.getAttribute('data-id'), [Number((n as HTMLElement).style.transform.match(/translate\([-\d.]+px, ([-\d.]+)px/)![1]), (n as HTMLElement).offsetHeight]]))
		);
		const band = (s: string) => [ys[s][0], ys[s][0] + ys[s][1]];
		const feeders: [string, string][] = [];
		for (const id of Object.keys(ys)) {
			const pre = ['client:', 'src:', 'list:', 'fwd:'].find((p) => id.startsWith(p));
			if (!pre) continue;
			feeders.push([id, { 'client:': 'group', 'src:': 'rewrite', 'list:': 'blocking', 'fwd:': 'forwarder' }[pre]!]);
		}
		expect(feeders.length).toBeGreaterThan(8);
		for (const [f, stage] of feeders) {
			const [t, b] = [ys[f][0], ys[f][0] + ys[f][1]];
			const i = spine.indexOf(stage);
			// Between the neighbouring stages...
			if (i > 0) expect(t, `${f} below ${spine[i - 1]}`).toBeGreaterThan(band(spine[i - 1])[1]);
			if (i < spine.length - 1) expect(b, `${f} above ${spine[i + 1]}`).toBeLessThan(band(spine[i + 1])[0]);
			// ...and overlapping no other stage.
			for (const s of spine) if (s !== stage) expect(t >= band(s)[1] || b <= band(s)[0], `${f} clear of ${s}`).toBe(true);
		}
	});

	for (const many of [false, true])
		test(`feeder buses never cross or cut through boxes${many ? ' (busy homelab)' : ''}`, async ({ page, apiCalls: _ }) => {
			if (many) await page.addInitScript(() => localStorage.setItem('warren.mock.topo.many', '1'));
			await page.goto('/topology');
			await expect(page.locator(node('answer'))).toBeAttached();
			if (many) for (const id of ['grp:src', 'grp:list', 'grp:client', 'grp:fwd', 'grp:listener']) if (await page.locator(node(id)).count()) await page.locator(node(id)).dispatchEvent('click');
			await expect(page.locator('[data-edge][data-pts]').first()).toBeAttached();
			// Flow-coordinate rects and routed polylines.
			const rects = await page.locator('.svelte-flow__node').evaluateAll((ns) =>
				Object.fromEntries(
					ns.map((n) => {
						const [x, y] = (n as HTMLElement).style.transform.match(/translate\(([-\d.]+)px, ([-\d.]+)px/)!.slice(1).map(Number);
						return [n.getAttribute('data-id')!, [x, y, (n as HTMLElement).offsetWidth, (n as HTMLElement).offsetHeight]];
					})
				)
			);
			const edges = await page.locator('[data-edge][data-pts]').evaluateAll((es) => es.map((e) => [e.getAttribute('data-edge')!, JSON.parse(e.getAttribute('data-pts')!) as [number, number][]] as const));
			// Listeners: one row, protocol order.
			const ls = Object.keys(rects).filter((id) => id.startsWith('listener:'));
			expect(ls.length).toBeGreaterThan(1);
			for (const id of ls) expect(rects[id][1]).toBe(rects[ls[0]][1]);
			const order = ['udp', 'tcp', 'dot', 'doh', 'doq'].filter((p) => rects[`listener:${p}`]);
			for (let i = 1; i < order.length; i++) expect(rects[`listener:${order[i]}`][0]).toBeGreaterThan(rects[`listener:${order[i - 1]}`][0]);
			// Blocklists: one side, one contiguous column (no other node between them).
			const lists = Object.keys(rects).filter((id) => id.startsWith('list:'));
			const bx = rects.blocking[0] + rects.blocking[2] / 2;
			const sides = new Set(lists.map((id) => rects[id][0] + rects[id][2] / 2 < bx));
			expect(sides.size).toBe(1);
			const ys = lists.map((id) => rects[id][1]).sort((a, b) => a - b);
			const [top, bot] = [ys[0], ys[ys.length - 1] + rects[lists[0]][3]];
			for (const [id, [x, y, w, h]] of Object.entries(rects)) {
				if (id.startsWith('list:') || id === 'blocking') continue;
				const sameSide = x + w / 2 < bx === [...sides][0];
				expect(sameSide && y < bot && y + h > top, `${id} interleaved with blocklists`).toBe(false);
			}
			// Segments.
			type Seg = [number, number, number, number];
			const segs = (pts: [number, number][]) => pts.slice(1).map((p, i) => [pts[i][0], pts[i][1], p[0], p[1]] as Seg);
			const cross = (a: Seg, b: Seg) => {
				const [ax0, ax1, ay0, ay1] = [Math.min(a[0], a[2]), Math.max(a[0], a[2]), Math.min(a[1], a[3]), Math.max(a[1], a[3])];
				const [bx0, bx1, by0, by1] = [Math.min(b[0], b[2]), Math.max(b[0], b[2]), Math.min(b[1], b[3]), Math.max(b[1], b[3])];
				return ax0 <= bx1 + 0.5 && bx0 <= ax1 + 0.5 && ay0 <= by1 + 0.5 && by0 <= ay1 + 0.5;
			};
			const fam = (id: string) => id.split(':')[0];
			for (let i = 0; i < edges.length; i++)
				for (let j = i + 1; j < edges.length; j++) {
					const [ia, pa] = edges[i],
						[ib, pb] = edges[j];
					if (fam(ia) !== fam(ib)) continue;
					const sa = segs(pa),
						sb = segs(pb);
					for (const a of sa) for (const b of sb) expect(cross(a, b), `${ia} x ${ib}`).toBe(false);
				}
			for (const [id, pts] of edges) {
				const ends = id.split('>');
				for (const [nid, [x, y, w, h]] of Object.entries(rects)) {
					if (ends.includes(nid)) continue;
					for (const s of segs(pts)) {
						const hit = Math.min(s[0], s[2]) < x + w - 1 && Math.max(s[0], s[2]) > x + 1 && Math.min(s[1], s[3]) < y + h - 1 && Math.max(s[1], s[3]) > y + 1;
						expect(hit, `${id} through ${nid}`).toBe(false);
					}
				}
			}
		});

	test('pan, zoom and fit keep the map usable', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		const g = page.locator('[data-testid="topo-svg"] .svelte-flow__viewport');
		await expect(g).toHaveAttribute('style', /scale/);
		const before = await g.getAttribute('style');
		await page.getByRole('button', { name: 'Zoom in' }).click();
		expect(await g.getAttribute('style')).not.toBe(before);
		const zoomed = await g.getAttribute('style');
		await page.getByRole('button', { name: 'Fit to screen' }).click();
		const fitted = await g.getAttribute('style');
		expect(fitted).not.toBe(zoomed);
		// Fit starts at the top edge (clients); the map flows downward from there.
		const svg = (await page.getByTestId('topo-svg').boundingBox())!;
		const bb = (await g.boundingBox())!;
		expect(bb.y).toBeGreaterThanOrEqual(svg.y - 1);
		expect(bb.y).toBeLessThanOrEqual(svg.y + svg.height / 2);
	});
});

/** Rendered (on-screen) font size of node titles: CSS size times the map's current scale. */
async function labelPx(page: import('@playwright/test').Page, id: string) {
	const t = page.locator(`${node(id)} [data-label="title"]`);
	await expect(t).toBeVisible();
	return t.evaluate((el) => {
		// HTML node inside the scaled Svelte Flow viewport: CSS size times rendered/layout height.
		const css = parseFloat(getComputedStyle(el).fontSize);
		return (css * el.getBoundingClientRect().height) / (el as HTMLElement).offsetHeight;
	});
}

test.describe('topology readability', () => {
	test.use({ viewport: { width: 1280, height: 800 } });
	test('default zoom keeps labels >= 11px and fits the height; overflow pans', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		for (const id of ['acl', 'cache', 'answer']) expect(await labelPx(page, id)).toBeGreaterThanOrEqual(11);
		const svg = (await page.getByTestId('topo-svg').boundingBox())!;
		const g = page.locator('[data-testid="topo-svg"] .svelte-flow__viewport');
		const bb = (await g.boundingBox())!;
		// Desktop prefers fitting the height, but never below the 0.75 minimum scale (then it pans).
		const k = Number((await g.getAttribute('style'))!.match(/scale\(([\d.]+)\)/)![1]);
		expect(k).toBeGreaterThanOrEqual(0.75);
		if (k > 0.75) {
			expect(bb.y).toBeGreaterThanOrEqual(svg.y - 1);
			expect(bb.y + bb.height).toBeLessThanOrEqual(svg.y + svg.height + 1);
		}
		// The pipeline spine is on screen either way.
		const acl = (await page.locator(node('acl')).boundingBox())!;
		expect(acl.y).toBeGreaterThanOrEqual(svg.y);
		expect(acl.y + acl.height).toBeLessThanOrEqual(svg.y + svg.height);
		// Fit again (button) stays readable too.
		await page.getByRole('button', { name: 'Fit to screen' }).click();
		expect(await labelPx(page, 'upstream')).toBeGreaterThanOrEqual(11);
		// Wider than the viewport? Dragging pans it.
		if (bb.width > svg.width) {
			const before = await g.getAttribute('style');
			await page.mouse.move(svg.x + svg.width / 2, svg.y + 20);
			await page.mouse.down();
			await page.mouse.move(svg.x + svg.width / 2 - 200, svg.y + 20, { steps: 5 });
			await page.mouse.up();
			expect(await g.getAttribute('style')).not.toBe(before);
		}
	});

	test('more than 6 sources collapse into an expandable group', async ({ page, apiCalls: _ }) => {
		await page.addInitScript(() => localStorage.setItem('warren.mock.topo.many', '1'));
		await page.goto('/topology');
		const grp = page.locator(node('grp:src'));
		await expect(grp).toBeAttached();
		await expect(grp).toContainText(/\d+ rewrite sources/);
		await expect(page.locator('[data-node^="src:"]')).toHaveCount(0);
		await expect(page.locator('[data-edge="grp:src>rewrite"]')).toBeAttached();
		await grp.dispatchEvent('click');
		await expect(page.locator(node('src:netbox'))).toBeAttached();
		await expect(page.locator(node('grp:src'))).toHaveCount(0);
		// Collapse again from a member's panel.
		await page.locator(node('src:netbox')).dispatchEvent('click');
		await page.getByRole('button', { name: /Collapse \d+ into a group/ }).click();
		await expect(page.locator(node('grp:src'))).toBeAttached();
		// A trace through a collapsed source highlights the group.
		await page.getByLabel('Query name').fill('grafana.lan');
		await page.getByRole('button', { name: 'Trace' }).click();
		await expect(page.locator(node('grp:src'))).toHaveAttribute('data-hl', 'on');
	});
});

test.describe('topology on mobile', () => {
	test.use({ viewport: { width: 393, height: 851 }, hasTouch: true, isMobile: true });
	test('labels stay >= 11px at default zoom on a phone', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		await page.locator(node('acl')).scrollIntoViewIfNeeded();
		for (const id of ['acl', 'group']) expect(await labelPx(page, id)).toBeGreaterThanOrEqual(11);
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
	});

	test('map fits, panel stacks below and links work', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		await expect(page.getByRole('heading', { level: 1, name: 'Topology' })).toBeVisible();
		const svg = page.getByTestId('topo-svg');
		const box = (await svg.boundingBox())!;
		expect(box.width).toBeLessThanOrEqual(393);
		await expect(page.locator(node('cache'))).toBeAttached();
		await page.locator(node('cache')).dispatchEvent('click');
		const panel = page.getByTestId('topo-panel');
		await expect(panel).toBeVisible();
		const pb = (await panel.boundingBox())!;
		expect(pb.y).toBeGreaterThan(box.y + box.height - 1);
		await expect(panel.getByRole('link', { name: /Query log/ })).toHaveAttribute('href', '/querylog?result=cached');
		// No horizontal page scroll.
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
	});
});

test('dashboard header names the cluster instead of "standalone" when peers exist', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await expect(page.locator('main')).toContainText('cluster (2 peers, 1 drift/down) · MASTER');
});
