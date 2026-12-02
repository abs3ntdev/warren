import { test, expect } from './fixtures';

const node = (id: string) => `[data-node="${id}"]`;

test.describe('topology', () => {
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
		await page.locator(node('src:pangolin')).click();
		const panel = page.getByTestId('topo-panel');
		await expect(panel).toBeVisible();
		await expect(panel).toContainText('suppressed as redundant');
		await expect(panel.getByRole('link', { name: /Rewrites from this source/ })).toHaveAttribute('href', '/rewrites?source=pangolin');
		await page.locator(node('blocking')).click();
		await expect(panel.getByRole('link', { name: /Blocklists/ })).toHaveAttribute('href', '/blocklists');
		await expect(panel.getByRole('link', { name: /Query log/ })).toHaveAttribute('href', '/querylog?result=blocked');
		await page.locator('[data-node^="up:"]').first().dispatchEvent('click');
		await expect(panel).toContainText('ejections');
		await expect(panel.getByRole('link', { name: 'Upstreams →' })).toHaveAttribute('href', '/upstreams');
		// The rewrites link lands on a filtered list.
		await page.locator(node('src:pangolin')).click();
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

	test('pan, zoom and fit keep the map usable', async ({ page, apiCalls: _ }) => {
		await page.goto('/topology');
		const g = page.locator('[data-testid="topo-svg"] > g');
		await expect(g).toHaveAttribute('transform', /scale/);
		const before = await g.getAttribute('transform');
		await page.getByRole('button', { name: 'Zoom in' }).click();
		expect(await g.getAttribute('transform')).not.toBe(before);
		const zoomed = await g.getAttribute('transform');
		await page.getByRole('button', { name: 'Fit to screen' }).click();
		const fitted = await g.getAttribute('transform');
		expect(fitted).not.toBe(zoomed);
		// Fit puts the whole map inside the viewport.
		const svg = (await page.getByTestId('topo-svg').boundingBox())!;
		const bb = (await g.boundingBox())!;
		expect(bb.x).toBeGreaterThanOrEqual(svg.x - 1);
		expect(bb.x + bb.width).toBeLessThanOrEqual(svg.x + svg.width + 1);
	});
});

test.describe('topology on mobile', () => {
	test.use({ viewport: { width: 393, height: 851 }, hasTouch: true, isMobile: true });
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
