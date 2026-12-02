import { test, expect } from './fixtures';

// Analytics pages run on desktop and mobile (playwright.config.ts matches /analytics\.spec/ for both).

function noErrors(page: import('@playwright/test').Page) {
	const errors: string[] = [];
	page.on('pageerror', (e) => errors.push(e.message));
	page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
	return errors;
}

async function noHorizontalScroll(page: import('@playwright/test').Page) {
	const [sw, cw] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
	expect(sw).toBeLessThanOrEqual(cw + 1);
}

test('/insights/new-domains: global feed, filters, burst flag, per-client tab', async ({ page, apiCalls }) => {
	const errors = noErrors(page);
	await page.goto('/insights/new-domains');
	await expect(page.getByRole('heading', { level: 1, name: 'New domains' })).toBeVisible();
	const feed = page.getByTestId('new-domains');
	await expect(feed.locator('tbody tr').first()).toContainText(/\./);
	// IoT burst flagged inline and in the insights alert banner.
	await expect(page.getByTestId('burst-alert')).toContainText('hue-bridge');
	await expect(page.getByTestId('burst-alert')).toContainText('64 never-seen names');
	await expect(feed).toContainText('tuya-telemetry.example');
	await expect(feed.locator('.chip', { hasText: 'burst' }).first()).toBeVisible();
	expect(apiCalls.some((c) => c.path.startsWith('/querylog/new-domains?') && c.path.includes('since='))).toBe(true);
	expect(apiCalls.some((c) => c.path.startsWith('/insights/anomalies'))).toBe(true);

	// Result filter goes to the server.
	await page.getByLabel('result').selectOption('blocked');
	await expect.poll(() => apiCalls.some((c) => c.path.includes('/querylog/new-domains') && c.path.includes('result=blocked'))).toBe(true);
	await expect(feed.locator('tbody tr').first()).toContainText('blocked');
	await page.getByLabel('result').selectOption('');

	// Bursts only.
	await page.getByLabel('bursts only').check();
	const rows = feed.locator('tbody tr');
	await expect(rows.first()).toContainText('tuya-telemetry');
	expect(await rows.allInnerTexts()).toEqual(expect.arrayContaining([expect.stringContaining('burst')]));
	await page.getByLabel('bursts only').uncheck();

	// Per-client tab: client column disappears, client param sent, URL deep-links.
	await page.getByLabel('client', { exact: true }).selectOption('192.168.0.31');
	await expect.poll(() => apiCalls.some((c) => c.path.includes('/querylog/new-domains') && c.path.includes('client=192.168.0.31'))).toBe(true);
	await expect(page).toHaveURL(/client=192\.168\.0\.31/);
	await expect(feed.locator('thead')).not.toContainText('client');
	await page.reload();
	await expect(page.getByLabel('client', { exact: true })).toHaveValue('192.168.0.31');
	await noHorizontalScroll(page);
	expect(errors).toEqual([]);
});

test('/insights/new-domains: domain filter and empty state', async ({ page, apiCalls }) => {
	await page.goto('/insights/new-domains');
	await page.getByLabel('domain filter').fill('no-such-name-zzz');
	await expect.poll(() => apiCalls.some((c) => c.path.includes('domain=no-such-name-zzz'))).toBe(true);
	await expect(page.getByTestId('new-domains')).toContainText('No new domains in this window.');
});

test('/trends: ranges, weekly buckets, per-client picks, movers', async ({ page, apiCalls }) => {
	const errors = noErrors(page);
	await page.goto('/trends');
	await expect(page.getByRole('heading', { level: 1, name: 'Trends' })).toBeVisible();
	for (const label of ['Queries', 'Blocked', 'Cache hit', 'Unique clients', 'Unique domains']) {
		await expect(page.locator('main .card', { hasText: label }).first()).not.toContainText('–');
	}
	await expect(page.locator('main')).toContainText('Rising vs previous 30d');
	await expect(page.locator('main')).toContainText('tiktokv.com');
	await expect(page.locator('main')).toContainText('steamcontent.com');
	await expect(page.locator('main')).toContainText('new'); // change_pct null = new name
	expect(apiCalls.some((c) => c.path.startsWith('/querylog/trends?') && c.path.includes('range=30d') && c.path.includes('bucket=day'))).toBe(true);

	await page.getByRole('group', { name: 'range' }).getByRole('button', { name: '90d' }).click();
	await page.getByRole('button', { name: 'weekly' }).click();
	await expect.poll(() => apiCalls.some((c) => c.path.includes('range=90d') && c.path.includes('bucket=week'))).toBe(true);
	await expect(page.locator('main')).toContainText('by week');

	// Pick two clients (up to 5) for the per-client chart.
	const box = page.getByTestId('client-trends');
	await box.getByRole('button', { name: 'abs-desktop' }).click();
	await box.getByRole('button', { name: 'kids-ipad' }).click();
	await expect.poll(() => apiCalls.some((c) => decodeURIComponent(c.path).includes('clients=192.168.0.10,192.168.0.57'))).toBe(true);
	await expect(box).toContainText('2/5 picked');
	await expect(box.locator('.u-legend')).toContainText('kids-ipad');
	await noHorizontalScroll(page);
	expect(errors).toEqual([]);
});

test('/upstreams: live scoreboard plus history, race wins and percentiles', async ({ page, apiCalls }) => {
	const errors = noErrors(page);
	await page.goto('/upstreams');
	await expect(page.getByRole('heading', { level: 1, name: 'Upstreams' })).toBeVisible();
	const h = page.getByTestId('upstream-history');
	const table = h.getByTestId('race-table');
	await expect(table.locator('tbody tr')).toHaveCount(4);
	await expect(table.locator('tbody tr').first()).toContainText('fastest');
	await expect(table.locator('tbody tr').first()).toContainText('dns.quad9.net');
	await expect(h).toContainText('Race wins');
	await expect(h).toContainText('Agreement since start');
	expect(apiCalls.some((c) => c.path.startsWith('/querylog/upstreams?range=24h'))).toBe(true);
	await h.getByRole('button', { name: '30d' }).click();
	await expect.poll(() => apiCalls.some((c) => c.path.includes('/querylog/upstreams?range=30d'))).toBe(true);
	await expect(h).toContainText('per day');
	await h.getByRole('button', { name: 'p99' }).click();
	await expect(h).toContainText('Latency p99');
	await noHorizontalScroll(page);
	expect(errors).toEqual([]);
});

test('analytics pages explain a missing query-log plugin', async ({ page, apiCalls: _ }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock.querylog', '0'));
	await page.goto('/trends');
	await expect(page.locator('main')).toContainText('no query-log plugin configured');
	await page.goto('/insights/new-domains');
	await expect(page.locator('main')).toContainText('no query-log plugin configured');
});
