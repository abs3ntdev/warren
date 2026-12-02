import { test, expect } from './fixtures';

test('dashboard without query-log plugin fills from core endpoints', async ({ page, apiCalls }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock.querylog', '0'));
	const errors: string[] = [];
	page.on('pageerror', (e) => errors.push(e.message));
	await page.goto('/');
	await expect(page.getByTestId('querylog-hint')).toBeVisible();
	await expect(page.locator('main')).not.toContainText('no query-log plugin configured');
	// tiles: no placeholder dashes once loaded
	for (const label of ['Queries', 'Blocked', 'Cache hit', 'Upstream latency', 'Errors']) {
		const tile = page.locator('main .card', { hasText: label }).first();
		await expect(tile).not.toContainText('–');
	}
	// upstreams table populated with real field names
	await expect(page.getByTestId('upstreams-card').locator('table.tbl tbody tr')).toHaveCount(4);
	await expect(page.getByTestId('upstreams-card')).toContainText('dns.quad9.net');
	await expect(page.getByTestId('ratelimit-card')).toContainText('192.168.0.66');
	await expect(page.locator('main')).toContainText('Top names (since start)');
	expect(apiCalls.some((c) => c.path.startsWith('/querylog/'))).toBe(false);
	expect(apiCalls.some((c) => c.path.startsWith('/stats'))).toBe(true);
	expect(errors).toEqual([]);
});

test('dashboard with query-log plugin shows history', async ({ page, apiCalls }) => {
	await page.goto('/');
	await expect(page.locator('main')).toContainText('Top blocked');
	await expect(page.getByTestId('querylog-hint')).toHaveCount(0);
	await expect(page.getByTestId('upstreams-card').locator('table.tbl tbody tr')).toHaveCount(4);
	await expect.poll(() => apiCalls.some((c) => c.path.startsWith('/querylog/stats'))).toBe(true);
});
