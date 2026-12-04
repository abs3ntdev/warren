import { test, expect } from './fixtures';

const records = (page: import('@playwright/test').Page) => page.getByRole('region', { name: 'Cached DNS records' });

// Browser tests own interaction, feedback and responsive layout. Real-cache semantics and auth
// are covered at the API router boundary in cache_inspection_and_exact_purge.
test('cache inspection filters, paginates and explains negative TTLs', async ({ page, apiCalls }) => {
	await page.goto('/upstreams');
	const menu = page.getByRole('button', { name: 'Menu', exact: true });
	if ((page.viewportSize()?.width ?? 1024) < 768) {
		await expect(menu).toBeVisible();
		await menu.click();
		await expect(menu).toHaveAttribute('aria-expanded', 'true');
	}
	await page.getByRole('navigation').getByRole('link', { name: 'Cache', exact: true }).click();
	await expect(page.getByRole('heading', { name: 'Cache', exact: true })).toBeVisible();
	await expect(records(page).locator('li')).toHaveCount(50);
	await expect(records(page)).toContainText('NXDOMAIN');
	await expect(records(page)).toContainText('NODATA');
	await expect(records(page)).toContainText('Serve-stale eligible');
	await expect(records(page)).toContainText('240s');
	await page.getByRole('button', { name: 'Next', exact: true }).click();
	await expect(records(page).locator('li')).toHaveCount(7);
	await expect(page.getByText('Page 2', { exact: true })).toBeVisible();
	await page.getByRole('button', { name: 'Previous', exact: true }).click();
	await expect(records(page).locator('li')).toHaveCount(50);
	await page.getByLabel('Search domain').fill('APP.EXAMPLE.COM.');
	await page.getByLabel('Record type', { exact: true }).selectOption('AAAA');
	await page.getByRole('main').getByRole('button', { name: 'Search', exact: true }).click();
	await expect(records(page).locator('li')).toHaveCount(1);
	await expect(records(page)).toContainText('2001:db8::9');
	await expect(page.getByText('Page 1', { exact: true })).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'GET' && c.path.includes('/cache?') && c.path.includes('record_type=AAAA'))).toBe(true);
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('purge works for an off-page hostname, every row variant and an absent name', async ({ page, apiCalls }) => {
	await page.goto('/cache');
	await expect(records(page).locator('li')).toHaveCount(50);
	await expect(records(page)).not.toContainText('record52.example.net');
	await page.getByLabel('Hostname to purge').fill('record52.example.net');
	await page.getByRole('button', { name: 'Purge hostname', exact: true }).click();
	await expect(page.getByRole('status')).toContainText('purged 1 cache entry on this node');
	await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toBeEnabled();
	await page.getByRole('button', { name: 'Purge app.example.com', exact: true }).first().click();
	await expect(page.getByRole('status')).toContainText('purged 2 cache entries on this node');
	await expect(records(page)).not.toContainText('app.example.com');
	await page.getByLabel('Search domain').fill('nothing-matches');
	await page.getByRole('main').getByRole('button', { name: 'Search', exact: true }).click();
	await expect(records(page)).toContainText('No cached records match');
	await page.getByLabel('Hostname to purge').fill('ABSENT.example.com.');
	await page.getByRole('button', { name: 'Purge hostname', exact: true }).click();
	await expect(page.getByRole('status')).toContainText('absent.example.com: purged 0');
	expect(apiCalls.filter((c) => c.method === 'POST' && c.path === '/cache/purge').map((c) => c.body)).toEqual([
		{ domain: 'record52.example.net' }, { domain: 'app.example.com' }, { domain: 'ABSENT.example.com.' }
	]);
});

test('clear all requires confirmation and presents an empty cache', async ({ page, apiCalls }) => {
	await page.goto('/cache');
	await expect(records(page).locator('li')).toHaveCount(50);
	page.once('dialog', (d) => d.dismiss());
	await page.getByRole('button', { name: 'Clear all', exact: true }).click();
	expect(apiCalls.some((c) => c.path === '/cache/flush')).toBe(false);
	await expect(records(page).locator('li')).toHaveCount(50);
	page.once('dialog', (d) => { expect(d.message()).toContain('this node'); void d.accept(); });
	await page.getByRole('button', { name: 'Clear all', exact: true }).click();
	await expect(records(page)).toContainText('The cache is empty');
	await expect(page.getByRole('status')).toContainText('Cache cleared on this node');
	expect(apiCalls.filter((c) => c.method === 'POST' && c.path === '/cache/flush')).toHaveLength(1);
});

test('read users can inspect but are not offered mutations', async ({ page }) => {
	await page.addInitScript(() => {
		localStorage.setItem('warren.token', 'mock.read');
		localStorage.setItem('warren.mock', '1');
	});
	await page.goto('/cache');
	await expect(page.getByText('Read-only access.', { exact: false })).toBeVisible();
	await expect(records(page).locator('li')).toHaveCount(50);
	await expect(page.getByRole('button', { name: /Purge|Clear all/ })).toHaveCount(0);
});

test('invalid input and refresh failures give actionable feedback without discarding records', async ({ page, apiCalls: _ }) => {
	await page.goto('/cache');
	await expect(records(page).locator('li')).toHaveCount(50);
	await page.getByLabel('Hostname to purge').fill('https://app.example.com/path');
	await page.getByRole('button', { name: 'Purge hostname', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('domain must be a DNS name');
	await page.route('**/api/v1/cache?*', (route) => route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: { code: 'unavailable', message: 'Cache inspection unavailable. Try again.' } }) }));
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('button', { name: 'Refresh', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('Cache inspection unavailable');
	await expect(records(page).locator('li')).toHaveCount(50);
	await page.evaluate(() => localStorage.setItem('warren.mock', '1'));
	await page.getByRole('button', { name: 'Retry refresh', exact: true }).click();
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(records(page).locator('li')).toHaveCount(50);
	// A failed page change must not label the old rows as the next page.
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('button', { name: 'Next', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('Cache inspection unavailable');
	await expect(records(page).locator('li')).toHaveCount(0);
	await expect(records(page)).toContainText('Retry refresh above');
	await page.evaluate(() => localStorage.setItem('warren.mock', '1'));
	await page.getByRole('button', { name: 'Retry refresh', exact: true }).click();
	await expect(records(page).locator('li')).toHaveCount(7);
});
