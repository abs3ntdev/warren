import { test, expect } from './fixtures';

const pages: [string, string, RegExp][] = [
	['/', 'Dashboard', /Top domains/i],
	['/querylog', 'Query log', /googleads|doubleclick|google/],
	['/devices', 'Devices', /abs-desktop/],
	['/devices/192.168.0.57', 'kids-ipad', /Top blocked/i],
	['/groups', 'Groups & schedules', /school-night/],
	['/blocklists', 'Blocklists', /hagezi-pro/],
	['/rewrites', 'Rewrites & views', /grafana\.lan/],
	['/upstreams', 'Upstreams', /dns\.quad9\.net/],
	['/settings', 'Settings', /History/i]
];

for (const [path, heading, content] of pages) {
	test(`${path} loads`, async ({ page, apiCalls: _ }) => {
		const errors: string[] = [];
		page.on('pageerror', (e) => errors.push(e.message));
		page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
		await page.goto(path);
		await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible();
		await expect(page.locator('main')).toContainText(content);
		expect(errors).toEqual([]);
	});
}

test('login screen without a token', async ({ page }) => {
	await page.goto('/');
	await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
	await page.getByRole('button', { name: 'Sign in' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
});
