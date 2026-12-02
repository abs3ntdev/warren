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

test('login uses /auth/login and stores the session token', async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock', '1'));
	await page.goto('/');
	await page.getByRole('button', { name: 'Sign in' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	expect(await page.evaluate(() => localStorage.getItem('warren.token'))).toMatch(/^mock\.admin\./);
});

test('blocklists: plugin lists are read-only, canonical /blocklists path', async ({ page, apiCalls }) => {
	await page.goto('/blocklists');
	const row = page.getByRole('row', { name: /plugin:threat-intel/ });
	await expect(row).toContainText('read-only');
	await expect(row.getByRole('button', { name: 'edit' })).toHaveCount(0);
	expect(apiCalls.some((c) => c.method === 'GET' && c.path === '/blocklists')).toBe(true);
});

test('settings: stale config hash (409) asks to reload', async ({ page, apiCalls }) => {
	await page.goto('/settings');
	const editor = page.getByLabel('config text');
	await expect(editor).toHaveValue(/warren config/);
	// Someone else writes the config behind our back.
	await page.evaluate(async () => {
		const { handle } = (window as unknown as { __warrenMock: { handle: (r: Request) => Promise<Response> } }).__warrenMock;
		const h = { Authorization: 'Bearer mock.e2e', 'Content-Type': 'application/json' };
		const doc = await (await handle(new Request('http://x/api/v1/config', { headers: h }))).json();
		await handle(new Request('http://x/api/v1/config', { method: 'PUT', headers: h, body: JSON.stringify({ text: doc.text, hash: doc.hash }) }));
	});
	await editor.fill((await editor.inputValue()) + '\n');
	await page.getByRole('button', { name: 'Validate & apply' }).click();
	await expect(page.getByRole('alert')).toContainText('changed on disk');
	expect(apiCalls.find((c) => c.method === 'PUT' && c.path === '/config')?.body).toMatchObject({ hash: expect.any(String) });
	await page.getByRole('button', { name: 'Reload from disk' }).click();
	await expect(page.getByRole('alert')).toHaveCount(0);
});
