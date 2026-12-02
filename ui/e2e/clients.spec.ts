import { test, expect } from './fixtures';

// Clients, pause, one-click rules, "site broken" mode. Run on desktop and mobile (playwright.config testMatch).

test('client page: identity, stats, group, pause, block', async ({ page, apiCalls }) => {
	page.on('dialog', (d) => d.accept());
	await page.goto('/clients/192.168.0.57');
	await expect(page.getByRole('heading', { level: 1, name: 'kids-ipad' })).toBeVisible();
	const id = page.getByRole('region', { name: 'identity' });
	await expect(id).toContainText('6c:5a:b0:2e:ee:09');
	await expect(id).toContainText('kids');
	await expect(page.locator('main')).toContainText('Top blocked');

	await page.getByLabel('assign group').selectOption('lan');
	await expect(id).toContainText('lan · assigned');
	expect(apiCalls.some((c) => c.method === 'PUT' && c.path === '/clients/192.168.0.57/group' && (c.body as { group: string }).group === 'lan')).toBe(true);

	await page.getByRole('button', { name: '30 min' }).click();
	await expect(page.getByTestId('client-paused')).toContainText('for this client');
	await expect(page.getByTestId('client-paused')).toContainText(/29:5\d left|30:00 left/);
	await page.getByRole('button', { name: 'Resume' }).first().click();
	await expect(page.getByTestId('client-paused')).toHaveCount(0);

	await page.getByRole('button', { name: 'Until I resume' }).click();
	await expect(page.getByTestId('client-paused')).toContainText('until resumed');

	await page.getByRole('button', { name: 'Block client entirely' }).click();
	await expect(page.getByTestId('client-blocked')).toBeVisible();
	await page.getByRole('button', { name: 'Unblock client' }).click();
	await expect(page.getByTestId('client-blocked')).toHaveCount(0);
});

test('client page reachable from devices, dashboard and query log', async ({ page, apiCalls: _ }) => {
	await page.goto('/devices');
	await page.getByRole('link', { name: 'abs-desktop' }).click();
	await expect(page).toHaveURL(/\/clients\/192\.168\.0\.10$/);
	await page.goto('/');
	await page.locator('.card', { hasText: 'Top clients' }).getByRole('link').first().click();
	await expect(page).toHaveURL(/\/clients\//);
	await page.goto('/devices/192.168.0.23');
	await expect(page).toHaveURL(/\/clients\/192\.168\.0\.23$/);
	await page.goto('/querylog');
	await page.locator('main button.grid').first().click();
	await page.getByRole('link', { name: 'Client', exact: true }).click();
	await expect(page).toHaveURL(/\/clients\//);
});

test('global pause: countdown banner, in /status, resume', async ({ page, apiCalls }) => {
	await page.goto('/');
	await page.getByRole('button', { name: /Pause blocking/ }).click();
	await page.getByRole('menuitem', { name: '5 min' }).click();
	const banner = page.getByTestId('pause-banner');
	await expect(banner).toBeVisible();
	await expect(page.getByTestId('pause-countdown')).toHaveText(/^4:5\d left$|^5:00 left$/);
	expect(apiCalls.find((c) => c.method === 'POST' && c.path === '/pause')?.body).toEqual({ ttl_secs: 300 });
	const st = await page.evaluate(async () => {
		const { handle } = (window as unknown as { __warrenMock: { handle: (r: Request) => Promise<Response> } }).__warrenMock;
		return (await handle(new Request('http://x/api/v1/status', { headers: { Authorization: 'Bearer mock.e2e' } }))).json();
	});
	expect(st.pause.expires_at).toBeGreaterThan(Date.now() / 1000);
	await page.getByRole('button', { name: 'Resume now' }).click();
	await expect(banner).toHaveCount(0);
});

test('global pause persists across a real page reload (server-side state)', async ({ page, apiCalls: _ }) => {
	// Route /pause through a tiny fake server state kept by the test, so it truly survives a reload.
	let pause: { id: number; expires_at: number; forever: boolean; group: null; client: null } | null = null;
	await page.addInitScript(() => localStorage.setItem('warren.mock', '0'));
	await page.route('**/api/v1/**', async (route) => {
		const u = new URL(route.request().url());
		const p = u.pathname.replace('/api/v1', '');
		const m = route.request().method();
		if (p === '/pause' && m === 'POST') pause = { id: 1, expires_at: Math.floor(Date.now() / 1000) + 1800, forever: false, group: null, client: null };
		if (p === '/pause' && m === 'DELETE') pause = null;
		if (p === '/pause') return route.fulfill({ json: { pause, peers: [] } });
		if (p === '/auth/me') return route.fulfill({ json: { user: 'root', role: 'admin', expires_at: null } });
		if (p === '/devices') return route.fulfill({ json: [] });
		return route.fulfill({ status: 404, json: { error: { code: 'not_found', message: 'x' } } });
	});
	await page.goto('/settings');
	await page.getByRole('button', { name: /Pause blocking/ }).click();
	await page.getByRole('menuitem', { name: '30 min' }).click();
	await expect(page.getByTestId('pause-banner')).toBeVisible();
	await page.reload();
	await expect(page.getByTestId('pause-countdown')).toHaveText(/^29:5\d left$|^30:00 left$/);
});

test('read token: pause and client settings are read-only', async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.token', 'mock.read.cmVhZA==.1'));
	await page.goto('/clients/192.168.0.10');
	await expect(page.getByLabel('assign group')).toBeDisabled();
	await expect(page.getByRole('button', { name: 'Block client entirely' })).toBeDisabled();
	await expect(page.getByRole('button', { name: /Pause blocking/ })).toBeDisabled();
	await page.goto('/querylog');
	await expect(page.locator('main button.grid').first()).toBeVisible();
	await expect(page.getByRole('button', { name: /allow options|block options/ })).toHaveCount(0);
});

test('query log: one-click allow with undo; permanent group block via scope menu', async ({ page, apiCalls }) => {
	await page.goto('/querylog?result=blocked');
	const row = page.locator('main .relative.border-b').first();
	await expect(row).toBeVisible();
	await row.getByRole('button', { name: 'Allow', exact: true }).click();
	const toast = page.getByTestId('undo-toast');
	await expect(toast).toContainText(/Allowed .* for 1h/);
	const add = apiCalls.find((c) => c.method === 'POST' && c.path === '/rules');
	expect(add?.body).toMatchObject({ action: 'allow', scope: 'client', ttl_secs: 3600 });
	await toast.getByRole('button', { name: 'Undo' }).click();
	await expect.poll(() => apiCalls.some((c) => c.method === 'DELETE' && c.path.startsWith('/temp-rules/'))).toBe(true);

	await page.goto('/querylog?result=allowed');
	const r2 = page.locator('main .relative.border-b').first();
	await r2.getByRole('button', { name: 'block options' }).click();
	await page.getByRole('menuitem', { name: /group .* permanent/ }).click();
	await expect(page.getByTestId('undo-toast')).toContainText(/Blocked .* permanently/);
	const perm = apiCalls.filter((c) => c.method === 'POST' && c.path === '/rules').at(-1);
	expect(perm?.body).toMatchObject({ action: 'block', scope: 'group', ttl_secs: null });
	await page.getByTestId('undo-toast').getByRole('button', { name: 'Undo' }).click();
	await expect.poll(() => apiCalls.some((c) => c.method === 'POST' && c.path === '/rules/remove')).toBe(true);
});

test('query log: expanded row has scope + duration picker', async ({ page, apiCalls }) => {
	await page.goto('/querylog?result=blocked');
	await page.locator('main button.grid').first().click();
	const actions = page.getByTestId('rule-actions');
	await actions.getByLabel('scope').selectOption('everyone');
	await actions.getByLabel('duration').selectOption({ label: 'forever' });
	await actions.getByRole('button', { name: 'Allow' }).click();
	await expect(page.getByTestId('undo-toast')).toContainText('for everyone permanently');
	expect(apiCalls.filter((c) => c.path === '/rules').at(-1)?.body).toMatchObject({ scope: 'everyone', ttl_secs: null });
});

test('site broken mode: grouped live failures, explain, one-tap allow', async ({ page, apiCalls }) => {
	await page.goto('/clients/192.168.0.57');
	await page.getByRole('link', { name: 'Site broken?' }).click();
	await expect(page).toHaveURL(/\/broken\?client=192\.168\.0\.57/);
	await page.goto('/broken');
	await page.getByLabel('client').fill('192.168.0.57');
	await page.getByLabel('since').selectOption('60');
	await page.getByRole('button', { name: 'Watch' }).click();
	const g = page.getByTestId('broken-group').first();
	await expect(g).toBeVisible({ timeout: 10_000 });
	// Only this client's blocked / failed rows were requested.
	const searches = apiCalls.filter((c) => c.path.startsWith('/querylog/search'));
	expect(searches.every((c) => c.path.includes('client=192.168.0.57') && /result=(blocked|error)/.test(c.path))).toBe(true);
	// Grouped by registrable domain: the heading never has more than one dot unless a multi-label suffix.
	const heads = await page.getByTestId('broken-group').locator('span.font-mono.font-medium').allTextContents();
	expect(heads.length).toBeGreaterThan(0);
	expect(new Set(heads).size).toBe(heads.length);
	for (const h of heads) expect(h.split('.').length).toBeLessThanOrEqual(3);

	const blocked = page.getByTestId('broken-group').filter({ hasText: 'blocked' }).first();
	await blocked.getByRole('button', { name: 'why?' }).first().click();
	await expect(blocked.getByRole('dialog')).toContainText(/list:|temp_rules|Not blocked/);
	await blocked.getByRole('button', { name: 'Allow' }).click();
	await expect(blocked).toContainText('allowed');
	expect(apiCalls.filter((c) => c.path === '/rules').at(-1)?.body).toMatchObject({ action: 'allow', scope: 'client', client: '192.168.0.57', ttl_secs: 3600 });
	await expect(page.getByTestId('undo-toast')).toBeVisible();
});
