import { test, expect } from './fixtures';

const pages: [string, string, RegExp][] = [
	['/', 'Dashboard', /Top domains/i],
	['/querylog', 'Query log', /googleads|doubleclick|google/],
	['/devices', 'Devices', /abs-desktop/],
	['/clients/192.168.0.57', 'kids-ipad', /Top blocked/i],
	['/broken', 'Why is this site broken?', /Pick a device/],
	['/groups', 'Groups & schedules', /school-night/],
	['/blocklists', 'Blocklists', /hagezi-pro/],
	['/rewrites', 'Rewrites & views', /grafana\.lan/],
	['/upstreams', 'Upstreams', /(?=[\s\S]*dns\.quad9\.net)(?=[\s\S]*DNSSEC lost)/],
	['/?ratelimit', 'Dashboard', /Rate-limited clients[\s\S]*192\.168\.0\.66/],
	['/settings', 'Settings', /History/i],
	['/history', 'History', /api: group kids updated/],
	['/trends', 'Trends', /Unique domains/],
	['/insights/new-domains', 'New domains', /tuya-telemetry/]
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

test('history: diff, rollback via GET rev + POST /config/apply with hash', async ({ page, apiCalls }) => {
	await page.goto('/history');
	await page.getByRole('button', { name: /#1 startup/ }).click();
	await expect(page.getByLabel('revision diff')).toContainText('max_entries');
	await page.getByRole('button', { name: 'Roll back' }).last().click();
	await expect(page.getByRole('dialog')).toContainText('revision #1');
	await page.getByRole('dialog').getByRole('button', { name: 'Roll back' }).click();
	await expect(page.getByRole('dialog')).toHaveCount(0);
	await expect(page.getByRole('button', { name: /#4 rollback to 1/ })).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'GET' && c.path === '/history/1')).toBe(true);
	const apply = apiCalls.find((c) => c.method === 'POST' && c.path === '/config/apply');
	expect(apply?.body).toMatchObject({ hash: expect.any(String), source: 'rollback to 1', files: expect.any(Object) });
});

test('history: rollback with a stale hash (409) is refused and offers reload', async ({ page, apiCalls: _ }) => {
	await page.goto('/history');
	await page.getByRole('button', { name: 'Roll back' }).first().click();
	await expect(page.getByRole('dialog')).toBeVisible();
	// Someone else changes the config while the dialog is open.
	await page.evaluate(async () => {
		const { handle } = (window as unknown as { __warrenMock: { handle: (r: Request) => Promise<Response> } }).__warrenMock;
		const h = { Authorization: 'Bearer mock.e2e', 'Content-Type': 'application/json' };
		const doc = await (await handle(new Request('http://x/api/v1/config', { headers: h }))).json();
		await handle(new Request('http://x/api/v1/config', { method: 'PUT', headers: h, body: JSON.stringify({ text: doc.text, hash: doc.hash }) }));
	});
	await page.getByRole('dialog').getByRole('button', { name: 'Roll back' }).click();
	await expect(page.getByRole('alert')).toContainText('config changed');
	await page.getByRole('button', { name: 'Reload history' }).click();
	await expect(page.getByRole('button', { name: /api: config edited/ })).toBeVisible();
});

test('settings: cluster sync panel: push, mode toggle, pull', async ({ page, apiCalls }) => {
	await page.goto('/settings');
	const card = page.getByTestId('cluster-sync');
	await expect(card).toContainText('dietpi');
	await expect(page.getByTestId('sync-indicator')).toContainText('in sync (auto)');
	await card.getByRole('button', { name: 'Push to peers' }).click();
	await expect.poll(() => apiCalls.some((c) => c.method === 'POST' && c.path === '/cluster/sync')).toBe(true);
	await card.getByLabel('sync mode').selectOption('manual');
	await expect.poll(() => apiCalls.find((c) => c.method === 'PUT' && c.path === '/cluster/sync/mode')?.body).toEqual({ mode: 'manual' });
	await card.getByRole('button', { name: 'Pull' }).click();
	await expect.poll(() => apiCalls.find((c) => c.path === '/cluster/sync/pull')?.body).toEqual({ peer: 'http://dietpi:8053' });
});

test('cluster sync distinguishes drift, stale agreement and missing peers from standalone', async ({ page }) => {
	await page.addInitScript(() => {
		localStorage.setItem('warren.token', 'mock.e2e');
		localStorage.setItem('warren.mock', '0');
	});
	const now = Math.floor(Date.now() / 1000);
	const peer = { url: 'https://backup', node: 'backup', status: 'stale', hash: 'aaaaaaaa', error: null, observed_at: now - 3600, last_ok: now - 3600 };
	const sync = { mode: 'auto', node: 'primary', hash: 'aaaaaaaa', token_configured: true, sync_dnssec_keys: false,
		last_push: null, last_receive: null, pending: false, conflicts: [], peers: [peer], missing_peers: false };
	await page.route('**/api/v1/**', (r) => r.fulfill({ status: 404, json: {} }));
	await page.route('**/api/v1/cluster/sync', (r) => {
		if (r.request().method() === 'GET') return r.fulfill({ json: sync });
		Object.assign(peer, { status: 'drift', hash: 'bbbbbbbb', observed_at: now - 60 });
		return r.fulfill({ json: { results: [{ peer: peer.url, result: 'drift', hash: peer.hash, error: null }], status: sync } });
	});
	await page.goto('/settings');
	const label = page.getByTestId('sync-indicator');
	const card = page.getByTestId('cluster-sync');
	await expect(label).toContainText('stale');
	await expect(card).toContainText(/stale.*observed 1h ago/i);
	await card.getByRole('button', { name: 'Push to peers' }).click();
	await expect(page.getByText('https://backup: drift')).toBeVisible();
	await expect(label).toContainText('drift');
	await expect(card).toContainText(/drift.*observed 1m ago.*last agreed 1h ago/i);

	sync.peers = [];
	sync.missing_peers = true;
	await page.reload();
	await expect(label).toContainText('missing peers');
	await expect(card.getByRole('alert')).toContainText('local.jsonc');
	await expect(card.getByRole('button', { name: 'Push to peers' })).toBeDisabled();
	sync.missing_peers = false;
	await page.reload();
	await expect(card).toContainText('No cluster.peers configured');
	await expect(label).toHaveCount(0);
});
