import { test, expect, type Page } from '@playwright/test';

async function session(page: Page, role = 'admin') {
	await page.addInitScript(() => {
		localStorage.setItem('warren.token', 'offline-test');
		localStorage.setItem('warren.mock', '0');
	});
	await page.route('**/api/v1/**', (route) => {
		const path = new URL(route.request().url()).pathname.slice('/api/v1'.length);
		if (path === '/auth/me') return route.fulfill({ json: { user: 'operator', role } });
		if (path === '/devices') return route.fulfill({ json: [] });
		if (path === '/clients/attribution') return route.fulfill({ json: {
			'172.18.0.1': { name: 'docker (bridge media)', kind: 'gateway', network: 'media', containers: ['player'] },
			'172.18.0.5': { name: 'player', kind: 'container', network: 'media' }
		} });
		return route.fulfill({ status: 404, json: { error: { message: 'not configured' } } });
	});
}

test('counts repeat blocks across pages without assigning gateway traffic to its only member', async ({ page }) => {
	await session(page);
	const counter = 'warren_blocked_ttl_extended_total 18\n';
	await page.route('**/metrics', (r) => r.fulfill({ body: counter + 'warren_blocked_ttl_hot_pairs 0\n' }));
	const queries: URLSearchParams[] = [];
	await page.route('**/querylog/search?*', (route) => {
		const query = new URL(route.request().url()).searchParams;
		queries.push(query);
		const block = { ts: new Date().toISOString(), client: '172.18.0.1', name: 'ads.test', result: 'blocked', stage: 'blocking', rcode: 3 };
		return route.fulfill({ json: query.has('cursor')
			? { rows: [{ ...block, name: 'ADS.Test.', stage: 'temp_rules' }, { ...block, stage: 'acl', rcode: null }], next_cursor: null }
			: { rows: [block, { ...block, client: '172.18.0.5' }], next_cursor: 'next' } });
	});
	await page.goto('/devices');
	await page.getByRole('link', { name: 'Docker and blocked retries' }).click();
	const ttl = page.getByLabel('Adaptive TTL');
	await expect(ttl).toContainText('enabled');
	await expect(ttl).toContainText('0 hot pairs');
	const row = page.locator('tbody tr');
	await expect(row).toHaveCount(1);
	await expect(row).toContainText('Shared gateway');
	await expect(row).not.toContainText('player');
	expect((await row.locator('td').allTextContents()).slice(2, 5)).toEqual(['3', '0.05', '2']);
	await expect(row.getByRole('link', { name: 'ads.test' })).toHaveAttribute('href', '/querylog?client=172.18.0.1&domain=ads.test&result=blocked&window=1h');
	expect(queries[0].get('result')).toBe('blocked');
	expect(Number(queries[0].get('until')) - Number(queries[0].get('since'))).toBe(3600000);
	expect(queries[1].get('until')).toBe(queries[0].get('until'));
	await expect(page.getByLabel('Docker attribution')).toContainText('source unknown');
	await page.route('**/metrics', (r) => r.fulfill({ body: counter }));
	await page.getByRole('button', { name: 'Refresh' }).click();
	await expect(ttl).toContainText('disabled');
	await page.getByRole('link', { name: '172.18.0.5' }).click();
	await expect(page.getByLabel('docker container')).toContainText('Direct Docker container · player');
});

test('scoped history shows bounds when truncated and does not treat missing metrics as disabled', async ({ page }) => {
	await session(page);
	await page.route('**/metrics', (r) => r.fulfill({ status: 403 }));
	const requests: URLSearchParams[] = [];
	await page.route('**/querylog/search?*', (r) => {
		requests.push(new URL(r.request().url()).searchParams);
		const block = { client: '172.18.0.5', name: 'stats.test', result: 'blocked', stage: 'blocking', rcode: 3 };
		return r.fulfill({ json: { rows: [{ ...block, ts: new Date(Date.now() - requests.length * 1000).toISOString() }], next_cursor: String(requests.length) } });
	});
	await page.goto('/clients/172.18.0.5');
	await page.getByRole('link', { name: 'Blocked retries' }).click();
	await expect(page.getByLabel('Adaptive TTL')).toContainText('unknown');
	await expect(page.getByText(/Rates are lower bounds/)).toBeVisible();
	expect(requests.map((q) => q.get('client'))).toEqual(Array(5).fill('172.18.0.5'));
});

const existing = { name: 'service.lan', answers: { office: ['10.0.0.9'] }, ttl: 120 };
async function conflicts(page: Page, role = 'admin') {
	await session(page, role);
	const owner = '00:11:22:33:44:55';
	const mac = '00:11:22:33:44:66';
	const state = { ip: '10.0.0.2', hash: 'reviewed', status: 200, writes: [] as unknown[] };
	await page.route('**/plugins/devices/call/names', (r) => r.fulfill({ json: {
		configured: true, suffix: 'lan',
		records: [{ name: 'tv.lan', mac: owner, kind: 'alias', ips: ['10.0.0.1'] }],
		conflicts: [{ name: 'tv.lan', owner, losers: [{ mac, alternative: 'tv-4466.lan' }] }]
	} }));
	await page.route('**/plugins/devices/call/unifi', (r) => r.fulfill({ json: {
		configured: true, polled_at: Math.floor(Date.now() / 1000), clients: [
			{ mac: owner, ips: ['10.0.0.1'], online: false }, { mac, ips: [state.ip], online: true }
		]
	} }));
	await page.route('**/rewrites/config', (r) => r.fulfill({ json: { hash: state.hash, rewrites: [existing] } }));
	await page.route('**/api/v1/rewrites', (r) => {
		if (r.request().method() === 'GET') return r.fulfill({ json: [{ name: 'tv.lan', answer: ['10.0.0.1'], source: 'unifi' }] });
		state.writes.push(r.request().postDataJSON());
		return r.fulfill({ status: state.status, json: state.status === 409 ? { error: { code: 'conflict' } } : { hash: 'saved' } });
	});
	await page.goto('/devices/conflicts');
	await expect(page.getByText(/Alternative: tv-4466/)).toBeVisible();
	return state;
}

test('admin reviews a new alias without overwriting existing or per-view rules', async ({ page }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	const state = await conflicts(page);
	await page.getByRole('button', { name: 'Choose 10.0.0.2' }).click();
	await expect(page.getByRole('button', { name: 'Choose 10.0.0.1' })).toHaveCount(0);
	const label = page.getByLabel('Alias label');
	const review = page.getByRole('button', { name: 'Review rewrite' });
	await label.fill('*.lan');
	await review.click();
	await expect(page.getByRole('alert')).toContainText('DNS label');
	await label.fill('Service');
	await review.click();
	await expect(page.getByRole('alert')).toContainText('already has a rewrite');
	await label.fill('Den-TV');
	await review.click();
	await expect(page.getByText('Add A den-tv.lan → 10.0.0.2')).toBeVisible();
	expect(state.writes).toHaveLength(0);
	await page.getByRole('button', { name: 'Save static rewrite' }).click();
	await expect(page.getByText('Saved den-tv.lan → 10.0.0.2')).toBeVisible();
	expect(state.writes).toEqual([{ hash: 'reviewed', rewrites: [existing, { name: 'den-tv.lan', answer: '10.0.0.2' }] }]);
});

test('pin requires a revision and a current address; a stale write is never retried', async ({ page }) => {
	const state = await conflicts(page);
	await page.getByRole('button', { name: 'Choose 10.0.0.2' }).click();
	await page.getByLabel('Pin tv.lan to this IP').check();
	const review = page.getByRole('button', { name: 'Review rewrite' });
	const save = page.getByRole('button', { name: 'Save static rewrite' });
	state.hash = '';
	await review.click();
	await expect(page.getByRole('alert')).toContainText('Missing config revision');
	state.hash = 'original';
	await review.click();
	await expect(save).toBeVisible();
	state.ip = '10.0.0.3';
	await save.click();
	await expect(page.getByRole('alert')).toContainText('evidence changed');
	expect(state.writes).toHaveLength(0);
	await page.getByRole('button', { name: 'Refresh' }).click();
	await page.getByRole('button', { name: 'Choose 10.0.0.3' }).click();
	await page.getByLabel('Pin tv.lan to this IP').check();
	await review.click();
	state.status = 409;
	await save.click();
	await expect(page.getByRole('alert')).toContainText('Config conflict');
	await expect(save).toHaveCount(0);
	expect(state.writes).toEqual([{ hash: 'original', rewrites: [existing, { name: 'tv.lan', answer: '10.0.0.3' }] }]);
});

test('read access can inspect permitted evidence but cannot choose an owner', async ({ page }) => {
	await conflicts(page, 'read');
	await expect(page.getByText(/Read-only access/)).toBeVisible();
	await expect(page.getByRole('link', { name: '10.0.0.2' })).toBeVisible();
	await expect(page.getByRole('button', { name: /Choose/ })).toHaveCount(0);
});
