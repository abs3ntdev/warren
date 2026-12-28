import { test, expect } from './fixtures';

test('system traffic is hidden by default and the toggle shows it', async ({ page, apiCalls }) => {
	await page.goto('/');
	const domains = page.locator('main .card', { hasText: 'Top domains' }).first();
	await expect(domains).toBeVisible();
	await expect(page.getByTestId('system-hidden')).toContainText('hidden');
	await expect(domains).not.toContainText('warren-health.lan');
	expect(apiCalls.filter((c) => c.path.startsWith('/querylog/stats')).every((c) => c.path.includes('include_system=false'))).toBe(true);
	await page.getByTestId('include-system').check();
	await expect(domains).toContainText('warren-health.lan');
	await expect(page.getByTestId('system-hidden')).toHaveCount(0);
	await expect.poll(() => apiCalls.some((c) => c.path.startsWith('/querylog/stats') && c.path.includes('include_system=true'))).toBe(true);
	// Persisted: the query log shows tagged rows with a chip.
	await page.goto('/querylog?domain=warren-health.lan');
	await expect(page.getByTestId('include-system')).toBeChecked();
	await expect(page.getByTestId('system-chip').first()).toBeVisible();
	await page.getByTestId('include-system').uncheck();
	await expect.poll(() => apiCalls.some((c) => c.path.startsWith('/querylog/search') && c.path.includes('system=exclude'))).toBe(true);
	await expect(page.getByTestId('system-chip')).toHaveCount(0);
});

test('group blocked answer TTL is editable and sent to the API', async ({ page, apiCalls }) => {
	await page.goto('/groups');
	await page.getByRole('button', { name: 'Edit' }).first().click();
	await page.getByTestId('blocked-ttl').fill('3600');
	await page.getByRole('button', { name: 'Save' }).click();
	await expect.poll(() => apiCalls.find((c) => c.method === 'PUT' && c.path.startsWith('/groups/'))?.body).toMatchObject({ blocked_ttl: 3600 });
	await expect(page.getByTestId('blocked-ttl-chip').first()).toContainText('3600s');
	await page.getByRole('button', { name: 'Edit' }).first().click();
	await page.getByTestId('blocked-ttl').fill('');
	await page.getByRole('button', { name: 'Save' }).click();
	await expect.poll(() => apiCalls.filter((c) => c.method === 'PUT' && c.path.startsWith('/groups/')).at(-1)?.body).toMatchObject({ blocked_ttl: null });
	await expect(page.getByTestId('blocked-ttl-chip')).toHaveCount(0);
});

test('search leaks: devices and leaked names from the query log', async ({ page, apiCalls }) => {
	await page.goto('/insights/search-leaks');
	await expect(page.getByRole('heading', { level: 1, name: 'Search leaks' })).toBeVisible();
	await expect(page.getByTestId('leaks-summary')).toContainText('leaked lookups');
	await expect(page.getByTestId('leak-names')).toContainText('sentry.io.lan');
	await expect(page.getByTestId('leak-clients').locator('tbody tr')).toHaveCount(2);
	await expect(page.getByTestId('leak-clients')).toContainText('kids-ipad');
	expect(apiCalls.some((c) => c.path.startsWith('/querylog/search-leaks'))).toBe(true);
});

test('docker bridge gateway client is attributed', async ({ page, apiCalls }) => {
	await page.goto('/clients/172.19.0.1');
	await expect(page.getByRole('heading', { level: 1, name: 'docker (bridge shipyard)' })).toBeVisible();
	await expect(page.getByLabel('docker gateway')).toContainText('radarr, sonarr');
	expect(apiCalls.some((c) => c.path === '/clients/attribution')).toBe(true);
});

test('dashboard shows the query-log spool during buffering and replay risk after draining', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await expect(page.getByTestId('log-spool')).toHaveCount(0);
	await page.evaluate(() => localStorage.setItem('warren.mock.spool', '1'));
	await page.reload();
	await expect(page.getByTestId('log-spool')).toContainText('pg-querylog');
	await expect(page.getByTestId('log-spool')).toContainText('18,240 events');
	await expect(page.getByTestId('log-spool')).toContainText('connection refused');

	const drained = { events: 0, bytes: 0, max_bytes: 67_108_864, oldest_ms: null, last_error: null, dropped: 0,
		spooled: 18_240, replayed: 18_238, replay_attempts: 40, replay_failed_batches: 2, replay_failed_events: 700,
		last_replay_success_ms: Date.now() - 120_000, replay_risk_events: 45, invalid_dropped: 2 };
	await page.route('**/api/v1/status', (r) => r.fulfill({ json: { node: 'tower', uptime_secs: 900, lists: [], log_spool: { 'pg-querylog': drained } } }));
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('group', { name: 'time range' }).getByRole('button', { name: '6h' }).click();
	const spool = page.getByTestId('log-spool');
	await expect(spool).toContainText(/45 .*duplicate risk/i);
	await expect(spool).toContainText(/2 failed batches.*700 events/);
	await expect(spool).toContainText('2 invalid');
	await expect(spool).toContainText(/last success 2m ago/i);
	await expect(spool).not.toContainText('buffering');
});

test('drift banner: peer commit / plugin drift, dismissible; UI build shown', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await expect(page.getByTestId('drift-banner')).toHaveCount(0);
	await expect(page.getByTestId('ui-build')).toContainText(/ui \d+\.\d+\.\d+ · \w+/);
	await page.evaluate(() => localStorage.setItem('warren.mock.drift', '1'));
	await page.reload();
	const b = page.getByTestId('drift-banner');
	await expect(b).toContainText('Commit: this node 8ebb97012345, dietpi.lan e6ef9eb67890');
	await expect(b).toContainText('Plugin devices: this node 9a8b7c6d5e4f, dietpi.lan 0123456789ab');
	await b.getByRole('button', { name: 'dismiss drift banner' }).click();
	await expect(b).toHaveCount(0);
});

test('drift banner: mock UI in front of a real server', async ({ page, apiCalls: _ }) => {
	// A real build switched to the mock by localStorage probes the real API (forced here: the e2e build is mock-only).
	await page.route('**/api/v1/status', (r) => r.fulfill({ json: { version: '0.1.0', config_hash: 'abc', node: 'tower' } }));
	await page.addInitScript(() => localStorage.setItem('warren.mock.probe', '1'));
	await page.goto('/');
	await expect(page.getByTestId('drift-banner')).toContainText('demo data (mock API) but a real warren 0.1.0 answers');
});
