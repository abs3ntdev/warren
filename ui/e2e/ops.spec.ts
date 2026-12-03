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

test('dashboard shows the query-log spool while the database is down', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await expect(page.getByTestId('log-spool')).toHaveCount(0);
	await page.evaluate(() => localStorage.setItem('warren.mock.spool', '1'));
	await page.reload();
	await expect(page.getByTestId('log-spool')).toContainText('pg-querylog');
	await expect(page.getByTestId('log-spool')).toContainText('18,240 events');
	await expect(page.getByTestId('log-spool')).toContainText('connection refused');
});
