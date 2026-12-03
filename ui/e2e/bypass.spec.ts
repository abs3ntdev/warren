import { test, expect } from './fixtures';

// Bypass page: scored suspects with traffic evidence (mock in the server's wire shape) and toggles.

test('bypass: scored suspects, evidence, filters and toggles', async ({ page, apiCalls }) => {
	await page.goto('/bypass');
	await expect(page.getByRole('heading', { level: 1, name: 'Bypass' })).toBeVisible();
	await expect(page.getByTestId('source-status')).toContainText('90 clients');
	await expect(page.getByTestId('traffic-status')).toContainText('2,707 internet flows');
	await expect(page.getByTestId('traffic-status')).toContainText('Traffic source: devices');
	const rows = page.getByRole('table', { name: 'suspects' }).locator('tbody tr');
	await expect(rows).toHaveCount(2);
	// Highest score first, with traffic evidence.
	await expect(rows.first()).toContainText('android-tv');
	await expect(rows.first().getByLabel('score')).toHaveText('100');
	await expect(rows.first()).toContainText('DoT/DoQ traffic');
	await rows.first().getByText('Evidence').click();
	await expect(rows.first().getByRole('list', { name: 'evidence' })).toContainText('8.8.8.8:853');
	await expect(rows.filter({ hasText: 'kids-ipad' })).toContainText('DoH resolver IP');

	await page.getByRole('button', { name: /^Encrypted DNS lookup/ }).click();
	await expect(rows).toHaveCount(1);
	await page.getByRole('button', { name: /^All/ }).click();
	await expect(rows).toHaveCount(2);

	// Quiet IoT and warren's own hosts are dismissed, not suspects.
	await expect(page.getByRole('table', { name: 'dismissed' })).toHaveCount(0);
	await page.getByRole('button', { name: /dismissed/ }).click();
	const dis = page.getByRole('table', { name: 'dismissed' }).locator('tbody tr');
	await expect(dis).toHaveCount(3);
	// An encrypted-DNS lookup without encrypted-DNS traffic in fresh flows is info only (0 points).
	const mac = dis.filter({ hasText: 'macbook' });
	await expect(mac.getByLabel('score')).toHaveText('5');
	await mac.getByText('Evidence').click();
	await expect(mac.getByRole('list', { name: 'evidence' })).toContainText('but no encrypted-DNS traffic seen in 60m (not scored)');
	await expect(dis.filter({ hasText: 'pioneer ecoasis' })).toContainText('No queries here');
	await expect(dis.filter({ hasText: 'Raspberry Pi' })).toContainText('excluded: warren listen');

	await page.getByLabel('window').selectOption('24');
	await expect(page.getByText('in the last 24h')).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'GET' && c.path.startsWith('/bypass') && c.path.includes('window_hours=24'))).toBe(true);
	await page.getByRole('button', { name: 'Refresh' }).click();
	await expect.poll(() => apiCalls.some((c) => c.path.includes('refresh=1'))).toBe(true);

	const lan = page.getByLabel('block encrypted dns for lan');
	await expect(lan).not.toBeChecked();
	await lan.check();
	await expect(lan).toBeChecked();
	expect(apiCalls.some((c) => c.method === 'PUT' && c.path === '/bypass/settings' && (c.body as { groups: Record<string, boolean> }).groups?.lan === true)).toBe(true);

	const canary = page.getByLabel('firefox canary');
	await expect(canary).toBeChecked();
	await canary.uncheck();
	await expect(canary).not.toBeChecked();
	expect(apiCalls.some((c) => c.method === 'PUT' && (c.body as { firefox_canary?: boolean }).firefox_canary === false)).toBe(true);

	// Read-only page: no enforcement controls.
	await expect(page.getByRole('button', { name: /Redirect DNS|Block DoT/ })).toHaveCount(0);
	await rows.filter({ hasText: 'kids-ipad' }).getByRole('link').click();
	await expect(page).toHaveURL(/\/clients\/192\.168\.0\.57$/);
});

test('bypass: flow source down is stated, not hidden', async ({ page, apiCalls: _ }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock.flows', 'down'));
	await page.goto('/bypass');
	const alert = page.getByTestId('traffic-unavailable');
	await expect(alert).toContainText('Traffic cross-check unavailable');
	await expect(alert).toContainText('timed out after 10000 ms');
	await expect(alert).toContainText('traffic evidence not counted');
	await expect(page.getByTestId('traffic-status')).toHaveCount(0);
});

test('devices page shows UniFi vendor and network', async ({ page, apiCalls: _ }) => {
	await page.goto('/devices');
	const row = page.locator('tbody tr', { hasText: 'hue-bridge' });
	await expect(row).toContainText('Philips Lighting BV');
	await expect(row).toContainText('IoT (VLAN 40)');
});
