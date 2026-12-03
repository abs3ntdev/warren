import { test, expect } from './fixtures';

// Bypass detector page: suspects with reasons (mock in the server's wire shape) and the toggles.

test('bypass: suspects, reasons, filters and toggles', async ({ page, apiCalls }) => {
	await page.goto('/bypass');
	await expect(page.getByRole('heading', { level: 1, name: 'Bypass' })).toBeVisible();
	await expect(page.getByTestId('unifi-status')).toContainText('90 clients');
	const rows = page.getByRole('table', { name: 'suspects' }).locator('tbody tr');
	await expect(rows).toHaveCount(3);
	await expect(rows.filter({ hasText: 'pioneer ecoasis' })).toContainText('No queries here');
	await expect(rows.filter({ hasText: 'pioneer ecoasis' })).toContainText('VLAN 40');
	await expect(rows.filter({ hasText: 'kids-ipad' })).toContainText('dns.google');

	await page.getByRole('button', { name: /^Encrypted DNS lookup/ }).click();
	await expect(rows).toHaveCount(1);
	await page.getByRole('button', { name: /^All/ }).click();
	await expect(rows).toHaveCount(3);

	await page.getByLabel('window').selectOption('24');
	await expect(page.getByText('in the last 24h')).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'GET' && c.path.startsWith('/bypass') && c.path.includes('window_hours=24'))).toBe(true);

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

	await rows.filter({ hasText: 'kids-ipad' }).getByRole('link').click();
	await expect(page).toHaveURL(/\/clients\/192\.168\.0\.57$/);
});

test('devices page shows UniFi vendor and network', async ({ page, apiCalls: _ }) => {
	await page.goto('/devices');
	const row = page.locator('tbody tr', { hasText: 'hue-bridge' });
	await expect(row).toContainText('Philips Lighting BV');
	await expect(row).toContainText('IoT (VLAN 40)');
});
