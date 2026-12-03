import { test, expect } from './fixtures';

// UniFi name sync + network-aware groups: membership source on the client and Groups pages,
// provider `unifi` rewrites incl. PTR rows.

test('dynamic group membership shows its UniFi source', async ({ page, apiCalls }) => {
	void apiCalls;
	await page.goto('/clients/192.168.40.23');
	await expect(page.getByTestId('group-source')).toHaveText('iot · unifi:IoT');
	await page.goto('/clients/192.168.0.57');
	await expect(page.getByTestId('group-source')).toHaveText('kids · assigned');

	await page.goto('/groups');
	const dyn = page.getByTestId('dynamic-members');
	await expect(dyn).toHaveCount(1);
	await expect(dyn).toContainText('+ 1 by network');
	await expect(dyn.getByRole('link', { name: '192.168.40.23 · unifi:IoT' })).toHaveAttribute('href', '/clients/192.168.40.23');
});

test('rewrites list unifi names and PTR records', async ({ page, apiCalls }) => {
	void apiCalls;
	await page.goto('/rewrites');
	const rows = page.locator('tbody tr').filter({ hasText: 'unifi' });
	await expect(rows).toHaveCount(2);
	await expect(rows.filter({ hasText: 'hall-dimmer.lan' }).first()).toContainText('192.168.40.23');
	await expect(rows.filter({ hasText: 'in-addr.arpa' })).toContainText('PTR hall-dimmer.lan');
});
