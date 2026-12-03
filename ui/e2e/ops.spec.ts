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
