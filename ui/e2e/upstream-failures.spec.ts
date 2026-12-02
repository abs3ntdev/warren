import { test, expect } from './fixtures';

test('clicking upstream failures opens a drawer with recent failures', async ({ page, apiCalls }) => {
	await page.goto('/upstreams');
	const card = page.locator('.card', { hasText: 'udp://9.9.9.10' });
	await card.getByTestId('failures-btn').click();
	const dlg = page.getByRole('dialog', { name: /Recent failures · udp:\/\/9\.9\.9\.10/ });
	await expect(dlg).toBeVisible();
	const items = dlg.getByTestId('failures-list').locator('li');
	await expect(items).toHaveCount(50);
	await expect(items.first()).toContainText('refused');
	expect(apiCalls.some((c) => c.method === 'GET' && c.path === '/upstreams/udp%3A%2F%2F9.9.9.10/failures')).toBe(true);
	const box = await dlg.boundingBox();
	expect(box!.x + box!.width).toBeLessThanOrEqual(page.viewportSize()!.width + 1);
	// link into the query log for that name
	await items.first().getByRole('link').click();
	await expect(page).toHaveURL(/\/querylog\?domain=api\.example0\.com$/);
});

test('errors and timeouts rates open the same drawer', async ({ page, apiCalls: _ }) => {
	await page.goto('/upstreams');
	const card = page.locator('.card', { hasText: 'tls://1.1.1.1' });
	await card.locator('dt:text-is("timeouts") + dd button').click();
	const dlg = page.getByRole('dialog');
	await expect(dlg.getByTestId('failures-list').locator('li')).toHaveCount(5);
	await dlg.getByRole('button', { name: 'Close' }).click();
	await expect(dlg).toBeHidden();
	await card.locator('dt:text-is("errors") + dd button').click();
	await expect(page.getByRole('dialog')).toContainText('tls://1.1.1.1');
});
