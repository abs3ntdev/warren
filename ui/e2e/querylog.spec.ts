import { test, expect } from './fixtures';

test('filters drive search params and rows match', async ({ page, apiCalls }) => {
	await page.goto('/querylog');
	await expect(page.locator('main button.grid').first()).toBeVisible();

	await page.getByLabel('result filter').selectOption('blocked');
	await page.getByLabel('domain filter').fill('*.doubleclick.net');
	await expect(page).toHaveURL(/result=blocked/);
	await expect.poll(() => apiCalls.filter((c) => c.path.startsWith('/querylog/search')).at(-1)?.path ?? '').toContain('domain=*.doubleclick.net');
	const last = apiCalls.filter((c) => c.path.startsWith('/querylog/search')).at(-1)!.path;
	expect(last).toContain('result=blocked');

	const rows = page.locator('main button.grid');
	await expect(rows.first()).toContainText('doubleclick.net');
	for (const r of await rows.all()) {
		await expect(r).toContainText('blocked');
		await expect(r).toContainText(/doubleclick\.net/);
	}
});

test('infinite scroll pages with the cursor', async ({ page, apiCalls }) => {
	await page.goto('/querylog');
	const rows = page.locator('main button.grid');
	await expect(rows).toHaveCount(100);
	await page.getByText(/load more|loading/).scrollIntoViewIfNeeded();
	await expect.poll(() => rows.count()).toBeGreaterThan(100);
	expect(apiCalls.some((c) => c.path.includes('cursor='))).toBe(true);
});

test('expand blocked row shows explain chain; allow buttons call the API', async ({ page, apiCalls }) => {
	await page.goto('/querylog?result=blocked');
	const row = page.locator('main button.grid').first();
	await expect(row).toContainText('blocked');
	const name = (await row.locator('span').nth(1).textContent())!.trim();
	await row.click();
	await expect(page.getByText('Resolution chain (now)')).toBeVisible();
	await expect(page.locator('main ol li').filter({ hasText: 'blocking' })).toContainText('nxdomain');
	expect(apiCalls.some((c) => c.path.startsWith('/explain') && c.path.includes(`name=${encodeURIComponent(name)}`))).toBe(true);

	await page.getByRole('button', { name: 'Allow 1h' }).click();
	await expect(page.getByRole('status')).toContainText(`Allowed ${name} for 1 hour`);
	const temp = apiCalls.find((c) => c.method === 'POST' && c.path === '/temp-rules');
	expect(temp?.body).toMatchObject({ domain: name, action: 'allow', ttl_secs: 3600 });

	await page.getByRole('button', { name: /Allow forever/ }).click();
	await expect(page.getByRole('status')).toContainText(`Allowed ${name} permanently`);
	const allow = apiCalls.find((c) => c.method === 'POST' && c.path === '/allow');
	expect(allow?.body).toMatchObject({ domain: name });
});
