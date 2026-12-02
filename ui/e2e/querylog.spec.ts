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

	const actions = page.getByTestId('rule-actions');
	await actions.getByLabel('duration').selectOption({ label: '1h' });
	await actions.getByRole('button', { name: 'Allow' }).click();
	await expect(page.getByTestId('undo-toast')).toContainText(`Allowed ${name} for`);
	expect(apiCalls.find((c) => c.method === 'POST' && c.path === '/rules')?.body).toMatchObject({ domain: name, action: 'allow', scope: 'client', ttl_secs: 3600 });

	await actions.getByLabel('scope').selectOption({ index: 1 });
	await actions.getByLabel('duration').selectOption({ label: 'forever' });
	await actions.getByRole('button', { name: 'Allow' }).click();
	await expect(page.getByTestId('undo-toast')).toContainText(`Allowed ${name} for group`);
	expect(apiCalls.filter((c) => c.method === 'POST' && c.path === '/rules').at(-1)?.body).toMatchObject({ domain: name, scope: 'group', ttl_secs: null });
});
