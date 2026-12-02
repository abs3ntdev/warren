import { test, expect } from './fixtures';

test('catalog: select tier, redundancy warning, preview, apply', async ({ page, apiCalls }) => {
	await page.goto('/blocklists?tab=catalog');
	await expect(page.getByRole('heading', { level: 2, name: 'HaGeZi' })).toBeVisible();
	// mock config has hagezi-pro (raw.githubusercontent mirror, wildcard format): recognized as enabled
	const pro = page.getByTestId('cat-hagezi-pro');
	await expect(pro).toContainText('enabled');
	await expect(pro).toContainText('recommended');
	await expect(pro.getByRole('checkbox')).toBeChecked();
	await expect(pro).toContainText('% unique');

	// Pro++ includes Pro -> redundancy warning + "covered" hint
	await page.getByRole('checkbox', { name: 'HaGeZi Multi Pro++', exact: true }).check();
	await expect(page.getByTestId('warning-redundant').first()).toContainText('Multi Pro is already included in Multi Pro++');
	await expect(pro).toContainText('Already covered by Multi Pro++');
	await expect(page.getByTestId('cat-hagezi-pro-plus')).toContainText('includes Multi Pro');
	await expect(page.getByTestId('est-domains')).toBeVisible();

	// resolve: drop Pro, add TIF; preview shows the diff
	await pro.getByRole('checkbox').uncheck();
	await expect(page.getByTestId('warning-redundant')).toHaveCount(0);
	await page.getByRole('checkbox', { name: 'HaGeZi Threat Intelligence Feeds', exact: true }).check();
	await page.getByRole('button', { name: 'Preview diff' }).click();
	await expect(page.getByTestId('preview')).toContainText('+ "hagezi-pro-plus"');
	await expect(page.getByTestId('preview')).toContainText('- "hagezi-pro"');
	await page.getByRole('button', { name: 'Apply' }).click();
	await expect(page.getByTestId('cat-hagezi-pro-plus')).toContainText('enabled');
	await expect(page.getByTestId('cat-hagezi-tif')).toContainText('enabled');
	await expect(page.getByTestId('pending-bar').getByRole('button', { name: 'Apply' })).toHaveCount(0);
	const call = apiCalls.find((c) => c.method === 'POST' && c.path === '/blocklists/catalog/apply');
	expect(call?.body).toMatchObject({ enable: ['hagezi-pro-plus', 'hagezi-tif'], disable: ['hagezi-pro'] });
	expect((call?.body as { hash: string }).hash).toBeTruthy();
});

test('catalog: heavy selection warns about low-memory nodes', async ({ page, apiCalls: _ }) => {
	await page.goto('/blocklists?tab=catalog');
	await page.getByPlaceholder(/Filter lists/).fill('malware');
	await page.getByRole('checkbox', { name: 'Block List Project Malware', exact: true }).check();
	await expect(page.getByTestId('warning-heavy')).toContainText('low-memory');
});

test('catalog: filter and test a domain', async ({ page, apiCalls: _ }) => {
	await page.goto('/blocklists');
	await page.getByRole('tab', { name: 'Catalog' }).click();
	await page.getByPlaceholder(/Filter lists/).fill('xiaomi');
	await expect(page.getByTestId('cat-hagezi-native-xiaomi')).toBeVisible();
	await expect(page.getByTestId('cat-hagezi-pro')).toHaveCount(0);
	await page.getByLabel('Domain to test').fill('ads.doubleclick.net');
	await page.getByRole('button', { name: 'Test' }).click();
	const r = page.getByTestId('test-result');
	await expect(r).toContainText('blocked');
	await expect(r).toContainText('Multi Pro');
	await expect(r).toContainText('doubleclick.net (suffix)');
});

test.describe('mobile', () => {
	test.use({ viewport: { width: 390, height: 844 } });
	test('catalog fits a phone and applies', async ({ page, apiCalls: _ }) => {
		await page.goto('/blocklists?tab=catalog');
		const card = page.getByTestId('cat-hagezi-light');
		await expect(card).toBeVisible();
		const box = await card.boundingBox();
		expect(box!.x + box!.width).toBeLessThanOrEqual(390);
		await card.getByRole('checkbox').check();
		await expect(page.getByTestId('pending-bar')).toBeVisible();
		await page.getByRole('button', { name: 'Apply' }).click();
		await expect(card).toContainText('enabled');
		expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
	});
});
