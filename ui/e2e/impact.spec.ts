import { test, expect } from './fixtures';

test('impact: catalog entry preview, heavy hitter warning, allow exception, enable', async ({ page, apiCalls }) => {
	await page.goto('/blocklists?tab=catalog');
	await page.getByPlaceholder(/Filter lists/).fill('samsung');
	const card = page.getByTestId('cat-hagezi-native-samsung');
	await expect(card).toBeVisible();
	await card.getByRole('button', { name: 'Preview impact' }).click();
	const dlg = page.getByRole('dialog', { name: /Preview impact: adding hagezi-native-samsung/ });
	await expect(dlg).toBeVisible();
	// progress, then results
	await expect(dlg.getByTestId('impact-blocked')).toHaveText('1,661', { timeout: 10_000 });
	await expect(dlg.getByTestId('impact-warning').first()).toContainText('hagezi-native-samsung would block youtube.com on living-room-tv, 1,204 queries');
	const doms = dlg.getByTestId('impact-domains');
	await expect(doms.getByRole('row').nth(1)).toContainText('youtube.com');
	await expect(doms.getByRole('row').nth(1)).toContainText('1,292');
	// per-device table
	await dlg.getByRole('tab', { name: /Devices/ }).click();
	const dev = dlg.getByTestId('impact-devices');
	await expect(dev.getByRole('row').nth(1)).toContainText('living-room-tv');
	await expect(dev.getByRole('row').nth(1)).toContainText('1,531');
	await dlg.getByRole('tab', { name: /Domains/ }).click();

	// one-click allow: re-runs with the exception, youtube.com disappears
	await dlg.getByRole('button', { name: 'allow youtube.com' }).click();
	await expect(dlg.getByTestId('impact-exceptions')).toContainText('youtube.com');
	await expect(dlg.getByTestId('impact-blocked')).toHaveText('369', { timeout: 10_000 });
	await expect(dlg.getByTestId('impact-domains')).not.toContainText('youtube.com');
	const runs = apiCalls.filter((c) => c.method === 'POST' && c.path === '/blocklists/impact');
	expect(runs.at(-1)?.body).toMatchObject({ catalog_id: 'hagezi-native-samsung', days: 7, exceptions: ['youtube.com'] });

	await dlg.getByRole('button', { name: 'Enable with 1 exception' }).click();
	await expect(dlg).toHaveCount(0);
	await expect(card).toContainText('enabled');
	expect(apiCalls.find((c) => c.path === '/blocklists/catalog/apply')?.body).toMatchObject({ enable: ['hagezi-native-samsung'], disable: [] });
	expect(apiCalls.find((c) => c.path === '/rules')?.body).toMatchObject({ domain: 'youtube.com', action: 'allow', scope: 'everyone', ttl_secs: null });
});

test('impact: list removal preview, cached rerun, window change, cancel', async ({ page, apiCalls }) => {
	await page.goto('/blocklists');
	const row = page.getByRole('row', { name: /hagezi-pro/ });
	await row.getByRole('button', { name: 'preview removal' }).click();
	const dlg = page.getByRole('dialog', { name: /removing hagezi-pro/ });
	await expect(dlg.getByTestId('impact-unblocked')).toHaveText('291', { timeout: 10_000 });
	await expect(dlg.getByTestId('impact-domains')).toContainText('doubleclick.net');
	await expect(dlg.getByTestId('impact-domains')).toContainText('unblocked');
	await dlg.getByTestId('impact-close').click();
	// same request again: cached
	await row.getByRole('button', { name: 'preview removal' }).click();
	await expect(dlg.getByText('cached')).toBeVisible();
	// 1-day window
	await dlg.getByLabel('History window').selectOption('1');
	await expect(dlg.getByTestId('impact-unblocked')).toHaveText('42', { timeout: 10_000 });
	expect(apiCalls.filter((c) => c.method === 'POST' && c.path === '/blocklists/impact').at(-1)?.body).toMatchObject({ remove_list: 'hagezi-pro', days: 1 });
	// cancel a running job
	await dlg.getByRole('button', { name: '↻ Re-run' }).click();
	await dlg.getByTestId('impact-progress').getByRole('button', { name: 'Cancel' }).click();
	await expect(dlg.getByText('Cancelled.')).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'DELETE' && c.path.startsWith('/blocklists/impact/imp-'))).toBe(true);
});

test('impact: add-list dialog and temp rule form preview', async ({ page, apiCalls }) => {
	await page.goto('/blocklists');
	await page.getByRole('button', { name: '+ Add list' }).click();
	await page.getByLabel('Name').fill('tv');
	await page.getByLabel('URL').fill('https://lists.example/fail.txt');
	await page.getByRole('dialog', { name: 'Add blocklist' }).getByRole('button', { name: 'Preview impact' }).click();
	await expect(page.getByTestId('impact-error')).toContainText('404', { timeout: 10_000 });
	await page.getByTestId('impact-close').click();
	await page.getByRole('dialog', { name: 'Add blocklist' }).getByRole('button', { name: 'Cancel' }).click();

	await page.getByPlaceholder('domain (suffix match)').fill('youtube.com');
	await page.getByRole('button', { name: 'Preview impact' }).click();
	const dlg = page.getByRole('dialog', { name: /blocking youtube.com/ });
	await expect(dlg.getByTestId('impact-blocked')).toHaveText('1,292', { timeout: 10_000 });
	await dlg.getByRole('button', { name: 'Block', exact: true }).click();
	await expect(dlg).toHaveCount(0);
	expect(apiCalls.find((c) => c.method === 'POST' && c.path === '/temp-rules')?.body).toMatchObject({ domain: 'youtube.com', action: 'block' });
});

test('impact: query log add-rule actions preview', async ({ page, apiCalls }) => {
	await page.goto('/querylog');
	await page.locator('main button.grid').first().click();
	await page.getByTestId('rule-actions').first().getByRole('button', { name: 'Preview impact' }).click();
	const dlg = page.getByRole('dialog', { name: /Preview impact: blocking/ });
	await expect(dlg).toBeVisible();
	await expect(dlg.getByTestId('impact-blocked')).toBeVisible({ timeout: 10_000 });
	expect(apiCalls.find((c) => c.method === 'POST' && c.path === '/blocklists/impact')?.body).toMatchObject({ rule: { action: 'block' }, days: 7 });
});
