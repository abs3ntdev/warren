import { test, expect } from './fixtures';

test('a minimal primary opens with server defaults and stays editable after saving', async ({ page, real }) => {
	await real.api('/zones', 'POST', { zone: { name: 'minimal.test' } });
	await page.goto(real.base + '/zones');
	const details = page.getByRole('region', { name: 'Zone details' });
	await expect(details.getByRole('heading', { name: 'minimal.test' })).toBeVisible();
	await details.getByRole('tab', { name: /Settings/ }).click();
	await expect(details.getByText('No notify targets configured.')).toBeVisible();
	const ttl = details.getByLabel('Default TTL (seconds)');
	await expect(ttl).toHaveValue('3600');
	await ttl.fill('601');
	await details.getByRole('button', { name: 'Save settings' }).click();
	await expect(details).toContainText('Default TTL 601s');
	await details.getByRole('tab', { name: 'DNSSEC' }).click();
	await expect(details.getByLabel('Signature validity (days)')).toHaveValue('14');
	expect((await real.api('/zones/minimal.test')).config.default_ttl).toBe(601);
});

test('same-apex selection survives reload and edits and deletes only the chosen scope', async ({ page, real }) => {
	const name = 'split.test';
	const clients = ['198.51.100.0/24'];
	const original = await real.api('/zones', 'POST', { zone: { name, default_ttl: 600 } });
	await real.api('/zones', 'POST', { zone: { name, views: ['office'], clients, default_ttl: 900 } });
	await page.goto(real.base + '/zones?zone=split.test');
	const cards = page.getByTestId('zone-card').filter({ hasText: name });
	await expect(cards).toHaveCount(2);
	const office = cards.filter({ hasText: 'office' });
	const details = page.getByRole('region', { name: 'Zone details' });
	await expect(details).toContainText('Default TTL 600s');
	await office.click();
	await expect(details).toContainText('Default TTL 900s');
	await page.getByRole('tab', { name: /TSIG keys/ }).click();
	await page.getByRole('tab', { name: /Zones/ }).click();
	await expect(office).toHaveAttribute('aria-pressed', 'true');
	await page.reload();
	await expect(office).toHaveAttribute('aria-pressed', 'true');
	await details.getByLabel('Record name').fill('www');
	await details.getByLabel('Record value').fill('192.0.2.23');
	await details.getByRole('button', { name: '+ Add' }).click();
	await expect(details.getByRole('cell', { name: '192.0.2.23' })).toBeVisible();
	await details.getByRole('tab', { name: /Settings/ }).click();
	await details.getByLabel('Default TTL (seconds)').fill('901');
	await details.getByRole('button', { name: 'Save settings' }).click();
	await expect(details).toContainText('Default TTL 901s');
	const scoped = await real.api('/zones/split.test?key=' + encodeURIComponent('split.test|office|198.51.100.0/24'));
	expect(scoped.config).toMatchObject({ views: ['office'], clients, default_ttl: 901 });
	expect(scoped.live_records).toContainEqual(expect.objectContaining({ value: '192.0.2.23' }));

	let confirmation = '';
	page.once('dialog', async dialog => {
		confirmation = dialog.message();
		await dialog.accept();
	});
	await office.getByRole('button', { name: 'Delete' }).click();
	expect(confirmation).toContain('office');
	expect(confirmation).toContain(clients[0]);
	await expect(cards).toHaveCount(1);
	await expect(details).toContainText('Default TTL 600s');
	expect((await real.api('/zones/split.test')).config).toEqual(original.config);
});
