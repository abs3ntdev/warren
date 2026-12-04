import { test, expect } from './fixtures';
import type { Page } from '@playwright/test';

const backup = {
	format: 'warren-portable-config', version: 1,
	config: { rewrites: [{ name: 'nas.lan', answer: ['10.9.8.7'], action: null, ttl: null }] },
	excluded: []
};
const preview = {
	hash: 'revision-before-restore', candidate_hash: 'candidate-preview',
	changes: [{ section: 'rewrites', before: [{ name: 'nas.lan', answer: ['10.1.2.3'] }], after: backup.config.rewrites }],
	included: ['Static rewrites'], excluded: ['Authentication and secrets', 'Plugins and pins'],
	warnings: ['Configuration-only, not full disaster recovery.', 'Configured cluster synchronization may propagate changes to peers.']
};
const upload = (page: Page, data: unknown = backup) => page.getByLabel('Configuration backup file', { exact: true }).setInputFiles({
	name: 'policy.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(data))
});

// Browser tests own upload staging, explicit confirmation, authenticated download and stale UX.
// tests/backups.rs independently owns real validation, authorization and on-disk preservation.
test('backup wizard previews without applying, then requires confirmation and fresh review after 409', async ({ page, apiCalls: _ }) => {
	const restores: unknown[] = [];
	let previews = 0;
	await page.route('**/api/v1/backups/preview', async (route) => {
		previews++;
		expect(route.request().postDataJSON()).toEqual({ backup });
		await route.fulfill({ json: { ...preview, hash: `revision-${previews}`, candidate_hash: `candidate-${previews}` } });
	});
	await page.route('**/api/v1/backups/restore', async (route) => {
		restores.push(route.request().postDataJSON());
		await route.fulfill(restores.length === 1
			? { status: 409, json: { error: { code: 'conflict', message: 'Configuration changed since preview.' } } }
			: { json: { restored: true, config_hash: 'updated' } });
	});
	await page.goto('/backups');
	await expect(page.getByLabel('Configuration backup file')).toBeEnabled();
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await upload(page);
	await expect(page.getByRole('heading', { name: '2. Review changes' })).toBeVisible();
	await expect(page.getByText('No changes have been applied.', { exact: false })).toBeVisible();
	expect(restores).toHaveLength(0);
	const restore = page.getByRole('button', { name: 'Restore configuration', exact: true });
	const confirm = page.getByRole('checkbox');
	await expect(restore).toBeDisabled();
	await confirm.check();
	await restore.click();
	await expect(page.getByRole('alert').filter({ hasText: 'Review a fresh preview' })).toBeVisible();
	await expect(confirm).not.toBeChecked();
	await expect(restore).toBeDisabled();
	await page.getByRole('button', { name: 'Refresh preview' }).click();
	await expect(page.getByText('revision-2', { exact: true })).toBeVisible();
	await expect(restore).toBeDisabled();
	await confirm.check();
	await restore.click();
	await expect(page.getByRole('main').getByRole('status')).toContainText('Existing cluster synchronization policy applies');
	expect(restores).toEqual([
		{ backup, hash: 'revision-1', candidate_hash: 'candidate-1', confirmed: true }, { backup, hash: 'revision-2', candidate_hash: 'candidate-2', confirmed: true }
	]);
});

test('backup download uses bearer fetch and a local JSON blob, mobile upload errors never apply', async ({ page, apiCalls: _ }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	let exports = 0;
	let previews = 0;
	await page.route('**/api/v1/backups/export', async (route) => {
		exports++;
		expect(route.request().headers().authorization).toBe('Bearer mock.e2e');
		expect(new URL(route.request().url()).search).toBe('');
		await route.fulfill({ json: backup });
	});
	await page.route('**/api/v1/backups/preview', async (route) => {
		previews++;
		await route.fulfill({ status: 400, json: { error: { code: 'bad_request', message: 'Unknown backup field: plugins' } } });
	});
	await page.goto('/backups');
	const downloadButton = page.getByRole('button', { name: 'Download configuration backup' });
	await expect(downloadButton).toBeEnabled();
	await downloadButton.click();
	await expect(page.getByRole('alert').filter({ hasText: 'unavailable in demo mode' })).toContainText('unavailable in demo mode');
	expect(exports).toBe(0);
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	const downloadEvent = page.waitForEvent('download');
	await downloadButton.click();
	const download = await downloadEvent;
	expect(download.suggestedFilename()).toMatch(/^warren-config-\d{4}-\d{2}-\d{2}\.json$/);
	const stream = await download.createReadStream();
	const chunks: Buffer[] = [];
	for await (const chunk of stream!) chunks.push(Buffer.from(chunk));
	expect(JSON.parse(Buffer.concat(chunks).toString())).toEqual(backup);
	expect(exports).toBe(1);
	await upload(page, { ...backup, version: 2 });
	await expect(page.getByRole('alert').filter({ hasText: 'Unsupported backup format or version' })).toContainText('Unsupported backup format or version');
	expect(previews).toBe(0);
	await upload(page, { ...backup, plugins: [{ path: '/etc/shadow' }] });
	await expect(page.getByRole('alert').filter({ hasText: 'Unknown backup field' })).toContainText('Unknown backup field');
	await expect(page.getByRole('button', { name: 'Restore configuration' })).toHaveCount(0);
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('read role cannot export, upload or preview a configuration backup', async ({ page, apiCalls: _ }) => {
	await page.addInitScript(() => localStorage.setItem('warren.token', 'mock.read'));
	let calls = 0;
	await page.route('**/api/v1/backups/**', (route) => { calls++; return route.abort(); });
	await page.goto('/backups');
	await expect(page.getByText('Administrator access is required', { exact: false })).toBeVisible();
	await expect(page.getByRole('button', { name: 'Download configuration backup' })).toBeDisabled();
	await expect(page.getByLabel('Configuration backup file')).toBeDisabled();
	expect(calls).toBe(0);
});
