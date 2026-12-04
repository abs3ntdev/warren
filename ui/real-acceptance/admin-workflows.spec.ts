import { readFile } from 'node:fs/promises';
import { test, expect, initialRewrite } from './fixtures';

// These cross the embedded production bundle, HTTP API, CST persistence and live DNS
// boundary. Mock specs retain ownership of exhaustive UI states and error presentation.
test('workbench load is passive and explicit local query renders the real DNS answer', async ({ page, real }) => {
	const before = real.requests;
	await page.goto(real.base + '/tools/dns');
	await expect(page.getByRole('heading', { name: 'No query sent' })).toBeVisible();
	expect(real.requests).toBe(before);
	await page.getByLabel('Hostname', { exact: true }).fill('answer.test');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('192.0.2.80');
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('37');
	expect(real.requests).toBe(before + 1);
});

test('rewrite browser save preserves split-horizon fields and shows configured views', async ({ page, real }) => {
	await page.goto(real.base + '/rewrites');
	await expect(page.getByRole('heading', { name: 'Views', exact: true })).toBeVisible();
	await expect(page.getByText('office', { exact: true })).toBeVisible();
	await expect(page.getByText('guest', { exact: true })).toBeVisible();
	await expect(page.getByText('127.0.0.1/32', { exact: false }).first()).toBeVisible();
	await page.getByPlaceholder('host.lan or *.example.com').fill('added.test');
	await page.getByPlaceholder('IPs (blank = resolve upstream)').fill('192.0.2.25');
	await page.getByRole('button', { name: 'Add', exact: true }).click();
	await page.getByRole('button', { name: 'Save & reload', exact: true }).click();
	await expect(page.getByText('Rewrites saved and reloaded', { exact: true })).toBeVisible();
	const archive = await real.api('/backups/export', 'POST');
	expect(archive.config.rewrites.find((rule: { name: string }) => rule.name === 'fixture.test')).toMatchObject(initialRewrite);
	const reply = await real.query();
	expect(reply.readUInt16BE(6)).toBe(2);
	expect(reply.includes(Buffer.from([192, 0, 2, 12]))).toBe(true);
	expect(reply.includes(Buffer.from([192, 0, 2, 13]))).toBe(true);
	await page.reload();
	await expect(page.getByText('added.test', { exact: true })).toBeVisible();
});

test('DNS settings preview is read-only and explicit save preserves comments and local overrides', async ({ page, real }) => {
	await page.goto(real.base + '/settings');
	const form = page.getByRole('region', { name: 'DNS settings', exact: true });
	await expect(form.getByLabel('Timeout (ms)', { exact: true })).toHaveValue('500');
	await form.getByLabel('Timeout (ms)', { exact: true }).fill('750');
	const before = await readFile(real.policyPath, 'utf8');
	const queries = real.requests;
	await form.getByRole('button', { name: 'Validate & preview DNS changes' }).click();
	const review = form.getByLabel('DNS settings preview');
	await expect(review).toContainText('upstream.timeout_ms');
	expect(await readFile(real.policyPath, 'utf8')).toBe(before);
	expect(real.requests).toBe(queries);
	await review.getByRole('checkbox').check();
	await review.getByRole('button', { name: 'Confirm & save DNS settings' }).click();
	await expect(review).toHaveCount(0);
	expect((await real.api('/settings/dns')).values['upstream.timeout_ms']).toBe(750);
	expect(await readFile(real.policyPath, 'utf8')).toMatch(/^\/\/ preserve policy comment/);
	expect(await readFile(real.localPath, 'utf8')).toBe(real.local);
});

test('backup download upload preview and confirmed restore preserve node-local overrides', async ({ page, real }) => {
	await page.goto(real.base + '/backups');
	const downloadEvent = page.waitForEvent('download');
	await page.getByRole('button', { name: 'Download configuration backup' }).click();
	const download = await downloadEvent;
	const stream = await download.createReadStream();
	const chunks: Buffer[] = [];
	for await (const chunk of stream!) chunks.push(Buffer.from(chunk));
	const archive = JSON.parse(Buffer.concat(chunks).toString());
	expect(archive.format).toBe('warren-portable-config');
	archive.config.rewrites = [{ name: 'fixture.test', answer: ['192.0.2.20'] }];
	const before = await readFile(real.policyPath, 'utf8');
	const queries = real.requests;
	await page.getByLabel('Configuration backup file', { exact: true }).setInputFiles({
		name: 'portable.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(archive))
	});
	await expect(page.getByRole('heading', { name: '2. Review changes' })).toBeVisible();
	expect(await readFile(real.policyPath, 'utf8')).toBe(before);
	expect(real.requests).toBe(queries);
	const restore = page.getByRole('button', { name: 'Restore configuration', exact: true });
	await expect(restore).toBeDisabled();
	await page.getByRole('checkbox').check();
	await restore.click();
	await expect(page.getByRole('main').getByRole('status')).toContainText('Existing cluster synchronization policy applies');
	expect((await real.api('/backups/export', 'POST')).config.rewrites[0].answer).toEqual(['192.0.2.20']);
	expect(await readFile(real.localPath, 'utf8')).toBe(real.local);
	expect((await real.query()).includes(Buffer.from([192, 0, 2, 20]))).toBe(true);
});

test('runtime UI disable and enable preserve DNS and API while GET and HEAD assets follow the toggle', async ({ page, real }) => {
	await page.goto(real.base + '/tools/dns');
	await expect(page.getByRole('heading', { name: 'No query sent' })).toBeVisible();
	const asset = await page.locator('link[href*="/_app/immutable/"]').first().getAttribute('href');
	expect(asset, 'Must use a production embedded bundle, not a placeholder').toBeTruthy();
	const assetUrl = new URL(asset!, real.base + '/').href;
	for (const method of ['GET', 'HEAD']) expect((await fetch(assetUrl, { method })).status).toBe(200);
	await real.setUi(false);
	for (const method of ['GET', 'HEAD']) {
		for (const path of [assetUrl, real.base + '/tools/dns', real.base + '/_app/immutable/missing.js']) {
			expect((await fetch(path, { method })).status).toBe(404);
		}
	}
	expect((await fetch(real.base + '/health')).status).toBe(200);
	expect((await real.api('/settings/dns')).values['upstream.timeout_ms']).toBe(500);
	expect((await real.query()).readUInt16BE(6)).toBe(2);
	await real.setUi(true);
	for (const method of ['GET', 'HEAD']) expect((await fetch(assetUrl, { method })).status).toBe(200);
	await page.goto(real.base + '/tools/dns');
	await expect(page.getByRole('heading', { name: 'No query sent' })).toBeVisible();
	expect((await fetch(real.base + '/health')).status).toBe(200);
	expect((await real.query()).readUInt16BE(6)).toBe(2);
});
