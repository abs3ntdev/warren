import { test, expect } from './fixtures';

const col = (page: import('@playwright/test').Page, name: string) => page.locator('table.tbl thead th', { has: page.getByRole('button', { name }) });
const cells = (page: import('@playwright/test').Page, n: number) => page.locator(`table.tbl tbody tr td:nth-child(${n})`).allInnerTexts();
const num = (s: string) => Number(s.replace(/[^\d]/g, ''));

test('devices default to queries descending and toggle via headers', async ({ page, apiCalls: _ }, info) => {
	await page.goto('/devices');
	await expect(page.locator('table.tbl tbody tr').first()).toBeVisible();
	await expect(col(page, 'Queries')).toHaveAttribute('aria-sort', 'descending');
	await expect(col(page, 'IP')).toHaveAttribute('aria-sort', 'none');
	const q = (await cells(page, 6)).map(num);
	expect(q).toEqual([...q].sort((a, b) => b - a));

	await col(page, 'Queries').getByRole('button').click();
	await expect(col(page, 'Queries')).toHaveAttribute('aria-sort', 'ascending');
	await expect(page).toHaveURL(/\?sort=queries&dir=asc$/);
	const qa = (await cells(page, 6)).map(num);
	expect(qa).toEqual([...qa].sort((a, b) => a - b));

	// IP: numeric, so .99 < .150 and 100.x after 192.x is wrong order lexically but right numerically
	await col(page, 'IP').getByRole('button').click();
	await expect(page).toHaveURL(/sort=ip&dir=asc/);
	const ips = await cells(page, 2);
	expect(ips[0]).toBe('100.101.7.3');
	expect(ips.indexOf('192.168.0.99')).toBeLessThan(ips.indexOf('192.168.0.150'));
	await expect(col(page, 'IP')).toContainText('▲');

	// Name: unnamed last in both directions
	await col(page, 'Device').getByRole('button').click();
	let names = await cells(page, 1);
	expect(names.at(-1)).toContain('unnamed');
	expect(names[0]).toContain('abs-desktop');
	await col(page, 'Device').getByRole('button').click();
	await expect(col(page, 'Device')).toHaveAttribute('aria-sort', 'descending');
	names = await cells(page, 1);
	expect(names.at(-1)).toContain('unnamed');
	expect(names[0]).toContain('tower');

	// persisted in URL across reload
	await page.reload();
	await expect(col(page, 'Device')).toHaveAttribute('aria-sort', 'descending');
	if (info.project.name === 'mobile') await expect(col(page, 'MAC')).toBeHidden();
});

test('dashboard shows end-to-end latency card', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	const card = page.getByTestId('latency-card');
	await expect(card).toBeVisible();
	await expect(card).toContainText('Query latency (all answers)');
	await expect(page.getByTestId('lat-p50')).toHaveText('0.40 ms');
	await expect(page.getByTestId('lat-p95')).toHaveText('18 ms');
	await expect(page.getByTestId('lat-p99')).toHaveText('62 ms');
	await expect(page.getByTestId('latency-spark')).toBeVisible();
	for (const s of ['cache', 'local', 'blocked', 'upstream']) await expect(page.getByTestId(`lat-src-${s}`)).toBeVisible();
	await expect(page.getByTestId('lat-src-upstream')).toContainText('210 ms');
	const box = await card.boundingBox();
	const vw = page.viewportSize()!.width;
	expect(box!.x + box!.width).toBeLessThanOrEqual(vw);
});
