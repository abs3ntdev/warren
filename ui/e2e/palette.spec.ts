import { test, expect } from './fixtures';

async function ready(page: import('@playwright/test').Page, path = '/') {
	await page.goto(path);
	await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
}
const box = (page: import('@playwright/test').Page) => page.getByRole('combobox', { name: 'Search' });

test('Ctrl+K and / open the palette, Esc closes it', async ({ page, apiCalls: _ }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await page.keyboard.press('Control+k');
	await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeVisible();
	await expect(box(page)).toBeFocused();
	await expect(box(page)).toHaveAttribute('aria-controls', 'pal-list');
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeHidden();
	await page.keyboard.press('/');
	await expect(box(page)).toBeFocused();
	await page.keyboard.press('Meta+k');
	await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeHidden();
});

test('find a device by ip and mac, navigate with the keyboard, then see it in recent', async ({ page, apiCalls }) => {
	await ready(page, '/');
	await page.keyboard.press('Control+k');
	await box(page).fill('6c:5a:b0');
	await expect(page.getByRole('option', { name: /kids-ipad/ }).first()).toBeVisible();
	await box(page).fill('kids ipad');
	const first = page.getByRole('option').first();
	await expect(first).toContainText('kids-ipad');
	await expect(first).toHaveAttribute('aria-selected', 'true');
	await expect(box(page)).toHaveAttribute('aria-activedescendant', 'pal-opt-0');
	await page.keyboard.press('ArrowDown');
	await page.keyboard.press('ArrowUp');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/clients\/192\.168\.0\.57$/);
	await expect(page.getByRole('heading', { level: 1, name: 'kids-ipad' })).toBeVisible();
	expect(apiCalls.some((c) => c.method === 'GET' && c.path.startsWith('/devices'))).toBe(true);

	await page.keyboard.press('Control+k');
	await expect(page.getByRole('option').first()).toContainText('kids-ipad');
});

test('lists are fetched once and cached while the palette reopens', async ({ page, apiCalls }) => {
	await ready(page, '/upstreams');
	await page.keyboard.press('Control+k');
	await box(page).fill('hagezi');
	await expect(page.getByRole('option', { name: /hagezi-pro/ })).toBeVisible();
	await page.keyboard.press('Escape');
	await page.keyboard.press('Control+k');
	await box(page).fill('quad9');
	await expect(page.getByRole('option', { name: /quad9/ }).first()).toBeVisible();
	expect(apiCalls.filter((c) => c.path === '/blocklists').length).toBe(1);
});

test('a domain query offers domain actions; explain renders the trace', async ({ page, apiCalls }) => {
	await ready(page, '/');
	await page.keyboard.press('Control+k');
	await box(page).fill('doubleclick.net');
	const opts = page.getByRole('option');
	await expect(opts.nth(0)).toContainText('Open doubleclick.net in query log');
	await expect(opts.nth(1)).toContainText('Explain doubleclick.net');
	await expect(opts.nth(2)).toContainText('Test doubleclick.net against blocklists');
	await expect(opts.nth(3)).toContainText('Allow doubleclick.net for 1h');
	await expect(opts.nth(4)).toContainText('Block doubleclick.net for 1h');

	await page.keyboard.press('ArrowDown');
	await page.keyboard.press('Enter');
	await expect(page.getByRole('region', { name: 'Explain doubleclick.net' })).toContainText('decided by');
	expect(apiCalls.some((c) => c.path.startsWith('/explain?') && c.path.includes('name=doubleclick.net'))).toBe(true);
	await page.keyboard.press('Escape'); // back to the list
	await expect(opts.nth(1)).toHaveAttribute('aria-selected', 'true'); // selection kept
	await page.keyboard.press('ArrowUp');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/querylog\?domain=doubleclick\.net/);
	await expect(page.getByRole('heading', { level: 1, name: 'Query log' })).toBeVisible();
});

test('block action posts a temp rule with the real API shape', async ({ page, apiCalls }) => {
	await ready(page, '/');
	await page.keyboard.press('Control+k');
	await box(page).fill('ads.example.com');
	await page.getByRole('option', { name: /Block ads\.example\.com/ }).click();
	await expect(page.getByRole('status')).toContainText('Blocked ads.example.com');
	const post = apiCalls.find((c) => c.method === 'POST' && c.path === '/temp-rules');
	expect(post?.body).toEqual({ domain: 'ads.example.com', action: 'block', ttl_secs: 3600, reason: 'ui: command palette' });
});

test('actions: flush cache', async ({ page, apiCalls }) => {
	await ready(page, '/');
	await page.keyboard.press('Control+k');
	await box(page).fill('flush');
	await expect(page.getByRole('option').first()).toContainText('Flush cache');
	let confirmed = false;
	page.once('dialog', async (dialog) => {
		expect(dialog.message()).toContain('this node');
		confirmed = true;
		await dialog.accept();
	});
	await page.keyboard.press('Enter');
	await expect(page.getByRole('status')).toContainText('Cache flushed on this node');
	expect(confirmed).toBe(true);
	expect(apiCalls.some((c) => c.method === 'POST' && c.path === '/cache/flush')).toBe(true);
});

test.describe('mobile', () => {
	test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });

	test('header search button opens a full-screen palette', async ({ page, apiCalls: _ }) => {
		await page.goto('/');
		await page.getByRole('banner').getByRole('button', { name: 'Search' }).tap();
		const dlg = page.getByRole('dialog', { name: 'Command palette' });
		await expect(dlg).toBeVisible();
		const b = await dlg.boundingBox();
		expect(b?.width).toBeGreaterThanOrEqual(389);
		await box(page).fill('upstreams');
		await page.getByRole('option', { name: /^Upstreams/ }).first().tap();
		await expect(page).toHaveURL(/\/upstreams$/);
		await expect(dlg).toBeHidden();
	});
});

test('palette: pause blocking command and broken-site page', async ({ page, apiCalls }) => {
	await ready(page);
	await page.keyboard.press('Control+k');
	await page.keyboard.type('pause blocking 30m');
	await page.getByRole('option', { name: /Pause blocking 30m/ }).first().click();
	await expect(page.getByTestId('pause-banner')).toBeVisible();
	expect(apiCalls.find((c) => c.method === 'POST' && c.path === '/pause')?.body).toEqual({ ttl_secs: 1800 });
	await page.keyboard.press('Control+k');
	await page.keyboard.type('resume blocking');
	await page.getByRole('option', { name: /Resume blocking/ }).first().click();
	await expect(page.getByTestId('pause-banner')).toHaveCount(0);
	await page.keyboard.press('Control+k');
	await page.keyboard.type('site broken');
	await page.getByRole('option', { name: /Why is this site broken/ }).first().click();
	await expect(page).toHaveURL(/\/broken$/);
});
