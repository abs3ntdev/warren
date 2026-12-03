import { test, expect } from './fixtures';

// "Connect a device" against the in-browser mock (shapes mirror Tower's /api/v1/onboarding).

test('connect: endpoints come from the API, not hardcoded', async ({ page, apiCalls }) => {
	await page.goto('/connect');
	await expect(page.getByTestId('doh-url')).toHaveText('https://dns.asdf.cafe:8443/dns-query');
	await expect(page.getByTestId('dot-host')).toHaveText('dns.asdf.cafe:853');
	await expect(page.getByTestId('plain')).toContainText('192.168.0.101');
	await expect(page.getByTestId('plain')).toContainText('fd44:1169:b238:ea01::101');
	expect(apiCalls.some((c) => c.path === '/onboarding')).toBe(true);
});

test('connect: apple profile download carries the chosen options', async ({ page, apiCalls }) => {
	await page.goto('/connect');
	await page.getByLabel('DNS-over-TLS').check();
	await page.getByLabel('Everywhere except trusted Wi-Fi').check();
	await expect(page.getByRole('alert')).toContainText('trusted Wi-Fi');
	await expect(page.getByRole('button', { name: 'Download .mobileconfig' })).toBeDisabled();
	const tags = page.getByTestId('ssids').getByRole('textbox');
	await tags.fill('Home & Co');
	await tags.press('Enter');
	await tags.fill('Cabin');
	await tags.press('Enter');
	const dl = page.waitForEvent('download');
	await page.getByRole('button', { name: 'Download .mobileconfig' }).click();
	const file = await dl;
	expect(file.suggestedFilename()).toBe('dns.asdf.cafe-dot.mobileconfig');
	const body = await (await file.createReadStream()).toArray();
	const xml = Buffer.concat(body).toString();
	expect(xml).toContain('<string>TLS</string>');
	expect(xml).toContain('<string>Home &amp; Co</string>');
	expect(xml).toContain('<string>Disconnect</string>');
	void apiCalls;
});

test('connect: QR code links to a short-lived public download', async ({ page, apiCalls, browser }) => {
	await page.goto('/connect');
	await page.getByRole('button', { name: 'Show QR code for a phone' }).click();
	await expect(page.getByTestId('qr').locator('svg')).toBeVisible();
	await expect(page.getByTestId('qr-expiry')).toContainText(/Link valid for (9|10):/);
	expect(apiCalls.find((c) => c.path === '/onboarding/apple/token')?.body).toEqual({ protocol: 'doh', on_demand: 'none', ssids: [], signed: false, include_addresses: false });
	const href = await page.getByTestId('qr-link').getAttribute('href');
	expect(href).toMatch(/\/api\/v1\/onboarding\/apple\/download\/[0-9a-f]{32}$/);
	// The download works without a bearer token (the phone has none).
	const res = await page.evaluate(async (u) => {
		const { handle } = (window as unknown as { __warrenMock: { handle: (r: Request) => Promise<Response> } }).__warrenMock;
		const r = await handle(new Request(u));
		return { status: r.status, type: r.headers.get('Content-Type'), text: await r.text() };
	}, href!);
	expect(res.status).toBe(200);
	expect(res.type).toBe('application/x-apple-aspen-config');
	expect(res.text).toContain('com.apple.dnsSettings.managed');
	// Changing an option invalidates the shown code.
	await page.getByLabel('DNS-over-TLS').check();
	await expect(page.getByTestId('qr')).toHaveCount(0);
	void browser;
});

test('connect: android, browsers, windows and linux tabs', async ({ page, apiCalls: _ }) => {
	await page.goto('/connect');
	await page.getByRole('tab', { name: 'Android' }).click();
	await expect(page.getByTestId('android-host')).toHaveText('dns.asdf.cafe');
	await page.getByRole('tab', { name: 'Browsers' }).click();
	await expect(page.getByTestId('browser-doh')).toHaveText('https://dns.asdf.cafe:8443/dns-query');
	for (const b of ['chrome', 'helium', 'brave', 'edge', 'firefox']) await expect(page.getByTestId(`browser-${b}`)).toBeVisible();
	await page.getByRole('tab', { name: 'Windows 11' }).click();
	await expect(page.getByTestId('win-ps')).toContainText("-ServerAddress '192.168.0.101' -DohTemplate 'https://dns.asdf.cafe:8443/dns-query'");
	await page.getByRole('tab', { name: 'Linux' }).click();
	await expect(page.getByTestId('resolved')).toContainText('DNS=192.168.0.101#dns.asdf.cafe fd44:1169:b238:ea01::101#dns.asdf.cafe');
	await expect(page.getByTestId('resolved')).toContainText('DNSOverTLS=yes');
	await expect(page.getByTestId('nmcli')).toContainText('connection.dns-over-tls yes');
});

test('connect: copy button puts the hostname on the clipboard', async ({ page, context, browserName, apiCalls: _ }) => {
	test.skip(browserName !== 'chromium');
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('/connect');
	await page.getByRole('tab', { name: 'Android' }).click();
	await page.getByRole('tabpanel').getByRole('button', { name: 'Copy' }).click();
	await expect(page.getByRole('tabpanel').getByRole('button', { name: 'Copied' })).toBeVisible();
	expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('dns.asdf.cafe');
});

test('connect: device check shows protocol, plain, and nothing', async ({ page, apiCalls: _ }) => {
	await page.goto('/connect');
	const box = page.getByTestId('device-check');
	await expect(box.getByRole('button', { name: /192\.168\.0\.11 · doh/ })).toBeVisible();
	await box.getByLabel('device IP').fill('192.168.0.23');
	await box.getByRole('button', { name: 'Check' }).click();
	await expect(page.getByTestId('check-result')).toContainText('192.168.0.23 is using DNS-over-TLS');
	await box.getByLabel('device IP').fill('192.168.0.10');
	await box.getByRole('button', { name: 'Check' }).click();
	await expect(page.getByTestId('check-result')).toContainText('over plain DNS');
	await box.getByLabel('device IP').fill('10.0.0.99');
	await box.getByRole('button', { name: 'Check' }).click();
	await expect(page.getByTestId('check-result')).toContainText('Nothing seen');
	// a recent-client chip fills in and checks
	await box.getByRole('button', { name: /192\.168\.0\.11 · doh/ }).click();
	await expect(page.getByTestId('check-result')).toContainText('DNS-over-HTTPS');
});

test('connect: read-only token cannot generate profiles', async ({ page, apiCalls: _ }) => {
	await page.addInitScript(() => localStorage.setItem('warren.token', 'mock.read.cmVhZA==.1'));
	await page.goto('/connect');
	await expect(page.getByTestId('doh-url')).toBeVisible();
	await expect(page.getByRole('button', { name: 'Download .mobileconfig' })).toBeDisabled();
	await expect(page.getByText('needs an admin token')).toBeVisible();
});
