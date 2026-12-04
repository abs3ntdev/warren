import { test, expect } from './fixtures';

// Browser boundary owns selected-field submission, no write before confirmation, and
// JSONC/structured draft coordination. Rust settings_tests owns persistence/validation.
test('DNS settings preview selected fields, require confirmation and refresh JSONC', async ({ page, apiCalls }) => {
	await page.goto('/settings');
	const settings = page.getByRole('region', { name: 'DNS settings', exact: true });
	const upstream = settings.getByRole('textbox', { name: 'Upstream servers', exact: true });
	await expect(upstream).toBeVisible();
	await upstream.fill('udp://127.0.0.1:5353\ntls://1.1.1.1:853#cloudflare-dns.com');
	await expect(page.getByLabel('config text')).toHaveAttribute('readonly', '');
	await settings.getByRole('button', { name: 'Validate & preview DNS changes' }).click();
	const review = settings.getByLabel('DNS settings preview');
	await expect(review).toContainText('upstream.servers');
	await expect(review).toContainText('Applies on reload');
	const save = review.getByRole('button', { name: 'Confirm & save DNS settings' });
	await expect(save).toBeDisabled();
	expect(apiCalls.filter(c => c.method === 'PUT' && c.path === '/settings/dns')).toHaveLength(0);
	const proposed = apiCalls.find(c => c.path === '/settings/dns/preview');
	expect(proposed?.body).toMatchObject({ hash: expect.any(String), changes: { 'upstream.servers': ['udp://127.0.0.1:5353', 'tls://1.1.1.1:853#cloudflare-dns.com'] } });
	expect(Object.keys((proposed!.body as { changes: object }).changes)).toEqual(['upstream.servers']);
	await review.getByRole('checkbox').check();
	await save.click();
	await expect(review).toHaveCount(0);
	await expect(page.getByLabel('config text')).toHaveValue(/127\.0\.0\.1:5353/);
	await expect(page.getByLabel('config text')).not.toHaveAttribute('readonly');
	const saved = apiCalls.find(c => c.method === 'PUT' && c.path === '/settings/dns');
	expect(saved?.body).toMatchObject({ hash: expect.any(String), preview_hash: expect.any(String), changes: (proposed!.body as { changes: object }).changes });
});

test('DNS listeners and forwarding preview, restart notice, and changed-draft invalidation', async ({ page, apiCalls }) => {
	await page.goto('/settings');
	const settings = page.getByRole('region', { name: 'DNS settings', exact: true });
	await expect(settings.getByRole('textbox', { name: 'DNS listener addresses' })).toBeVisible();
	await settings.getByRole('textbox', { name: 'DNS listener addresses' }).fill('127.0.0.1:5300\n[::1]:5300');
	await settings.getByRole('button', { name: 'Add conditional forwarder' }).click();
	const zones = settings.getByRole('textbox', { name: /Forwarder \d+ zone/ });
	const count = await zones.count();
	await zones.last().fill('corp.example');
	await settings.getByRole('textbox', { name: `Forwarder ${count} servers` }).fill('udp://127.0.0.1:5354');
	await settings.getByRole('button', { name: 'Validate & preview DNS changes' }).click();
	const review = settings.getByLabel('DNS settings preview');
	await expect(review).toContainText('server.listen');
	await expect(review).toContainText('Restart required');
	await expect(review).toContainText('forwarders');
	await review.getByRole('checkbox').check();
	// Editing after preview invalidates its consent and cannot accidentally apply stale data.
	await settings.getByRole('textbox', { name: 'DNS listener addresses' }).fill('127.0.0.1:5302');
	await expect(review).toHaveCount(0);
	expect(apiCalls.some(c => c.method === 'PUT' && c.path === '/settings/dns')).toBe(false);
	await settings.getByRole('button', { name: 'Validate & preview DNS changes' }).click();
	await review.getByRole('checkbox').check();
	await review.getByRole('button', { name: 'Confirm & save DNS settings' }).click();
	await expect(settings.getByRole('status')).toContainText('running listeners have not changed');
});

test('DNS settings stale hash offers reload and JSONC drafts lock forms', async ({ page, apiCalls: _ }) => {
	await page.goto('/settings');
	const settings = page.getByRole('region', { name: 'DNS settings', exact: true });
	const upstream = settings.getByRole('textbox', { name: 'Upstream servers', exact: true });
	await expect(upstream).toBeVisible();
	const editor = page.getByLabel('config text');
	// Structured settings can load before JSONC. Wait for its editable loaded draft.
	await expect(editor).toBeEditable();
	await editor.fill((await editor.inputValue()) + '\n');
	await expect(upstream).toBeDisabled();
	await page.getByRole('button', { name: 'Revert', exact: true }).click();
	await expect(upstream).toBeEnabled();
	await upstream.fill('udp://127.0.0.1:5353');
	await page.evaluate(async () => {
		const { handle } = (window as unknown as { __warrenMock: { handle: (r: Request) => Promise<Response> } }).__warrenMock;
		const headers = { Authorization: 'Bearer mock.e2e', 'Content-Type': 'application/json' };
		const doc = await (await handle(new Request('http://x/api/v1/config', { headers }))).json();
		await handle(new Request('http://x/api/v1/config', { method: 'PUT', headers, body: JSON.stringify({ text: doc.text + '\n// concurrent writer\n', hash: doc.hash }) }));
	});
	await settings.getByRole('button', { name: 'Validate & preview DNS changes' }).click();
	await expect(settings.getByRole('alert')).toContainText(/changed|stale/);
	await expect(upstream).toBeDisabled();
	await settings.getByRole('button', { name: 'Reload DNS settings' }).click();
	await expect(upstream).toBeEnabled();
	await expect(settings.getByRole('alert')).toHaveCount(0);
});

test('read role can inspect but cannot edit structured DNS settings', async ({ page, apiCalls: _ }) => {
	await page.goto('/settings');
	await expect(page.getByRole('region', { name: 'DNS settings', exact: true })).toBeVisible();
	const menu = page.getByRole('button', { name: 'Menu', exact: true });
	if (await menu.isVisible()) {
		await menu.click();
		await expect(menu).toHaveAttribute('aria-expanded', 'true');
		// The final nav item must remain reachable with the full navigation list,
		// while account actions stay visible outside its scrollable area.
		const settingsLink = page.getByRole('navigation').getByRole('link', { name: 'Settings', exact: true });
		await settingsLink.scrollIntoViewIfNeeded();
		await expect(settingsLink).toBeInViewport();
		await expect(page.getByRole('button', { name: 'sign out', exact: true })).toBeInViewport();
		await page.keyboard.press('Escape');
		await expect(menu).toHaveAttribute('aria-expanded', 'false');
		await expect(menu).toBeFocused();
		await menu.click();
		await expect(menu).toHaveAttribute('aria-expanded', 'true');
	}
	await page.getByRole('button', { name: 'sign out', exact: true }).click();
	await page.getByLabel('Username').fill('read');
	await page.getByLabel('Password').fill('pw');
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
	const settings = page.getByRole('region', { name: 'DNS settings', exact: true });
	await expect(settings).toBeVisible();
	if (await menu.isVisible()) await expect(menu).toHaveAttribute('aria-expanded', 'false');
	await expect(settings.getByRole('textbox', { name: 'Upstream servers', exact: true })).toBeDisabled();
	await expect(settings.getByRole('button', { name: 'Validate & preview DNS changes' })).toBeDisabled();
	await expect(settings.getByRole('button', { name: 'Add conditional forwarder' })).toBeDisabled();
});
