import { test, expect } from '@playwright/test';

// Login page against the in-browser mock API (no seeded token).
test.beforeEach(async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock', '1'));
});

test('username + password login, shows user and role, sign out', async ({ page }) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'warren' })).toBeVisible();
	// No SSO configured: no Pocket ID button, no token field on the main path.
	await expect(page.getByRole('button', { name: /Sign in with/ })).toHaveCount(0);
	await expect(page.getByLabel('API token')).toHaveCount(0);
	await page.getByLabel('Username').fill('alice');
	await page.getByLabel('Password').fill('wrong');
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('invalid username or password');
	await page.getByLabel('Password').fill('correct horse');
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	const who = page.getByTestId('whoami');
	await expect(who).toContainText('alice');
	await expect(who).toContainText('admin');
	expect(await page.evaluate(() => localStorage.getItem('warren.token'))).toMatch(/^mock\.admin\./);
	await page.getByRole('button', { name: 'sign out' }).click();
	await expect(page.getByLabel('Username')).toBeVisible();
	expect(await page.evaluate(() => localStorage.getItem('warren.token'))).toBeNull();
});

test('read user sees the read role', async ({ page }) => {
	await page.goto('/');
	await page.getByLabel('Username').fill('read');
	await page.getByLabel('Password').fill('pw');
	await page.getByRole('button', { name: 'Sign in', exact: true }).click();
	await expect(page.getByTestId('whoami')).toContainText('read');
});

test('Pocket ID button when OIDC is configured, completes the hand-off', async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock.oidc', '1'));
	const calls: string[] = [];
	page.on('request', (r) => calls.push(r.url()));
	await page.goto('/');
	const sso = page.getByRole('button', { name: 'Sign in with Pocket ID' });
	await expect(sso).toBeVisible();
	await expect(page.getByLabel('Username')).toBeVisible();
	await sso.click();
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	await expect(page.getByTestId('whoami')).toContainText('pid-user');
	// The ?oidc=ok marker is removed from the address bar.
	expect(new URL(page.url()).search).toBe('');
});

test('OIDC error from the callback is shown', async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.mock.oidc', '1'));
	await page.goto('/?oidc_error=access_denied');
	await expect(page.getByRole('alert')).toContainText('not allowed');
	expect(new URL(page.url()).search).toBe('');
});

test('API token option is tucked away and uses the token as bearer', async ({ page }) => {
	await page.goto('/');
	await page.getByRole('button', { name: 'Use an API token instead' }).click();
	await page.getByLabel('API token').fill('invalid');
	await page.getByRole('button', { name: 'Use token' }).click();
	await expect(page.getByRole('alert')).toContainText('invalid bearer token');
	await page.getByLabel('API token').fill('static-secret');
	await page.getByRole('button', { name: 'Use token' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeVisible();
	expect(await page.evaluate(() => localStorage.getItem('warren.token'))).toBe('static-secret');
	await expect(page.getByTestId('whoami')).toHaveAttribute('title', 'static API token');
});
