import { test, expect } from './fixtures';

test('plugins: list, drawer permissions and secrets redacted, call console', async ({ page, apiCalls }) => {
	await page.goto('/plugins');
	const list = page.getByTestId('plugin-list');
	await expect(list.getByTestId('plugin-devices')).toBeVisible();
	await expect(page.getByTestId('state-devices')).toHaveText('ok');
	await expect(page.getByTestId('state-rebinding')).toHaveText('breaker open');
	await expect(page.getByTestId('state-tailscale')).toHaveText('disabled');
	await expect(page.getByTestId('plugin-pangolin')).toContainText('e6e27c5c0357');
	await expect(page.getByTestId('peers-devices')).toContainText('same module');

	await page.getByTestId('plugin-devices').click();
	const d = page.getByTestId('plugin-drawer');
	const perms = d.getByTestId('drawer-permissions');
	await expect(perms).toContainText('can reach https://192.168.0.1 and http://192.168.0.1 (pinned certificate)');
	await expect(perms).toContainText('can read secret unifi_key (file secrets/unifi.key)');
	await expect(perms).toContainText('own storage (kv)');
	await expect(d.getByTestId('drawer-secrets')).toContainText('unifi_key');
	await expect(d.getByTestId('drawer-calls')).toContainText('rules.refresh');
	await d.getByTestId('call-method').fill('list');
	await d.getByTestId('call-run').click();
	await expect(d.getByTestId('call-out')).toContainText('abs-desktop');
	expect(apiCalls.some((c) => c.method === 'POST' && c.path === '/plugins/devices/call/list')).toBe(true);
	await page.getByRole('button', { name: 'Close' }).click();

	// Hot hook scoped by zones + insights plugin call permission.
	await page.getByTestId('plugin-rebinding').click();
	await expect(page.getByTestId('drawer-permissions')).toContainText('runs response.post on every query for zones example.com, asdf.cafe');
	await page.getByRole('button', { name: 'Close' }).click();
	await page.getByTestId('plugin-insights').click();
	await expect(page.getByTestId('drawer-permissions')).toContainText('can call plugin devices.list');
});

test('plugins: install from OCI with explicit grants and hot-path warning', async ({ page, apiCalls }) => {
	await page.goto('/plugins');
	await page.getByTestId('install-btn').click();
	await page.getByTestId('oci-ref').fill('docker.io/evil/x:1');
	await page.getByTestId('fetch-btn').click();
	await expect(page.getByTestId('fetch-err')).toContainText('not in api.plugin_registries');
	await page.getByTestId('oci-ref').fill('ghcr.io/abs3ntdev/warren-plugin-hotprobe:0.1.0');
	await page.getByTestId('fetch-btn').click();
	const r = page.getByTestId('plugin-review');
	await expect(r.getByTestId('review-sha')).toHaveText('9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d');
	await expect(r.getByTestId('review-name')).toHaveValue('hotprobe');
	// Nothing pre-granted.
	await expect(r.getByTestId('hook-request.filter')).not.toBeChecked();
	await expect(r.getByTestId('cap-kv')).not.toBeChecked();
	await expect(r.getByTestId('review-permissions')).toContainText('nothing');
	await expect(r.getByTestId('hot-warning')).toHaveCount(0);
	await r.getByTestId('hook-request.block').check();
	await r.getByTestId('hook-control.call').check();
	await expect(r.getByTestId('hot-warning')).toBeVisible();
	await r.getByTestId('cap-net').fill('0.0.0.0:53');
	await expect(r.getByTestId('net-warning')).toBeVisible();
	await r.getByTestId('cap-net').fill('192.168.0.1:53');
	await r.getByTestId('cap-kv').check();
	await r.getByTestId('add-secret').click();
	await r.getByTestId('secret-key-0').fill('token');
	await r.getByTestId('secret-val-0').fill('secrets/probe.token');
	await expect(r.getByTestId('review-permissions')).toContainText('runs request.block on every query (DNS hot path)');
	await expect(r.getByTestId('review-permissions')).toContainText('can read secret token (file secrets/probe.token)');
	await r.getByTestId('review-submit').click();
	await expect(page.getByTestId('plugin-hotprobe')).toBeVisible();
	const inst = apiCalls.find((c) => c.method === 'POST' && c.path === '/plugins');
	expect(inst?.body).toMatchObject({
		plugin: {
			name: 'hotprobe',
			source: 'ghcr.io/abs3ntdev/warren-plugin-hotprobe:0.1.0',
			sha256: '9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d',
			hooks: { allow: ['request.block', 'control.call'] },
			capabilities: { allow_net: ['192.168.0.1:53'], kv: true, allow_http: [] },
			secrets: { token: { file: 'secrets/probe.token' } }
		}
	});
	expect((inst?.body as { hash: string }).hash).toBeTruthy();
});

test('plugins: upgrade shows permission diff and new sha', async ({ page, apiCalls }) => {
	await page.goto('/plugins');
	await page.getByTestId('plugin-rebinding').click();
	await page.getByTestId('upgrade-btn').click();
	await page.getByTestId('oci-ref').fill('ghcr.io/abs3ntdev/warren-plugin-rebinding:0.3.0');
	await page.getByTestId('fetch-btn').click();
	const r = page.getByTestId('plugin-review');
	await expect(r.getByTestId('hook-response.post')).toBeChecked();
	await r.getByTestId('hook-control.call').check();
	await r.getByTestId('cap-kv').check();
	await r.getByTestId('review-submit').click();
	const diff = page.getByTestId('plugin-diff');
	await expect(diff.getByTestId('diff-new-sha')).toHaveText('1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d');
	await expect(diff.getByTestId('diff-added')).toContainText('own storage (kv)');
	await expect(diff.getByTestId('diff-added')).toContainText('answers API / CLI calls');
	await diff.getByTestId('diff-confirm').click();
	await expect(page.getByTestId('plugin-diff')).toHaveCount(0);
	expect(apiCalls.some((c) => c.method === 'PUT' && c.path === '/plugins/rebinding')).toBe(true);
});

test('plugins: disable and remove with confirm', async ({ page, apiCalls }) => {
	await page.goto('/plugins');
	await page.getByTestId('plugin-pangolin').click();
	await page.getByTestId('toggle-btn').click();
	await expect(page.getByTestId('state-pangolin')).toHaveText('disabled');
	expect(apiCalls.find((c) => c.path === '/plugins/pangolin/enabled')?.body).toMatchObject({ enabled: false });

	await page.getByTestId('remove-btn').click();
	const c = page.getByTestId('remove-confirm');
	await expect(c.getByTestId('remove-confirm-btn')).toBeDisabled();
	await c.getByTestId('remove-name').fill('pangolin');
	await c.getByTestId('remove-data').check();
	await c.getByTestId('remove-confirm-btn').click();
	await expect(page.getByTestId('plugin-pangolin')).toHaveCount(0);
	const rm = apiCalls.find((x) => x.method === 'DELETE');
	expect(rm?.path).toMatch(/^\/plugins\/pangolin\?delete_data=1&hash=/);
});

test('plugins: read role sees no write controls and only allowlisted methods', async ({ page }) => {
	await page.addInitScript(() => localStorage.setItem('warren.token', 'mock.read.cmVhZA==.1'));
	await page.goto('/plugins');
	await expect(page.getByTestId('install-btn')).toHaveCount(0);
	await page.getByTestId('plugin-devices').click();
	await expect(page.getByTestId('toggle-btn')).toHaveCount(0);
	await expect(page.getByTestId('call-method').locator('option', { hasText: 'stats' })).toHaveCount(1);
	await expect(page.getByTestId('call-method').locator('option', { hasText: 'label' })).toHaveCount(0);
});
