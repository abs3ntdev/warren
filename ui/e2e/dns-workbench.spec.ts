import { test, expect, type Page } from '@playwright/test';

const metadata = {
	targets: [{ id: 'upstream-0', label: 'Configured upstream 1', target: 'udp://127.0.0.1:15353' }, { id: 'local-0-tcp', label: 'This node (tcp)', target: 'tcp://127.0.0.1:53' }],
	types: ['A', 'AAAA', 'MX', 'TXT'], max_timeout_ms: 10000, max_concurrency: 8, query_requires_admin: true, note: 'Direct probes'
};
const answer = {
	ok: true, name: 'answer.test.', record_type: 'A', target: 'udp://127.0.0.1:15353', timeout_ms: 3000,
	elapsed_ms: 2.7, transport_note: 'UDP, with TCP fallback on truncated replies', error: null, rcode: 'NOERROR',
	flags: { aa: false, tc: false, rd: true, ra: true, ad: false, cd: false },
	answer: [{ name: 'answer.test.', record_type: 'A', class: 'IN', ttl: 37, data: '192.0.2.8' }],
	authority: [{ name: 'test.', record_type: 'NS', class: 'IN', ttl: 600, data: 'ns.test.' }],
	additional: [{ name: 'ns.test.', record_type: 'A', class: 'IN', ttl: 99, data: '192.0.2.53' }]
};

async function setup(page: Page, role = 'admin') {
	const calls: Record<string, unknown>[] = [];
	await page.addInitScript(() => { localStorage.setItem('warren.token', 'dns-browser-test'); localStorage.setItem('warren.mock', '0'); });
	await page.route('**/api/v1/**', async (route) => {
		const path = new URL(route.request().url()).pathname;
		let body: unknown;
		let status = 200;
		if (path.endsWith('/auth/me')) body = { user: 'test', role, method: 'token' };
		else if (path.endsWith('/diagnostics/dns')) {
			if (route.request().method() === 'POST') {
				const req = route.request().postDataJSON(); calls.push(req);
				body = { ...answer, ...req, name: `${req.name}.` };
			} else body = metadata;
		} else { status = 503; body = { error: { code: 'unavailable', message: 'Not used by workbench test' } }; }
		await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
	});
	return calls;
}

test('workbench sends only explicit queries and shows sections, TTLs and stale inputs on mobile', async ({ page }) => {
	await page.setViewportSize({ width: 390, height: 844 });
	const calls = await setup(page);
	await page.goto('/tools/dns');
	await expect(page.getByRole('heading', { name: 'No query sent' })).toBeVisible();
	await expect(page.getByRole('button', { name: 'Run query', exact: true })).toBeEnabled();
	expect(calls).toHaveLength(0);
	await page.getByLabel('Hostname', { exact: true }).fill('answer.test');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('192.0.2.8');
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('37');
	await expect(page.getByRole('region', { name: 'Authority', exact: true })).toContainText('ns.test.');
	await expect(page.getByRole('region', { name: 'Additional', exact: true })).toContainText('99');
	await expect(page.getByRole('region', { name: 'DNS response', exact: true })).toContainText('NOERROR');
	expect(calls).toEqual([{ name: 'answer.test', record_type: 'A', target: 'udp://127.0.0.1:15353', timeout_ms: 3000 }]);
	await page.getByLabel('Record type', { exact: true }).selectOption('AAAA');
	await expect(page.getByRole('status')).toContainText('Inputs changed');
	expect(calls).toHaveLength(1);
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('custom DoT query requires certificate name and failed requests retain previous reply', async ({ page }) => {
	const calls = await setup(page);
	await page.goto('/tools/dns');
	await page.getByLabel('Hostname', { exact: true }).fill('answer.test');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('192.0.2.8');
	await page.getByLabel('Resolver', { exact: true }).selectOption('custom');
	await page.getByLabel('Transport', { exact: true }).selectOption('tls');
	await expect(page.getByLabel('Port', { exact: true })).toHaveValue('853');
	await page.getByLabel('Resolver IP', { exact: true }).fill('2001:db8::53');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	expect(calls).toHaveLength(1);
	await page.getByLabel('TLS server name', { exact: true }).fill('dns.test');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect.poll(() => calls.length).toBe(2);
	expect(calls[1].target).toBe('tls://[2001:db8::53]:853#dns.test');
	await page.route('**/api/v1/diagnostics/dns', (route) => route.fulfill({ status: 429, contentType: 'application/json', body: JSON.stringify({ error: { code: 'diagnostics_busy', message: 'All diagnostic slots are busy. Try again.' } }) }));
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('alert')).toContainText('All diagnostic slots are busy');
	await expect(page.getByRole('alert')).toContainText('previous response remains');
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('192.0.2.8');
});

test('read principals can inspect targets but cannot run probes, and metadata errors can retry', async ({ page }) => {
	const calls = await setup(page, 'read');
	await page.route('**/api/v1/diagnostics/dns', async (route) => {
		await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: { code: 'unavailable', message: 'Targets unavailable' } }) });
	});
	await page.goto('/tools/dns');
	await expect(page.getByRole('alert')).toContainText('Targets unavailable');
	await page.unroute('**/api/v1/diagnostics/dns');
	await page.getByRole('button', { name: 'Retry targets' }).click();
	await expect(page.getByLabel('Resolver', { exact: true })).toBeEnabled();
	await expect(page.getByRole('status')).toContainText('Administrator permission');
	await expect(page.getByRole('button', { name: 'Run query', exact: true })).toBeDisabled();
	expect(calls).toHaveLength(0);
});

test('shared demo dispatch supports root queries and clearly labels simulated answers', async ({ page }) => {
	await page.addInitScript(() => {
		localStorage.setItem('warren.token', 'mock.e2e');
		localStorage.setItem('warren.mock', '1');
	});
	await page.goto('/tools/dns');
	await expect(page.getByRole('heading', { name: 'No query sent' })).toBeVisible();
	await page.getByLabel('Hostname', { exact: true }).fill('.');
	await page.getByLabel('Record type', { exact: true }).selectOption('NS');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('a.root-servers.net.');
	await expect(page.getByRole('region', { name: 'DNS response', exact: true })).toContainText('Demo response, no network query');
	await page.getByLabel('Hostname', { exact: true }).fill('missing.example.com');
	await page.getByRole('button', { name: 'Run query', exact: true }).click();
	await expect(page.getByRole('region', { name: 'DNS response', exact: true })).toContainText('NXDOMAIN');
	await expect(page.getByRole('region', { name: 'Answer', exact: true })).toContainText('No answer records');
});
