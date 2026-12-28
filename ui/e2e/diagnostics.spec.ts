import { test, expect } from './fixtures';
import { readiness } from '../src/lib/mock/resolution';

test('readiness distinguishes peer parity, open incidents, recovery and VRRP changes', async ({ page, apiCalls, isMobile }) => {
	await page.goto('/');
	if (isMobile) await page.getByRole('button', { name: 'Menu', exact: true }).click();
	await page.getByRole('navigation').getByRole('link', { name: 'Readiness' }).click();
	const current = page.getByRole('region', { name: 'Current health' });
	await expect(current).toContainText('Degraded');
	await expect(current).toContainText('1/4 upstreams failing');
	const parity = page.getByRole('region', { name: 'Peer parity' });
	await expect(parity.getByRole('listitem').filter({ hasText: 'Peer 1' })).toContainText('TTL only');
	await expect(parity.getByRole('listitem').filter({ hasText: 'Config drift' })).toContainText('Health unknown');
	const timeline = page.getByRole('region', { name: 'Incident timeline' }).getByRole('listitem');
	await expect(timeline.filter({ hasText: 'Configuration drift' })).toContainText('Open');
	const burst = timeline.filter({ hasText: 'SERVFAIL burst' });
	await expect(burst).toContainText('9 domains · 4 clients (partial log sample)');
	await expect(burst).toContainText('Recovered');
	const transition = timeline.filter({ hasText: 'VRRP transition' });
	await expect(transition).toContainText('BACKUP → MASTER');
	await expect(transition).not.toContainText('Recovered');
	expect(apiCalls.some((c) => c.method === 'GET' && c.path === '/readiness')).toBe(true);
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

	// A failed refresh must not leave the last verdict looking current.
	await page.route('**/api/v1/readiness', (route) => route.fulfill({ status: 404, json: {} }));
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('button', { name: 'Refresh', exact: true }).click();
	await expect(page.getByText(/Readiness unavailable/)).toBeVisible();
	await expect(current).toHaveCount(0);
});

test('disabled parity and unavailable log counts do not imply a match or zero affected clients', async ({ page, apiCalls: _ }) => {
	await page.goto('/readiness');
	await expect(page.getByText('Degraded', { exact: true })).toBeVisible();
	const report = readiness();
	report.status = 'disabled';
	report.parity = { status: 'disabled', peers: [], checked_at_ms: null, patterns: null, wildcards: null };
	Object.assign(report.current, { parity: 'disabled', peers_checked: 0, peers_drifted: 0 });
	report.current.health = { providers: 0, providers_unhealthy: 0, upstreams: 0, upstreams_failing: 0, all_down: false, max_latency_ms: null, max_error_rate: null };
	report.incidents = report.incidents.filter((i) => i.kind === 'servfail_burst');
	report.incidents[0].context.affected = null;
	await page.route('**/api/v1/readiness', (route) => route.fulfill({ json: report }));
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('button', { name: 'Refresh', exact: true }).click();
	await expect(page.getByRole('region', { name: 'Peer parity' })).toContainText('Peer comparison is disabled');
	const current = page.getByRole('region', { name: 'Current health' });
	await expect(current).toContainText('No upstreams reported');
	await expect(current).toContainText('Peak latency –');
	await expect(page.getByRole('region', { name: 'Incident timeline' })).toContainText('Affected counts unavailable');
});

test('readiness separates current retry counts and missing peers from a recovered retry storm', async ({ page, apiCalls: _ }) => {
	await page.goto('/readiness');
	await expect(page.getByText('Degraded', { exact: true })).toBeVisible();
	const report = readiness();
	const burst = report.incidents.find((i) => i.kind === 'servfail_burst')!;
	report.parity = { status: 'disabled', peers: [], checked_at_ms: null, patterns: null, wildcards: null };
	report.current = { ...report.current, missing_peers: true, peers_checked: 0, peers_drifted: 0, parity: 'disabled',
		retry: { qps: 18.8, repeated_pairs: null, clients: null, timeout_pct: null, suppressed: 0, coalesced: 3, outage: false } };
	report.incidents = [
		{ kind: 'missing_peers', context: report.current, started_at_ms: report.current.sampled_at_ms, recovered_at_ms: null, previous_vrrp: null },
		{ ...burst, kind: 'retry_storm', context: { ...burst.context,
			retry: { qps: 121.4, repeated_pairs: 6, clients: 4, timeout_pct: 62.5, suppressed: 21, coalesced: 9, outage: true } } }
	];
	await page.route('**/api/v1/readiness', (r) => r.fulfill({ json: report }));
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	await page.getByRole('button', { name: 'Refresh', exact: true }).click();
	const current = page.getByRole('region', { name: 'Current health' });
	await expect(current).toContainText(/18\.8 QPS.*0 suppressed.*3 coalesced/);
	await expect(current).not.toContainText(/0 clients|0 repeated|timeouts|outage/i);
	await expect(page.getByRole('region', { name: 'Peer parity' })).toContainText('local.jsonc');
	const timeline = page.getByRole('region', { name: 'Incident timeline' }).getByRole('listitem');
	await expect(timeline.filter({ hasText: 'Missing peers' })).toContainText('Open');
	const storm = timeline.filter({ hasText: 'Retry storm' });
	await expect(storm).toContainText(/121\.4 QPS.*21 suppressed.*9 coalesced/);
	await expect(storm).toContainText(/6 repeated.*4 clients.*partial log sample/);
	await expect(storm).toContainText('62.5%');
	await expect(storm).toContainText(/outage/i);
	await expect(storm).toContainText('Recovered');
});

test('race cost counts dispatches, not failures; winning times are already averages', async ({ page, apiCalls }) => {
	await page.goto('/upstreams');
	const panel = page.getByRole('region', { name: 'Upstream efficiency' });
	await expect(panel).toContainText('2.00 attempts per win · 1,000 non-winning attempts');
	const winner = panel.getByRole('row').filter({ hasText: '9.9.9.9' });
	await expect(winner.getByRole('cell')).toHaveText(['840', '630', '75.0%', '12.40 ms']);
	await expect(panel.getByRole('row').filter({ hasText: '9.9.9.10' }).getByRole('cell')).toHaveText(['60', '0', '0.0%', '–']);
	await expect(panel).toContainText('timeout 14');
	await expect(panel).toContainText('DNSSEC validation 4');
	expect(apiCalls.some((c) => c.method === 'GET' && c.path === '/resolution-diagnostics')).toBe(true);
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('served stale ages are disjoint, including the unbounded tail; predictive hits can repeat', async ({ page, apiCalls: _ }) => {
	await page.goto('/cache');
	const panel = page.getByRole('region', { name: 'Cache diagnostics' });
	await expect(panel).toContainText('Mean 2400.0 seconds');
	await expect(panel.getByRole('listitem').filter({ hasText: '2–10s' })).toHaveText(/13$/);
	await expect(panel.getByRole('listitem').filter({ hasText: '>86400s' })).toHaveText(/s\s*1$/);
	await expect(panel.getByRole('link', { name: 'assets.example.net' })).toHaveAttribute('href', '/querylog?domain=assets.example.net');
	await expect(panel).toContainText('93 succeeded · 7 failed · 93.0% success');
	await expect(panel).toContainText('1.50 hits per prefetch');
	await expect(panel).toContainText('11 unused');
	expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

	await page.route('**/api/v1/cache?*', (route) => route.fulfill({ json: { enabled: true, entries: [], total: 0, matched: 0, stale: 0, negative: 0 } }));
	await page.route('**/api/v1/resolution-diagnostics', (route) => route.fulfill({ status: 404, json: {} }));
	await page.route('**/api/v1/resolution-diagnostics', (route) => route.fulfill({ json: {
		cache: { fresh: 0, stale: 0, misses: 0, stale_age: [], stale_age_sum_secs: 0, top_stale: [], refresh_ok: 0, refresh_failed: 0, predictive_prefetch: 0, predictive_hits: 0, predictive_unused: 0 }
	} }), { times: 1 });
	await page.evaluate(() => localStorage.setItem('warren.mock', '0'));
	const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
	await refresh.click();
	await expect(panel).toContainText('No stale answers served');
	await expect(panel).not.toContainText(/NaN|Infinity|hits per prefetch|% success/);
	await refresh.click();
	await expect(page.getByText(/Cache diagnostics unavailable/)).toBeVisible();
	await expect(page.getByRole('region', { name: 'Cached DNS records' })).toContainText('The cache is empty');
});
