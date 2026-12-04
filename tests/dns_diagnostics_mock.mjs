// Run with Node's built-in TypeScript support: node --test tests/dns_diagnostics_mock.mjs
// Tests the dedicated demo contract without rebuilding or modifying the shared UI bundle.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diagnosticsMock } from '../ui/src/lib/mock/diagnostics.ts';

const request = (body) => new Request('http://demo.invalid/api/v1/diagnostics/dns', {
	method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' }
});
const probe = (extra = {}) => ({ name: 'example.com', record_type: 'A', target: 'udp://192.0.2.53:53', timeout_ms: 3000, ...extra });
const call = (body, role = 'admin') => diagnosticsMock('POST', '/diagnostics/dns', request(body), role);

test('demo dispatch exposes resolver choices without sending network requests', async () => {
	assert.equal(await diagnosticsMock('GET', '/unrelated', new Request('http://demo.invalid'), 'admin'), null);
	const response = await diagnosticsMock('GET', '/diagnostics/dns', new Request('http://demo.invalid'), 'read');
	assert.equal(response.status, 200);
	const metadata = await response.json();
	assert.equal(metadata.query_requires_admin, true);
	assert.ok(metadata.targets.some((t) => t.target.startsWith('tls://')));
	assert.ok(metadata.targets.some((t) => t.id.startsWith('local-')));
	assert.match(metadata.note, /no network queries/);
});

test('demo root replies, empty replies and failures remain explicitly simulated', async () => {
	const root = await (await call(probe({ name: '.', record_type: 'NS' }))).json();
	assert.equal(root.name, '.');
	assert.equal(root.answer[0].record_type, 'NS');
	assert.equal(root.answer[0].data, 'a.root-servers.net.');
	assert.equal(root.answer[0].ttl, 300);
	assert.match(root.transport_note, /Demo response, no network query/);
	assert.match(root.transport_note, /bypassed/);
	const local = await (await call(probe({ target: 'tcp://127.0.0.1:53' }))).json();
	assert.match(local.transport_note, /routing, blocking and cache apply/);
	const negative = await (await call(probe({ name: 'missing.example.com' }))).json();
	assert.equal(negative.ok, true);
	assert.equal(negative.rcode, 'NXDOMAIN');
	assert.deepEqual(negative.answer, []);
	assert.equal(negative.authority[0].record_type, 'SOA');
	const timeout = await (await call(probe({ name: 'timeout.example.com' }))).json();
	assert.equal(timeout.ok, false);
	assert.equal(timeout.error.code, 'timeout');
	assert.equal(timeout.rcode, null);
	assert.deepEqual(timeout.answer, []);
});

test('demo rejects unauthorized probes and invalid request shapes before producing answers', async () => {
	assert.equal((await call(probe(), 'read')).status, 403);
	for (const bad of [{ name: '' }, { name: '..' }, { name: 'https://example.com' }, { record_type: 'AXFR' }, { target: 'tcp://127.0.0.1:22' }, { target: 'udp://localhost:53' }, { target: 'udp://0.0.0.0:53' }, { target: 'tls://192.0.2.53:853' }, { timeout_ms: 10001 }, { unexpected: true }]) {
		assert.equal((await call(probe(bad))).status, 400, JSON.stringify(bad));
	}
	const body = new Request('http://demo.invalid', { method: 'POST', body: ' '.repeat(4097) });
	assert.equal((await diagnosticsMock('POST', '/diagnostics/dns', body, 'admin')).status, 413);
});
