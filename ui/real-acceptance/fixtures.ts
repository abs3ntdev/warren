import { test as base, expect } from '@playwright/test';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { once } from 'node:events';

async function freePort() {
	const server = createServer();
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	const port = (server.address() as { port: number }).port;
	await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
	return port;
}

export const initialRewrite = {
	name: 'fixture.test', answer: ['192.0.2.10', '192.0.2.11'], ttl: 61,
	views: ['office'], answers: { office: ['192.0.2.12', '192.0.2.13'], guest: '192.0.2.14' }
};

export class RealServer {
	private process?: ChildProcess;
	private logs = '';
	private upstream = createSocket('udp4');
	requests = 0;
	base = '';
	policyPath = '';
	localPath = '';
	local = '';
	dnsPort = 0;
	readonly token = 'disposable-local-browser-token';
	constructor(readonly dir: string) {}

	async start() {
		this.upstream.on('message', (query, peer) => {
			this.requests++;
			let end = 12;
			while (end < query.length && query[end]) end += query[end] + 1;
			end += 5;
			const header = Buffer.from(query.subarray(0, 12));
			header.writeUInt16BE(0x8180, 2);
			header.writeUInt16BE(1, 4);
			header.writeUInt16BE(1, 6);
			header.writeUInt16BE(0, 8);
			header.writeUInt16BE(0, 10);
			const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 37, 0, 4, 192, 0, 2, 80]);
			this.upstream.send(Buffer.concat([header, query.subarray(12, end), answer]), peer.port, peer.address);
		});
		this.upstream.bind(0, '127.0.0.1');
		await once(this.upstream, 'listening');
		const httpPort = await freePort();
		this.dnsPort = await freePort();
		this.base = `http://127.0.0.1:${httpPort}`;
		this.policyPath = join(this.dir, '10-policy.jsonc');
		this.localPath = join(this.dir, 'local.jsonc');
		await writeFile(this.policyPath, '// preserve policy comment\n' + JSON.stringify({
			upstream: { servers: [`udp://127.0.0.1:${this.upstream.address().port}`], timeout_ms: 500, dnssec_check: { enabled: false } },
			rebinding: { enabled: false }, cache: { persist: false },
			blocking: { groups: [{ name: 'default', clients: ['127.0.0.1/32'] }] },
			views: [{ name: 'office', clients: ['127.0.0.1/32'], providers: ['static'] }, { name: 'guest', clients: ['192.0.2.0/24'] }],
			rewrites: [initialRewrite]
		}, null, 2) + '\n');
		await writeFile(join(this.dir, 'admin.token'), this.token, { mode: 0o600 });
		this.local = '// preserve local identity\n' + JSON.stringify({
			server: { listen: [`127.0.0.1:${this.dnsPort}`], http_listen: `127.0.0.1:${httpPort}`, state_dir: join(this.dir, 'state'), control_socket: join(this.dir, 'control.sock') },
			api: { tokens: [{ name: 'admin', role: 'admin', secret: { file: 'admin.token' } }] }
		}, null, 2) + '\n';
		await writeFile(this.localPath, this.local);
		const binary = resolve(process.env.WARREN_REAL_BINARY ?? '../target/debug/warren');
		this.process = spawn(binary, ['-c', this.dir, 'serve'], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WARREN_CONFIG: this.dir, WARREN_SOCKET: join(this.dir, 'control.sock'), RUST_LOG: 'warn' } });
		this.process.stdout?.on('data', chunk => { this.logs += chunk; });
		this.process.stderr?.on('data', chunk => { this.logs += chunk; });
		let startupError: Error | undefined;
		this.process.on('error', error => { startupError = error; });
		await expect.poll(async () => {
			if (startupError) throw startupError;
			if (this.process?.exitCode !== null) throw new Error(`Real server exited: ${this.logs}`);
			return fetch(this.base + '/health', { signal: AbortSignal.timeout(1000) }).then(r => r.status).catch(() => 0);
		}, { timeout: 15_000, message: 'Prebuilt real Warren binary must start' }).toBe(200);
	}

	async api(path: string, method = 'GET', body?: unknown) {
		const response = await fetch(this.base + '/api/v1' + path, {
			method, headers: { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json' },
			body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(5000)
		});
		expect(response.ok, `${method} ${path}: ${await response.clone().text()}`).toBe(true);
		return response.json();
	}

	async query(name = 'fixture.test') {
		const socket = createSocket('udp4');
		const question = Buffer.concat(name.split('.').map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])));
		const header = Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
		try {
			return await new Promise<Buffer>((resolve, reject) => {
				const timer = setTimeout(() => reject(new Error('Local DNS query timed out')), 3000);
				socket.once('error', error => { clearTimeout(timer); reject(error); });
				socket.once('message', reply => { clearTimeout(timer); resolve(reply); });
				socket.send(Buffer.concat([header, question, Buffer.from([0, 0, 1, 0, 1])]), this.dnsPort, '127.0.0.1');
			});
		} finally { socket.close(); }
	}

	async setUi(enabled: boolean) {
		const local = JSON.parse(this.local.slice(this.local.indexOf('{')));
		local.api.ui = enabled;
		await writeFile(this.localPath, '// preserve local identity\n' + JSON.stringify(local, null, 2) + '\n');
		this.process!.kill('SIGHUP');
		await expect.poll(() => fetch(this.base + '/', { signal: AbortSignal.timeout(2000) }).then(r => r.status)).toBe(enabled ? 200 : 404);
	}

	async close() {
		if (this.process?.pid && this.process.exitCode === null) {
			const exited = once(this.process, 'exit');
			this.process.kill('SIGTERM');
			let timer: ReturnType<typeof setTimeout> | undefined;
			await Promise.race([exited, new Promise<void>(resolve => { timer = setTimeout(resolve, 3000); })]);
			clearTimeout(timer);
			if (this.process.exitCode === null) { this.process.kill('SIGKILL'); await exited; }
		}
		try { this.upstream.close(); } catch { /* Startup may fail before bind. */ }
		await writeFile(join(this.dir, 'server.log'), this.logs);
	}
}

export const test = base.extend<{ real: RealServer }>({
	real: async ({ page }, use, testInfo) => {
		const dir = await mkdtemp(join(tmpdir(), 'warren-real-'));
		const real = new RealServer(dir);
		try {
			await real.start();
			await page.addInitScript(token => { localStorage.setItem('warren.token', token); localStorage.setItem('warren.mock', '0'); }, real.token);
			// Fail closed on accidental external browser requests, without mocking any API.
			await page.route('**/*', route => new URL(route.request().url()).origin === real.base ? route.continue() : route.abort());
			await use(real);
		} finally {
			try {
				await real.close();
				await testInfo.attach('real-server.log', { body: await readFile(join(dir, 'server.log')), contentType: 'text/plain' });
			} finally {
				await rm(dir, { recursive: true, force: true });
			}
		}
	}
});
export { expect };
