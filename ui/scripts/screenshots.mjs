// Screenshot the built app (mock API) into docs/. Usage: pnpm build && pnpm screenshots
// Needs a Chromium: CHROMIUM=/path/to/chrome, else playwright's bundled one or /usr/bin/chromium.
import { chromium } from '@playwright/test';
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { extname, join } from 'node:path';

const root = new URL('../build/', import.meta.url).pathname;
const out = new URL('../docs/', import.meta.url).pathname;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };

const server = createServer(async (req, res) => {
	let p = join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname));
	if (!existsSync(p) || (await stat(p)).isDirectory()) p = join(root, 'index.html');
	res.setHeader('Content-Type', types[extname(p)] ?? 'application/octet-stream');
	res.end(await readFile(p));
}).listen(0);
const base = `http://127.0.0.1:${server.address().port}`;

const exe = process.env.CHROMIUM ?? (existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
const browser = await chromium.launch({ executablePath: exe });
const shots = [
	['dashboard', '/', 1440, 1000],
	['querylog', '/querylog', 1440, 1000],
	['devices', '/devices', 1440, 800],
	['device', '/devices/192.168.0.57', 1440, 1000],
	['groups', '/groups', 1440, 1000],
	['blocklists', '/blocklists', 1440, 900],
	['rewrites', '/rewrites', 1440, 900],
	['upstreams', '/upstreams', 1440, 900],
	['settings', '/settings', 1440, 900],
	['mobile-dashboard', '/', 390, 844],
	['mobile-querylog', '/querylog', 390, 844]
];
for (const [name, path, w, h] of shots) {
	const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: w < 500 ? 2 : 1 });
	await page.addInitScript(() => localStorage.setItem('warren.token', 'mock.demo'));
	await page.goto(base + path);
	await page.waitForLoadState('networkidle');
	await page.waitForTimeout(900);
	if (name === 'querylog') {
		await page.locator('main button.grid').filter({ hasText: 'blocked' }).first().click();
		await page.waitForTimeout(600);
	}
	await page.screenshot({ path: `${out}${name}.png` });
	await page.close();
	console.log(`docs/${name}.png`);
}
await browser.close();
server.close();
