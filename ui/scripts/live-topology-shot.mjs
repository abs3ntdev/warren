// Screenshot /topology against a real warren (no mock). Token from WARREN_TOKEN (never printed).
// Usage: WARREN_API=http://127.0.0.1:18053 WARREN_TOKEN=... node scripts/live-topology-shot.mjs out-prefix
import { chromium } from '@playwright/test';
import { createServer, request } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { extname, join } from 'node:path';

const root = new URL('../build/', import.meta.url).pathname;
const api = new URL(process.env.WARREN_API ?? 'http://127.0.0.1:8053');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
const server = createServer(async (req, res) => {
	if (req.url.startsWith('/api/')) {
		const p = request({ host: api.hostname, port: api.port, path: req.url, method: req.method, headers: req.headers }, (r) => {
			res.writeHead(r.statusCode, r.headers);
			r.pipe(res);
		});
		req.pipe(p);
		return;
	}
	let p = join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname));
	if (!existsSync(p) || (await stat(p)).isDirectory()) p = join(root, 'index.html');
	res.setHeader('Content-Type', types[extname(p)] ?? 'application/octet-stream');
	res.end(await readFile(p));
}).listen(0);
const base = `http://127.0.0.1:${server.address().port}`;
const exe = process.env.CHROMIUM ?? (existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
const browser = await chromium.launch({ executablePath: exe });
const out = process.argv[2] ?? 'topology-live';
for (const [name, w, h, mobile] of [['desktop', 1280, 800, false], ['mobile', 393, 851, true], ...(process.env.TOPO_TALL ? [['tall', 1400, 2600, false]] : [])]) {
	const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: mobile ? 2 : 1, isMobile: mobile, hasTouch: mobile });
	await page.addInitScript((t) => {
		localStorage.setItem('warren.token', t);
		localStorage.setItem('warren.mock', '0');
	}, process.env.WARREN_TOKEN ?? '');
	await page.goto(`${base}/topology`);
	await page.locator('[data-node="acl"]').waitFor();
	await page.waitForTimeout(Number(process.env.TOPO_WAIT ?? 1500));
	const px = await page.locator('[data-node="acl"] [data-label="title"]').evaluate((el) => (parseFloat(getComputedStyle(el).fontSize) * el.getBoundingClientRect().height) / el.offsetHeight);
	const nodes = await page.locator('[data-node]').count();
	if (process.env.TOPO_DEBUG) console.log(await page.evaluate(() => [document.querySelector('.svelte-flow__viewport')?.getAttribute('style'), Math.max(...[...document.querySelectorAll('.svelte-flow__node')].map((n) => n.getBoundingClientRect().right)), Math.min(...[...document.querySelectorAll('.svelte-flow__node')].map((n) => n.getBoundingClientRect().left)), JSON.stringify(document.querySelector('[data-testid=topo-svg]').getBoundingClientRect())]));
	await page.screenshot({ path: `${out}-${name}.png`, fullPage: mobile });
	if (process.env.TOPO_HOVER && !mobile) {
		await page.locator(`[data-node="${process.env.TOPO_HOVER}"]`).hover();
		await page.waitForTimeout(400);
		await page.screenshot({ path: `${out}-${name}-hover.png` });
	}
	console.log(`${name}: ${nodes} nodes, acl title ${px.toFixed(1)}px on screen -> ${out}-${name}.png`);
}
await browser.close();
server.close();
