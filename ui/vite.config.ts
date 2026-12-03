import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

// Build identity baked into the bundle (compared with the server's `/status` for the drift
// banner). `WARREN_GIT_SHA` overrides (CI / Docker without .git); otherwise ask git.
function gitSha(): string {
	if (process.env.WARREN_GIT_SHA) return process.env.WARREN_GIT_SHA.slice(0, 12);
	try {
		return execSync('git rev-parse --short=12 HEAD', { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || 'unknown';
	} catch {
		return 'unknown';
	}
}
// The server crate version (UI and server ship from one repo; the UI's own package.json is private).
function serverVersion(): string {
	try {
		return /^version\s*=\s*"([^"]+)"/m.exec(readFileSync(new URL('../Cargo.toml', import.meta.url), 'utf8'))?.[1] ?? 'unknown';
	} catch {
		return 'unknown';
	}
}

// SPA: every route falls back to index.html; warren serves `build/` as static files.
export default defineConfig({
	define: {
		__WARREN_UI_COMMIT__: JSON.stringify(gitSha()),
		__WARREN_UI_VERSION__: JSON.stringify(serverVersion())
	},
	plugins: [
		tailwindcss(),
		sveltekit({
			adapter: adapter({ pages: process.env.UI_OUT ?? 'build', assets: process.env.UI_OUT ?? 'build', fallback: 'index.html', strict: true }),
			paths: { relative: false }
		})
	],
	server: {
		// `WARREN_API=http://127.0.0.1:8053 pnpm dev` proxies to a real server (VITE_MOCK=0).
		proxy: process.env.WARREN_API ? { '/api': process.env.WARREN_API } : undefined
	}
});
