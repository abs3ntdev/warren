import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

// SPA: every route falls back to index.html; warren serves `build/` as static files.
export default defineConfig({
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
