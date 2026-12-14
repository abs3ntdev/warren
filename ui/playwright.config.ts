import { defineConfig, devices } from '@playwright/test';
import { existsSync } from 'node:fs';
import { createHash } from 'node:crypto';

// Smoke tests against the built app with the in-browser mock API (no warren needed).
// Locally a system Chromium is used when present; CI installs Playwright's own.
const exe = process.env.CHROMIUM ?? (!process.env.CI && existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);

// PW_PORT lets parallel worktrees each run their own preview server. Default: a port derived
// from this checkout's path, never reused: with a shared fixed port (4173) and
// reuseExistingServer, a run could silently test another worktree's stale preview build.
const port = Number(process.env.PW_PORT ?? 20000 + (createHash('sha1').update(import.meta.dirname).digest().readUInt16BE(0) % 10000));

export default defineConfig({
	testDir: 'e2e',
	fullyParallel: true,
	forbidOnly: !!process.env.CI,
	retries: process.env.CI ? 1 : 0,
	reporter: process.env.CI ? [['github'], ['list']] : 'list',
	use: {
		baseURL: `http://127.0.0.1:${port}`,
		trace: 'retain-on-failure',
		launchOptions: exe ? { executablePath: exe } : {}
	},
	projects: [
		{ name: 'desktop', use: { ...devices['Desktop Chrome'] } },
		{ name: 'mobile', use: { ...devices['Pixel 7'] }, testMatch: /(plugins|pages|devsort-latency|analytics|clients|upstream-failures|cache|connect|bypass|ops|dns-settings|dns-workbench|backups|diagnostics)\.spec/ }
	],
	webServer: {
		// Mock build in its own dir so the deployable `build/` (real API) is never overwritten.
		command: `VITE_MOCK=1 UI_OUT=build-e2e pnpm build && UI_OUT=build-e2e pnpm preview --outDir build-e2e --host 127.0.0.1 --port ${port} --strictPort`,
		timeout: 180_000,
		url: `http://127.0.0.1:${port}`,
		reuseExistingServer: false
	}
});
