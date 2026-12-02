import { defineConfig, devices } from '@playwright/test';
import { existsSync } from 'node:fs';

// Smoke tests against the built app with the in-browser mock API (no warren needed).
// Locally a system Chromium is used when present; CI installs Playwright's own.
const exe = process.env.CHROMIUM ?? (!process.env.CI && existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);

export default defineConfig({
	testDir: 'e2e',
	fullyParallel: true,
	forbidOnly: !!process.env.CI,
	retries: process.env.CI ? 1 : 0,
	reporter: process.env.CI ? [['github'], ['list']] : 'list',
	use: {
		baseURL: 'http://127.0.0.1:4173',
		trace: 'retain-on-failure',
		launchOptions: exe ? { executablePath: exe } : {}
	},
	projects: [
		{ name: 'desktop', use: { ...devices['Desktop Chrome'] } },
		{ name: 'mobile', use: { ...devices['Pixel 7'] }, testMatch: /(pages|devsort-latency|upstream-failures)\.spec/ }
	],
	webServer: {
		command: 'pnpm preview --host 127.0.0.1 --port 4173 --strictPort',
		url: 'http://127.0.0.1:4173',
		reuseExistingServer: !process.env.CI
	}
});
