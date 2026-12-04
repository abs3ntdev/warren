import { defineConfig, devices } from '@playwright/test';
import { existsSync } from 'node:fs';

// Deliberately separate from the mock/Vite suite. This never builds or reuses a server.
const executablePath = process.env.CHROMIUM ?? (!process.env.CI && existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
export default defineConfig({
	testDir: './real-acceptance',
	fullyParallel: false,
	workers: 1,
	retries: 0,
	timeout: 90_000,
	expect: { timeout: 10_000 },
	forbidOnly: !!process.env.CI,
	outputDir: 'test-results/real',
	reporter: 'list',
	use: {
		...devices['Desktop Chrome'],
		viewport: { width: 1440, height: 1000 },
		actionTimeout: 10_000,
		navigationTimeout: 15_000,
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
		launchOptions: executablePath ? { executablePath } : {}
	}
});
