import { test as base, expect, type Request } from '@playwright/test';

/** Logged-in page (token pre-seeded) that records API calls the client makes. */
export const test = base.extend<{ apiCalls: { method: string; path: string; body: unknown }[] }>({
	apiCalls: async ({ page }, use) => {
		const calls: { method: string; path: string; body: unknown }[] = [];
		await page.exposeFunction('__apiCall', (method: string, path: string, body: string | null) => {
			calls.push({ method, path, body: body ? JSON.parse(body) : null });
		});
		await page.addInitScript(() => {
			localStorage.setItem('warren.token', 'mock.e2e');
			localStorage.setItem('warren.mock', '1');
			(window as unknown as { __warrenApiHook: (m: string, p: string, b: string | null) => void }).__warrenApiHook = (m, p, b) =>
				(window as unknown as { __apiCall: (m: string, p: string, b: string | null) => void }).__apiCall(m, p, b);
		});
		await use(calls);
	}
});
export { expect };
export type { Request };
