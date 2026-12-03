declare global {
	namespace App {}
	/** Git commit the UI bundle was built from (vite `define`). */
	const __WARREN_UI_COMMIT__: string;
	/** Server crate version at UI build time. */
	const __WARREN_UI_VERSION__: string;
}
export {};
