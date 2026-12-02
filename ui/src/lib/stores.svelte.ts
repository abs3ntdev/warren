import { api, getToken, setToken, onAuthLost } from './api';
import type { Device } from './types';

/** Session + small shared caches (device names for IP labels). */
class AppState {
	authed = $state(!!getToken());
	user = $state<string | null>(null);
	devices = $state<Device[]>([]);
	toast = $state<{ text: string; kind: 'ok' | 'err' } | null>(null);
	#toastTimer: ReturnType<typeof setTimeout> | undefined;

	constructor() {
		onAuthLost(() => {
			this.authed = false;
		});
	}

	async login(u: string, p: string) {
		const s = await api.login(u, p);
		setToken(s.token);
		this.user = s.user;
		this.authed = true;
	}
	async logout() {
		await api.logout().catch(() => {});
		setToken(null);
		this.authed = false;
	}
	async loadDevices() {
		this.devices = await api.devices().catch(() => this.devices);
	}
	deviceName(ip: string): string | null {
		return this.devices.find((d) => d.ip === ip)?.name ?? null;
	}
	notify(text: string, kind: 'ok' | 'err' = 'ok') {
		this.toast = { text, kind };
		clearTimeout(this.#toastTimer);
		this.#toastTimer = setTimeout(() => (this.toast = null), 3500);
	}
}

export const app = new AppState();

export function errText(e: unknown): string {
	return e instanceof Error ? e.message : String(e);
}
