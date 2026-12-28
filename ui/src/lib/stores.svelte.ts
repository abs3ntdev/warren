import { api, getToken, setToken, onAuthLost } from './api';
import type { AuthMethod, ClientAttribution, Device, Role, SyncStatus } from './types';

/** Session + small shared caches (device names for IP labels). */
class AppState {
	authed = $state(!!getToken());
	user = $state<string | null>(null);
	role = $state<Role | null>(null);
	method = $state<AuthMethod | null>(null);
	devices = $state<Device[]>([]);
	sync = $state.raw<SyncStatus | null>(null);
	#syncRequest = 0;
	/** Docker client attribution (container / bridge gateway names by IP). */
	attribution = $state<Record<string, ClientAttribution>>({});
	toast = $state<{ text: string; kind: 'ok' | 'err' } | null>(null);
	/** Count `stats.system` traffic (health checks, the server itself) in stats and top lists. */
	includeSystem = $state(typeof localStorage !== 'undefined' && localStorage.getItem('warren.includeSystem') === '1');
	#toastTimer: ReturnType<typeof setTimeout> | undefined;

	constructor() {
		onAuthLost(() => {
			this.authed = false;
			this.user = this.role = this.method = null;
		});
		// A stored token (session or pasted static token): load its principal.
		if (this.authed) this.whoami();
	}

	async whoami() {
		const p = await api.me().catch(() => null);
		if (p) [this.user, this.role, this.method] = [p.user, p.role, p.method ?? null];
	}
	/** Use a static API token directly as the bearer (no session), verified through `/auth/me`. */
	async useToken(t: string) {
		setToken(t.trim());
		try {
			const p = await api.me();
			[this.user, this.role, this.method] = [p.user, p.role, p.method ?? 'token'];
			this.authed = true;
		} catch (e) {
			setToken(null);
			throw e;
		}
	}
	get isAdmin() {
		return this.role === 'admin';
	}
	get readOnly() {
		return this.role === 'read';
	}

	async login(u: string, p: string) {
		this.#session(await api.login(u, p));
	}
	/** After the OIDC redirect back to `/?oidc=ok`: exchange the hand-off cookie for the session. */
	async finishOidc() {
		this.#session(await api.oidcSession());
	}
	#session(s: { token: string; user: string; role: Role; method?: AuthMethod }) {
		setToken(s.token);
		this.user = s.user;
		this.role = s.role;
		this.method = s.method ?? null;
		this.authed = true;
	}
	async logout() {
		await api.logout().catch(() => {});
		setToken(null);
		this.authed = false;
		this.user = this.role = this.method = null;
	}
	// The sidebar and settings must show the same snapshot, including after a push or pull.
	async loadSync() {
		const request = ++this.#syncRequest;
		const status = this.authed ? await api.syncStatus().catch(() => null) : null;
		if (request === this.#syncRequest) this.sync = status;
	}
	async loadDevices() {
		this.devices = await api.devices().catch(() => this.devices);
	}
	async loadAttribution() {
		this.attribution = await api.clientAttribution().catch(() => this.attribution);
	}
	setIncludeSystem(v: boolean) {
		this.includeSystem = v;
		try {
			localStorage.setItem('warren.includeSystem', v ? '1' : '0');
		} catch {
			/* private mode */
		}
	}
	deviceName(ip: string): string | null {
		return this.devices.find((d) => d.ip === ip)?.name ?? this.attribution[ip]?.name ?? null;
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
