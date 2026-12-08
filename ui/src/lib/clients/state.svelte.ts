import { clientsApi, type Pause, type RuleResult } from './api';
import { app, errText } from '../stores.svelte';

/** Global pause state (shared by header button + banner) and an undo-able toast. */
class PauseStore {
	pause = $state<Pause | null>(null);
	now = $state(Date.now());
	#pollTimer: ReturnType<typeof setInterval> | undefined;
	#tickTimer: ReturnType<typeof setInterval> | undefined;
	#onVis: (() => void) | undefined;
	#started = false;

	#syncTick() {
		// Keep a 1s clock while visible so both global and per-client pause countdowns stay live.
		if (this.#started && !this.#tickTimer) {
			this.now = Date.now();
			this.#tickTimer = setInterval(() => {
				if (document.hidden) return;
				this.now = Date.now();
				if (this.pause && !this.pause.forever && this.pause.expires_at * 1000 <= this.now) {
					this.pause = null;
				}
			}, 1000);
		} else if (!this.#started && this.#tickTimer) {
			clearInterval(this.#tickTimer);
			this.#tickTimer = undefined;
		}
	}

	async load() {
		const res = await clientsApi.pause().catch(() => null);
		if (res) {
			this.pause = res.pause;
			this.#syncTick();
		}
	}
	start() {
		this.stop();
		this.#started = true;
		this.load();
		// Refresh every 15s while visible so pauses set elsewhere (CLI, peer, other tab) show up.
		this.#pollTimer = setInterval(() => {
			if (!document.hidden) this.load();
		}, 15_000);
		this.#onVis = () => {
			if (!document.hidden) {
				this.now = Date.now();
				if (this.pause && !this.pause.forever && this.pause.expires_at * 1000 <= this.now) {
					this.pause = null;
					this.#syncTick();
				}
				this.load();
			}
		};
		document.addEventListener('visibilitychange', this.#onVis);
		this.#syncTick();
	}
	stop() {
		this.#started = false;
		clearInterval(this.#pollTimer);
		clearInterval(this.#tickTimer);
		this.#pollTimer = undefined;
		this.#tickTimer = undefined;
		if (this.#onVis) {
			document.removeEventListener('visibilitychange', this.#onVis);
			this.#onVis = undefined;
		}
	}
	async set(ttl: number | null) {
		try {
			const r = await clientsApi.pauseAll(ttl);
			this.pause = r.pause;
			this.#syncTick();
			const bad = r.peers.filter((p) => !p.ok);
			app.notify(bad.length ? `Blocking paused here; peer sync failed: ${bad.map((p) => `${p.peer} (${p.error})`).join(', ')}` : `Blocking paused${r.peers.length ? ` on ${r.peers.length + 1} nodes` : ''}`, bad.length ? 'err' : 'ok');
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
	async resume() {
		try {
			this.pause = (await clientsApi.resumeAll()).pause;
			this.#syncTick();
			app.notify('Blocking resumed');
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
}
export const pauseStore = new PauseStore();

/** Toast with an Undo button (separate from `app.toast`, which has no actions). */
class UndoToast {
	item = $state<{ text: string; undo: () => Promise<void> } | null>(null);
	#t: ReturnType<typeof setTimeout> | undefined;
	show(text: string, undo: () => Promise<void>) {
		this.item = { text, undo };
		clearTimeout(this.#t);
		this.#t = setTimeout(() => (this.item = null), 8000);
	}
	async run() {
		const it = this.item;
		this.item = null;
		if (!it) return;
		try {
			await it.undo();
			app.notify('Undone');
		} catch (e) {
			app.notify(errText(e), 'err');
		}
	}
}
export const undoToast = new UndoToast();

export function describeRule(r: RuleResult, scopeLabel: string, ttl: number | null | undefined): string {
	const verb = r.action === 'allow' ? 'Allowed' : 'Blocked';
	const dur = r.kind === 'temp' && ttl ? ` for ${ttl >= 3600 ? `${ttl / 3600}h` : `${ttl / 60}m`}` : ' permanently';
	return `${verb} ${r.domain} ${scopeLabel}${dur}`;
}
