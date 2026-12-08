import { BASE, getToken, handleUnauthorized, mockEnabled } from './api';
import type { QueryRow } from './types';

export interface StatusEvent {
	kind: string;
}

export interface ConnectEventsOptions {
	client?: string;
	blocked?: boolean;
	onQuery?: (row: QueryRow) => void;
	onStatus?: (status: StatusEvent) => void;
	onState?: (connected: boolean) => void;
}

const MIN_BACKOFF_MS = 2000;
const MAX_BACKOFF_MS = 30_000;

/**
 * Subscribe to the authenticated SSE live event stream (`GET /api/v1/events`).
 * Uses `fetch()` + `ReadableStream` so `Authorization: Bearer ...` headers work cleanly.
 * Automatically pauses while `document.hidden` is true, reconnects with exponential backoff
 * (2s..30s), and immediately returns a no-op unsubscribe function in mock mode.
 */
export function connectEvents(opts: ConnectEventsOptions): () => void {
	if (typeof window === 'undefined' || mockEnabled()) {
		opts.onState?.(false);
		return () => {};
	}

	const params = new URLSearchParams();
	if (opts.client) params.set('client', opts.client);
	if (opts.blocked) params.set('blocked', '1');
	const qs = params.toString();
	const url = `${BASE}/events${qs ? `?${qs}` : ''}`;

	let closed = false;
	let connected = false;
	let backoffMs = MIN_BACKOFF_MS;
	let ctrl: AbortController | null = null;
	let retryTimer: ReturnType<typeof setTimeout> | null = null;

	const setConnected = (next: boolean) => {
		if (connected !== next) {
			connected = next;
			opts.onState?.(next);
		}
	};

	const clearRetry = () => {
		if (retryTimer !== null) {
			clearTimeout(retryTimer);
			retryTimer = null;
		}
	};

	const dispatchBlock = (block: string) => {
		let eventName = 'message';
		const dataLines: string[] = [];
		for (const rawLine of block.split('\n')) {
			if (!rawLine || rawLine.startsWith(':')) continue;
			if (rawLine.startsWith('event:')) {
				eventName = rawLine.slice(6).trim();
			} else if (rawLine.startsWith('data:')) {
				dataLines.push(rawLine.slice(5).replace(/^ /, ''));
			}
		}
		if (!dataLines.length) return;
		let payload: unknown;
		try {
			payload = JSON.parse(dataLines.join('\n'));
		} catch {
			return;
		}
		if (eventName === 'query') {
			opts.onQuery?.(payload as QueryRow);
		} else if (eventName === 'status') {
			opts.onStatus?.(payload as StatusEvent);
		}
	};

	const scheduleReconnect = () => {
		if (closed || document.hidden) return;
		clearRetry();
		const delay = backoffMs;
		backoffMs = Math.min(backoffMs * 2, MAX_BACKOFF_MS);
		retryTimer = setTimeout(() => {
			retryTimer = null;
			void connect();
		}, delay);
	};

	const connect = async () => {
		if (closed || document.hidden) return;
		clearRetry();
		ctrl?.abort();
		const ac = new AbortController();
		ctrl = ac;
		const headers: Record<string, string> = { Accept: 'text/event-stream' };
		const tok = getToken();
		if (tok) headers.Authorization = `Bearer ${tok}`;

		try {
			const res = await fetch(url, { headers, signal: ac.signal, cache: 'no-store' });
			if (ac.signal.aborted || closed) return;
			if (res.status === 401) {
				setConnected(false);
				handleUnauthorized();
				closed = true;
				return;
			}
			if (!res.ok || !res.body) {
				setConnected(false);
				scheduleReconnect();
				return;
			}

			backoffMs = MIN_BACKOFF_MS;
			setConnected(true);

			const reader = res.body.getReader();
			const decoder = new TextDecoder('utf-8');
			let buffer = '';
			while (!closed && !ac.signal.aborted) {
				const { value, done } = await reader.read();
				if (done) break;
				buffer += decoder.decode(value, { stream: true }).replace(/\r\n?/g, '\n');
				let idx = buffer.indexOf('\n\n');
				while (idx !== -1) {
					const block = buffer.slice(0, idx);
					buffer = buffer.slice(idx + 2);
					dispatchBlock(block);
					idx = buffer.indexOf('\n\n');
				}
			}
			if (!closed && !ac.signal.aborted) {
				setConnected(false);
				scheduleReconnect();
			}
		} catch {
			if (!closed && !ac.signal.aborted) {
				setConnected(false);
				scheduleReconnect();
			}
		}
	};

	const onVisibility = () => {
		if (closed) return;
		if (document.hidden) {
			clearRetry();
			ctrl?.abort();
			ctrl = null;
			setConnected(false);
		} else {
			backoffMs = MIN_BACKOFF_MS;
			void connect();
		}
	};

	document.addEventListener('visibilitychange', onVisibility);
	if (!document.hidden) {
		void connect();
	}

	return () => {
		closed = true;
		clearRetry();
		ctrl?.abort();
		ctrl = null;
		document.removeEventListener('visibilitychange', onVisibility);
		setConnected(false);
	};
}
