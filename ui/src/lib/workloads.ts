import { api, mockEnabled } from './api';

// The resolver always exports the counter, but only exposes the gauge when
// adaptive TTL is enabled. A missing scrape is not evidence it is off.
export async function adaptiveTtl() {
	if (mockEnabled()) return null;
	const response = await fetch('/metrics', { cache: 'no-store', signal: AbortSignal.timeout(8000) });
	if (!response.ok) return null;
	const text = await response.text();
	const extended = /^warren_blocked_ttl_extended_total (\d+)$/m.exec(text);
	const hot = /^warren_blocked_ttl_hot_pairs (\d+)$/m.exec(text);
	return extended ? { extended: Number(extended[1]), hot: hot ? Number(hot[1]) : null } : null;
}

interface Pair {
	client: string;
	name: string;
	count: number;
	eligible: number;
	latest: string;
}

export async function repeatBlocks(client: string, includeSystem: boolean, signal: AbortSignal) {
	const until = Date.now();
	const since = until - 3600_000;
	const pairs = new Map<string, Pair>();
	let cursor: string | undefined;
	let scanned = 0;
	// Bound work even for a server in a retry storm. Keep the same time window
	// across pages and aggregate by observed IP, never by a display name.
	for (let i = 0; i < 5; i++) {
		const result = await api.search({ client, since, until, result: 'blocked', system: includeSystem ? 'include' : 'exclude', limit: 1000, cursor });
		signal.throwIfAborted();
		for (const row of result.rows) {
			if (row.result !== 'blocked' || !row.client || !row.name) continue;
			const name = row.name.toLowerCase().replace(/\.$/, '');
			const key = `${row.client}/${name}`;
			const pair = pairs.get(key) ?? { client: row.client, name, count: 0, eligible: 0, latest: row.ts };
			pair.count++;
			// Match the log drain's adaptive counter, not every 'blocked' result.
			if (row.rcode === 3 && (row.stage === 'blocking' || row.stage === 'temp_rules')) pair.eligible++;
			pairs.set(key, pair);
			scanned++;
		}
		cursor = result.next_cursor ?? undefined;
		if (!cursor) break;
	}
	const repeated = [...pairs.values()].filter((p) => p.count > 1).sort((a, b) => b.count - a.count);
	return { repeated, scanned, partial: !!cursor, until };
}
