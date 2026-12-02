// Mock of the analytics endpoints, in the exact pg-querylog / insights wire shapes
// (verified against the live server; see docs/API.md "Analytics"). Long-range series are
// synthesized deterministically; new domains are derived from the mock query rows plus a
// synthetic IoT burst so the burst flag has something to show.
import type { Anomalies, NewDomain, NewDomains, Trends, UpstreamHistory } from '../analytics';
import type { QueryRow } from '../types';
import { devices, upstreamLabels } from './index';

type Row = QueryRow & { tsMs: number };

const DAY = 864e5;
const HOUR = 36e5;
let s = 0xa11a;
const rnd = () => ((s = (s * 1664525 + 1013904223) >>> 0), s / 0x100000000);
const reset = () => (s = 0xa11a);
const r2 = (n: number) => Math.round(n * 100) / 100;
const rangeMs = (r: string | null, d: string) => {
	const v = r ?? d;
	const n = parseInt(v, 10);
	return n * ({ h: HOUR, d: DAY, w: 7 * DAY } as Record<string, number>)[v.slice(-1)];
};

const clients = devices.map((d) => d.ip);
const domains = ['apple.com', 'icloud.com', 'googlevideo.com', 'netflix.com', 'roblox.com', 'doubleclick.net', 'spotify.com', 'tiktokv.com', 'github.com', 'discord.gg', 'steamcontent.com', 'amazonaws.com'];

export function trends(p: URLSearchParams): Trends {
	reset();
	const bucket = (p.get('bucket') ?? 'day') as 'day' | 'week';
	if (!['day', 'week'].includes(bucket)) throw new Error(`bucket must be one of ["day", "week"], got "${bucket}"`);
	const range = p.get('range') ?? '7d';
	const until = Date.now();
	const since = until - rangeMs(range, '7d');
	const step = bucket === 'day' ? DAY : 7 * DAY;
	const start = Math.floor(since / step) * step;
	const series: Trends['series'] = [];
	for (let t = start; t < until; t += step) {
		const k = bucket === 'day' ? 1 : 7;
		const total = Math.round((38000 + 9000 * Math.sin(t / (3 * DAY)) + rnd() * 4000) * k);
		const blocked = Math.round(total * (0.14 + rnd() * 0.05));
		const cached = Math.round(total * (0.52 + rnd() * 0.08));
		const error = Math.round(total * 0.002);
		const rewrite = Math.round(total * 0.04);
		series.push({ t, total, blocked, cached, error, rewrite, blocked_pct: r2((blocked * 100) / total), cache_pct: r2((cached * 100) / total), clients: 9 + Math.floor(rnd() * 4), domains: Math.round((2100 + rnd() * 400) * Math.sqrt(k)) });
	}
	const sum = (k: 'total' | 'blocked' | 'cached' | 'error' | 'rewrite') => series.reduce((a, b) => a + b[k], 0);
	const tot = { total: sum('total'), blocked: sum('blocked'), cached: sum('cached'), error: sum('error'), rewrite: sum('rewrite') };
	const top_clients = clients
		.map((c, i) => ({ key: c, count: Math.round(tot.total / (i + 2)), blocked: Math.round(tot.blocked / (i + 3)) }))
		.slice(0, Number(p.get('top') ?? 10));
	const picked = (p.get('clients') ?? '').split(',').map((x) => x.trim()).filter(Boolean);
	const lines = (picked.length ? picked : top_clients.slice(0, 5).map((c) => c.key)).slice(0, 5);
	return {
		range,
		bucket,
		since,
		until,
		totals: { ...tot, blocked_pct: r2((tot.blocked * 100) / tot.total), cache_pct: r2((tot.cached * 100) / tot.total), clients: clients.length, domains: 6400 },
		series,
		clients: lines.map((c, i) => ({
			client: c,
			series: series.map((b) => {
				const total = Math.round(b.total / (i + 2) * (0.8 + rnd() * 0.4));
				return { t: b.t, total, blocked: Math.round(total * 0.15), cached: Math.round(total * 0.5) };
			})
		})),
		top_clients,
		top_domains: domains.slice(0, 10).map((d, i) => ({ key: d, count: Math.round(tot.total / (8 + i * 3)), blocked: d === 'doubleclick.net' ? Math.round(tot.total / 20) : 0 })),
		rising: [
			{ name: 'tiktokv.com', count: 8123, prev: 2210, delta: 5913, change_pct: 267.56 },
			{ name: 'roblox.com', count: 5210, prev: 3990, delta: 1220, change_pct: 30.58 },
			{ name: 'telemetry.new-iot.example', count: 840, prev: 0, delta: 840, change_pct: null }
		],
		falling: [
			{ name: 'steamcontent.com', count: 410, prev: 6120, delta: -5710, change_pct: -93.3 },
			{ name: 'zoom.us', count: 120, prev: 1800, delta: -1680, change_pct: -93.33 }
		]
	};
}

export function upstreams(p: URLSearchParams): UpstreamHistory {
	reset();
	const range = p.get('range') ?? '24h';
	const until = Date.now();
	const since = until - rangeMs(range, '24h');
	const bucket = (p.get('bucket') ?? (until - since > 7 * DAY ? 'day' : 'hour')) as 'hour' | 'day';
	const step = bucket === 'hour' ? HOUR : DAY;
	const base = [24, 38, 31, 60];
	const share = [0.46, 0.14, 0.32, 0.08];
	const k = step / HOUR;
	const ups = upstreamLabels.map((u, i) => {
		const series: UpstreamHistory['upstreams'][number]['series'] = [];
		for (let t = Math.floor(since / step) * step; t < until; t += step) {
			const wins = Math.round((1700 + rnd() * 300) * share[i] * k);
			const p50 = r2(base[i] * (0.9 + rnd() * 0.25));
			const failures = i === 3 && rnd() < 0.3 ? Math.round(rnd() * 6) : 0;
			series.push({ t, wins, errors: Math.round(wins * 0.001), failures, timeouts: Math.floor(failures / 2), avg_ms: r2(p50 * 1.15), p50_ms: p50, p95_ms: r2(p50 * 2.4), p99_ms: r2(p50 * 4.1) });
		}
		const wins = series.reduce((a, b) => a + b.wins, 0);
		const failures = series.reduce((a, b) => a + b.failures, 0);
		return { upstream: u, wins, win_share: 0, failures, timeouts: Math.floor(failures / 2), avg_ms: r2(base[i] * 1.2), p50_ms: base[i], p95_ms: r2(base[i] * 2.4), p99_ms: r2(base[i] * 4.2), series };
	});
	const total_wins = ups.reduce((a, b) => a + b.wins, 0);
	for (const u of ups) u.win_share = Math.round((u.wins / total_wins) * 1e4) / 1e4;
	return { range, bucket, since, until, total_wins, upstreams: ups };
}

const BURST_CLIENT = '192.168.0.31';

export function newDomains(p: URLSearchParams, rows: Row[]): NewDomains {
	const since = Number(p.get('since') ?? Date.now() - DAY);
	const until = p.get('until') ? Number(p.get('until')) : Infinity;
	const client = p.get('client');
	const result = p.get('result');
	const dom = (p.get('domain') ?? '').toLowerCase();
	const burst = Number(p.get('burst') ?? 50);
	const limit = Math.min(1000, Math.max(1, Number(p.get('limit') ?? 100)));
	const first = new Map<string, Row>();
	for (const r of rows) {
		const k = `${r.client}|${r.name}`;
		if (!first.has(k) && r.rcode !== null) first.set(k, r);
	}
	let out: Omit<NewDomain, 'minute_count' | 'burst'>[] = [...first.values()].map((r) => ({ first_seen: r.ts, first_seen_ms: r.tsMs, client: r.client, name: r.name, result: r.result }));
	// The mock log starts empty, so only names first seen after the oldest hour count as "new".
	const oldest = rows[0]?.tsMs ?? Date.now();
	out = out.filter((r) => r.first_seen_ms > oldest + HOUR);
	// A smart plug phoning home: 64 brand-new names in one minute.
	const bm = Math.floor((Date.now() - 2 * HOUR) / 6e4) * 6e4;
	for (let i = 0; i < 64; i++)
		out.push({ first_seen: new Date(bm + i * 700).toISOString().replace(/\.(\d{3})Z$/, '.$1000Z'), first_seen_ms: bm + i * 700, client: BURST_CLIENT, name: `d${i}.tuya-telemetry.example`, result: i % 9 === 0 ? 'blocked' : 'allowed' });
	const perMin = new Map<string, number>();
	for (const r of out) {
		const k = `${r.client}|${Math.floor(r.first_seen_ms / 6e4)}`;
		perMin.set(k, (perMin.get(k) ?? 0) + 1);
	}
	const all = out
		.filter((r) => r.first_seen_ms >= since && r.first_seen_ms < until && (!client || r.client === client) && (!result || r.result === result) && (!dom || r.name.includes(dom)))
		.map((r) => {
			const n = perMin.get(`${r.client}|${Math.floor(r.first_seen_ms / 6e4)}`) ?? 1;
			return { ...r, minute_count: n, burst: n >= burst };
		})
		.sort((a, b) => b.first_seen_ms - a.first_seen_ms || a.name.localeCompare(b.name));
	return { rows: all.slice(0, limit), total: all.length, burst_threshold: burst, history_start: new Date(oldest).toISOString().replace('T', ' ').replace('Z', '+00') };
}

export function anomalies(p: URLSearchParams): Anomalies {
	const t = Math.floor((Date.now() - 2 * HOUR) / 6e4) * 6e4 + 6e4;
	const all: Anomalies['anomalies'] = [
		{ ts_ms: t, kind: 'new_domains', client: BURST_CLIENT, count: 64, examples: ['d59.tuya-telemetry.example', 'd60.tuya-telemetry.example', 'd61.tuya-telemetry.example', 'd62.tuya-telemetry.example', 'd63.tuya-telemetry.example'], name: 'hue-bridge' },
		{ ts_ms: t - 5 * HOUR, kind: 'rate_spike', client: '192.168.0.42', last_minute: 912, baseline_per_min: 31.5, name: 'living-room-tv' }
	];
	const c = p.get('client');
	const sinceMs = Number(p.get('since_ms') ?? 0);
	return { anomalies: all.filter((a) => (!c || a.client === c) && a.ts_ms >= sinceMs).slice(0, Number(p.get('limit') ?? 50)), new_domains_per_minute: 50 };
}

export function handleAnalytics(path: string, p: URLSearchParams, rows: Row[]): unknown {
	if (path === '/querylog/trends') return trends(p);
	if (path === '/querylog/upstreams') return upstreams(p);
	return newDomains(p, rows);
}
