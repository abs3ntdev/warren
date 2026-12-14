// In-browser mock of /api/v1. Data is generated deterministically and shaped exactly like
// the real wire format; query-history endpoints reproduce pg-querylog semantics (filters,
// `(ts, id)` keyset cursor, half-open time range, bucketed stats). New rows trickle in so
// the live query log has something to show.

import type {
	BlockList,
	ClientSummary,
	Device,
	Explain,
	Group,
	ListReq,
	QueryResult,
	QueryRow,
	Rewrite,
	SeriesPoint,
	Snapshot,
	TempRule,
	TopEntry,
	TraceStep,
	TriageCandidate,
	UpstreamRow
} from '../types';
import { handleClients, pauseFor, type MockCtx } from './clients';

// ---------------------------------------------------------------- deterministic randomness
let seed = 0x5eed;
function rnd() {
	seed = (seed * 1664525 + 1013904223) >>> 0;
	return seed / 0x100000000;
}
const pick = <T>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)];
function weighted<T>(a: readonly [T, number][]): T {
	const total = a.reduce((s, [, w]) => s + w, 0);
	let r = rnd() * total;
	for (const [v, w] of a) if ((r -= w) <= 0) return v;
	return a[a.length - 1][0];
}

const now = () => Date.now();
const nowS = () => Math.floor(Date.now() / 1000);

// ---------------------------------------------------------------- seed data
export const devices: Device[] = [
	{ ip: '192.168.0.10', mac: 'a4:83:e7:12:9b:01', name: 'abs-desktop', source: 'lease:router', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.11', mac: 'f0:18:98:44:2c:aa', name: 'macbook', source: 'lease:router', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.23', mac: '3c:22:fb:90:11:7e', name: 'pixel-8', source: 'label', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.31', mac: '00:17:88:6a:40:12', name: 'hue-bridge', source: 'unifi', first_seen: 0, last_seen: 0, queries: 0, vendor: 'Philips Lighting BV', network: 'IoT', vlan: 40, online: true },
	{ ip: '192.168.0.42', mac: 'd8:3a:dd:01:77:c3', name: 'living-room-tv', source: 'lease:router', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.57', mac: '6c:5a:b0:2e:ee:09', name: 'kids-ipad', source: 'label', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.58', mac: '9e:01:4c:33:12:af', name: 'kids-switch', source: 'lease:router', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.80', mac: 'b8:27:eb:5f:00:21', name: 'tower', source: 'ptr', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '100.101.7.3', mac: null, name: 'phone-tailnet', source: 'ptr', first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.99', mac: '02:42:ac:11:00:02', name: null, source: null, first_seen: 0, last_seen: 0, queries: 0 },
	{ ip: '192.168.0.150', mac: '28:6d:97:aa:01:5c', name: 'printer', source: 'lease:router', first_seen: null, last_seen: null, queries: 0 }
];
const activeClients: [string, number][] = [
	['192.168.0.10', 30],
	['192.168.0.11', 18],
	['192.168.0.23', 14],
	['192.168.0.31', 6],
	['192.168.0.42', 16],
	['192.168.0.57', 9],
	['192.168.0.58', 5],
	['192.168.0.80', 22],
	['100.101.7.3', 4],
	['192.168.0.99', 2]
];
const groupOf = (ip: string): string | null =>
	ip.startsWith('100.') ? 'tailnet' : ip === '192.168.0.57' || ip === '192.168.0.58' ? 'kids' : ip === '192.168.0.31' || ip === '192.168.0.42' ? 'iot' : 'lan';

const allowedDomains: [string, number][] = [
	['www.google.com', 40],
	['github.com', 22],
	['api.github.com', 18],
	['i.ytimg.com', 14],
	['www.youtube.com', 12],
	['discord.com', 10],
	['gateway.discord.gg', 8],
	['time.cloudflare.com', 6],
	['crates.io', 5],
	['static.crates.io', 5],
	['registry.npmjs.org', 7],
	['en.wikipedia.org', 6],
	['news.ycombinator.com', 5],
	['open.spotify.com', 9],
	['api.spotify.com', 8],
	['icloud.com', 7],
	['gateway.icloud.com', 6],
	['ntp.ubuntu.com', 3],
	['connectivitycheck.gstatic.com', 9],
	['clients4.google.com', 6],
	['fonts.gstatic.com', 5],
	['netflix.com', 6],
	['ipv4-c001.1.nflxvideo.net', 6],
	['nintendo.net', 2],
	['diag.meethue.com', 4],
	['ws.meethue.com', 4],
	['www.reddit.com', 7],
	['steamcommunity.com', 3]
];
const blockedDomains: [string, number][] = [
	['doubleclick.net', 18],
	['googleads.g.doubleclick.net', 14],
	['app-measurement.com', 10],
	['graph.facebook.com', 8],
	['telemetry.microsoft.com', 6],
	['ads.youtube.com', 4],
	['events.data.microsoft.com', 7],
	['metrics.icloud.com', 5],
	['sentry.io', 3],
	['ssl.google-analytics.com', 9],
	['adservice.google.com', 8],
	['samsungads.com', 6],
	['device-metrics-us.amazon.com', 4],
	['tiktokcdn.com', 3],
	['logs.roku.com', 5]
];
const localNames: [string, string[]][] = [
	['grafana.lan', ['192.168.0.80']],
	['jellyfin.lan', ['192.168.0.80']],
	['nas.lan', ['192.168.0.81']],
	['ha.lan', ['192.168.0.82']]
];
export const upstreamLabels = ['https://9.9.9.9/dns-query#dns.quad9.net', 'tls://1.1.1.1', 'https://8.8.8.8/dns-query#dns.google', 'udp://9.9.9.10'];

function ipFor(name: string): string[] {
	let h = 0;
	for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
	const n = 1 + (h % 2);
	return Array.from({ length: n }, (_, i) => `${104 + ((h >> (i * 3)) % 60)}.${(h >> 8) % 255}.${(h >> 16) % 255}.${10 + i}`);
}

interface StoredRow extends QueryRow {
	id: number;
	tsMs: number;
	/** Mock search-domain leak (tag bit 2). */
	leak?: boolean;
}

const rows: StoredRow[] = []; // ascending by (tsMs, id)
let nextId = 1;

function makeRow(tsMs: number, client?: string): StoredRow {
	client ??= weighted(activeClients);
	const group = groupOf(client);
	const kind = weighted<QueryResult>([
		['allowed', 52],
		['cached', 28],
		['blocked', group === 'kids' ? 22 : 14],
		['rewrite', 4],
		['error', 1.2]
	]);
	const qtype = weighted([
		[1, 62],
		[28, 30],
		[65, 6],
		[12, 2]
	]);
	let name: string,
		stage: string,
		action: string,
		rule: string | null = null,
		upstream: string | null = null,
		rcode: number | null = 0,
		answer: string[] = [],
		duration: number;
	switch (kind) {
		case 'blocked':
			name = weighted(blockedDomains);
			if (rnd() < 0.4 && !name.includes('.', name.indexOf('.') + 1)) name = `${pick(['ads', 'stats', 'pixel', 'track', 'cdn'])}.${name}`;
			stage = rnd() < 0.05 ? 'temp_rules' : 'blocking';
			action = 'nxdomain';
			// Live shape: `rule` is the matched list entry (a suffix of `name`); the list is in explain's detail.
			rule = stage === 'blocking' ? (blockedDomains.find(([d]) => name === d || name.endsWith(`.${d}`))?.[0] ?? name) : `#3 block ${name}`;
			rcode = 3;
			duration = 40 + Math.floor(rnd() * 120);
			break;
		case 'rewrite': {
			const [n, ips] = pick(localNames);
			name = n;
			stage = 'rewrite';
			action = 'answer';
			rule = `config:${n}`;
			answer = qtype === 1 ? ips : [];
			duration = 30 + Math.floor(rnd() * 80);
			break;
		}
		case 'cached':
			name = weighted(allowedDomains);
			stage = 'cache';
			action = rnd() < 0.08 ? 'stale' : 'hit';
			answer = qtype === 1 ? ipFor(name) : qtype === 28 ? [`2606:4700::${name.length.toString(16)}`] : [];
			duration = 25 + Math.floor(rnd() * 90);
			break;
		case 'error':
			name = weighted(allowedDomains);
			stage = 'upstream';
			action = 'servfail';
			upstream = null;
			rcode = 2;
			duration = 1200000 + Math.floor(rnd() * 800000);
			break;
		default:
			name = weighted(allowedDomains);
			stage = 'upstream';
			upstream = weighted([
				[upstreamLabels[0], 50],
				[upstreamLabels[1], 35],
				[upstreamLabels[2], 12],
				[upstreamLabels[3], 3]
			]);
			rule = upstream;
			action = 'no error';
			answer = qtype === 1 ? ipFor(name) : qtype === 28 ? [`2606:4700::${name.length.toString(16)}`] : [];
			duration = 6000 + Math.floor(rnd() * rnd() * 60000);
	}
	return {
		id: nextId++,
		tsMs,
		ts: new Date(tsMs).toISOString().replace(/\.(\d{3})Z$/, '.$1000Z'),
		client,
		name,
		qtype,
		rcode,
		stage,
		action,
		group,
		upstream,
		duration_us: duration,
		answer,
		result: kind,
		rule
	};
}

/** Mock `stats.system`: health checks from the server itself (tagged, hidden by default). */
export const SYSTEM_NAME = 'warren-health.lan';
function systemRow(tsMs: number): StoredRow {
	return {
		id: nextId++,
		tsMs,
		ts: new Date(tsMs).toISOString().replace(/\.(\d{3})Z$/, '.$1000Z'),
		client: '127.0.0.1',
		name: SYSTEM_NAME,
		qtype: 1,
		rcode: 0,
		stage: 'rewrite',
		action: 'answer',
		group: null,
		upstream: null,
		duration_us: 20,
		answer: ['192.168.0.229'],
		result: 'rewrite',
		rule: `config:${SYSTEM_NAME}`,
		system: true
	};
}

const leakNames = ['o4507249693229056.ingest.us.sentry.io.lan', 'slackb.com.lan', 'www.google.com.lan'];
function leakRow(tsMs: number, client: string): StoredRow {
	const r = systemRow(tsMs);
	r.system = undefined;
	return { ...r, client, name: leakNames[r.id % leakNames.length], stage: 'forwarder', action: 'nxdomain', rcode: 3, result: 'allowed', answer: [], rule: null, group: groupOf(client), leak: true };
}
let seedTick = 0;
function seedRows() {
	const end = now();
	let t = end - 24 * 3600_000;
	while (t < end) {
		// Diurnal load: quieter overnight, peak in the evening.
		const hour = new Date(t).getHours();
		const load = 0.25 + 0.75 * Math.max(0, Math.sin(((hour - 6) / 24) * Math.PI * 2 - 0.3) * 0.5 + 0.5);
		t += Math.floor((8000 / load) * (0.2 + rnd()));
		if (t < end) rows.push(makeRow(t));
		// Health check every ~6th tick, appended after (does not consume the seeded RNG).
		if (t < end && ++seedTick % 6 === 0) rows.push(systemRow(t));
		// Search-domain leak every ~9th tick from two devices (deterministic, no RNG).
		if (t < end && seedTick % 9 === 0) rows.push(leakRow(t, seedTick % 18 === 0 ? '192.168.0.57' : '192.168.0.31'));
	}
}
seedRows();

let lastTick = now();
function trickle() {
	const t = now();
	if (t - lastTick < 1000) return;
	const n = Math.floor((t - lastTick) / 1000) * (1 + Math.floor(rnd() * 3));
	for (let i = 0; i < Math.min(n, 200); i++) rows.push(makeRow(lastTick + Math.floor(((t - lastTick) * (i + 1)) / (n + 1))));
	lastTick = t;
}

function deviceView(): Device[] {
	const stat = new Map<string, { first: number; last: number; n: number }>();
	for (const r of rows) {
		const s = stat.get(r.client) ?? { first: r.tsMs, last: r.tsMs, n: 0 };
		s.last = r.tsMs;
		s.n++;
		stat.set(r.client, s);
	}
	return devices
		.map((d) => {
			const s = stat.get(d.ip);
			return s ? { ...d, first_seen: Math.floor(s.first / 1000) - 86400 * 20, last_seen: Math.floor(s.last / 1000), queries: s.n * 7 } : { ...d };
		})
		.sort((a, b) => (b.last_seen ?? 0) - (a.last_seen ?? 0) || a.ip.localeCompare(b.ip));
}

const lat = (count: number, p50: number, p95: number, p99: number) => ({ count, mean_ms: p50 * 1.3, p50_ms: count ? p50 : null, p95_ms: count ? p95 : null, p99_ms: count ? p99 : null });
function mockLatency() {
	const t = Math.floor(now() / 60_000) * 60;
	return {
		total: lat(48_211, 0.4, 18.2, 61.5),
		by_source: { cache: lat(31_022, 0.3, 0.48, 0.9), local: lat(2_410, 0.28, 0.45, 0.5), blocked: lat(6_870, 0.31, 0.47, 0.8), upstream: lat(7_909, 14.8, 48.3, 210.4), other: lat(0, 0, 0, 0) },
		series: Array.from({ length: 30 }, (_, i) => ({ ts: t - (29 - i) * 60, ...lat(800 + ((i * 37) % 200), 0.4 + (i % 5) * 0.05, 15 + ((i * 7) % 11), 55 + ((i * 13) % 40)) }))
	};
}

// ---------------------------------------------------------------- config-backed state
const week = ['mon', 'tue', 'wed', 'thu', 'fri'] as const;
export const groups: Group[] = [
	{
		name: 'lan',
		clients: ['192.168.0.0/24'],
		enabled: true,
		lists: ['oisd', 'hagezi-pro'],
		allow: ['s.youtube.com', 'clients4.google.com'],
		block: [],
		services: [],
		cname_inspection: true,
		block_ips: [],
		schedules: []
	},
	{
		name: 'kids',
		clients: ['192.168.0.57/32', '192.168.0.58/32'],
		enabled: true,
		lists: ['oisd', 'hagezi-pro', 'nsfw'],
		allow: ['khanacademy.org'],
		block: ['roblox.com'],
		services: ['tiktok'],
		cname_inspection: true,
		block_ips: [],
		schedules: [
			{ name: 'school-night', days: ['sun', ...week.slice(0, 4)], start: '21:00', end: '07:00', tz: null, block: [], services: [], lists: [], block_all: true },
			{ name: 'homework', days: [...week], start: '15:30', end: '18:00', tz: null, block: [], services: ['youtube', 'twitch', 'discord'], lists: [], block_all: false },
			{ name: 'weekend-gaming', days: ['sat', 'sun'], start: '12:00', end: '14:00', tz: null, block: ['roblox.com'], services: [], lists: [], block_all: false }
		]
	},
	{
		name: 'iot',
		clients: ['192.168.0.31/32', '192.168.0.42/32'],
		dynamic_clients: [{ ip: '192.168.40.23', source: 'unifi:IoT' }],
		enabled: true,
		lists: ['oisd', 'smart-tv'],
		allow: [],
		block: ['samsungcloudsolution.com'],
		services: [],
		cname_inspection: true,
		block_ips: ['0.0.0.0/8'],
		schedules: []
	},
	{
		name: 'tailnet',
		clients: ['100.64.0.0/10'],
		enabled: false,
		lists: ['oisd'],
		allow: [],
		block: [],
		services: [],
		cname_inspection: false,
		block_ips: [],
		schedules: []
	}
];

const listsState: BlockList[] = [
	{ name: 'oisd', url: 'https://big.oisd.nl/', source: 'config', path: null, format: 'adblock', entries: 218_442, updated_at: 0, error: null, used_by: [] },
	{ name: 'hagezi-pro', url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt', source: 'config', path: null, format: 'wildcard', entries: 161_027, updated_at: 0, error: null, used_by: [] },
	{ name: 'easyprivacy', url: 'https://v.firebog.net/hosts/Easyprivacy.txt', source: 'config', path: null, format: 'hosts', entries: 41_870, updated_at: 0, error: null, used_by: [] },
	{ name: 'nsfw', url: 'https://nsfw.oisd.nl/', source: 'config', path: null, format: 'adblock', entries: 302_118, updated_at: 0, error: null, used_by: [] },
	{ name: 'smart-tv', url: 'https://perflyst.github.io/PiHoleBlocklist/SmartTV.txt', source: 'config', path: null, format: 'hosts', entries: 0, updated_at: null, error: 'HTTP 503 Service Unavailable (keeping previous list)', used_by: [] },
	{ name: 'plugin:threat-intel', source: 'plugin', url: null, path: null, format: null, entries: 12_904, updated_at: 0, error: null, used_by: [] }
];
for (const l of listsState) if (l.updated_at === 0) l.updated_at = nowS() - Math.floor(rnd() * 20000);

let rewritesState: Rewrite[] = [
	{ name: 'grafana.lan', answer: ['192.168.0.80'], action: 'answer', ttl: 300, source: 'config' },
	{ name: 'jellyfin.lan', answer: ['192.168.0.80'], action: 'answer', ttl: 300, source: 'config' },
	{ name: 'nas.lan', answer: ['192.168.0.81'], action: 'answer', ttl: null, source: 'config' },
	{ name: '*.home.example.com', answer: ['192.168.0.80'], action: 'answer', ttl: 60, source: 'config' },
	{ name: 'vpn.home.example.com', answer: [], action: 'upstream', ttl: null, source: 'config' },
	{ name: 'ha.lan', answer: ['192.168.0.82'], action: 'answer', ttl: null, source: 'pangolin' },
	{ name: 'tower.tail1234.ts.net', answer: ['100.101.7.1'], action: 'answer', ttl: 60, source: 'tailscale' },
	{ name: 'paperless.lan', answer: ['192.168.0.80'], action: 'answer', ttl: 30, source: 'docker' },
	{ name: 'hall-dimmer.lan', answer: ['192.168.40.23'], action: 'answer', ttl: 300, source: 'unifi' },
	{ name: '23.40.168.192.in-addr.arpa', answer: [], action: 'ptr', ptr: 'hall-dimmer.lan', ttl: 300, source: 'unifi' }
];
const forwardersState = [
	{ zone: '168.192.in-addr.arpa', servers: ['192.168.0.1'] },
	{ zone: 'corp.example', servers: ['10.8.0.1'] }
];
let tempState: TempRule[] = [
	{ id: 3, domain: 'roblox.com', action: 'block', group: 'kids', expires_at: nowS() + 2 * 3600, reason: 'until chores are done' },
	{ id: 4, domain: 'ads.example-shop.com', action: 'allow', group: null, expires_at: nowS() + 1500, reason: 'checkout broken' }
];
let tempId = 5;
const clientsCtx: MockCtx = {
	temp: () => tempState,
	setTemp: (t) => (tempState = t),
	nextId: () => tempId++,
	groups,
	groupOf: (ip) => groupOf(ip),
	json: (v, s) => json(v, s),
	err: (s, c, msg) => err(s, c, msg),
	config: { deny: [] }
};

const services = ['amazon', 'discord', 'disneyplus', 'epic_games', 'facebook', 'instagram', 'netflix', 'reddit', 'roblox', 'snapchat', 'spotify', 'steam', 'tiktok', 'twitch', 'twitter', 'whatsapp', 'youtube'];

const configText = () => `{
  // warren config (mock)
  "server": { "listen": ["0.0.0.0:53", "[::]:53"], "http": "127.0.0.1:8053" },
  "upstream": {
    "strategy": "fastest_n",
    "servers": ${JSON.stringify(upstreamLabels)}
  },
  "cache": { "enabled": true, "max_entries": 100000 },
  "rewrites": ${JSON.stringify(
		rewritesState
			.filter((r) => r.source === 'config')
			.map((r) => ({
				name: r.name,
				...(r.answer.length ? { answer: r.answer } : {}),
				...(r.action === 'upstream' ? { action: 'upstream' } : {}),
				...(r.ttl != null ? { ttl: r.ttl } : {}),
				...(r.answers ? { answers: r.answers } : {}),
				...(r.views?.length ? { views: r.views } : {}),
				...(r.cname ? { cname: r.cname } : {}),
				...(r.txt?.length ? { txt: r.txt } : {}),
				...(r.mx?.length ? { mx: r.mx } : {}),
				...(r.srv?.length ? { srv: r.srv } : {}),
				...(r.ptr ? { ptr: r.ptr } : {}),
				...(r.caa?.length ? { caa: r.caa } : {})
			})),
		null,
		2
	).replace(/\n/g, '\n  ')},
  "blocking": {
    "lists": ${JSON.stringify(Object.fromEntries(listsState.filter((l) => l.source === 'config').map((l) => [l.name, { url: l.url, format: l.format }])), null, 2).replace(/\n/g, '\n    ')},
    "groups": ${JSON.stringify(groups.map(({ active_schedules: _a, dynamic_clients: _d, ...g }) => g), null, 2).replace(/\n/g, '\n    ')}
  }
}
`;
let cfgHash = 'b41f9a0c';
const syncState = {
	mode: 'auto' as 'auto' | 'manual' | 'off',
	sync_dnssec_keys: false,
	node: 'tower',
	hash: '6c1d93e0a7b2f415',
	pending: false,
	token_configured: true,
	last_push: nowS() - 3600,
	last_receive: nowS() - 7200,
	peers: [{ url: 'http://dietpi:8053', node: 'dietpi', hash: '6c1d93e0a7b2f415', status: 'in_sync', error: null as string | null, last_ok: nowS() - 60 }],
	conflicts: [] as { peer: string; ours: string; theirs: string; direction: string; at: number }[]
};
const snaps: Snapshot[] = [
	{ id: '20261202T174411Z-b41f9a0c', created_at: nowS() - 3600 * 2, hash: 'b41f9a0c', reason: 'ui: group kids updated' },
	{ id: '20261201T090102Z-77ae10d2', created_at: nowS() - 86400 - 3600 * 10, hash: '77ae10d2', reason: 'reload (SIGHUP)' },
	{ id: '20261128T201530Z-0c9e5512', created_at: nowS() - 86400 * 4, hash: '0c9e5512', reason: 'sync from primary' },
	{ id: '20261120T081200Z-e1d0aa93', created_at: nowS() - 86400 * 12, hash: 'e1d0aa93', reason: 'rollback to 20261118T...' }
];

// config-history plugin state: rev 1 is oldest. Each entry keeps the files it recorded.
const historyState: { rev: number; id: string; time_ms: number; source: string; hash: string; files: Record<string, string> }[] = [];
function recordHistory(source: string, text: string) {
	const rev = historyState.length + 1;
	historyState.push({ rev, id: `h${rev}-${cfgHash}`, time_ms: Date.now(), source, hash: cfgHash, files: { 'warren.jsonc': text } });
}
{
	const base = configText();
	const seedHist: [string, number, string][] = [
		['startup', 86400_000 * 12, base.replace('"max_entries": 100000', '"max_entries": 50000')],
		['reload (SIGHUP)', 86400_000 * 4, base.replace('// warren config (mock)', '// warren config (mock, before sync)')],
		['api: group kids updated', 3600_000 * 2, base]
	];
	seedHist.forEach(([source, ago, text], i) => historyState.push({ rev: i + 1, id: `h${i + 1}`, time_ms: Date.now() - ago, source, hash: i === 2 ? cfgHash : `0${i}c9e551`, files: { 'warren.jsonc': text } }));
}
let liveText: string | null = null;
const currentText = () => liveText ?? configText();

// ---------------------------------------------------------------- helpers
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'Content-Type': 'application/json' } });
const err = (status: number, code: string, message: string) => json({ error: { code, message } }, status);
const configDoc = (text: string) => ({ hash: cfgHash, config_hash: `c${cfgHash}`, dir: false, text, files: { 'warren.jsonc': text } });
function saveDemoConfig(text: string, source: string): void {
	cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0');
	liveText = text;
	snaps.unshift({ id: `${new Date().toISOString().replace(/[-:]|\.\d+/g, '')}-${cfgHash}`, created_at: nowS(), hash: cfgHash, reason: source });
	recordHistory(source, text);
}
const usedBy = (list: string) =>
	groups.filter((g) => g.lists.includes(list) || (g.audit_lists ?? []).includes(list) || g.schedules.some((s) => s.lists.includes(list))).map((g) => g.name);
const noContent = () => new Response(null, { status: 204 });

function parseTime(v: string | null): number | null {
	if (v === null || v === '') return null;
	if (/^-?\d+$/.test(v)) return Number(v);
	const t = Date.parse(v);
	if (Number.isNaN(t)) throw new Error(`bad time ${v}`);
	return t;
}

function filterRows(p: URLSearchParams): StoredRow[] {
	const since = parseTime(p.get('since'));
	const until = parseTime(p.get('until'));
	const client = p.get('client');
	const qtype = p.get('qtype');
	const result = p.get('result');
	const group = p.get('group');
	const system = p.get('system') ?? 'include';
	if (!['include', 'exclude', 'only'].includes(system)) throw new Error(`system must be include, exclude or only`);
	let domain = p.get('domain')?.trim().replace(/\.$/, '').toLowerCase() ?? '';
	let suffix = p.get('domain_match') === 'suffix';
	if (domain.startsWith('*.')) [domain, suffix] = [domain.slice(2), true];
	else if (domain.startsWith('.')) [domain, suffix] = [domain.slice(1), true];
	if (result && !['allowed', 'blocked', 'cached', 'rewrite', 'error'].includes(result)) throw new Error(`result must be one of allowed, blocked, cached, rewrite, error`);
	return rows.filter(
		(r) =>
			(since === null || r.tsMs >= since) &&
			(until === null || r.tsMs < until) &&
			(!client || r.client === client) &&
			(!qtype || r.qtype === Number(qtype)) &&
			(!result || r.result === result) &&
			(!group || r.group === group) &&
			(system === 'include' || (system === 'only') === !!r.system) &&
			(!domain || (suffix ? r.name === domain || r.name.endsWith(`.${domain}`) : r.name.includes(domain)))
	);
}

const strip = ({ id: _i, tsMs: _t, leak: _l, ...r }: StoredRow): QueryRow => r;

function top(rs: StoredRow[], key: (r: StoredRow) => string | null, n: number): TopEntry[] {
	const m = new Map<string | null, number>();
	for (const r of rs) m.set(key(r), (m.get(key(r)) ?? 0) + 1);
	return [...m.entries()]
		.sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
		.slice(0, n)
		.map(([key, count]) => ({ key, count }));
}

const count = (rs: StoredRow[]) => ({
	total: rs.length,
	blocked: rs.filter((r) => r.result === 'blocked').length,
	cached: rs.filter((r) => r.result === 'cached').length,
	error: rs.filter((r) => r.result === 'error').length,
	rewrite: rs.filter((r) => r.result === 'rewrite').length
});

function explainFor(name: string, qtype: string, client: string): Explain {
	const group = groupOf(client);
	const g = groups.find((x) => x.name === group);
	const hit = [...rows].reverse().find((r) => r.name === name && r.client === client) ?? [...rows].reverse().find((r) => r.name === name);
	const steps: TraceStep[] = [{ stage: 'acl', decision: 'pass' }];
	const live = tempState.filter((t) => t.expires_at > nowS() && (!t.group || t.group === group) && (!(t as { client?: string }).client || (t as { client?: string }).client === client));
	const temp = live.find((t) => (t as { client?: string }).client && t.domain !== '*' && (name === t.domain || name.endsWith(`.${t.domain}`))) ?? live.find((t) => (t as { client?: string }).client && t.domain === '*') ?? live.find((t) => t.domain !== '*' && (name === t.domain || name.endsWith(`.${t.domain}`))) ?? live.find((t) => t.domain === '*');
	if (temp) steps.push({ stage: 'temp_rules', decision: temp.action === 'allow' ? 'allow' : 'nxdomain', rule: `#${temp.id} ${temp.action} ${temp.domain}`, detail: temp.action === 'allow' ? 'blocking skipped' : null });
	const rw = rewritesState.find((r) => r.name === name);
	steps.push(rw ? { stage: 'rewrite', decision: 'answer', rule: `${rw.source}:${rw.name}` } : { stage: 'rewrite', decision: 'pass' });
	steps.push({ stage: 'forwarder', decision: 'pass' });
	let decided: Explain['decided_by'] = 'upstream';
	let rcode = 'NoError';
	let answers = hit?.answer ?? ipFor(name);
	if (rw) {
		decided = 'rewrite';
		answers = rw.answer;
		return { name, qtype, client, group, steps, decided_by: decided, rcode, answers };
	}
	if (temp?.action === 'block') {
		return { name, qtype, client, group, steps, decided_by: 'temp_rules', rcode: 'NXDomain', answers: [] };
	}
	if ((hit?.result === 'blocked' || blockedDomains.some(([d]) => name === d || name.endsWith(`.${d}`))) && !temp) {
		const entry = blockedDomains.find(([d]) => name === d || name.endsWith(`.${d}`))?.[0] ?? hit?.rule ?? name;
		const list = ['oisd', 'hagezi-pro', 'easyprivacy'][entry.length % 3];
		steps.push({ stage: 'blocking', decision: 'nxdomain', rule: entry, detail: `list:${list} (group ${group})` });
		return { name, qtype, client, group, steps, decided_by: 'blocking', rcode: 'NXDomain', answers: [] };
	}
	const allowed = g?.allow.find((a) => name === a || name.endsWith(`.${a}`));
	steps.push(allowed ? { stage: 'blocking', decision: 'allow', rule: allowed, detail: `group ${group}` } : { stage: 'blocking', decision: 'pass', detail: group ? `group ${group}` : 'no group' });
	if (hit?.result === 'cached') {
		steps.push({ stage: 'cache', decision: 'hit' });
		decided = 'cache';
	} else {
		steps.push({ stage: 'cache', decision: 'miss' });
		if (hit?.result === 'error') {
			steps.push({ stage: 'upstream', decision: 'servfail', detail: 'all upstreams failed: timeout' });
			rcode = 'ServFail';
			answers = [];
		} else steps.push({ stage: 'upstream', decision: 'no error', rule: hit?.upstream ?? upstreamLabels[0] });
		steps.push({ stage: 'rebinding', decision: 'pass' });
	}
	return { name, qtype, client, group, steps, decided_by: decided, rcode, answers };
}

const TELEMETRY_ZONES = [
	'events.data.microsoft.com',
	'pipe.aria.microsoft.com',
	'mask.icloud.com',
	'mask-h2.icloud.com',
	'use-application-dns.net',
	'doubleclick.net',
	'googlesyndication.com',
	'googleadservices.com',
	'google-analytics.com',
	'app-measurement.com',
	'crashlytics.com',
	'scorecardresearch.com',
	'branch.io',
	'adjust.com',
	'appsflyer.com',
	'adsrvr.org'
];
const TELEMETRY_LABELS = new Set([
	'telemetry',
	'metrics',
	'beacon',
	'beacons',
	'doubleclick',
	'googlesyndication',
	'app-measurement',
	'crashlytics',
	'analytics',
	'pixel',
	'pixels',
	'adservice',
	'ads'
]);
const APP_CRITICAL_LABELS = new Set([
	'api', 'auth', 'login', 'checkout', 'app', 'cdn', 'static', 'assets', 'media', 'graph',
	'gateway', 'edge', 'play', 'store', 'stream', 'video', 'images', 'img', 'sso', 'oauth',
	'accounts', 'id', 'cloud', 'sync', 'www'
]);

function isTelemetryNoise(domain: string): boolean {
	const norm = domain.trim().replace(/\.$/, '').toLowerCase();
	if (!norm) return true;
	if (TELEMETRY_ZONES.some((z) => norm === z || norm.endsWith(`.${z}`))) return true;
	return norm.split('.').some((l) => TELEMETRY_LABELS.has(l));
}

function parseDurationSecs(raw: string | null): number {
	if (!raw) return 300;
	const m = /^(\d+)([smhd])?$/i.exec(raw.trim());
	if (!m) throw new Error(`bad since "${raw}"`);
	const n = Number(m[1]);
	const mult = { s: 1, m: 60, h: 3600, d: 86400 }[(m[2]?.toLowerCase() as 's' | 'm' | 'h' | 'd') ?? 's'];
	return Math.max(1, n * mult);
}

function triageFor(client: string, sinceSecs: number, limit: number) {
	const nowUnix = nowS();
	const sinceMs = (nowUnix - sinceSecs) * 1000;
	const agg = new Map<string, { count: number; last_seen: number; rule: string | null; group: string | null }>();
	for (const r of rows) {
		if (r.client !== client || r.result !== 'blocked' || r.tsMs < sinceMs) continue;
		const domain = r.name.replace(/\.$/, '').toLowerCase();
		if (isTelemetryNoise(domain)) continue;
		const tsSecs = Math.floor(r.tsMs / 1000);
		const prev = agg.get(domain);
		if (prev) {
			prev.count++;
			if (tsSecs >= prev.last_seen) {
				prev.last_seen = tsSecs;
				if (r.rule) prev.rule = r.rule;
				if (r.group) prev.group = r.group;
			}
		} else {
			agg.set(domain, { count: 1, last_seen: tsSecs, rule: r.rule, group: r.group ?? groupOf(client) });
		}
	}
	const candidates: TriageCandidate[] = [];
	for (const [domain, a] of agg) {
		const cname_chain = domain === 'graph.facebook.com' ? ['star.c10r.facebook.com'] : [];
		let score = 50;
		const age = Math.max(0, nowUnix - a.last_seen);
		score += Math.min(40, Math.floor((Math.max(0, sinceSecs - age) * 40) / sinceSecs));
		score += Math.min(40, Math.max(0, a.count - 1) * 10);
		const labels = domain.split('.');
		if (APP_CRITICAL_LABELS.has(labels[0])) score += 20;
		else if (labels.length <= 2) score += 15;
		if (cname_chain.length) score += 10;
		const suggestion = a.group ? `warren allow ${domain} --for 1h --group ${a.group}` : `warren allow ${domain} --for 1h`;
		candidates.push({
			domain,
			count: a.count,
			last_seen: a.last_seen,
			rule: a.rule,
			group: a.group,
			cname_chain,
			score,
			suggestion
		});
	}
	candidates.sort((a, b) => b.score - a.score || b.last_seen - a.last_seen || b.count - a.count || a.domain.localeCompare(b.domain));
	return { client, since_secs: sinceSecs, candidates: candidates.slice(0, limit) };
}

function upstreamRows(): UpstreamRow[] {
	const recent = rows.filter((r) => r.tsMs > now() - 3600_000 && r.upstream);
	return upstreamLabels.map((u, i) => {
		const mine = recent.filter((r) => r.upstream === u);
		const lat = mine.length ? mine.reduce((s, r) => s + r.duration_us, 0) / mine.length / 1000 : null;
		const open = i === 3;
		return {
			upstream: u,
			role: recursorOn() ? 'inactive' : 'primary',
			state: open ? 'open' : 'closed',
			score: open ? 0 : Math.round((1 / (1 + (lat ?? 50) / 20)) * 1000) / 1000,
			latency_ms: open ? null : lat && Math.round(lat * 10) / 10,
			error_rate: open ? 1 : [0.002, 0.004, 0.011, 0][i],
			timeout_rate: open ? 0.92 : [0.001, 0.0, 0.006, 0][i],
			divergence_rate: [0, 0.001, 0.003, 0][i],
			queries: mine.length * 12 + [9000, 6000, 2100, 400][i],
			failures: [12, 18, 41, 390][i],
			consecutive_failures: open ? 14 : 0,
			ejections: [0, 1, 2, 9][i],
			divergences: [0, 3, 7, 0][i],
			dnssec: {
				validates: [true, true, false, null][i],
				checked_at: Math.floor(now() / 1000) - 120,
				detail: ['AD on 2 signed name(s), SERVFAIL on 1 bogus name(s)', 'AD on 2 signed name(s), SERVFAIL on 1 bogus name(s)', 'isc.org.: no AD bit', 'isc.org.: timeout'][i],
				regressed: i === 2
			}
		};
	});
}

// `localStorage['warren.mock.querylog'] = '0'` simulates a server without pg-querylog.
const querylogOn = () => typeof localStorage === 'undefined' || localStorage.getItem('warren.mock.querylog') !== '0';
// `localStorage['warren.mock.recursor'] = '1'` simulates recursive mode; default mock config is forward mode.
const recursorOn = () => typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.recursor') === '1';

const analyticsPath = (p: string) => ['/querylog/trends', '/querylog/upstreams', '/querylog/new-domains'].includes(p);

// ---------------------------------------------------------------- router
const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function handle(req: Request): Promise<Response> {
	await delay(60 + Math.floor(Math.random() * 120));
	trickle();
	const url = new URL(req.url);
	const path = url.pathname.replace(/^\/api\/v1/, '');
	const p = url.searchParams;
	const m = req.method;
	const body = async <T>() => (await req.json()) as T;

	// Auth mirrors the server: local user + password (or token name + token value). Any non-empty
	// pair logs in as admin; user "read" gets the read role (admin routes answer 403).
	// `localStorage['warren.mock.oidc'] = '1'` advertises OIDC; its start "redirects" straight
	// back to `/?oidc=ok` and the hand-off returns user `pid-user` (admin).
	if (path === '/auth/config' && m === 'GET') {
		const oidc = localStorage.getItem('warren.mock.oidc') === '1';
		return json({ password: true, oidc: oidc ? { name: 'Pocket ID', start: '/?oidc=ok' } : null, shared_sessions: true });
	}
	if (path === '/auth/oidc/session' && m === 'POST') {
		if (localStorage.getItem('warren.mock.oidc') !== '1') return err(401, 'unauthorized', 'no pending OIDC login');
		return json({ token: `mock.admin.${btoa('pid-user')}.${Date.now()}`, user: 'pid-user', role: 'admin', expires_at: nowS() + 43200, method: 'oidc' });
	}
	if (path === '/auth/login' && m === 'POST') {
		const { username, password } = await body<{ username: string; password: string }>();
		if (!username || !password || password === 'wrong') return err(401, 'invalid_credentials', 'invalid username or password');
		const role = username === 'read' ? 'read' : 'admin';
		return json({ token: `mock.${role}.${btoa(username)}.${Date.now()}`, user: username, role, expires_at: nowS() + 43200, method: 'password' });
	}
	if (/^\/onboarding\/apple\/download\//.test(path)) {
		const { onboardingMock } = await import('./onboarding');
		return (await onboardingMock(m, path, p, req, { json, err, role: 'public' }))!;
	}
	const auth = req.headers.get('Authorization');
	if (!auth?.startsWith('Bearer ') || auth.length <= 7) return err(401, 'unauthorized', 'missing or invalid bearer token');
	if (auth.slice(7) === 'invalid') return err(401, 'unauthorized', 'invalid bearer token');
	const session = auth.slice(7).split('.');
	const role = session[1] === 'read' ? 'read' : 'admin';
	if (path === '/auth/logout' && m === 'POST') return noContent();
	if (path === '/auth/me') {
		const sess = session[0] === 'mock' && session.length >= 4;
		return json({ user: session[2] ? atob(session[2]) : 'admin', role, expires_at: sess ? nowS() + 43200 : null, method: sess ? 'password' : 'token' });
	}
	if (role === 'read' && m !== 'GET' && path !== '/config/diff' && path !== '/settings/dns/preview' && path !== '/dnscrypt/decode') return err(403, 'forbidden', 'admin role required');

	if (path.startsWith('/dnscrypt/')) {
		const { dnscryptMock } = await import('./dnscrypt');
		return dnscryptMock(m, path, req, { json, err, role });
	}

	if (path === '/diagnostics/dns') {
		const { diagnosticsMock } = await import('./diagnostics');
		return (await diagnosticsMock(m, path, req, role))!;
	}
	if (path === '/settings/dns' || path === '/settings/dns/preview') {
		const { dnsSettingsMock } = await import('./dns-settings');
		return dnsSettingsMock(m, path, req, { text: currentText, hash: () => cfgHash, save: saveDemoConfig, sync: () => syncState, json, err });
	}
	if ((path === '/rewrites' && (m === 'GET' || m === 'PUT')) || ((path === '/rewrites/config' || path === '/views') && m === 'GET')) {
		const { rewritesMock } = await import('./rewrites');
		const bumpHash = () => (cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0'));
		return rewritesMock({ rewrites: () => rewritesState, setRewrites: (r) => (rewritesState = r), hash: () => cfgHash, bumpHash, json, err }, m, path, req);
	}
	if (path === '/zones' || path.startsWith('/zones/') || path === '/tsig' || path.startsWith('/tsig/')) {
		const { zonesMock } = await import('./zones');
		const bumpHash = () => (cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0'));
		return zonesMock({ hash: () => cfgHash, bumpHash, json, err }, m, path, req);
	}

	if (path === '/cache' || path.startsWith('/cache/')) {
		const { cacheMock } = await import('./cache');
		return cacheMock(m, path, p, req);
	}
	if (path.startsWith('/onboarding')) {
		const { onboardingMock } = await import('./onboarding');
		const r = await onboardingMock(m, path, p, req, { json, err, role });
		if (r) return r;
	}
	if (path === '/bypass' || path.startsWith('/bypass/')) {
		const { bypassMock } = await import('./bypass');
		return bypassMock(m, path, p, req, { groups, json, err });
	}
	if (path.startsWith('/blocklists/impact')) {
		const { impactMock } = await import('./impact');
		return impactMock(m, path, req, json, err, listsState.map((l) => l.name), groups.map((g) => g.name));
	}
	if (/^\/blocklists\/(catalog|overlap|test)/.test(path)) {
		const { catalogMock } = await import('./catalog');
		return catalogMock(m, path, p, req, { lists: listsState, groups, usedBy, json, err, bumpHash: () => (cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0')), hash: () => cfgHash, explain: explainFor });
	}
	if (path === '/plugins' || path.startsWith('/plugins/')) {
		const { pluginsMock } = await import('./plugins');
		const bumpHash = () => (cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0'));
		return pluginsMock({ json, err, hash: () => cfgHash, bumpHash }, m, path, p, req);
	}
	if (path === '/rules/stale' || path === '/rules/stale/remove') {
		if (!querylogOn()) return err(404, 'not_found', 'no query-log plugin configured: rule hits come from the query history');
		const { staleMock } = await import('./stale');
		const bumpHash = () => (cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0'));
		return staleMock({ rewrites: () => rewritesState, setRewrites: (r) => (rewritesState = r), groups, forwarders: forwardersState, json, err, hash: () => cfgHash, bumpHash }, m, path, p, req);
	}
	try {
		const own = await handleClients(clientsCtx, path, m, req, p);
		if (own) return own;
		let mt: RegExpMatchArray | null;
		switch (true) {
			case path === '/status' || path === '/overview': {
				const day = rows.filter((r) => r.tsMs > now() - 86400_000);
				const hits = day.filter((r) => r.result === 'cached').length * 9;
				return json({
					version: '0.1.0-mock',
					uptime_secs: 3 * 86400 + 4021 + Math.floor((now() - lastTick) / 1000),
					node: 'dns-a',
					vrrp_state: 'MASTER',
					dns_listen: ['0.0.0.0:53', '[::]:53'],
					cache: { entries: 18_442, hits, stale_hits: Math.floor(hits * 0.05), misses: day.filter((r) => r.result === 'allowed').length * 9 },
					rewrites: rewritesState.length,
					lists: listsState.map((l) => ({ name: l.name, entries: l.entries })),
					temp_rules: tempState.length,
					http_listen: '127.0.0.1:8053',
					config_hash: cfgHash,
					providers: { pangolin: { ok: true }, docker: { ok: true }, tailscale: { ok: true } },
					plugins: 3,
					querylog: querylogOn(),
					devices: true,
					history: true,
					cluster: { interval_secs: 60, peers: [{ url: 'http://tower.lan:8053', reachable: true, in_sync: true }, { url: 'http://dietpi.lan:8053', reachable: true, in_sync: false }] },
					pause: pauseFor(clientsCtx, null, null),
					// `warren.mock.spool=1`: the query-log plugin's database is down and events are spooling.
					commit: 'mockmockmock',
					plugin_hashes: { 'pg-querylog': '4f1c0d9e2b7a', devices: '9a8b7c6d5e4f' },
					// `warren.mock.drift=1`: dietpi runs an older binary and another devices plugin build.
					build_drift:
						typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.drift') === '1'
							? [
									{ peer: 'http://dietpi.lan:8053', kind: 'commit', ours: '8ebb97012345', theirs: 'e6ef9eb67890' },
									{ peer: 'http://dietpi.lan:8053', kind: 'plugin', plugin: 'devices', ours: '9a8b7c6d5e4f', theirs: '0123456789ab' }
								]
							: [],
					log_spool:
						typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.spool') === '1'
							? { 'pg-querylog': { events: 18_240, bytes: 3_400_000, max_bytes: 67_108_864, spooled: 18_240, replayed: 0, dropped: 0, oldest_ms: now() - 600_000, last_error: 'connect 192.168.0.229:5434: connection refused' } }
							: {}
				});
			}
			case path === '/ratelimit':
				return json({ enabled: true, qps: 200, burst: 400, action: 'drop', limited_total: 5321, tracked_clients: 14, clients: [{ client: '192.168.0.66', limited: 5300, tokens: 0, limiting: true }, { client: '192.168.0.57', limited: 21, tokens: 380, limiting: false }] });
			case path === '/clients/attribution':
				return json({
					'172.19.0.1': { name: 'docker (bridge shipyard)', kind: 'gateway', network: 'shipyard', containers: ['radarr', 'sonarr'] },
					'172.19.0.7': { name: 'jellyfin', kind: 'container', network: 'shipyard' }
				});
			case path === '/stats': {
				const n = Math.min(Math.max(Number(p.get('top') ?? 20), 1), 100);
				const st = rows.filter((r) => r.tsMs > now() - 86400_000 && (p.get('include_system') === 'true' || !r.system));
				const m = new Map<string, { name: string; qtype: string; count: number; client: string | null }>();
				for (const r of st) {
					const k = `${r.name}|${r.qtype}|${r.client}`;
					const e = m.get(k) ?? { name: r.name, qtype: String(r.qtype), count: 0, client: r.client };
					e.count++;
					m.set(k, e);
				}
				const hits = st.filter((r) => r.result === 'cached').length * 9;
				return json({
					cache: { entries: 18_442, hits, stale_hits: Math.floor(hits * 0.05), misses: st.filter((r) => r.result === 'allowed').length * 9 },
					blocklist: { raw_total: 1_105_319, unique: 1_043_878, pruned: 34, stored: 1_043_844 },
					upstream_coalesced: 17,
					query_latency: mockLatency(),
					top_names: [...m.values()].sort((a, b) => b.count - a.count).slice(0, n)
				});
			}
			case path.startsWith('/querylog/') && !querylogOn():
				return err(404, 'not_found', 'no query-log plugin configured');
			case path === '/querylog/search-leaks': {
				const since = Number(p.get('since') ?? now() - 86400_000);
				const rs = rows.filter((r) => r.tsMs >= since && r.leak && (!p.get('client') || r.client === p.get('client')));
				const byName = new Map<string, { count: number; ips: Set<string> }>();
				const byClient = new Map<string, { count: number; names: Set<string>; example: string }>();
				for (const r of rs) {
					const n = byName.get(r.name) ?? { count: 0, ips: new Set() };
					n.count++;
					n.ips.add(r.client);
					byName.set(r.name, n);
					const c = byClient.get(r.client) ?? { count: 0, names: new Set(), example: r.name };
					c.count++;
					c.names.add(r.name);
					c.example = r.name;
					byClient.set(r.client, c);
				}
				return json({
					total: rs.length,
					names: [...byName].sort((a, b) => b[1].count - a[1].count).map(([name, v]) => ({ name, count: v.count, clients: v.ips.size, client_ips: [...v.ips].slice(0, 10), rcode: 3 })),
					clients: [...byClient].sort((a, b) => b[1].count - a[1].count).map(([client, v]) => ({ client, count: v.count, names: v.names.size, example: v.example }))
				});
			}
			case path.startsWith('/querylog/') && analyticsPath(path): {
				const { handleAnalytics } = await import('./analytics');
				return json(handleAnalytics(path, p, rows));
			}
			case path === '/insights/anomalies': {
				const { anomalies } = await import('./analytics');
				return json(anomalies(p));
			}
			case m === 'GET' && path === '/readiness':
				return json((await import('./resolution')).readiness());
			case m === 'GET' && path === '/resolution-diagnostics':
				return json((await import('./resolution')).resolution);
			case path === '/upstreams': {
				const dnscryptDemo = typeof localStorage !== 'undefined' && localStorage.getItem('warren.mock.dnscrypt') === '1';
				const baseRows = upstreamRows();
				if (dnscryptDemo) {
					const { DEMO_DNSCRYPT_STAMP, DEMO_RELAY_STAMP, decodeMockStamp } = await import('./dnscrypt');
					const info = decodeMockStamp(DEMO_DNSCRYPT_STAMP);
					const nowSec = nowS();
					baseRows.unshift({
						upstream: DEMO_DNSCRYPT_STAMP,
						display_name: info.display_name,
						protocol: info.protocol,
						stamp_info: info,
						dnscrypt: {
							provider_name: info.provider_name ?? info.display_name,
							resolver_addr: info.addr ?? '9.9.9.9:8443',
							anonymized: true,
							require_anonymized: true,
							configured_relays: [DEMO_RELAY_STAMP],
							active_relay: '51.158.108.203:443',
							cert_serial: 1712048912,
							cipher_suite: 'XChaCha20-Poly1305',
							cert_ts_start: nowSec - 6 * 3600,
							cert_ts_end: nowSec + 18 * 3600,
							last_refreshed_unix: nowSec - 300,
							last_error: null
						},
						role: recursorOn() ? 'inactive' : 'primary',
						state: 'closed',
						score: 21.4,
						latency_ms: 21.4,
						error_rate: 0.001,
						timeout_rate: 0,
						divergence_rate: 0,
						queries: 4120,
						failures: 4,
						consecutive_failures: 0,
						ejections: 0,
						divergences: 0,
						dnssec: {
							validates: true,
							checked_at: nowSec - 120,
							detail: 'AD on 2 signed name(s), SERVFAIL on 1 bogus name(s)',
							regressed: false
						}
					});
					return json({
						mode: recursorOn() ? 'recursive' : 'forward',
						strategy: 'fastest_n',
						divergence_total: 10,
						pools: ['family', 'work'],
						upstreams: baseRows,
						dnscrypt: {
							relays: [DEMO_RELAY_STAMP],
							require_anonymized: true,
							cert_refresh_secs: 14400
						}
					});
				}
				return json({
					mode: recursorOn() ? 'recursive' : 'forward',
					strategy: 'fastest_n',
					divergence_total: 10,
					pools: ['family', 'work'],
					upstreams: baseRows,
					dnscrypt: {
						relays: [],
						require_anonymized: false,
						cert_refresh_secs: 14400
					}
				});
			}
			case path === '/recursor' && m === 'GET': {
				if (!recursorOn()) {
					return json({ enabled: false, mode: 'forward', snapshot: null, cache_hit_ratio: null });
				}
				return json({
					enabled: true,
					mode: 'recursive',
					cache_hit_ratio: 0.742,
					snapshot: {
						dnssec: true,
						ipv4_only_mode: 'auto-detected',
						roots: 13,
						ns_cache_size: 4096,
						record_cache_size: 32768,
						validation_cache_size: 8192,
						queries_total: 14820,
						dnssec_secure: 6412,
						dnssec_insecure: 8384,
						dnssec_bogus: 3,
						dnssec_ds_fallback: 19,
						cname_revalidated: 142,
						timeouts: 2,
						errors: 0,
						primed: true,
						primed_at_unix: nowS() - 1840,
						prime_ok: 13,
						prime_failed: 0,
						prime_elapsed_ms: 42,
						qname_minimization: 'relaxed',
						case_randomization: true,
						opportunistic_encryption: true,
						encrypted_nameservers: 24,
						reprime_count: 3,
						last_primed_unix: nowS() - 1840,
						reprime_interval_secs: 43200,
						max_outbound_qps: 500,
						outbound_rate_limited: 4
					}
				});
			}
			case !!(mt = path.match(/^\/upstreams\/([^/]+)\/failures$/)): {
				const label = decodeURIComponent(mt![1]);
				const i = upstreamLabels.indexOf(label);
				if (i < 0) return err(404, 'not_found', `no upstream ${label}`);
				const kinds = ['timeout', 'error', 'servfail', 'refused'] as const;
				const n = Math.min(50, [3, 5, 12, 50][i]);
				const t = now();
				return json({
					upstream: label,
					failures: Array.from({ length: n }, (_, k) => {
						const kind = kinds[(k + i) % kinds.length];
						return {
							ts: t - k * 47_000,
							qname: `${['api', 'cdn', 'www', 'mail'][k % 4]}.example${k}.com.`,
							qtype: k % 3 ? 'A' : 'AAAA',
							client: null,
							kind,
							message: kind === 'timeout' ? 'no answer within 2000 ms' : kind === 'error' ? 'connection reset by peer' : `upstream answered ${kind === 'servfail' ? 'SERVFAIL' : 'REFUSED'}`,
							rcode: kind === 'servfail' ? 2 : kind === 'refused' ? 5 : null,
							elapsed_ms: kind === 'timeout' ? 2000 : 12.5 + k
						};
					})
				});
			}
			case path === '/querylog/search': {
				const limit = Math.min(Math.max(Number(p.get('limit') ?? 100), 1), 1000);
				let rs = filterRows(p);
				const cur = p.get('cursor');
				if (cur) {
					const mm = /^(\d+)_(\d+)$/.exec(cur);
					if (!mm) return err(400, 'bad_request', `invalid cursor "${cur}"`);
					const [cts, cid] = [Number(mm[1]) / 1000, Number(mm[2])];
					rs = rs.filter((r) => r.tsMs < cts || (r.tsMs === cts && r.id < cid));
				}
				const page = rs.slice(-limit - 1).reverse();
				const more = page.length > limit;
				const out = page.slice(0, limit);
				const last = out[out.length - 1];
				return json({ rows: out.map(strip), next_cursor: more && last ? `${last.tsMs * 1000}_${last.id}` : null });
			}
			case path === '/querylog/stats': {
				const bucket = p.get('bucket') ?? '5m';
				const secs = { '1m': 60, '5m': 300, '1h': 3600 }[bucket];
				if (!secs) return err(400, 'bad_request', `bucket must be 1m, 5m or 1h, got "${bucket}"`);
				if (!p.get('since')) p.set('since', String(now() - 86400_000));
				const includeSystem = p.get('include_system') === 'true';
				const all = filterRows(p);
				const rs = includeSystem ? all : all.filter((r) => !r.system);
				const n = Math.min(Math.max(Number(p.get('top') ?? 10), 1), 100);
				const series = new Map<number, SeriesPoint>();
				for (const r of rs) {
					const t = Math.floor(r.tsMs / 1000 / secs) * secs * 1000;
					const s = series.get(t) ?? { t, total: 0, blocked: 0, cached: 0, error: 0, rewrite: 0 };
					s.total++;
					if (r.result !== 'allowed') s[r.result]++;
					series.set(t, s);
				}
				return json({
					bucket,
					bucket_secs: secs,
					totals: { ...count(rs), system_hidden: all.length - rs.length },
					include_system: includeSystem,
					series: [...series.values()].sort((a, b) => a.t - b.t),
					top_domains: top(rs, (r) => r.name, n),
					top_clients: top(rs, (r) => r.client, n),
					top_blocked: top(
						rs.filter((r) => r.result === 'blocked'),
						(r) => r.name,
						n
					)
				});
			}
			case !!(mt = path.match(/^\/querylog\/clients\/(.+)$/)): {
				const client = decodeURIComponent(mt![1]);
				if (!/^[\d.]+$|:/.test(client)) return err(400, 'bad_request', `client must be an IP address, got "${client}"`);
				const q = new URLSearchParams({ client, since: p.get('since') ?? String(now() - 86400_000) });
				const rs = filterRows(q);
				const blocked = rs.filter((r) => r.result === 'blocked');
				const s: ClientSummary = {
					client,
					...count(rs),
					distinct_domains: new Set(rs.map((r) => r.name)).size,
					first_seen: rs[0]?.ts ?? null,
					last_seen: rs[rs.length - 1]?.ts ?? null,
					avg_duration_us: rs.length ? Math.round(rs.reduce((a, r) => a + r.duration_us, 0) / rs.length) : null,
					groups: top(rs, (r) => r.group, 10),
					qtypes: top(rs, (r) => String(r.qtype), 10),
					top_domains: top(rs, (r) => r.name, 10),
					top_blocked: top(blocked, (r) => r.name, 10)
				};
				return json(s);
			}
			case path === '/explain':
				return json(explainFor(p.get('name') ?? '', p.get('qtype') ?? 'A', p.get('client') ?? '127.0.0.1'));
			case path === '/triage' && m === 'GET': {
				if (!querylogOn()) return err(404, 'not_found', 'no query-log plugin or local querylog configured');
				const client = p.get('client')?.trim();
				if (!client) return err(400, 'bad_request', 'missing required query parameter `client`');
				const sinceSecs = parseDurationSecs(p.get('since'));
				const limit = Math.min(Math.max(Number(p.get('limit') ?? 10) || 10, 1), 100);
				return json(triageFor(client, sinceSecs, limit));
			}
			case path === '/temp-rules' && m === 'GET':
				tempState = tempState.filter((t) => t.expires_at > nowS());
				return json(tempState);
			case path === '/temp-rules' && m === 'POST': {
				const b = await body<{ domain: string; action: 'allow' | 'block'; ttl_secs: number; group?: string | null; reason?: string }>();
				if (b.group && !groups.some((g) => g.name === b.group)) return err(400, 'bad_request', `unknown group ${b.group}`);
				const t: TempRule = { id: tempId++, domain: b.domain, action: b.action, group: b.group ?? null, expires_at: nowS() + b.ttl_secs, reason: b.reason };
				tempState.push(t);
				return json(t, 201);
			}
			case !!(mt = path.match(/^\/temp-rules\/(\d+)$/)) && m === 'DELETE': {
				const before = tempState.length;
				tempState = tempState.filter((t) => t.id !== Number(mt![1]));
				if (tempState.length === before) return err(404, 'not_found', `no temporary rule ${mt![1]}`);
				return json({ removed: true });
			}
			case path === '/allow' && m === 'POST': {
				const { domain, group } = await body<{ domain: string; group: string | null }>();
				for (const g of groups) if ((!group || g.name === group) && !g.allow.includes(domain)) g.allow.push(domain);
				return json(groups);
			}
			case path === '/devices':
				return json(deviceView());
			case !!(mt = path.match(/^\/devices\/([^/]+)\/label$/)) && m === 'PUT': {
				const ip = decodeURIComponent(mt![1]);
				const d = devices.find((x) => x.ip === ip);
				if (!d) return err(404, 'not_found', `no device ${ip}`);
				const { name } = await body<{ name: string }>();
				d.name = name || null;
				d.source = name ? 'label' : null;
				return json(deviceView().find((x) => x.ip === ip));
			}
			case !!(mt = path.match(/^\/devices\/([^/]+)$/)) && m === 'DELETE': {
				const ip = decodeURIComponent(mt![1]);
				const i = devices.findIndex((x) => x.ip === ip);
				if (i >= 0) devices.splice(i, 1);
				return json({ ip, forgotten: i >= 0 });
			}
			case path === '/groups' && m === 'GET':
				return json(groups.map((g) => ({ ...g, active_schedules: g.schedules.filter((s) => scheduleActive(s, new Date())).map((s) => s.name) })));
			case path === '/groups' && m === 'POST': {
				const { active_schedules: _a, dynamic_clients: _d, ...g } = await body<Group>();
				if (groups.some((x) => x.name === g.name)) return err(409, 'conflict', `group ${g.name} exists`);
				groups.push(g);
				return json(g, 201);
			}
			case !!(mt = path.match(/^\/groups\/([^/]+)$/)): {
				const name = decodeURIComponent(mt![1]);
				const i = groups.findIndex((g) => g.name === name);
				if (i < 0) return err(404, 'not_found', `no group ${name}`);
				if (m === 'DELETE') {
					groups.splice(i, 1);
					return noContent();
				}
				const { active_schedules: _a, dynamic_clients: _d, ...g } = await body<Group>();
				const prevDyn = groups[i].dynamic_clients;
				groups[i] = prevDyn?.length ? { ...g, dynamic_clients: prevDyn } : g;
				cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0');
				snaps.unshift({ id: `${new Date().toISOString().replace(/[-:]|\.\d+/g, '')}-${cfgHash}`, created_at: nowS(), hash: cfgHash, reason: `ui: group ${g.name} updated` });
				return json(groups[i]);
			}
			case path === '/services':
				return json(services);
			case (path === '/blocklists' || path === '/lists') && m === 'GET':
				return json(listsState.map((l) => ({ ...l, used_by: usedBy(l.name) })));
			case (path === '/blocklists' || path === '/lists') && m === 'POST': {
				const l = await body<ListReq>();
				if (!l.name || (!l.url && !l.path)) return err(400, 'bad_request', 'a list needs a name and a url or path');
				if (listsState.some((x) => x.name === l.name)) return err(409, 'conflict', `list ${l.name} exists`);
				const n: BlockList = { name: l.name, source: 'config', url: l.url ?? null, path: l.path ?? null, format: l.format ?? 'auto', entries: 0, updated_at: null, error: null, used_by: [] };
				listsState.push(n);
				return json(n, 201);
			}
			case /^\/(blocklists|lists)\/refresh$/.test(path) && m === 'POST':
				return json(listsState.map((l) => (l.error ? { name: l.name, entries: null, error: l.error } : ((l.updated_at = nowS()), { name: l.name, entries: l.entries, error: null }))));
			case !!(mt = path.match(/^\/(?:blocklists|lists)\/([^/]+)$/)): {
				const name = decodeURIComponent(mt![1]);
				const i = listsState.findIndex((l) => l.name === name);
				if (i < 0) return err(404, 'not_found', `no list ${name}`);
				if (listsState[i].source !== 'config') return err(400, 'bad_request', `list ${name} comes from a plugin and is read-only`);
				const users = usedBy(name);
				if (m === 'DELETE') {
					if (users.length) return err(409, 'conflict', `list ${name} is used by ${users.join(', ')}`);
					listsState.splice(i, 1);
					return noContent();
				}
				const l = await body<ListReq>();
				if (l.name !== name && users.length) return err(409, 'conflict', `list ${name} is used by ${users.join(', ')}; cannot rename`);
				listsState[i] = { ...listsState[i], name: l.name, url: l.url ?? null, path: l.path ?? null, format: l.format ?? 'auto' };
				return json({ ...listsState[i], used_by: usedBy(l.name) });
			}
			case path === '/config' && m === 'GET':
				return json(configDoc(currentText()));
			case path === '/config' && m === 'PUT': {
				const b = await body<{ text: string; hash: string }>();
				if (b.hash !== cfgHash) return err(409, 'conflict', 'config changed since it was read (stale hash)');
				cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0');
				snaps.unshift({ id: `${new Date().toISOString().replace(/[-:]|\.\d+/g, '')}-${cfgHash}`, created_at: nowS(), hash: cfgHash, reason: 'ui: config edited' });
				liveText = b.text;
				recordHistory('api: config edited', b.text);
				return json(configDoc(b.text));
			}
			case path === '/config/apply' && m === 'POST': {
				const b = await body<{ text?: string; files?: Record<string, string>; hash?: string; source?: string }>();
				if (b.hash && b.hash !== cfgHash) return err(409, 'conflict', 'config changed since it was read (stale hash)');
				const text = b.text ?? Object.values(b.files ?? {})[0];
				if (text === undefined) return err(400, 'bad_request', 'need text or files');
				cfgHash = Math.floor(rnd() * 0xffffffff).toString(16).padStart(8, '0');
				snaps.unshift({ id: `${new Date().toISOString().replace(/[-:]|\.\d+/g, '')}-${cfgHash}`, created_at: nowS(), hash: cfgHash, reason: b.source ?? 'api' });
				liveText = text;
				recordHistory(b.source ?? 'api', text);
				return json(configDoc(text));
			}
			case path === '/config/diff' && m === 'POST': {
				const b = await body<{ text: string }>();
				const lines = b.text.split("\n").length - currentText().split('\n').length;
				const changed = b.text !== currentText();
				const differences = lines
					? [{ name: 'ads.example.com', qtype: 'A', client: '192.168.0.31', count: 412, current: { rcode: 'NOERROR', answers: ['A 93.184.216.34'], decided_by: 'upstream' }, candidate: { rcode: 'NXDOMAIN', answers: [], decided_by: 'blocking' } }]
					: [];
				return json({ changed, sections: changed ? ['blocking'] : [], answers: { checked: 200, changed: differences.length, differences } });
			}
			case path === '/history' && m === 'GET': {
				const n = Math.max(Number(p.get('n') ?? 20), 1);
				return json(historyState.slice(-n).reverse().map(({ files: _f, ...h }) => h));
			}
			case path === '/history/diff' && m === 'GET': {
				const pick = (v: string | null) => (v === null || v === 'HEAD' ? historyState[historyState.length - 1] : historyState.find((h) => h.rev === Number(v)));
				const [a, b] = [pick(p.get('from')), pick(p.get('to'))];
				if (!a || !b) return err(404, 'not_found', 'no such revision');
				const [la, lb] = [a.files['warren.jsonc'].split('\n'), b.files['warren.jsonc'].split('\n')];
				const changes: { path: string; old?: string; new?: string }[] = [];
				for (let i = 0; i < Math.max(la.length, lb.length); i++)
					if (la[i] !== lb[i]) changes.push({ path: `warren.jsonc:${i + 1}`, ...(la[i] !== undefined ? { old: la[i].trim() } : {}), ...(lb[i] !== undefined ? { new: lb[i].trim() } : {}) });
				const text = changes.map((c) => `${c.path}\n${c.old !== undefined ? `- ${c.old}\n` : ''}${c.new !== undefined ? `+ ${c.new}` : ''}`).join('\n');
				return json({ from: a.rev, to: b.rev, changes, text });
			}
			case !!(mt = path.match(/^\/history\/(\d+)$/)) && m === 'GET': {
				const h = historyState.find((x) => x.rev === Number(mt![1]));
				if (!h) return err(404, 'not_found', 'no such revision');
				return json({ ...h, dir: false });
			}
			case path === '/snapshots':
				return json(snaps);
			case path === '/cluster/sync' && m === 'GET':
				return json(syncState);
			case path === '/cluster/sync' && m === 'POST': {
				const force = !!(await body<{ force?: boolean }>().catch(() => null))?.force;
				const results = syncState.peers.map((p) => {
					if (syncState.conflicts.length && !force) return { peer: p.url, result: 'conflict', hash: p.hash, error: null };
					p.hash = syncState.hash;
					p.status = 'in_sync';
					return { peer: p.url, result: 'applied', hash: p.hash, error: null };
				});
				if (force || !syncState.conflicts.length) syncState.conflicts = [];
				syncState.last_push = nowS();
				return json({ results, status: syncState });
			}
			case path === '/cluster/sync/pull' && m === 'POST': {
				const p = syncState.peers[0];
				syncState.hash = p.hash;
				p.status = 'in_sync';
				syncState.conflicts = [];
				syncState.last_receive = nowS();
				return json({ applied: true, hash: p.hash, peer: p.url, status: syncState });
			}
			case path === '/cluster/sync/mode' && m === 'PUT': {
				const b = await body<{ mode?: string; sync_dnssec_keys?: boolean }>();
				const mode = b.mode;
				if (mode !== 'auto' && mode !== 'manual' && mode !== 'off') return err(400, 'bad_request', 'mode must be auto, manual or off');
				syncState.mode = mode;
				if (typeof b.sync_dnssec_keys === 'boolean') syncState.sync_dnssec_keys = b.sync_dnssec_keys;
				return json(syncState);
			}
			case !!(mt = path.match(/^\/snapshots\/([^/]+)\/rollback$/)): {
				const s = snaps.find((x) => x.id === decodeURIComponent(mt![1]));
				if (!s) return err(404, 'not_found', 'no such snapshot');
				cfgHash = s.hash;
				return json({ rolled_back_to: s.id, config_hash: s.hash });
			}
			case !!(mt = path.match(/^\/snapshots\/([^/]+)$/)):
			{
				const s = snaps.find((x) => x.id === decodeURIComponent(mt![1]));
				if (!s) return err(404, 'not_found', 'no such snapshot');
				const text = configText();
				return json({ ...s, dir: false, text, files: { 'warren.jsonc': text } });
			}
		}
	} catch (e) {
		return err(400, 'bad_request', (e as Error).message);
	}
	return err(404, 'not_found', `no route ${m} ${path}`);
}

// Mirrors the server's schedule semantics: `end <= start` crosses midnight; equal = all day.
const dayKeys = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] as const;
export function scheduleActive(s: { days: string[]; start: string; end: string }, d: Date): boolean {
	const mins = (t: string) => Number(t.slice(0, 2)) * 60 + Number(t.slice(3, 5));
	const [a, b, cur] = [mins(s.start), mins(s.end), d.getHours() * 60 + d.getMinutes()];
	const on = (day: number) => s.days.length === 0 || s.days.includes(dayKeys[(day + 7) % 7]);
	if (a === b) return on(d.getDay());
	if (a < b) return on(d.getDay()) && cur >= a && cur < b;
	return (on(d.getDay()) && cur >= a) || (on(d.getDay() - 1) && cur < b);
}
