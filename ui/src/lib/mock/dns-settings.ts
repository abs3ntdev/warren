// Demo-only structured settings adapter. The real server uses JSONC CST edits.
// The existing demo config has full-line // comments, not arbitrary JSONC. Keep this
// intentionally limited parser here rather than pretending to implement a CST in JS.
import type {
	BlockResponseMode,
	DdrConfig,
	DnscryptConfig,
	DnsSettingsChange,
	DnsSettingsDoc,
	DnsSettingsPreview,
	DnsValue,
	EcsConfig,
	QnameMinimization,
	RecursorConfig,
	UpstreamMode,
	UpstreamPoolConfig,
	UpstreamStrategy,
	WebhookConfig,
	WebhookFormat
} from '../dns-settings';

type Context = {
	text: () => string;
	hash: () => string;
	save: (text: string, source: string) => void;
	sync: () => { mode: string; peers: unknown[] };
	json: (value: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
};

const STRATEGIES: readonly UpstreamStrategy[] = ['race_all', 'fastest_n', 'strict_order'];
const UPSTREAM_MODES: readonly UpstreamMode[] = ['forward', 'recursive'];
const QNAME_MINIMIZATION_MODES: readonly QnameMinimization[] = ['relaxed', 'strict'];
const RESPONSE_MODES: readonly BlockResponseMode[] = ['nxdomain', 'zero_ip', 'nodata', 'refused', 'custom_ip'];
const WEBHOOK_FORMATS: readonly WebhookFormat[] = ['generic', 'discord', 'slack', 'gotify', 'apprise'];

const fields: Record<string, DnsValue> = {
	'upstream.mode': 'forward',
	'upstream.recursor': {
		dnssec: true,
		ns_cache_size: 4096,
		record_cache_size: 65536,
		validation_cache_size: 8192,
		max_recursion_depth: 24,
		ipv4_only: false,
		prime: true,
		root_hints_file: null,
		qname_minimization: 'relaxed',
		case_randomization: false,
		opportunistic_encryption: false,
		reprime_interval_secs: 43200,
		max_outbound_qps: 0
	},
	'upstream.dnscrypt': {
		relays: [],
		routes: {},
		require_anonymized: false,
		cert_refresh_secs: 14400,
		resolvers_url: null,
		relays_url: null
	},
	'upstream.servers': ['udp://1.1.1.1:53'],
	'upstream.timeout_ms': 2000,
	'upstream.bootstrap_servers': [],
	'upstream.fallback_servers': [],
	'upstream.strategy': 'race_all',
	'upstream.fastest_n': 2,
	'upstream.pools': {},
	'upstream.ecs': null,
	forwarders: [],
	'blocking.response_mode': 'nxdomain',
	'blocking.response_ip': [],
	'blocking.ede': false,
	'blocking.icloud_private_relay': false,
	'server.listen': ['0.0.0.0:53'],
	'server.http_listen': '127.0.0.1:8053',
	'server.nsid': null,
	'server.dns_cookies': true,
	'server.tls.dot_listen': null,
	'server.tls.doh_listen': null,
	'server.tls.doh3_listen': null,
	'server.tls.doq_listen': null,
	'server.tls.doh_path': null,
	'server.tls.pad_responses': null,
	'server.tls.cert_file': null,
	'server.tls.key_file': null,
	'server.tls.acl': null,
	'server.tls.trusted_proxies': null,
	'server.tls.client_id': null,
	'server.tls.ddr': null,
	'server.tls.acme': null,
	'server.tls.acme.domains': null,
	'server.tls.acme.cloudflare.api_token_env': null,
	'querylog.enabled': false,
	'querylog.max_entries': 50000,
	'querylog.persist': false,
	'querylog.exclude_clients': [],
	'querylog.exclude_domains': [],
	'querylog.anonymize_client_ip': false,
	'alerts.webhooks': [],
	'cluster.sync.sync_temp_rules': true
};

const isRestartField = (field: string) =>
	field !== 'server.nsid' && field !== 'server.dns_cookies' && field.startsWith('server.');

function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
	const entries = Object.entries(value as Record<string, unknown>)
		.filter(([, v]) => v !== undefined)
		.sort(([a], [b]) => a.localeCompare(b));
	return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
}

function at(config: Record<string, unknown>, field: string): unknown {
	return field
		.split('.')
		.reduce<unknown>(
			(value, key) => (value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined),
			config
		);
}

function assign(config: Record<string, unknown>, field: string, value: unknown) {
	const keys = field.split('.');
	const leaf = keys.pop()!;
	let object = config;
	for (const key of keys) {
		if (!object[key] || typeof object[key] !== 'object') object[key] = {};
		object = object[key] as Record<string, unknown>;
	}
	object[leaf] = value;
}

function parse(text: string): Record<string, unknown> {
	return JSON.parse(text.replace(/^\s*\/\/.*$/gm, '')) as Record<string, unknown>;
}

function document(config: Record<string, unknown>, ctx: Context): DnsSettingsDoc {
	const tls = at(config, 'server.tls');
	const values: Record<string, DnsValue> = Object.fromEntries(
		Object.entries(fields).map(([key, fallback]): [string, DnsValue] => {
			const actual = at(config, key);
			return [key, actual === undefined ? structuredClone(fallback) : structuredClone(actual as DnsValue)];
		})
	);
	// Defaults inside an enabled TLS block mirror the server's TlsConfig defaults.
	if (tls) {
		for (const key of ['dot_listen', 'doh_listen', 'doh3_listen', 'doq_listen', 'acl', 'trusted_proxies']) {
			values[`server.tls.${key}`] ??= [];
		}
		values['server.tls.doh_path'] ??= '/dns-query';
		values['server.tls.client_id'] ??= false;
		values['server.tls.pad_responses'] ??= true;
		values['server.tls.ddr'] ??= { enabled: false, ipv4: [], ipv6: [], ttl: 3600 };
	}
	return {
		hash: ctx.hash(),
		values,
		tls_enabled: !!tls,
		sync_mode: ctx.sync().mode as DnsSettingsDoc['sync_mode'],
		restart_fields: [...Object.keys(fields).filter(isRestartField), 'server.tls']
	};
}

function isDnsName(s: string): boolean {
	return (
		s.length > 0 &&
		s.length <= 253 &&
		!/^\d+(?:\.\d+)*$/.test(s) &&
		s
			.replace(/\.$/, '')
			.split('.')
			.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
	);
}

function isIpv4(s: string): boolean {
	if (!/^(?:\d+\.){3}\d+$/.test(s)) return false;
	try {
		return new URL(`https://${s}`).hostname === s;
	} catch {
		return false;
	}
}

function isIpv6(s: string): boolean {
	if (!s.includes(':')) return false;
	try {
		new URL(`https://[${s}]`);
		return true;
	} catch {
		return false;
	}
}

function isIp(s: string): boolean {
	return isIpv4(s) || isIpv6(s);
}

function endpoint(value: string, named: boolean, bootstrap = false) {
	// Demo does a structural preview. The real API validates decoded stamp contents as well.
	if (value.startsWith('sdns://')) return !bootstrap && /^sdns:\/\/[A-Za-z0-9_-]+$/.test(value);
	const input = value.includes('://') ? value : `udp://${value}`;
	const m = /^(udp|tcp|tls|quic|h3|https):\/\/(\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::(\d+))?(\/[^?#\\\s]*)?(?:#([a-z0-9.-]+))?$/i.exec(input);
	if (!m || (m[3] && (+m[3] === 0 || +m[3] > 65535))) return false;
	const [, scheme, host, , path, identity] = m;
	const literal = host.startsWith('[') || /^(?:\d+\.){3}\d+$/.test(host);
	if (literal && !host.startsWith('[') && !isIpv4(host)) return false;
	if (host.startsWith('[') && !isIpv6(host.slice(1, -1))) return false;
	if (bootstrap && (scheme !== 'udp' || !literal)) return false;
	if (!literal && (!named || !isDnsName(host))) return false;
	if (!!path !== ['https', 'h3'].includes(scheme)) return false;
	if (identity && (!literal || !['tls', 'https', 'h3', 'quic'].includes(scheme) || !isDnsName(identity))) return false;
	return true;
}

function validate(config: Record<string, unknown>, selected: string[]) {
	// Only validate edited demo endpoints, so unrelated listener edits remain usable.
	const bootstrap = at(config, 'upstream.bootstrap_servers') ?? [];
	if (!Array.isArray(bootstrap) || !bootstrap.every((v) => typeof v === 'string' && endpoint(v, false, true))) {
		throw new Error('Bootstrap servers must be literal UDP endpoints');
	}
	const mode = (at(config, 'upstream.mode') ?? 'forward') as UpstreamMode;
	if (!UPSTREAM_MODES.includes(mode)) {
		throw new Error(`upstream.mode must be one of: ${UPSTREAM_MODES.join(', ')}`);
	}
	const recursor = at(config, 'upstream.recursor') as RecursorConfig | undefined;
	if (recursor !== undefined && recursor !== null) {
		if (typeof recursor !== 'object' || Array.isArray(recursor)) {
			throw new Error('upstream.recursor must be an object');
		}
		if (!Number.isInteger(recursor.ns_cache_size) || recursor.ns_cache_size < 1) {
			throw new Error('upstream.recursor.ns_cache_size must be a positive integer');
		}
		if (!Number.isInteger(recursor.record_cache_size) || recursor.record_cache_size < 1) {
			throw new Error('upstream.recursor.record_cache_size must be a positive integer');
		}
		if (
			recursor.validation_cache_size !== undefined &&
			(!Number.isInteger(recursor.validation_cache_size) || recursor.validation_cache_size < 1)
		) {
			throw new Error('upstream.recursor.validation_cache_size must be a positive integer');
		}
		if (!Number.isInteger(recursor.max_recursion_depth) || recursor.max_recursion_depth < 1 || recursor.max_recursion_depth > 64) {
			throw new Error('upstream.recursor.max_recursion_depth must be an integer between 1 and 64');
		}
		if (recursor.ipv4_only !== undefined && typeof recursor.ipv4_only !== 'boolean') {
			throw new Error('upstream.recursor.ipv4_only must be a boolean');
		}
		if (recursor.prime !== undefined && typeof recursor.prime !== 'boolean') {
			throw new Error('upstream.recursor.prime must be a boolean');
		}
		if (
			recursor.qname_minimization !== undefined &&
			!QNAME_MINIMIZATION_MODES.includes(recursor.qname_minimization)
		) {
			throw new Error(`upstream.recursor.qname_minimization must be one of: ${QNAME_MINIMIZATION_MODES.join(', ')}`);
		}
		if (recursor.case_randomization !== undefined && typeof recursor.case_randomization !== 'boolean') {
			throw new Error('upstream.recursor.case_randomization must be a boolean');
		}
		if (
			recursor.opportunistic_encryption !== undefined &&
			typeof recursor.opportunistic_encryption !== 'boolean'
		) {
			throw new Error('upstream.recursor.opportunistic_encryption must be a boolean');
		}
		if (
			recursor.reprime_interval_secs !== undefined &&
			(!Number.isInteger(recursor.reprime_interval_secs) || recursor.reprime_interval_secs < 0)
		) {
			throw new Error('upstream.recursor.reprime_interval_secs must be a non-negative integer');
		}
		if (
			recursor.max_outbound_qps !== undefined &&
			(!Number.isInteger(recursor.max_outbound_qps) || recursor.max_outbound_qps < 0)
		) {
			throw new Error('upstream.recursor.max_outbound_qps must be a non-negative integer');
		}
	}
	const dnscrypt = at(config, 'upstream.dnscrypt') as DnscryptConfig | null | undefined;
	if (dnscrypt !== undefined && dnscrypt !== null) {
		if (typeof dnscrypt !== 'object' || Array.isArray(dnscrypt)) {
			throw new Error('upstream.dnscrypt must be an object');
		}
		if (
			dnscrypt.relays !== undefined &&
			(!Array.isArray(dnscrypt.relays) ||
				dnscrypt.relays.some((r) => typeof r !== 'string' || !/^sdns:\/\/[A-Za-z0-9_-]+$/.test(r)))
		) {
			throw new Error('upstream.dnscrypt.relays must contain valid sdns:// relay stamps');
		}
		if (dnscrypt.require_anonymized !== undefined && typeof dnscrypt.require_anonymized !== 'boolean') {
			throw new Error('upstream.dnscrypt.require_anonymized must be a boolean');
		}
		if (
			dnscrypt.cert_refresh_secs !== undefined &&
			(!Number.isInteger(dnscrypt.cert_refresh_secs) || dnscrypt.cert_refresh_secs < 60)
		) {
			throw new Error('upstream.dnscrypt.cert_refresh_secs must be an integer >= 60');
		}
		if (dnscrypt.routes !== undefined) {
			if (!dnscrypt.routes || typeof dnscrypt.routes !== 'object' || Array.isArray(dnscrypt.routes)) {
				throw new Error('upstream.dnscrypt.routes must be an object mapping resolver stamps to relay arrays');
			}
			for (const [k, v] of Object.entries(dnscrypt.routes)) {
				if (!Array.isArray(v) || v.some((r) => typeof r !== 'string' || !/^sdns:\/\/[A-Za-z0-9_-]+$/.test(r))) {
					throw new Error(`upstream.dnscrypt.routes[${k}] must be an array of sdns:// relay stamps`);
				}
			}
		}
	}
	for (const field of ['upstream.servers', 'upstream.fallback_servers']) {
		const servers = at(config, field) ?? fields[field];
		if (
			(selected.includes(field) || selected.includes('upstream.bootstrap_servers')) &&
			(!Array.isArray(servers) ||
				(!servers.length && field === 'upstream.servers' && mode !== 'recursive') ||
				servers.some((v) => typeof v !== 'string' || !endpoint(v, !!bootstrap.length)))
		) {
			throw new Error(`${field} must contain valid resolver endpoints. Hostnames need bootstrap servers.`);
		}
	}
	const timeout = at(config, 'upstream.timeout_ms');
	if (timeout !== undefined && (!Number.isInteger(timeout) || Number(timeout) < 1)) {
		throw new Error('upstream.timeout_ms must be a positive integer');
	}
	const strategy = at(config, 'upstream.strategy');
	if (strategy !== undefined && !STRATEGIES.includes(strategy as UpstreamStrategy)) {
		throw new Error(`upstream.strategy must be one of: ${STRATEGIES.join(', ')}`);
	}
	const pools = at(config, 'upstream.pools');
	if (pools !== undefined && pools !== null) {
		if (typeof pools !== 'object' || Array.isArray(pools)) {
			throw new Error('upstream.pools must be an object mapping pool names to pool configs');
		}
		for (const [name, raw] of Object.entries(pools as Record<string, UpstreamPoolConfig>)) {
			if (!name.trim()) throw new Error('upstream.pools: pool name must not be empty');
			if (!raw || typeof raw !== 'object' || !Array.isArray(raw.servers) || !raw.servers.length) {
				throw new Error(`upstream.pools.${name}: servers must not be empty`);
			}
			if (raw.servers.some((v) => typeof v !== 'string' || !endpoint(v, !!bootstrap.length))) {
				throw new Error(`upstream.pools.${name}: servers must contain valid resolver endpoints`);
			}
			if (raw.strategy !== undefined && raw.strategy !== null && !STRATEGIES.includes(raw.strategy)) {
				throw new Error(`upstream.pools.${name}: strategy must be one of ${STRATEGIES.join(', ')}`);
			}
			if (raw.timeout_ms !== undefined && raw.timeout_ms !== null && (!Number.isInteger(raw.timeout_ms) || raw.timeout_ms < 1)) {
				throw new Error(`upstream.pools.${name}: timeout_ms must be a positive integer`);
			}
			if (
				raw.fallback_servers !== undefined &&
				(!Array.isArray(raw.fallback_servers) ||
					raw.fallback_servers.some((v) => typeof v !== 'string' || !endpoint(v, !!bootstrap.length)))
			) {
				throw new Error(`upstream.pools.${name}: fallback_servers must contain valid resolver endpoints`);
			}
		}
	}
	const ecs = at(config, 'upstream.ecs') as EcsConfig | null | undefined;
	if (ecs !== undefined && ecs !== null) {
		if (typeof ecs !== 'object' || Array.isArray(ecs)) throw new Error('upstream.ecs must be an object or null');
		if (!Number.isInteger(ecs.ipv4_prefix) || ecs.ipv4_prefix < 0 || ecs.ipv4_prefix > 32) {
			throw new Error('upstream.ecs.ipv4_prefix must be an integer between 0 and 32');
		}
		if (!Number.isInteger(ecs.ipv6_prefix) || ecs.ipv6_prefix < 0 || ecs.ipv6_prefix > 128) {
			throw new Error('upstream.ecs.ipv6_prefix must be an integer between 0 and 128');
		}
		if (ecs.custom_ip !== undefined && ecs.custom_ip !== null && ecs.custom_ip !== '' && (typeof ecs.custom_ip !== 'string' || !isIp(ecs.custom_ip))) {
			throw new Error('upstream.ecs.custom_ip must be a valid IPv4 or IPv6 address');
		}
	}
	for (const row of (at(config, 'forwarders') ?? []) as { zone: string; servers: string[] }[]) {
		if (!row.zone || !row.servers?.length || row.servers.some((v) => !endpoint(v, !!bootstrap.length))) {
			throw new Error('conditional forwarders need a zone and valid servers');
		}
	}
	const responseMode = (at(config, 'blocking.response_mode') ?? 'nxdomain') as BlockResponseMode;
	if (!RESPONSE_MODES.includes(responseMode)) {
		throw new Error(`blocking.response_mode must be one of: ${RESPONSE_MODES.join(', ')}`);
	}
	const responseIp = at(config, 'blocking.response_ip') ?? [];
	if (!Array.isArray(responseIp) || responseIp.some((v) => typeof v !== 'string' || !isIp(v))) {
		throw new Error('blocking.response_ip must contain valid IPv4 or IPv6 addresses');
	}
	if (responseMode === 'custom_ip' && !responseIp.length) {
		throw new Error('blocking.response_mode "custom_ip" requires at least one IP in blocking.response_ip');
	}
	const maxEntries = at(config, 'querylog.max_entries');
	if (maxEntries !== undefined && (!Number.isInteger(maxEntries) || Number(maxEntries) < 1)) {
		throw new Error('querylog.max_entries must be a positive integer');
	}
	const webhooks = at(config, 'alerts.webhooks');
	if (webhooks !== undefined) {
		if (!Array.isArray(webhooks)) throw new Error('alerts.webhooks must be an array');
		for (let i = 0; i < webhooks.length; i++) {
			const wh = webhooks[i] as WebhookConfig;
			if (!wh || typeof wh !== 'object' || typeof wh.url !== 'string' || !wh.url.trim()) {
				throw new Error(`alerts.webhooks[${i}]: url must not be empty`);
			}
			if (wh.format !== undefined && !WEBHOOK_FORMATS.includes(wh.format)) {
				throw new Error(`alerts.webhooks[${i}]: format must be one of ${WEBHOOK_FORMATS.join(', ')}`);
			}
			const hasFile = typeof wh.token_file === 'string' && wh.token_file.trim().length > 0;
			const hasEnv = typeof wh.token_env === 'string' && wh.token_env.trim().length > 0;
			if (hasFile && hasEnv) {
				throw new Error(`alerts.webhooks[${i}]: set at most one of token_file or token_env, not both`);
			}
		}
	}
	if (at(config, 'server.tls')) {
		const cert = at(config, 'server.tls.cert_file');
		const key = at(config, 'server.tls.key_file');
		const acme = at(config, 'server.tls.acme');
		if (
			acme
				? cert ||
					key ||
					!(at(config, 'server.tls.acme.domains') as unknown[] | undefined)?.length ||
					!at(config, 'server.tls.acme.cloudflare.api_token_env')
				: !cert || !key
		) {
			throw new Error('TLS needs certificate and key file references, or ACME domains and token environment variable');
		}
		const ddr = at(config, 'server.tls.ddr') as DdrConfig | null | undefined;
		if (ddr && typeof ddr === 'object' && ddr.enabled) {
			const host = typeof ddr.hostname === 'string' ? ddr.hostname.trim() : '';
			if (!host || !isDnsName(host)) {
				throw new Error('server.tls.ddr.hostname must be a valid DNS hostname when DDR is enabled');
			}
			if (ddr.doh_path && !ddr.doh_path.startsWith('/')) {
				throw new Error('server.tls.ddr.doh_path must start with /');
			}
			for (const portKey of ['dot_port', 'doh_port', 'doq_port'] as const) {
				const port = ddr[portKey];
				if (port !== undefined && port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
					throw new Error(`server.tls.ddr.${portKey} must be a port between 1 and 65535`);
				}
			}
			if (ddr.ipv4 && (!Array.isArray(ddr.ipv4) || ddr.ipv4.some((v) => typeof v !== 'string' || !isIpv4(v)))) {
				throw new Error('server.tls.ddr.ipv4 must contain valid IPv4 addresses');
			}
			if (ddr.ipv6 && (!Array.isArray(ddr.ipv6) || ddr.ipv6.some((v) => typeof v !== 'string' || !isIpv6(v)))) {
				throw new Error('server.tls.ddr.ipv6 must contain valid IPv6 addresses');
			}
			if (ddr.ttl !== undefined && (!Number.isInteger(ddr.ttl) || ddr.ttl < 0)) {
				throw new Error('server.tls.ddr.ttl must be a non-negative integer');
			}
		}
	}
}

export async function dnsSettingsMock(method: string, path: string, req: Request, ctx: Context): Promise<Response> {
	try {
		const config = parse(ctx.text());
		const doc = document(config, ctx);
		if (method === 'GET' && path === '/settings/dns') return ctx.json(doc);
		if (!((method === 'POST' && path === '/settings/dns/preview') || (method === 'PUT' && path === '/settings/dns'))) {
			return ctx.err(404, 'not_found', 'unknown DNS settings operation');
		}
		const body = (await req.json()) as DnsSettingsChange;
		if (body.hash !== ctx.hash()) return ctx.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const selected = Object.keys(body.changes ?? {});
		if (!selected.length) return ctx.err(400, 'bad_request', 'select at least one changed setting');
		for (const field of selected) {
			if (!(field in fields) && field !== 'server.tls') {
				return ctx.err(400, 'bad_request', `unsupported DNS setting: ${field}`);
			}
			if (selected.some((other) => other !== field && field.startsWith(`${other}.`))) {
				return ctx.err(400, 'bad_request', 'cannot edit a parent and its child fields together');
			}
			if (['server.tls', 'server.tls.acme'].includes(field) && body.changes[field] !== null) {
				return ctx.err(400, 'bad_request', 'edit selected child fields to enable TLS or ACME');
			}
			assign(config, field, body.changes[field]);
		}
		validate(config, selected);
		// Consent is bound to both the shared config revision and the exact selected values.
		const previewHash = JSON.stringify({ hash: body.hash, changes: body.changes });
		const after = document(config, ctx);
		const preview: DnsSettingsPreview = {
			hash: body.hash,
			preview_hash: previewHash,
			changes: selected
				.map((field) => ({
					field,
					before: field === 'server.tls' ? ((at(parse(ctx.text()), field) as DnsValue) ?? null) : doc.values[field],
					after: field === 'server.tls' ? null : after.values[field],
					restart_required: isRestartField(field)
				}))
				.filter((change) => canonical(change.before) !== canonical(change.after))
		};
		if (method === 'POST') return ctx.json(preview);
		if (!body.preview_hash) return ctx.err(400, 'bad_request', 'preview and confirm this candidate before saving');
		if (body.preview_hash !== previewHash) {
			return ctx.err(409, 'conflict', 'candidate differs from the preview; preview again');
		}
		const comments = ctx
			.text()
			.split('\n')
			.filter((line) => /^\s*\/\//.test(line))
			.join('\n');
		ctx.save(`${comments}\n${JSON.stringify(config, null, 2)}\n`, 'api: DNS settings updated');
		return ctx.json(document(config, ctx));
	} catch (error) {
		return ctx.err(400, 'bad_request', `Demo config validation: ${error instanceof Error ? error.message : String(error)}`);
	}
}
