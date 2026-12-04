// Demo-only structured settings adapter. The real server uses JSONC CST edits.
// The existing demo config has full-line // comments, not arbitrary JSONC. Keep this
// intentionally limited parser here rather than pretending to implement a CST in JS.
import type { DnsSettingsChange, DnsSettingsDoc, DnsSettingsPreview, DnsValue } from '../dns-settings';

type Context = {
	text: () => string;
	hash: () => string;
	save: (text: string, source: string) => void;
	sync: () => { mode: string; peers: unknown[] };
	json: (value: unknown, status?: number) => Response;
	err: (status: number, code: string, message: string) => Response;
};
const fields: Record<string, DnsValue> = {
	'upstream.servers': ['udp://1.1.1.1:53'], 'upstream.timeout_ms': 2000,
	'upstream.bootstrap_servers': [], 'upstream.fallback_servers': [],
	'upstream.strategy': 'race_all', 'upstream.fastest_n': 2,
	forwarders: [], 'server.listen': ['0.0.0.0:53'], 'server.http_listen': '127.0.0.1:8053',
	'server.tls.dot_listen': null, 'server.tls.doh_listen': null, 'server.tls.doq_listen': null,
	'server.tls.doh_path': null, 'server.tls.cert_file': null, 'server.tls.key_file': null,
	'server.tls.acl': null, 'server.tls.acme': null, 'server.tls.acme.domains': null,
	'server.tls.acme.cloudflare.api_token_env': null
};
function at(config: Record<string, unknown>, field: string): unknown {
	return field.split('.').reduce<unknown>((value, key) => value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined, config);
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
	const values: Record<string, DnsValue> = Object.fromEntries(Object.entries(fields).map(([key, fallback]): [string, DnsValue] => {
		const actual = at(config, key);
		return [key, actual === undefined ? fallback : actual as DnsValue];
	}));
	// Defaults inside an enabled TLS block mirror the server's TlsConfig defaults.
	if (tls) {
		for (const key of ['dot_listen', 'doh_listen', 'doq_listen', 'acl']) values[`server.tls.${key}`] ??= [];
		values['server.tls.doh_path'] ??= '/dns-query';
	}
	return { hash: ctx.hash(), values, tls_enabled: !!tls, sync_mode: ctx.sync().mode as DnsSettingsDoc['sync_mode'], restart_fields: [...Object.keys(fields).filter(key => key.startsWith('server.')), 'server.tls'] };
}
function endpoint(value: string, named: boolean, bootstrap = false) {
	// Demo does a structural preview. The real API validates decoded stamp contents as well.
	if (value.startsWith('sdns://')) return !bootstrap && /^sdns:\/\/[A-Za-z0-9_-]+$/.test(value);
	const input = value.includes('://') ? value : `udp://${value}`;
	const m = /^(udp|tcp|tls|quic|h3|https):\/\/(\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::(\d+))?(\/[^?#\\\s]*)?(?:#([a-z0-9.-]+))?$/i.exec(input);
	if (!m || (m[3] && (+m[3] === 0 || +m[3] > 65535))) return false;
	const [,scheme,host,,path,identity] = m;
	const literal = host.startsWith('[') || /^(?:\d+\.){3}\d+$/.test(host);
	if (literal && !host.startsWith('[') && new URL(`https://${host}`).hostname !== host) return false;
	if (host.startsWith('[')) new URL(`https://${host}`); // validate IPv6 syntax
	if (bootstrap && (scheme !== 'udp' || !literal)) return false;
	const dnsName = (s: string) => s.length <= 253 && !/^\d+(?:\.\d+)*$/.test(s) && s.replace(/\.$/, '').split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
	if (!literal && (!named || !dnsName(host))) return false;
	if (!!path !== ['https','h3'].includes(scheme)) return false;
	if (identity && (!literal || !['tls','https','h3','quic'].includes(scheme) || !dnsName(identity))) return false;
	return true;
}
function validate(config: Record<string, unknown>, selected: string[]) {
	// Only validate edited demo endpoints, so unrelated listener edits remain usable.
	const bootstrap = at(config, 'upstream.bootstrap_servers') ?? [];
	if (!Array.isArray(bootstrap) || !bootstrap.every(v => typeof v === 'string' && endpoint(v, false, true))) throw new Error('Bootstrap servers must be literal UDP endpoints');
	for (const field of ['upstream.servers', 'upstream.fallback_servers']) {
		const servers = at(config, field) ?? fields[field];
		if ((selected.includes(field) || selected.includes('upstream.bootstrap_servers')) && (!Array.isArray(servers) || (!servers.length && field === 'upstream.servers') || servers.some(v => typeof v !== 'string' || !endpoint(v, !!bootstrap.length)))) throw new Error(`${field} must contain valid resolver endpoints. Hostnames need bootstrap servers.`);
	}
	const timeout = at(config, 'upstream.timeout_ms');
	if (timeout !== undefined && (!Number.isInteger(timeout) || Number(timeout) < 1)) throw new Error('upstream.timeout_ms must be a positive integer');
	for (const row of (at(config, 'forwarders') ?? []) as { zone: string; servers: string[] }[]) {
		if (!row.zone || !row.servers?.length || row.servers.some(v => !endpoint(v, !!bootstrap.length))) throw new Error('conditional forwarders need a zone and valid servers');
	}
	if (at(config, 'server.tls')) {
		const cert = at(config, 'server.tls.cert_file');
		const key = at(config, 'server.tls.key_file');
		const acme = at(config, 'server.tls.acme');
		if (acme ? cert || key || !(at(config, 'server.tls.acme.domains') as unknown[] | undefined)?.length || !at(config, 'server.tls.acme.cloudflare.api_token_env') : !cert || !key) throw new Error('TLS needs certificate and key file references, or ACME domains and token environment variable');
	}
}

export async function dnsSettingsMock(method: string, path: string, req: Request, ctx: Context): Promise<Response> {
	try {
		const config = parse(ctx.text());
		const doc = document(config, ctx);
		if (method === 'GET' && path === '/settings/dns') return ctx.json(doc);
		if (!((method === 'POST' && path === '/settings/dns/preview') || (method === 'PUT' && path === '/settings/dns'))) return ctx.err(404, 'not_found', 'unknown DNS settings operation');
		const body = await req.json() as DnsSettingsChange;
		if (body.hash !== ctx.hash()) return ctx.err(409, 'conflict', 'config changed since it was read (stale hash)');
		const selected = Object.keys(body.changes ?? {});
		if (!selected.length) return ctx.err(400, 'bad_request', 'select at least one changed setting');
		for (const field of selected) {
			if (!(field in fields) && field !== 'server.tls') return ctx.err(400, 'bad_request', `unsupported DNS setting: ${field}`);
			if (selected.some(other => other !== field && field.startsWith(`${other}.`))) return ctx.err(400, 'bad_request', 'cannot edit a parent and its child fields together');
			if (['server.tls', 'server.tls.acme'].includes(field) && body.changes[field] !== null) return ctx.err(400, 'bad_request', 'edit selected child fields to enable TLS or ACME');
			assign(config, field, body.changes[field]);
		}
		validate(config, selected);
		// Consent is bound to both the shared config revision and the exact selected values.
		const previewHash = JSON.stringify({ hash: body.hash, changes: body.changes });
		const after = document(config, ctx);
		const preview: DnsSettingsPreview = { hash: body.hash, preview_hash: previewHash, changes: selected.map(field => ({ field, before: field === 'server.tls' ? at(parse(ctx.text()), field) as DnsValue ?? null : doc.values[field], after: field === 'server.tls' ? null : after.values[field], restart_required: field.startsWith('server.') })).filter(change => JSON.stringify(change.before) !== JSON.stringify(change.after)) };
		if (method === 'POST') return ctx.json(preview);
		if (!body.preview_hash) return ctx.err(400, 'bad_request', 'preview and confirm this candidate before saving');
		if (body.preview_hash !== previewHash) return ctx.err(409, 'conflict', 'candidate differs from the preview; preview again');
		const comments = ctx.text().split('\n').filter(line => /^\s*\/\//.test(line)).join('\n');
		ctx.save(`${comments}\n${JSON.stringify(config, null, 2)}\n`, 'api: DNS settings updated');
		return ctx.json(document(config, ctx));
	} catch (error) {
		return ctx.err(400, 'bad_request', `Demo config validation: ${error instanceof Error ? error.message : String(error)}`);
	}
}
