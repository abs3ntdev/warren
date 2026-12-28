// Wire types for /api/v1 (see docs/API.md). Query-history shapes mirror the pg-querylog
// control contract in PLUGINS.md exactly; devices mirror the devices plugin `list`.

export type QueryResult = 'allowed' | 'blocked' | 'cached' | 'rewrite' | 'error';
export type Bucket = '1m' | '5m' | '1h';

export interface QueryRow {
	ts: string; // RFC 3339 UTC
	client: string;
	name: string;
	qtype: number;
	rcode: number | null;
	stage: string;
	action: string;
	group: string | null;
	upstream: string | null;
	duration_us: number;
	answer: string[];
	result: QueryResult;
	rule: string | null;
	/** Tagged `stats.system` (health checks, the server itself). */
	system?: boolean;
}

export interface SearchParams {
	since?: number | string;
	until?: number | string;
	client?: string;
	domain?: string;
	domain_match?: 'substring' | 'suffix';
	qtype?: number;
	result?: QueryResult;
	group?: string;
	/** `stats.system` rows: include (default), exclude or only. */
	system?: 'include' | 'exclude' | 'only';
	limit?: number;
	cursor?: string;
}

export interface SearchResponse {
	rows: QueryRow[];
	next_cursor: string | null;
}

export interface TopEntry {
	key: string | null;
	count: number;
}

export interface Counts {
	total: number;
	blocked: number;
	cached: number;
	error: number;
	rewrite: number;
}

export interface SeriesPoint extends Counts {
	t: number; // epoch ms, bucket start
}

export interface StatsParams {
	since?: number | string;
	until?: number | string;
	bucket?: Bucket;
	top?: number;
	client?: string;
	group?: string;
	/** Count `stats.system` traffic (default false). */
	include_system?: boolean;
}

export interface StatsResponse {
	bucket: Bucket;
	bucket_secs: number;
	totals: Counts & { system_hidden?: number };
	include_system?: boolean;
	series: SeriesPoint[];
	top_domains: TopEntry[];
	top_clients: TopEntry[];
	top_blocked: TopEntry[];
}

export interface ClientSummary extends Counts {
	client: string;
	distinct_domains: number;
	first_seen: string | null;
	last_seen: string | null;
	avg_duration_us: number | null;
	groups: TopEntry[];
	qtypes: TopEntry[];
	top_domains: TopEntry[];
	top_blocked: TopEntry[];
}

export interface Device {
	ip: string;
	mac: string | null;
	name: string | null;
	source: string | null; // label | lease:<name> | ptr | unifi
	first_seen: number | null; // unix seconds
	last_seen: number | null;
	queries: number;
	// Present when the devices plugin's inventory source (e.g. UniFi) knows this IP.
	vendor?: string | null;
	network?: string | null;
	vlan?: number | null;
	online?: boolean;
	/** UniFi `last_seen` (unix seconds). */
	seen_by_unifi?: number | null;
	hostname?: string | null;
	ips?: string[];
}

export type Stage = 'acl' | 'temp_rules' | 'rewrite' | 'forwarder' | 'blocking' | 'cache' | 'upstream' | 'rebinding' | 'plugin';

export interface TraceStep {
	stage: Stage;
	decision: string;
	rule?: string | null;
	detail?: string | null;
}

export interface Explain {
	name: string;
	qtype: string;
	client: string;
	group: string | null;
	steps: TraceStep[];
	decided_by: Stage | null;
	rcode: string;
	answers: string[];
}

export interface TempRule {
	id: number;
	domain: string;
	action: 'allow' | 'block';
	group: string | null;
	expires_at: number; // unix seconds
	reason?: string;
}

export interface Status {
	version: string;
	node: string;
	uptime_secs: number;
	vrrp_state: string | null;
	dns_listen: string[];
	http_listen: string | null;
	config_hash: string;
	cache: { entries: number; hits: number; stale_hits: number; misses: number };
	rewrites: number;
	lists: { name: string; entries: number }[];
	temp_rules: number;
	providers: Record<string, unknown>;
	plugins: number;
	querylog: boolean; // query-log plugin configured; /querylog/* available
	devices: boolean;
	history: boolean;
	/** Configured peers + last drift check (newer servers). */
	cluster?: { interval_secs: number; peers: { url: string; reachable: boolean | null; in_sync: boolean | null }[] };
	/** Query-log spools (`hooks.log.spool_max_mb`) by plugin. */
	log_spool?: Record<string, LogSpool>;
	/** Git commit of the server binary (`unknown` without git). */
	commit?: string;
	/** Running plugin name -> module sha256. */
	plugin_hashes?: Record<string, string>;
	/** Differences against `cluster.peers` from the last drift check. */
	build_drift?: BuildDrift[];
}

export interface BuildDrift {
	peer: string;
	kind: 'version' | 'commit' | 'plugin';
	plugin?: string;
	ours: string | null;
	theirs: string | null;
}

export interface LogSpool {
	events: number;
	bytes: number;
	max_bytes: number;
	spooled: number;
	replayed: number;
	replay_attempts?: number;
	replay_failed_batches?: number;
	replay_failed_events?: number;
	last_replay_success_ms?: number | null;
	replay_risk_events?: number;
	invalid_dropped?: number;
	dropped: number;
	oldest_ms: number | null;
	last_error: string | null;
}

export type BreakerState = 'closed' | 'open' | 'half_open';
export type UpstreamMode = 'forward' | 'recursive';
export type UpstreamRole = 'primary' | 'fallback' | 'inactive';

export interface StampInfo {
	protocol: string;
	display_name: string;
	provider_name: string | null;
	addr: string | null;
	path: string | null;
	dnssec: boolean;
	no_log: boolean;
	no_filter: boolean;
	has_pins: boolean;
	pin_count: number;
}

export interface DnscryptUpstreamStatus {
	provider_name: string;
	resolver_addr: string;
	anonymized: boolean;
	require_anonymized: boolean;
	configured_relays: string[];
	active_relay: string | null;
	cert_serial: number | null;
	cipher_suite: string | null;
	cert_ts_start: number | null;
	cert_ts_end: number | null;
	last_refreshed_unix: number | null;
	last_error: string | null;
}

export interface CatalogResolver {
	name: string;
	description: string;
	stamp: string;
	protocol: string;
	addr: string | null;
	ipv6: boolean;
	provider_name: string | null;
	dnssec: boolean;
	no_log: boolean;
	no_filter: boolean;
	has_pins: boolean;
}

export interface CatalogRelay {
	name: string;
	description: string;
	stamp: string;
	addr: string | null;
	ipv6: boolean;
}

export interface DnscryptCatalog {
	source: 'builtin' | 'synced';
	synced_at_unix: number | null;
	verified: boolean;
	resolvers: CatalogResolver[];
	relays: CatalogRelay[];
}

export interface DnscryptProbeReq {
	stamp: string;
	relays?: string[];
	require_anonymized?: boolean;
	timeout_ms?: number;
}

export interface DnscryptProbeResp {
	info: StampInfo;
	status: DnscryptUpstreamStatus;
	latency_ms: number;
}

export interface UpstreamRow {
	upstream: string;
	display_name?: string;
	protocol?: string;
	stamp_info?: StampInfo | null;
	dnscrypt?: DnscryptUpstreamStatus | null;
	role?: UpstreamRole;
	state: BreakerState;
	score: number;
	latency_ms: number | null;
	error_rate: number;
	timeout_rate: number;
	divergence_rate: number;
	queries: number;
	failures: number;
	consecutive_failures: number;
	ejections: number;
	divergences: number;
	dnssec?: DnssecStatus;
}

export interface DnssecStatus {
	validates: boolean | null;
	checked_at: number | null;
	detail: string;
	regressed: boolean;
}

export interface LimitedClient {
	client: string;
	limited: number;
	tokens: number;
	limiting: boolean;
}

export interface RateLimitStatus {
	enabled: boolean;
	qps: number;
	burst: number;
	action: 'drop' | 'refused' | 'truncate';
	limited_total: number;
	tracked_clients: number;
	clients: LimitedClient[];
}

export interface RecursorSnapshot {
	dnssec: boolean;
	ipv4_only_mode: 'configured' | 'auto-detected' | 'off' | string;
	roots: number;
	ns_cache_size: number;
	record_cache_size: number;
	validation_cache_size: number;
	queries_total: number;
	dnssec_secure: number;
	dnssec_insecure: number;
	dnssec_bogus: number;
	dnssec_ds_fallback: number;
	cname_revalidated: number;
	timeouts: number;
	errors: number;
	primed: boolean;
	primed_at_unix: number | null;
	prime_ok: number;
	prime_failed: number;
	prime_elapsed_ms: number;
	qname_minimization: 'relaxed' | 'strict';
	case_randomization: boolean;
	opportunistic_encryption: boolean;
	encrypted_nameservers: number;
	reprime_count: number;
	last_primed_unix: number | null;
	reprime_interval_secs: number;
	max_outbound_qps: number;
	outbound_rate_limited: number;
}

export interface RecursorApiResp {
	enabled: boolean;
	mode: UpstreamMode;
	snapshot: RecursorSnapshot | null;
	cache_hit_ratio: number | null;
}
export type RecursorStatus = RecursorApiResp;

export interface Upstreams {
	mode?: UpstreamMode;
	strategy: string;
	divergence_total: number;
	upstreams: UpstreamRow[];
	pools?: string[];
	forwarder_servers?: string[];
	pool_servers?: string[];
	dnscrypt?: {
		relays: string[];
		require_anonymized: boolean;
		cert_refresh_secs: number;
	};
}

export type Weekday = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';

export interface Schedule {
	name: string;
	days: Weekday[];
	start: string; // HH:MM
	end: string;
	tz?: string | null;
	block: string[];
	services: string[];
	lists: string[];
	block_all: boolean;
}

export type BlockResponseMode = 'nxdomain' | 'zero_ip' | 'nodata' | 'refused' | 'custom_ip';
export type SafeSearchYoutube = 'off' | 'moderate' | 'strict';
export interface SafeSearchConfig {
	enabled: boolean;
	google: boolean;
	bing: boolean;
	duckduckgo: boolean;
	youtube: SafeSearchYoutube;
}
export type GroupDefaultAction = 'allow' | 'block';

export interface Group {
	name: string;
	clients: string[];
	enabled: boolean;
	lists: string[];
	allow: string[];
	block: string[];
	services: string[];
	cname_inspection: boolean;
	block_ips: string[];
	schedules: Schedule[];
	block_encrypted_dns?: boolean;
	/** Blocked-answer TTL override (seconds); absent = `blocking.nxdomain_ttl`. */
	blocked_ttl?: number | null;
	response_mode?: BlockResponseMode | null;
	response_ip?: string[];
	safesearch?: SafeSearchConfig;
	block_qtypes?: string[];
	upstream?: string | null;
	client_ids?: string[];
	default_action?: GroupDefaultAction;
	audit_lists?: string[];
	/** Read-only: schedules currently active (server-computed). */
	active_schedules?: string[];
	/** Read-only: clients placed here by a plugin (e.g. devices from their UniFi network), not by `clients`. */
	dynamic_clients?: { ip: string; source: string }[];
}

export interface BlockList {
	name: string;
	/** `config` (editable) or `plugin` (blocklist-source plugin, read-only). */
	source: string;
	url?: string | null;
	path?: string | null;
	format?: string | null;
	entries: number;
	updated_at?: number | null; // unix seconds of last successful fetch
	error?: string | null;
	used_by: string[]; // groups referencing the list
}

export type ListFormat = 'auto' | 'domains' | 'wildcard' | 'hosts' | 'hosts_exact' | 'adblock' | 'dnsmasq' | 'rpz' | 'unbound' | 'clash' | 'regex' | 'ips';

export interface ListReq {
	name: string;
	url?: string | null;
	path?: string | null;
	format?: ListFormat;
	max_bytes?: number;
}

export interface RefreshResult {
	name: string;
	entries?: number | null;
	error?: string | null;
}

export interface MxRecord {
	preference: number;
	exchange: string;
}

export interface SrvRecord {
	priority: number;
	weight: number;
	port: number;
	target: string;
}

export interface CaaRecord {
	flags: number;
	tag: string;
	value: string;
}

export interface Rewrite {
	name: string;
	answer: string[];
	action: 'answer' | 'upstream' | 'ptr';
	ttl: number | null;
	answers?: Record<string, string[]> | null;
	views?: string[];
	/** Static CNAME target hostname. */
	cname?: string | null;
	/** Static TXT record strings. */
	txt?: string[];
	/** Static MX records. */
	mx?: MxRecord[];
	/** Static SRV records. */
	srv?: SrvRecord[];
	/** PTR target (`action: ptr`, reverse names from plugins with `hooks.rules.ptr`, or static PTR). */
	ptr?: string | null;
	/** Static CAA records. */
	caa?: CaaRecord[];
	/** Provider rule that never answers: `provider:pattern` of the higher-precedence rule for the same name. */
	shadowed_by?: string | null;
	/** Provider-sourced rewrites (pangolin, docker, tailscale) are read-only. */
	source: string;
	/** Set when suppressed as redundant: `provider:pattern` of the rule answering instead. */
	covered_by?: string | null;
}

export interface View {
	name: string;
	clients: string[];
	providers?: string[];
}

export interface Snapshot {
	id: string;
	created_at: number;
	hash: string;
	reason: string;
}

export interface ConfigDoc {
	/** Content hash of the raw files; pass back as `hash` on writes (409 if stale). */
	hash: string;
	/** Cluster-comparable hash of the parsed config. */
	config_hash: string;
	/** Config path is a directory of fragments (`text` is null, edit `files`). */
	dir: boolean;
	text: string | null;
	files: Record<string, string>;
}

export interface SnapshotDoc extends Snapshot {
	dir: boolean;
	text: string | null;
	files: Record<string, string>;
}

export interface DiffAnswer {
	rcode: string;
	answers: string[]; // `TYPE rdata`, sorted, TTL-free
	decided_by: string | null;
}

export interface AnswerDifference {
	name: string;
	qtype: string;
	client: string;
	count: number;
	current: DiffAnswer;
	candidate: DiffAnswer;
}

export interface ConfigDiff {
	changed: boolean;
	sections: string[];
	answers: { checked: number; changed: number; differences: AnswerDifference[] };
}

export interface Rollback {
	rolled_back_to: string;
	config_hash: string;
}

export interface CacheRow {
	domain: string;
	record_type: string;
	variant: string;
	status: 'positive' | 'nxdomain' | 'nodata';
	answers: string[];
	answers_truncated: boolean;
	remaining_ttl: number;
	stale: boolean;
	stale_servable: boolean;
}
export interface CachePage {
	scope: 'node';
	enabled: boolean;
	total: number;
	negative: number;
	stale: number;
	matched: number;
	entries: CacheRow[];
	next_cursor: string | null;
}

export type Role = 'read' | 'admin';

/** How the caller authenticated: static API token, local password, legacy token exchange, OIDC. */
export type AuthMethod = 'token' | 'password' | 'exchange' | 'oidc';

export interface Session {
	token: string;
	user: string;
	role: Role;
	expires_at: number;
	method: AuthMethod;
}

export interface Principal {
	user: string;
	role: Role;
	expires_at: number | null; // null for static tokens
	method: AuthMethod;
}

/** `GET /auth/config` (public): which login options to show. */
export interface AuthConfig {
	password: boolean;
	oidc: { name: string; start: string } | null;
	shared_sessions: boolean;
}

/** config-history plugin `history` entry. */
export interface HistoryEntry {
	rev: number;
	id: string;
	time_ms: number;
	source: string;
	hash: string;
}

/** config-history plugin `show`. */
export interface HistoryRev extends HistoryEntry {
	dir: boolean;
	files: Record<string, string>;
}

/** config-history plugin `diff`. */
export interface HistoryDiff {
	from: number | string;
	to: number | string;
	changes: { path: string; old?: unknown; new?: unknown }[];
	text: string;
}

/** Core `/stats` (no plugin needed). Counters are since process start. */
export interface CoreStats {
	cache: { entries: number; hits: number; stale_hits: number; misses: number };
	blocklist: { raw_total: number; unique: number; pruned: number; stored: number; [k: string]: unknown };
	upstream_coalesced: number;
	/** End-to-end latency of every answered query. Absent on servers older than this field. */
	query_latency?: QueryLatency;
	top_names: { name: string; qtype: string; count: number; client: string | null }[];
}

export interface LatencySummary {
	count: number;
	mean_ms: number | null;
	p50_ms: number | null;
	p95_ms: number | null;
	p99_ms: number | null;
}
export type LatencySource = 'cache' | 'local' | 'blocked' | 'upstream' | 'other';
export interface QueryLatency {
	total: LatencySummary;
	by_source: Record<LatencySource, LatencySummary>;
	/** One point per 60 s window (ts = window end, unix seconds), oldest first. */
	series: (LatencySummary & { ts: number })[];
}

// cluster config sync (`GET /cluster/sync`)
export type SyncMode = 'auto' | 'manual' | 'off';
export interface SyncPeer {
	url: string;
	node: string | null;
	hash: string | null;
	status: 'unknown' | 'in_sync' | 'drift' | 'stale' | 'conflict' | 'error';
	error: string | null;
	observed_at?: number | null;
	last_ok: number | null;
}
export interface SyncConflict {
	peer: string;
	ours: string;
	theirs: string;
	direction: 'push' | 'receive';
	at: number;
}
export interface SyncStatus {
	mode: SyncMode;
	sync_dnssec_keys: boolean;
	node: string;
	/** Hash of the shared files (without local.jsonc). */
	hash: string;
	pending: boolean;
	token_configured: boolean;
	missing_peers?: boolean;
	last_push: number | null;
	last_receive: number | null;
	peers: SyncPeer[];
	conflicts: SyncConflict[];
}
export interface SyncPushResult {
	peer: string;
	result: 'applied' | 'in_sync' | 'drift' | 'conflict' | 'error' | 'skipped';
	hash: string | null;
	error: string | null;
}

export type UpstreamFailureKind = 'error' | 'timeout' | 'servfail' | 'refused';
export interface UpstreamFailure {
	ts: number; // unix ms
	qname: string;
	qtype: string;
	client: string | null;
	kind: UpstreamFailureKind;
	message: string;
	rcode: number | null;
	elapsed_ms: number;
}
export interface UpstreamFailures {
	upstream: string;
	/** Newest first, at most 50. */
	failures: UpstreamFailure[];
}

// ---- onboarding ("Connect a device"), GET /onboarding etc.
export interface HostPort {
	host: string;
	port: number;
}
export interface OnboardingEndpoints {
	hostname: string | null;
	doh_url: string | null;
	dot: HostPort | null;
	doq: HostPort | null;
	plain: string[];
	plain_wildcard: boolean;
	can_sign: boolean;
	querylog: boolean;
}
export type AppleProtocol = 'doh' | 'dot';
export type OnDemand = 'none' | 'always' | 'except_ssids';
export interface AppleProfileReq {
	protocol?: AppleProtocol;
	on_demand?: OnDemand;
	ssids?: string[];
	signed?: boolean;
	include_addresses?: boolean;
}
export interface DownloadToken {
	token: string;
	path: string;
	expires_at: number;
}
export interface ProtocolSeen {
	protocol: 'dot' | 'doh' | 'doq';
	last_seen: number;
	count: number;
}
export interface DeviceCheck {
	client: string;
	encrypted: ProtocolSeen[];
	queries: { total: number; last_seen: number | null } | null;
	latest: 'dot' | 'doh' | 'doq' | 'plain' | null;
}
export interface RecentClient {
	client: string;
	protocols: ProtocolSeen[];
}

// ---------------------------------------------------------------- bypass detector (GET /bypass)
export type BypassKind = 'no_queries' | 'encrypted_dns' | 'firefox_canary' | 'dot' | 'plain_dns' | 'doh_ip' | 'unresolved';
export interface BypassReason {
	kind: BypassKind;
	detail: string;
	count?: number | null;
	last_seen: number | null;
}
export interface BypassSuspect {
	ip: string;
	ips: string[];
	mac: string | null;
	name: string | null;
	vendor: string | null;
	network: string | null;
	vlan: number | null;
	/** Inventory-source presence; null when no source knows the device. */
	online: boolean | null;
	queries: number;
	last_query: number | null;
	reasons: BypassReason[];
	/** 0..100, see `evidence`. */
	score: number;
	evidence: string[];
	traffic: BypassTraffic | null;
	/** Set on dismissed entries that are warren hosts, gateways or `bypass.exclude`. */
	excluded?: string | null;
}
export interface BypassDest {
	ip: string;
	port: number;
	flows: number;
	bytes: number;
	domains?: string[];
}
export interface BypassTraffic {
	mac: string | null;
	ips: string[];
	name: string | null;
	network: string | null;
	flows: number;
	bytes: number;
	destinations: number;
	resolved: number;
	resolved_elsewhere: number;
	unresolved: BypassDest[];
	unresolved_count: number;
	unresolved_other: number;
	dot: BypassDest[];
	plain_dns: BypassDest[];
	doh: BypassDest[];
	last_seen_ms: number;
	upstream_only: boolean;
}
export interface BypassTrafficState {
	generated_at: number;
	window_mins: number;
	flows: number;
	devices: number;
	/** Plugins that supplied flows (`hooks.flows`). */
	sources?: string[];
	dns_source: 'querylog' | 'cache';
	error: string | null;
	/** false: every flow source failed and there is no earlier result (traffic not scored). */
	available?: boolean;
	/** Every flow source failed: last good analysis from `generated_at`. */
	stale?: boolean;
	/** Oldest flow fetch time (unix s) for caching sources. */
	flows_cached_at?: number;
	/** A source returned an incomplete window; flows complete from `complete_since_ms`. */
	truncated?: boolean;
	complete_since_ms?: number;
}
export interface BypassToggles {
	firefox_canary: boolean;
	groups: { name: string; block_encrypted_dns: boolean }[];
	encrypted_dns_domains: number;
	list: string;
	canary: string;
}
export interface BypassResp {
	detector: string | null;
	window_hours: number | null;
	generated_at: number | null;
	/** Devices plugin inventory source (name is plugin-defined, e.g. `unifi`). */
	source: { name?: string; polled_at: number | null; clients: number; error: string | null } | null;
	suspects: BypassSuspect[];
	dismissed: BypassSuspect[];
	traffic: BypassTrafficState | null;
	toggles: BypassToggles;
}
export interface BypassSettings {
	firefox_canary?: boolean;
	groups?: Record<string, boolean>;
}

/** `GET /querylog/search-leaks`: `<public fqdn>.<local search suffix>` queries (tag bit 2). */
export interface SearchLeaks {
	total: number;
	names: { name: string; count: number; clients: number; client_ips: string[]; rcode: number | null }[];
	clients: { client: string; count: number; names: number; example: string }[];
}

/** `GET /clients/attribution`: Docker container / bridge-gateway names by client IP. */
export interface ClientAttribution {
	name: string;
	kind: 'container' | 'gateway';
	network: string;
	/** Gateways: containers NATed behind it. */
	containers?: string[];
}

/** `GET /triage`: ranked breakage culprit from recent client blocks. */
export interface TriageCandidate {
	domain: string;
	count: number;
	last_seen: number; // unix seconds
	rule: string | null;
	group: string | null;
	cname_chain: string[];
	score: number;
	suggestion: string;
}

export interface TriageResponse {
	client: string;
	since_secs: number;
	candidates: TriageCandidate[];
}

// ---------------------------------------------------------------- authoritative zones & TSIG

export type ZoneKind = 'primary' | 'secondary' | 'stub';
export type DnssecAlgorithm = 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384' | 'ed25519';
export type DnssecKeyRole = 'ksk' | 'zsk';
export type DnssecKeyState = 'active' | 'published' | 'retiring';
export type TsigAlgorithm = 'hmac-sha256' | 'hmac-sha384' | 'hmac-sha512';

export interface ZoneSummary {
	name: string;
	kind: ZoneKind;
	enabled: boolean;
	serial: number;
	record_count: number;
	default_ttl: number;
	file: string | null;
	primaries: string[];
	dnssec_enabled: boolean;
	dnssec_signed: boolean;
	sig_expiration: number | null;
	last_sync_unix: number | null;
	last_error: string | null;
	allow_transfer_count: number;
	allow_update_count: number;
	also_notify_count: number;
	views: string[];
	clients: string[];
}

export interface ZonesListResp {
	hash: string;
	zones: ZoneSummary[];
}

export interface ZoneRecordView {
	name: string;
	rtype: string;
	ttl: number;
	value: string;
}

export interface ZoneSoaConfig {
	mname: string;
	rname: string;
	serial: number;
	refresh: number;
	retry: number;
	expire: number;
	minimum: number;
	ttl?: number | null;
}

export interface ZoneRecordConfig {
	name: string;
	rtype: string;
	ttl?: number | null;
	value: string;
}

export interface ZoneAclEntry {
	cidr?: string | null;
	tsig_key?: string | null;
}

export interface ZoneNotifyTarget {
	addr: string;
	tsig_key?: string | null;
}

export interface ZoneDnssecConfig {
	enabled: boolean;
	algorithm: DnssecAlgorithm;
	nsec3: boolean;
	nsec3_iterations: number;
	nsec3_salt_len: number;
	sig_validity_days: number;
	resign_before_days: number;
	key_dir?: string | null;
}

export interface ZoneConfig {
	name: string;
	kind: ZoneKind;
	enabled: boolean;
	default_ttl: number;
	file?: string | null;
	soa?: ZoneSoaConfig | null;
	records: ZoneRecordConfig[];
	primaries: string[];
	primary_tsig?: string | null;
	allow_transfer: ZoneAclEntry[];
	also_notify: ZoneNotifyTarget[];
	allow_update: ZoneAclEntry[];
	dnssec: ZoneDnssecConfig;
	views: string[];
	clients: string[];
}

export interface DnssecKeyInfo {
	key_tag: number;
	role: DnssecKeyRole;
	state: DnssecKeyState;
	algorithm: number | string;
	flags: number;
	created_at_unix: number;
	dnskey_rdata: string;
}

export interface DsRecordInfo {
	key_tag: number;
	algorithm: number | string;
	digest_type: number | string;
	digest_hex: string;
	bind_record: string;
}

export interface ZoneDnssecStatus {
	enabled: boolean;
	algorithm: DnssecAlgorithm | string;
	nsec3: boolean;
	keys: DnssecKeyInfo[];
	ds_records: DsRecordInfo[];
	sig_inception: number | null;
	sig_expiration: number | null;
	needs_resign: boolean;
}

export interface ZoneSyncStatus {
	last_sync_unix?: number | null;
	last_error?: string | null;
	last_notify_unix?: number | null;
}

export interface ZoneDetailResp {
	hash: string;
	config: ZoneConfig;
	serial: number;
	record_count: number;
	live_records: ZoneRecordView[];
	dnssec: ZoneDnssecStatus | null;
	sync: ZoneSyncStatus | null;
}

export interface ZoneMutationReq {
	hash?: string;
	zone: ZoneConfig;
}

export interface ZoneDeleteRecordReq {
	name: string;
	rtype: string;
	value?: string;
}

export interface ZoneExportResp {
	zone: string;
	serial: number;
	bind: string;
}

export interface ZoneTransferResp {
	ok: boolean;
	serial: number;
}

export interface ZoneNotifyResult {
	addr: string;
	ok: boolean;
	error?: string | null;
}

export interface ZoneNotifyResp {
	sent: ZoneNotifyResult[];
}

export interface ReplicatePeerReq {
	peer?: string;
	use_tls?: boolean;
	primary_addr?: string;
}

export interface ReplicatePeerResp {
	ok: boolean;
	peer: string;
	tsig_key: string;
	primary_addr: string;
	secondary_created: boolean;
	notified: boolean;
}

export interface TsigKeyMeta {
	name: string;
	algorithm: TsigAlgorithm;
	source: string;
}

export interface TsigKeysResp {
	hash: string;
	keys: TsigKeyMeta[];
}

export interface CreateTsigKeyReq {
	hash?: string;
	name: string;
	algorithm: TsigAlgorithm;
	secret?: string;
	secret_env?: string;
	secret_file?: string;
	generate?: boolean;
}

export interface CreateTsigKeyResp {
	hash: string;
	key: TsigKeyMeta;
	generated_secret?: string | null;
}

export interface OkHashResp {
	ok: boolean;
	hash: string;
}
