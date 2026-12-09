//! The resolution pipeline. Each request flows through ordered stages; every
//! stage appends a [`TraceStep`] so `explain` can show exactly who decided.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption, NSIDPayload};
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue, Unknown};
use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, PTR, SOA, SRV, SVCB, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::Serialize;
use tokio::sync::mpsc;

use crate::blocking::{Blocker, Stage5Outcome};
use crate::cache::{self, Cache, Freshness};
use crate::config::{
    BlockResponseMode, Config, EcsConfig, UpstreamMode, UpstreamStrategy, ZoneKind,
};
use crate::rewrite::{
    RewriteRule, RewriteStore, RewriteTarget, RichRecords, STATIC_PROVIDER, in_zone, normalize,
};
use crate::temp_rules::{TempAction, TempRules};
use crate::upstream::{self, Upstream};
use crate::zones::tsig::TsigStore;
use crate::zones::{ZoneData, ZoneResolution, ZoneStore};
pub use crate::zones::{ZoneEvent, ZoneSyncStatus};

/// Query-log tag bit 3: query matched a shadow / audit-mode blocklist (would have been blocked).
pub const TAG_WOULD_BLOCK: u32 = 1 << 2;

/// Maximum recursive resolution depth for `ANAME` / `ALIAS` apex flattening.
const MAX_ANAME_DEPTH: u8 = 4;

tokio::task_local! {
    static ANAME_DEPTH: u8;
}

fn current_aname_depth() -> u8 {
    ANAME_DEPTH.try_with(|d| *d).unwrap_or(0)
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Acl,
    TempRules,
    Authoritative,
    Rewrite,
    Forwarder,
    Blocking,
    Cache,
    Upstream,
    Rebinding,
    /// A WASM plugin hook (`rule` = `plugin:<name>:<hook>`).
    Plugin,
}

impl Stage {
    /// Snake-case name (same as the serde form).
    pub fn as_str(self) -> &'static str {
        crate::metrics::stage_name(self)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceStep {
    pub stage: Stage,
    /// Short verdict: `pass`, `drop`, `answer`, `nxdomain`, `hit`, `stale`, ...
    pub decision: String,
    /// Rule/list/upstream that matched, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Trace {
    pub name: String,
    pub qtype: String,
    pub client: IpAddr,
    pub group: Option<String>,
    pub steps: Vec<TraceStep>,
    /// Stage that produced the final answer.
    pub decided_by: Option<Stage>,
    /// Bitmask of query-log tags emitted during pipeline evaluation (e.g. [`TAG_WOULD_BLOCK`]).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tags: u32,
}

impl Trace {
    fn step(&mut self, stage: Stage, decision: &str, rule: Option<String>, detail: Option<String>) {
        self.steps.push(TraceStep {
            stage,
            decision: decision.into(),
            rule,
            detail,
        });
    }
    fn decide(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: Option<String>,
        detail: Option<String>,
    ) {
        self.step(stage, decision, rule, detail);
        self.decided_by = Some(stage);
    }
    #[inline(always)]
    fn step_if<const TRACE: bool>(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: impl FnOnce() -> Option<String>,
        detail: impl FnOnce() -> Option<String>,
    ) {
        if TRACE {
            self.step(stage, decision, rule(), detail());
        }
    }
    #[inline(always)]
    fn decide_if<const TRACE: bool>(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: impl FnOnce() -> Option<String>,
        detail: impl FnOnce() -> Option<String>,
    ) {
        let detail = if TRACE { detail() } else { None };
        self.decide(stage, decision, rule(), detail);
    }
}

/// Wire response plus metadata extracted without re-parsing wire bytes.
pub struct WireResponse {
    pub bytes: Vec<u8>,
    pub min_ttl: u32,
    pub client_udp_max: u16,
}

/// Shared result of one coalesced upstream fetch: the post-rebinding upstream
/// message, the winning upstream label and the rebinding trace steps.
#[derive(Clone)]
pub(crate) struct Fetched {
    msg: Message,
    label: String,
    steps: Vec<TraceStep>,
    info: Arc<crate::cache::AnswerInfo>,
    verdict: Option<(u64, u64)>,
}
type Flight = std::result::Result<Arc<Fetched>, Arc<str>>;

/// Whether the client set the EDNS DNSSEC OK bit.
fn dnssec_ok(req: &Message) -> bool {
    req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok)
}

pub enum Outcome {
    /// Silently drop (ACL, ANY, malformed).
    Drop,
    Respond(Message),
    /// Cache hit for a request with this ID/RD. Kept as a handle so the server path can
    /// emit patched wire bytes without decoding or re-encoding.
    Cached(Box<CachedAnswer>),
    /// Pre-encoded raw wire response (e.g. TSIG-signed `UPDATE`/`NOTIFY`) that must be
    /// transmitted byte-for-byte without re-encoding.
    Raw(Vec<u8>),
}

pub struct CachedAnswer {
    pub hit: crate::cache::CacheHit,
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub allow_ad: bool,
    pub edns: bool,
    pub dnssec_ok: bool,
}

impl CachedAnswer {
    pub fn message(&self) -> Message {
        let mut m = self.hit.message();
        m.metadata.id = self.id;
        m.metadata.recursion_desired = self.rd;
        m.metadata.checking_disabled = self.cd;
        m.metadata.authoritative = false;
        m.metadata.recursion_available = true;
        if !self.allow_ad {
            m.metadata.authentic_data = false;
        }
        if self.edns {
            let mut e = Edns::new();
            e.set_max_payload(1232);
            e.set_dnssec_ok(self.dnssec_ok);
            m.set_edns(e);
        } else {
            m.edns = None;
        }
        m
    }
}

fn message_min_ttl(m: &Message) -> u32 {
    if !m.answers.is_empty() {
        m.answers.iter().map(|r| r.ttl).min().unwrap_or(0)
    } else {
        m.authorities
            .iter()
            .map(|r| match &r.data {
                RData::SOA(soa) => soa.minimum.min(r.ttl),
                _ => r.ttl,
            })
            .min()
            .unwrap_or(0)
    }
}

impl Outcome {
    /// Owned response message (materializes cache hits). `None` for `Drop`.
    pub fn into_message(self) -> Option<Message> {
        match self {
            Outcome::Drop => None,
            Outcome::Respond(m) => Some(m),
            Outcome::Cached(c) => Some(c.message()),
            Outcome::Raw(w) => Message::from_vec(&w).ok(),
        }
    }

    /// Response code and answer records without copying for cache hits (TTLs not clamped).
    pub fn view(&self) -> Option<&Message> {
        match self {
            Outcome::Drop | Outcome::Raw(_) => None,
            Outcome::Respond(m) => Some(m),
            Outcome::Cached(c) => Some(c.hit.stored()),
        }
    }

    /// Wire response. Cache hits are copied and patched in place.
    pub fn to_wire(&self) -> Option<Vec<u8>> {
        match self {
            Outcome::Drop => None,
            Outcome::Respond(m) => m.to_vec().ok(),
            Outcome::Cached(c) => {
                Some(
                    c.hit
                        .to_wire_for(c.id, c.rd, c.cd, c.allow_ad, c.edns, c.dnssec_ok),
                )
            }
            Outcome::Raw(w) => Some(w.clone()),
        }
    }

    /// Effective minimum TTL without re-parsing wire bytes (`0` on errors/empty).
    pub fn min_ttl(&self) -> u32 {
        match self {
            Outcome::Drop | Outcome::Raw(_) => 0,
            Outcome::Respond(m) => message_min_ttl(m),
            Outcome::Cached(c) => c.hit.remaining,
        }
    }
}

struct Forwarder {
    zone: String,
    route: String,
    adguard: Option<crate::config::AdguardMatch>,
    servers: Vec<Upstream>,
}

impl Forwarder {
    fn matches(&self, name: &str, qtype: RecordType) -> bool {
        use crate::config::AdguardMatch;
        let name = if self.adguard.is_some() && qtype == RecordType::DS {
            name.split_once('.').map_or("", |(_, parent)| parent)
        } else {
            name
        };
        match self.adguard {
            Some(AdguardMatch::SingleLabel) => !name.is_empty() && !name.contains('.'),
            Some(AdguardMatch::Subdomains) => name != self.zone && in_zone(name, &self.zone),
            _ => in_zone(name, &self.zone),
        }
    }
}

struct UpstreamPool {
    servers: Vec<Upstream>,
    fallback_servers: Vec<Upstream>,
    strategy: Option<UpstreamStrategy>,
    timeout: Duration,
}

#[derive(Clone)]
struct FetchOpts {
    strategy: Option<UpstreamStrategy>,
    timeout: Duration,
    fallbacks: Vec<Upstream>,
    ecs: Option<IpNet>,
}

/// Config-derived parts swapped atomically on reload.
type GroupResponseOverride = (String, Option<BlockResponseMode>, Vec<IpAddr>);

struct Runtime {
    cfg: Config,
    /// The cache generation travels with this runtime snapshot, so lookups need no
    /// extra lock or atomic load. Reload changes policy by replacing this Arc.
    cache: Arc<Cache>,
    acl: Vec<IpNet>,
    /// `acl.deny`: clients dropped even when inside `acl.allow`.
    deny: Vec<IpNet>,
    upstreams: Vec<Upstream>,
    fallback_upstreams: Vec<Upstream>,
    /// Named upstream pools (`upstream.pools`).
    pools: BTreeMap<String, UpstreamPool>,
    /// Group name -> upstream pool name (empty unless configured).
    group_pools: Box<[(String, String)]>,
    /// Per-group block response overrides `(group, mode, ips)`.
    group_responses: Box<[GroupResponseOverride]>,
    forwarders: Vec<Forwarder>,
    private_domains: Vec<String>,
    /// Split-horizon views in config order (first match wins).
    views: Vec<crate::config::ViewConfig>,
    /// Groups with their own `blocked_ttl` (empty unless configured: the blocked path then
    /// pays one length check).
    group_ttls: Box<[(String, u32)]>,
    /// `Some(blocking.nxdomain_ttl)` when no group override and no adaptive TTL are set: the
    /// blocked path then reads one field, as before these options existed.
    fixed_blocked_ttl: Option<u32>,
    /// `search_leaks.answer`: normalized suffixes (None = off: one field check per query).
    leak_answer: Option<Box<[String]>>,
    /// RFC 9462 DDR (`_dns.resolver.arpa` SVCB synthesis) active.
    ddr_enabled: bool,
    /// Native iterative recursive resolver (`None` in forward mode — zero cost).
    recursor: Option<Arc<crate::upstream::recursor::LocalRecursor>>,
}

impl Runtime {
    /// The client's view: first view whose `clients` contains it (empty `clients` = any).
    fn view_for(&self, client: IpAddr) -> Option<&crate::config::ViewConfig> {
        self.views
            .iter()
            .find(|v| v.clients.is_empty() || v.clients.iter().any(|n| n.contains(&client)))
    }

    fn new(
        cfg: &Config,
        cache: Arc<Cache>,
        reuse_recursor: Option<Arc<crate::upstream::recursor::LocalRecursor>>,
    ) -> Result<Self> {
        upstream::set_idle_timeout(Duration::from_millis(cfg.upstream.idle_timeout_ms));
        upstream::score::configure(&cfg.upstream);
        let recursor = match cfg.upstream.mode {
            UpstreamMode::Forward => None,
            UpstreamMode::Recursive => match reuse_recursor {
                Some(r) => Some(r),
                None => Some(Arc::new(crate::upstream::recursor::LocalRecursor::new(
                    &cfg.upstream.recursor,
                )?)),
            },
        };
        let parse = |v: &[String]| {
            v.iter()
                .map(|s| Upstream::parse_with_bootstrap(s, &cfg.upstream.bootstrap_servers))
                .collect::<Result<Vec<_>>>()
        };
        let mut forwarders = cfg
            .forwarders
            .iter()
            .map(|f| {
                Ok(Forwarder {
                    route: match f.adguard {
                        Some(mode) => format!("[adguard:{mode:?}:{}]", normalize(&f.zone)),
                        None => normalize(&f.zone),
                    },
                    adguard: f.adguard,
                    zone: normalize(&f.zone),
                    servers: parse(&f.servers)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Most specific zone first.
        forwarders.sort_by_key(|f| {
            std::cmp::Reverse((
                f.zone.len(),
                f.adguard == Some(crate::config::AdguardMatch::Subdomains),
            ))
        });
        let mut pools = BTreeMap::new();
        for (name, p) in &cfg.upstream.pools {
            pools.insert(
                name.clone(),
                UpstreamPool {
                    servers: parse(&p.servers)?,
                    fallback_servers: parse(&p.fallback_servers)?,
                    strategy: p.strategy,
                    timeout: Duration::from_millis(p.timeout_ms.unwrap_or(cfg.upstream.timeout_ms)),
                },
            );
        }
        Ok(Self {
            cfg: cfg.clone(),
            cache,
            acl: cfg.acl.allow.clone(),
            deny: cfg.acl.deny.clone(),
            upstreams: parse(&cfg.upstream.servers)?,
            fallback_upstreams: parse(&cfg.upstream.fallback_servers)?,
            pools,
            group_pools: cfg
                .blocking
                .groups
                .iter()
                .filter_map(|g| Some((g.name.clone(), g.upstream.clone()?)))
                .collect(),
            group_responses: cfg
                .blocking
                .groups
                .iter()
                .filter(|g| g.response_mode.is_some() || !g.response_ip.is_empty())
                .map(|g| (g.name.clone(), g.response_mode, g.response_ip.clone()))
                .collect(),
            forwarders,
            private_domains: cfg
                .rebinding
                .private_domains
                .iter()
                .map(|d| normalize(d))
                .collect(),
            views: cfg.views.clone(),
            group_ttls: cfg
                .blocking
                .groups
                .iter()
                .filter_map(|g| Some((g.name.clone(), g.blocked_ttl?)))
                .collect(),
            fixed_blocked_ttl: (cfg.blocking.groups.iter().all(|g| g.blocked_ttl.is_none())
                && !cfg
                    .blocking
                    .adaptive_ttl
                    .as_ref()
                    .is_some_and(|a| a.enabled))
            .then_some(cfg.blocking.nxdomain_ttl),
            leak_answer: (cfg.search_leaks.answer && !cfg.search_leaks.suffixes.is_empty()).then(
                || {
                    crate::search_leak::normalize_suffixes(&cfg.search_leaks.suffixes)
                        .into_boxed_slice()
                },
            ),
            ddr_enabled: cfg.server.tls.as_ref().is_some_and(|t| t.ddr.enabled),
            recursor,
        })
    }
}

struct Inner {
    rt: ArcSwap<Runtime>,
    rewrites: RewriteStore,
    blocker: Blocker,
    temp: TempRules,
    /// In-flight upstream fetches keyed by cache key + forwarder zone. Only touched on cache miss / refresh.
    flights: crate::singleflight::Group<String, Flight>,
    /// Recently queried `name|qtype` counts (feeds `diff` and cache warming).
    top: crate::snapshot::TopNames,
    /// Hour-of-week popularity for predictive prefetch (`cache.predictive`).
    predictor: crate::cache::predict::Predictor<PredictCtx>,
    /// Predictive prefetch loop started (lazily, on the first recorded query).
    predictor_started: std::sync::atomic::AtomicBool,
    /// Sandbox resolvers (used by `diff`) never cache, prefetch, count or emit metrics.
    sandbox: bool,
    /// Hot-hook plugins (empty for sandboxes: `diff` never runs plugins).
    hot: crate::plugins::HotSet,
    /// Per-client rate limit (disabled for sandboxes).
    ratelimit: crate::ratelimit::RateLimiter,
    /// Adaptive blocked-answer TTL (`blocking.adaptive_ttl`; off for sandboxes).
    adaptive: Arc<crate::blocking::adaptive::Adaptive>,
    /// Authoritative DNS zone store (primary, secondary, stub).
    zones: ZoneStore,
    /// Shared-secret TSIG key store (`tsig_keys`), swapped on reload.
    tsig: ArcSwap<TsigStore>,
    /// Background zone daemon event sender attached by `Server::start`.
    zone_events: ArcSwapOption<mpsc::UnboundedSender<ZoneEvent>>,
    /// Per-zone sync/notify runtime status keyed by canonical zone apex.
    zone_status: Arc<Mutex<HashMap<String, ZoneSyncStatus>>>,
}

/// Cheaply clonable handle to the whole resolver.
#[derive(Clone)]
pub struct Resolver {
    inner: Arc<Inner>,
}

/// Address ranges treated as private by rebinding protection.
pub fn is_private_ip(ip: IpAddr) -> bool {
    is_private(ip)
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // 0.0.0.0/8 ("this" network, RFC 1122)
                || o[0] == 0
                // 100.64.0.0/10 (CGNAT / Tailscale)
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                // 192.0.0.0/24 (IETF Protocol Assignments)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                // 198.18.0.0/15 (Benchmarking)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                // 240.0.0.0/4 (Reserved)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                // ULA fc00::/7
                || (s[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfe80
                // Site-local fec0::/10 (deprecated RFC 3879)
                || (s[0] & 0xffc0) == 0xfec0
                // IPv4-compatible ::/96 (deprecated RFC 4291)
                || s[..6] == [0, 0, 0, 0, 0, 0]
                // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && (s[2..6] == [0, 0, 0, 0] || s[2] == 0x0001))
                // 6to4 2002::/16
                || s[0] == 0x2002
                // Teredo 2001::/32
                || (s[0] == 0x2001 && s[1] == 0x0000)
                // IPv4-mapped ::ffff:0:0/96
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

/// Answer for a PTR rewrite: the PTR record for PTR questions, NODATA otherwise.
#[cold]
#[inline(never)]
fn synth_ptr(req: &Message, q: &Query, target: &str, ttl: u32) -> Message {
    let mut m = response_for(req, ResponseCode::NoError);
    m.metadata.authoritative = true;
    match Name::from_ascii(format!("{target}.")) {
        Ok(n) if q.query_type == RecordType::PTR => m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::PTR(hickory_proto::rr::rdata::PTR(n)),
        )),
        _ => m.add_authority(soa_record(&q.name, ttl)),
    };
    m
}

fn soa_record(zone: &Name, ttl: u32) -> Record {
    let soa = SOA::new(
        Name::from_ascii("warren.invalid.").unwrap(),
        Name::from_ascii("hostmaster.warren.invalid.").unwrap(),
        1,
        3600,
        600,
        86400,
        ttl,
    );
    Record::from_rdata(zone.clone(), ttl, RData::SOA(soa))
}

/// Build a response skeleton for `req` (id, opcode, RD, queries, RA).
pub fn response_for(req: &Message, rcode: ResponseCode) -> Message {
    let mut m = Message::response(req.metadata.id, req.metadata.op_code);
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.checking_disabled = req.metadata.checking_disabled;
    m.metadata.recursion_available = true;
    m.metadata.response_code = rcode;
    m.add_queries(req.queries.iter().cloned());
    if req.edns.is_some() {
        let mut e = Edns::new();
        e.set_max_payload(1232);
        // RFC 3225: echo DO. Local answers never set AD.
        e.set_dnssec_ok(dnssec_ok(req));
        m.set_edns(e);
    }
    m
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn canonical_zone_key(name: &str) -> String {
    crate::zones::parse_fqdn(name)
        .map(|n| crate::zones::canonical_name(&n).to_string())
        .unwrap_or_else(|_| name.trim().to_ascii_lowercase())
}

/// Preload cached secondary BIND zone files and sign DNSSEC-enabled primary zones.
fn init_zones_post_load(zones: &ZoneStore, state_dir: &Path) -> Result<()> {
    let now = now_unix_secs();
    for zone in zones.list_zones() {
        if !zone.config.enabled {
            continue;
        }
        match zone.kind {
            ZoneKind::Secondary if zone.last_refreshed_unix.is_none() => {
                let cache_path = crate::zones::transfer::secondary_cache_path(&zone, state_dir);
                if cache_path.is_file() {
                    match crate::zones::bind::parse_bind_zone_file(
                        &cache_path,
                        &zone.apex,
                        zone.config.default_ttl,
                    ) {
                        Ok(recs) => {
                            let mtime = std::fs::metadata(&cache_path)
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(now);
                            match ZoneData::from_records(
                                zone.apex.clone(),
                                ZoneKind::Secondary,
                                zone.config.clone(),
                                zone.primaries.clone(),
                                recs,
                                Some(mtime),
                            ) {
                                Ok(mut loaded) => {
                                    loaded.client_nets = zone.client_nets.clone();
                                    loaded.primary_endpoints = zone.primary_endpoints.clone();
                                    zones.put_zone_data(loaded);
                                }
                                Err(e) => tracing::warn!(
                                    zone = %zone.apex,
                                    path = %cache_path.display(),
                                    error = %e,
                                    "failed to load cached secondary zone"
                                ),
                            }
                        }
                        Err(e) => tracing::warn!(
                            zone = %zone.apex,
                            path = %cache_path.display(),
                            error = %e,
                            "failed to parse cached secondary BIND zone file"
                        ),
                    }
                }
            }
            ZoneKind::Primary if zone.config.dnssec.enabled => {
                let zname = zone.apex.to_string();
                crate::zones::dnssec::sign_and_apply(zones, &zname, state_dir, now)
                    .with_context(|| format!("DNSSEC signing primary zone `{zname}`"))?;
            }
            _ => {}
        }
    }
    Ok(())
}

impl Resolver {
    pub fn new(cfg: &Config) -> Result<Self> {
        let rewrites = RewriteStore::default();
        let zones = ZoneStore::from_config(cfg)?;
        let tsig = TsigStore::from_config(&cfg.tsig_keys)?;
        init_zones_post_load(&zones, &cfg.server.state_dir)?;
        let me = Self {
            inner: Arc::new(Inner {
                rt: ArcSwap::from_pointee(Runtime::new(
                    cfg,
                    Arc::new(Cache::new(&cfg.cache)),
                    None,
                )?),
                blocker: {
                    let b = Blocker::new(&cfg.blocking);
                    b.spawn_schedule_ticker();
                    b
                },
                temp: TempRules::default(),
                flights: Default::default(),
                rewrites,
                top: Default::default(),
                predictor: crate::cache::predict::Predictor::new(cfg.cache.predictive.max_names),
                predictor_started: Default::default(),
                sandbox: false,
                hot: Default::default(),
                ratelimit: Default::default(),
                adaptive: Default::default(),
                zones,
                tsig: ArcSwap::from_pointee(tsig),
                zone_events: ArcSwapOption::empty(),
                zone_status: Arc::new(Mutex::new(HashMap::new())),
            }),
        };
        me.inner
            .ratelimit
            .configure(&cfg.ratelimit, &cfg.cluster.peers);
        me.inner
            .adaptive
            .configure(cfg.blocking.adaptive_ttl.as_ref());
        me.inner.hot.logs.set_tagger(
            crate::plugins::bg::Tagger::new(cfg).with_adaptive(&me.inner.adaptive, cfg),
        );
        me.publish_static(cfg);
        Ok(me)
    }

    fn publish_static(&self, cfg: &Config) {
        // Static rules are published synchronously so they are live before the first query.
        let rules: Vec<RewriteRule> = cfg.rewrites.iter().map(RewriteRule::from_config).collect();
        let rich: Vec<(String, RichRecords)> = cfg
            .rewrites
            .iter()
            .filter_map(|c| Some((normalize(&c.name), RichRecords::from_config(c)?)))
            .collect();
        let views: Vec<(&str, &[String])> = cfg
            .views
            .iter()
            .map(|v| (v.name.as_str(), v.providers.as_slice()))
            .collect();
        self.inner.rewrites.configure(cfg.rewrite.dedupe, &views);
        self.inner
            .rewrites
            .sink(STATIC_PROVIDER)
            .publish_with_rich(rules, rich);
    }

    /// Apply a new config (does not rebind listeners).
    /// Cache policy/capacity changes start a cold cache with reset cache counters.
    /// Unchanged cache policy keeps warm entries. Requests, refreshes and persistence
    /// already using an older runtime may finish against its retired cache, but cannot
    /// populate the new generation.
    pub fn reload(&self, cfg: &Config) -> Result<()> {
        let current = self.rt();
        let same_recursor = current.cfg.upstream.mode == cfg.upstream.mode
            && current.cfg.upstream.recursor == cfg.upstream.recursor;
        let zones_changed = current.cfg.zones != cfg.zones
            || current.cfg.views != cfg.views
            || current.cfg.server.state_dir != cfg.server.state_dir;
        let tsig_changed = current.cfg.tsig_keys != cfg.tsig_keys;
        let new_tsig = if tsig_changed || !cfg.tsig_keys.is_empty() {
            Some(TsigStore::from_config(&cfg.tsig_keys)?)
        } else {
            None
        };
        let cache = if current.cache.matches_policy(&cfg.cache)
            && same_forwarders(&current.cfg.forwarders, &cfg.forwarders)
            && same_rebinding(&current.cfg.rebinding, &cfg.rebinding)
            && current.cfg.upstream.pools == cfg.upstream.pools
            && current.cfg.upstream.ecs == cfg.upstream.ecs
            && same_recursor
            && !zones_changed
        {
            current.cache.clone()
        } else {
            Arc::new(Cache::new(&cfg.cache))
        };
        let reuse_recursor = if same_recursor {
            current.recursor.clone()
        } else {
            None
        };
        let rt = Runtime::new(cfg, cache, reuse_recursor)?;
        if zones_changed {
            self.inner.zones.reload(cfg)?;
            if !self.inner.sandbox {
                init_zones_post_load(&self.inner.zones, &cfg.server.state_dir)?;
            }
        }
        if let Some(tsig) = new_tsig {
            self.inner.tsig.store(Arc::new(tsig));
        }
        self.publish_static(cfg);
        self.inner.blocker.configure(&cfg.blocking);
        self.inner
            .predictor
            .set_max_names(cfg.cache.predictive.max_names);
        if !self.inner.sandbox {
            self.inner
                .ratelimit
                .configure(&cfg.ratelimit, &cfg.cluster.peers);
            self.inner
                .adaptive
                .configure(cfg.blocking.adaptive_ttl.as_ref());
            self.inner.hot.logs.set_tagger(
                crate::plugins::bg::Tagger::new(cfg).with_adaptive(&self.inner.adaptive, cfg),
            );
        }
        self.inner.rt.store(Arc::new(rt));
        Ok(())
    }

    pub fn config(&self) -> Config {
        self.rt().cfg.clone()
    }

    fn rt(&self) -> Arc<Runtime> {
        self.inner.rt.load_full()
    }

    pub fn rewrites(&self) -> &RewriteStore {
        &self.inner.rewrites
    }
    pub fn blocker(&self) -> &Blocker {
        &self.inner.blocker
    }
    /// Current cache generation. Holding this Arc pins that generation across reload.
    /// Call again for subsequent management operations to observe the current policy.
    pub fn cache(&self) -> Arc<Cache> {
        self.rt().cache.clone()
    }
    /// Active native recursive resolver, if `upstream.mode` is `recursive`.
    pub fn recursor(&self) -> Option<Arc<crate::upstream::recursor::LocalRecursor>> {
        self.rt().recursor.clone()
    }
    pub fn temp_rules(&self) -> &TempRules {
        &self.inner.temp
    }
    pub fn top_names(&self) -> &crate::snapshot::TopNames {
        &self.inner.top
    }
    /// Authoritative DNS zone store.
    pub fn zones(&self) -> &ZoneStore {
        &self.inner.zones
    }
    /// Snapshot of configured TSIG shared-secret keys.
    pub fn tsig(&self) -> Arc<TsigStore> {
        self.inner.tsig.load_full()
    }
    /// Fast check whether raw DNS wire bytes represent an `AXFR` or `IXFR` query (RFC 5936 / RFC 1995).
    pub fn is_transfer_query(raw: &[u8]) -> bool {
        if raw.len() < 12 {
            return false;
        }
        // QR must be 0 (query) and OPCODE must be 0 (standard query).
        if raw[2] & 0xf8 != 0 {
            return false;
        }
        // QDCOUNT must be 1.
        if u16::from_be_bytes([raw[4], raw[5]]) != 1 {
            return false;
        }
        let mut i = 12usize;
        while i < raw.len() {
            let len = raw[i];
            if len == 0 {
                i += 1;
                break;
            }
            if len & 0xc0 != 0 {
                // Compression pointer in QNAME (unusual): fall back to full parser.
                return Message::from_vec(raw).is_ok_and(|m| {
                    m.metadata.message_type == MessageType::Query
                        && m.metadata.op_code == OpCode::Query
                        && m.queries.len() == 1
                        && matches!(
                            m.queries[0].query_type(),
                            RecordType::AXFR | RecordType::IXFR
                        )
                });
            }
            i += 1 + usize::from(len);
        }
        if i + 2 > raw.len() {
            return false;
        }
        let qtype = u16::from_be_bytes([raw[i], raw[i + 1]]);
        qtype == u16::from(RecordType::AXFR) || qtype == u16::from(RecordType::IXFR)
    }
    /// Process a TCP `AXFR`/`IXFR` zone transfer query, returning one or more raw wire frames.
    pub fn handle_transfer(&self, client: IpAddr, raw: &[u8]) -> Option<Vec<Vec<u8>>> {
        let client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        let rt = self.rt();
        if !rt.deny.is_empty() && rt.deny.iter().any(|n| n.contains(&client)) {
            return None;
        }
        let req = Message::from_vec(raw).ok()?;
        if req.metadata.message_type != MessageType::Query
            || req.metadata.op_code != OpCode::Query
            || req.queries.len() != 1
            || !matches!(
                req.queries[0].query_type(),
                RecordType::AXFR | RecordType::IXFR
            )
        {
            return None;
        }
        let tsig = self.inner.tsig.load();
        Some(crate::zones::transfer::handle_transfer(
            &self.inner.zones,
            &tsig,
            client,
            raw,
            &req,
        ))
    }
    /// Attach the background zone daemon event channel (called by `Server::start`).
    pub fn attach_zone_events(&self, tx: mpsc::UnboundedSender<ZoneEvent>) {
        self.inner.zone_events.store(Some(Arc::new(tx)));
    }
    /// Emit a [`ZoneEvent`] to the background zone daemon, if attached.
    pub fn emit_zone_event(&self, ev: ZoneEvent) {
        if let Some(tx) = self.inner.zone_events.load().as_deref() {
            let _ = tx.send(ev);
        }
    }
    /// Runtime sync/notify status for one zone (by apex name, case-insensitive, trailing dot optional).
    pub fn zone_sync_status(&self, name: &str) -> Option<ZoneSyncStatus> {
        let key = canonical_zone_key(name);
        self.inner.zone_status.lock().unwrap().get(&key).cloned()
    }
    /// Snapshot of runtime sync/notify statuses for all tracked zones.
    pub fn all_zone_sync_statuses(&self) -> HashMap<String, ZoneSyncStatus> {
        self.inner.zone_status.lock().unwrap().clone()
    }
    /// Update secondary sync status (`last_sync_unix` clears `last_error`; error preserves prior `last_sync_unix`).
    pub fn record_zone_sync(
        &self,
        name: &str,
        last_sync_unix: Option<u64>,
        last_error: Option<String>,
    ) {
        let key = canonical_zone_key(name);
        let mut map = self.inner.zone_status.lock().unwrap();
        let entry = map.entry(key).or_default();
        if let Some(ts) = last_sync_unix {
            entry.last_sync_unix = Some(ts);
            entry.last_error = None;
        }
        if let Some(err) = last_error {
            entry.last_error = Some(err);
        }
    }
    /// Record the timestamp of the most recent NOTIFY sent or received for `name`.
    pub fn record_zone_notify(&self, name: &str, ts: u64) {
        let key = canonical_zone_key(name);
        let mut map = self.inner.zone_status.lock().unwrap();
        map.entry(key).or_default().last_notify_unix = Some(ts);
    }
    /// Hot plugins consulted by the pipeline (managed by `PluginManager`).
    pub fn plugin_hot_set(&self) -> &crate::plugins::HotSet {
        &self.inner.hot
    }
    pub fn downgrade(&self) -> WeakResolver {
        WeakResolver(Arc::downgrade(&self.inner))
    }

    /// `dns.resolve` for plugins: full pipeline with plugins disabled (recursion guard:
    /// a plugin's lookup never re-enters any plugin). Returns the answer records.
    pub async fn resolve_for_plugin(&self, name: &str, qtype: RecordType) -> Result<Message> {
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(
            Name::from_ascii(format!("{}.", normalize(name)))?,
            qtype,
        ));
        self.handle_with_raw::<false>(IpAddr::from([127, 0, 0, 1]), &req, None, false, None)
            .await
            .0
            .into_message()
            .context("dropped")
    }

    /// Resolve an `ANAME` / `ALIAS` target through zones, rewrites, forwarders, cache, and
    /// upstream/recursor with blocking and plugins bypassed so apex flattening always resolves.
    async fn resolve_for_aname(
        &self,
        target: Name,
        qtype: RecordType,
        client: IpAddr,
    ) -> Option<Message> {
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(target, qtype));
        let rt = self.rt();
        let (out, _, _) = self
            .handle_core::<false>(&rt, client, &req, None, &[], None, true)
            .await;
        out.into_message()
    }

    /// Detached resolver for `cfg` that shares nothing mutable with `self`:
    /// copies the live dynamic rewrites (non-static providers), downloaded lists
    /// and temp rules. It reads the live cache but never writes it, never
    /// prefetches and does not count queries.
    pub fn sandbox(&self, cfg: &Config) -> Result<Resolver> {
        let rewrites = self.inner.rewrites.detached_copy();
        let blocker = Blocker::new(&cfg.blocking);
        blocker.copy_lists_from(&self.inner.blocker);
        let zones = ZoneStore::from_config(cfg)?;
        let tsig = TsigStore::from_config(&cfg.tsig_keys)?;
        let me = Self {
            inner: Arc::new(Inner {
                // Read-only view of the live cache so both sides of a diff see the same upstream answers.
                rt: ArcSwap::from_pointee(Runtime::new(cfg, self.cache(), None)?),
                blocker,
                temp: self.inner.temp.detached_copy(),
                flights: Default::default(),
                rewrites,
                top: Default::default(),
                predictor: crate::cache::predict::Predictor::new(1),
                predictor_started: Default::default(),
                sandbox: true,
                hot: Default::default(),
                ratelimit: Default::default(),
                adaptive: Default::default(),
                zones,
                tsig: ArcSwap::from_pointee(tsig),
                zone_events: ArcSwapOption::empty(),
                zone_status: Arc::new(Mutex::new(HashMap::new())),
            }),
        };
        me.publish_static(cfg);
        Ok(me)
    }

    /// Per-client rate limiter (status for the API and metrics).
    pub fn ratelimit(&self) -> &crate::ratelimit::RateLimiter {
        &self.inner.ratelimit
    }

    /// Rate-limited entry: listeners call this instead of [`Self::handle_bytes`] only when
    /// `ratelimit().enabled()` (checked per datagram / stream message, outside any extra async
    /// layer), so `handle_bytes` and the default query path are identical to a build without
    /// the limiter.
    /// `stream` = TCP/DoT/DoH/DoQ (`truncate` answers REFUSED there).
    pub async fn handle_bytes_limited(
        &self,
        client: IpAddr,
        bytes: &[u8],
        stream: bool,
    ) -> Option<Vec<u8>> {
        self.handle_bytes_limited_with_client_id(client, bytes, stream, None)
            .await
    }

    /// Rate-limited wire entry with an optional ClientID (DoH path / DoT+DoQ wildcard SNI).
    pub async fn handle_bytes_limited_with_client_id(
        &self,
        client: IpAddr,
        bytes: &[u8],
        stream: bool,
        client_id: Option<&str>,
    ) -> Option<Vec<u8>> {
        self.handle_bytes_meta_limited_with_client_id(bytes, client, !stream, client_id)
            .await
            .map(|r| r.bytes)
    }

    /// Handle a raw wire request (the unlimited query path).
    pub async fn handle_bytes(&self, client: IpAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        self.handle_bytes_with_client_id(client, bytes, None).await
    }

    /// Unlimited wire entry with an optional ClientID.
    pub async fn handle_bytes_with_client_id(
        &self,
        client: IpAddr,
        bytes: &[u8],
        client_id: Option<&str>,
    ) -> Option<Vec<u8>> {
        self.handle_bytes_meta_with_client_id(bytes, client, client_id)
            .await
            .map(|r| r.bytes)
    }

    /// Rate-limited entry returning wire bytes plus response metadata (`min_ttl`, `client_udp_max`).
    /// `is_udp` = true for UDP datagrams (`truncate` sets TC=1), false for stream transports.
    pub async fn handle_bytes_meta_limited(
        &self,
        bytes: &[u8],
        client: IpAddr,
        is_udp: bool,
    ) -> Option<WireResponse> {
        self.handle_bytes_meta_limited_with_client_id(bytes, client, is_udp, None)
            .await
    }

    /// Rate-limited metadata entry with an optional ClientID.
    pub async fn handle_bytes_meta_limited_with_client_id(
        &self,
        bytes: &[u8],
        client: IpAddr,
        is_udp: bool,
        client_id: Option<&str>,
    ) -> Option<WireResponse> {
        if let Some(action) = self.inner.ratelimit.check(client) {
            let resp = crate::ratelimit::respond(action, bytes, !is_udp)?;
            let client_udp_max = Message::from_vec(bytes)
                .ok()
                .and_then(|m| m.edns.map(|e| e.max_payload().max(512)))
                .unwrap_or(512);
            return Some(WireResponse {
                bytes: resp,
                min_ttl: 0,
                client_udp_max,
            });
        }
        self.handle_bytes_meta_with_client_id(bytes, client, client_id)
            .await
    }

    /// Handle a raw wire request, returning wire bytes plus `min_ttl` and `client_udp_max`
    /// without re-parsing wire bytes.
    pub async fn handle_bytes_meta(&self, bytes: &[u8], client: IpAddr) -> Option<WireResponse> {
        self.handle_bytes_meta_with_client_id(bytes, client, None)
            .await
    }

    /// Handle a raw wire request with an optional ClientID (DoH path / DoT+DoQ wildcard SNI).
    pub async fn handle_bytes_meta_with_client_id(
        &self,
        bytes: &[u8],
        client: IpAddr,
        client_id: Option<&str>,
    ) -> Option<WireResponse> {
        let req = Message::from_vec(bytes).ok()?;
        let client_udp_max = req
            .edns
            .as_ref()
            .map(|e| e.max_payload().max(512))
            .unwrap_or(512);
        let t0 = std::time::Instant::now();
        let (out, trace) = self
            .handle_with_raw::<false>(client, &req, Some(bytes), true, client_id)
            .await;
        let elapsed = t0.elapsed();
        crate::metrics::global().query(&trace, elapsed);
        let min_ttl = out.min_ttl();
        let wire = out.to_wire();
        // Fixed-size copy, no allocation; formatting happens on the drain thread.
        self.inner.hot.logs.send(|| {
            let qtype = req
                .queries
                .first()
                .map(|q| u16::from(q.query_type()))
                .unwrap_or(0);
            crate::plugins::bg::LogRecord::new(
                &trace,
                &out,
                qtype,
                elapsed.as_micros().min(u32::MAX as u128) as u32,
            )
        });
        wire.map(|bytes| WireResponse {
            bytes,
            min_ttl,
            client_udp_max,
        })
    }

    /// Run the full pipeline for one request (with full trace steps recorded).
    pub async fn handle(&self, client: IpAddr, req: &Message) -> (Outcome, Trace) {
        self.handle_with_raw::<true>(client, req, None, true, None)
            .await
    }

    /// Run the full pipeline for one request with an optional ClientID.
    pub async fn handle_with_client_id(
        &self,
        client: IpAddr,
        req: &Message,
        client_id: Option<&str>,
    ) -> (Outcome, Trace) {
        self.handle_with_raw::<true>(client, req, None, true, client_id)
            .await
    }

    /// Pipeline with plugins on or off (off for plugin `dns.resolve` lookups), carrying
    /// optional original raw wire bytes for TSIG verification on `UPDATE`/`NOTIFY`.
    async fn handle_with_raw<const TRACE: bool>(
        &self,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        plugins: bool,
        client_id: Option<&str>,
    ) -> (Outcome, Trace) {
        let rt = self.rt();
        let hot = if plugins {
            self.inner.hot.get()
        } else {
            Arc::new(vec![])
        };
        let (out, mut trace, pq) = self
            .handle_core::<TRACE>(&rt, client, req, raw_wire, &hot, client_id, false)
            .await;
        let out = match (out, pq) {
            (out @ (Outcome::Respond(_) | Outcome::Cached(_)), Some(pq)) if !hot.is_empty() => {
                let m = out.into_message().expect("not drop");
                let m = plugin_post::<TRACE>(&hot, &pq, m, req, &mut trace).await;
                Outcome::Respond(m)
            }
            (out, _) => out,
        };
        // Cold-path EDNS0 response options (RFC 5001 NSID, RFC 7873 DNS Cookies):
        // zero work when the client sent no EDNS0 options.
        if req
            .edns
            .as_ref()
            .is_some_and(|e| !e.options().as_ref().is_empty())
        {
            let out = apply_edns_response_options(&rt, client, req, out);
            return (out, trace);
        }
        (out, trace)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_core<const TRACE: bool>(
        &self,
        rt: &Arc<Runtime>,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        hot: &[Arc<crate::plugins::runtime::Loaded>],
        client_id: Option<&str>,
        skip_blocking: bool,
    ) -> (Outcome, Trace, Option<PQuery>) {
        let q = req.queries.first().cloned();
        let mut trace = Trace {
            name: q
                .as_ref()
                .map(|q| normalize(&q.name.to_ascii()))
                .unwrap_or_default(),
            qtype: q
                .as_ref()
                .map(|q| q.query_type.to_string())
                .unwrap_or_default(),
            client,
            group: None,
            steps: vec![],
            decided_by: None,
            tags: 0,
        };

        // 1. ACL / ANY / malformed (plus RFC 2136 UPDATE & RFC 1996 NOTIFY when zones are active).
        let client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        if !rt.deny.is_empty() && rt.deny.iter().any(|n| n.contains(&client)) {
            trace.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("client in acl.deny".into()),
            );
            return (Outcome::Drop, trace, None);
        }
        let zones_active = self.inner.zones.is_active();
        if zones_active
            && req.metadata.message_type == MessageType::Query
            && matches!(req.metadata.op_code, OpCode::Update | OpCode::Notify)
        {
            let owned_raw;
            let wire_bytes = match raw_wire {
                Some(b) => b,
                None => {
                    owned_raw = req.to_vec().unwrap_or_default();
                    &owned_raw
                }
            };
            let tsig = self.inner.tsig.load();
            match req.metadata.op_code {
                OpCode::Update => {
                    let outcome = crate::zones::update::handle_update(
                        &self.inner.zones,
                        &tsig,
                        client,
                        wire_bytes,
                        req,
                    );
                    if outcome.rcode == ResponseCode::NoError
                        && let Some(ref zname) = outcome.zone
                        && !self.inner.sandbox
                    {
                        if let Some(z) = self.inner.zones.get_zone(zname)
                            && z.config.dnssec.enabled
                            && let Err(e) = crate::zones::dnssec::sign_and_apply(
                                &self.inner.zones,
                                zname,
                                &rt.cfg.server.state_dir,
                                now_unix_secs(),
                            )
                        {
                            tracing::error!(
                                zone = %zname,
                                error = %e,
                                "failed to re-sign zone after dynamic UPDATE"
                            );
                        }
                        self.emit_zone_event(ZoneEvent::NotifySecondaries(zname.clone()));
                    }
                    trace.decide_if::<TRACE>(
                        Stage::Authoritative,
                        &outcome.rcode.to_string().to_lowercase(),
                        || outcome.zone.as_deref().map(|z| format!("update:{z}")),
                        || outcome.new_serial.map(|s| format!("serial {s}")),
                    );
                    return (Outcome::Raw(outcome.wire), trace, None);
                }
                OpCode::Notify => {
                    let outcome = crate::zones::transfer::handle_notify(
                        &self.inner.zones,
                        &tsig,
                        client,
                        wire_bytes,
                        req,
                    );
                    if let Some(ref zname) = outcome.wake_zone
                        && !self.inner.sandbox
                    {
                        self.record_zone_notify(zname, now_unix_secs());
                        self.emit_zone_event(ZoneEvent::PullSecondary(zname.clone()));
                    }
                    trace.decide_if::<TRACE>(
                        Stage::Authoritative,
                        &outcome.rcode.to_string().to_lowercase(),
                        || outcome.wake_zone.as_deref().map(|z| format!("notify:{z}")),
                        || None,
                    );
                    return (Outcome::Raw(outcome.wire), trace, None);
                }
                _ => unreachable!(),
            }
        }
        if !rt.acl.iter().any(|n| n.contains(&client)) {
            trace.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("client not in acl.allow".into()),
            );
            return (Outcome::Drop, trace, None);
        }
        let Some(q) = q else {
            trace.decide_if::<TRACE>(Stage::Acl, "drop", || None, || Some("no question".into()));
            return (Outcome::Drop, trace, None);
        };
        if req.metadata.message_type != MessageType::Query
            || req.metadata.op_code != OpCode::Query
            || req.queries.len() != 1
        {
            trace.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("malformed or unsupported opcode".into()),
            );
            return (Outcome::Drop, trace, None);
        }
        if q.query_type == RecordType::AXFR {
            trace.decide_if::<TRACE>(
                Stage::Acl,
                "refused",
                || None,
                || Some("AXFR requires TCP".into()),
            );
            return (
                Outcome::Respond(response_for(req, ResponseCode::Refused)),
                trace,
                None,
            );
        }
        if rt.cfg.acl.drop_any && q.query_type == RecordType::ANY {
            trace.decide_if::<TRACE>(Stage::Acl, "drop", || None, || Some("ANY query".into()));
            return (Outcome::Drop, trace, None);
        }
        // RFC 7873 §5.2.2: reject malformed DNS Cookie option lengths with FORMERR.
        // Fast path skips completely when no EDNS0 options are present.
        if rt.cfg.server.dns_cookies
            && req
                .edns
                .as_ref()
                .is_some_and(|e| !e.options().as_ref().is_empty())
            && matches!(parse_request_cookie(req), CookieState::Malformed)
        {
            trace.decide_if::<TRACE>(
                Stage::Acl,
                "formerr",
                || None,
                || Some("malformed DNS cookie option length".into()),
            );
            return (
                Outcome::Respond(response_for(req, ResponseCode::FormErr)),
                trace,
                None,
            );
        }
        trace.step_if::<TRACE>(Stage::Acl, "pass", || None, || None);
        let group_info = self
            .inner
            .blocker
            .lookup_group_with_client_id(client, client_id);
        // Query view for plugins (built only when hot plugins exist).
        let pq = (!hot.is_empty()).then(|| {
            PQuery(crate::plugins::hot::Query {
                name: trace.name.clone(),
                qtype: u16::from(q.query_type),
                client: client.to_string(),
                group: group_info.as_ref().map(|(_, _, n)| n.clone()),
            })
        });

        // 1b. request.filter.
        if let Some(pq) = &pq {
            for p in hot.iter().filter_map(|l| l.hot()) {
                use crate::plugins::hot::{Hot, ex::request_filter::FilterAction as F};
                match p.filter(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(F::Allow) => trace.step_if::<TRACE>(
                        Stage::Plugin,
                        "allow",
                        || Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                        || None,
                    ),
                    Hot::Ok(F::Drop) => {
                        trace.decide_if::<TRACE>(
                            Stage::Plugin,
                            "drop",
                            || Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            || None,
                        );
                        return (Outcome::Drop, trace, None);
                    }
                    Hot::Ok(F::Refuse) => {
                        trace.decide_if::<TRACE>(
                            Stage::Plugin,
                            "refused",
                            || Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            || None,
                        );
                        return (
                            Outcome::Respond(response_for(req, ResponseCode::Refused)),
                            trace,
                            None,
                        );
                    }
                    Hot::Ok(F::Rcode(c)) => {
                        let rc = <ResponseCode as From<u16>>::from(c);
                        trace.decide_if::<TRACE>(
                            Stage::Plugin,
                            &rc.to_string().to_lowercase(),
                            || Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            || None,
                        );
                        return (Outcome::Respond(response_for(req, rc)), trace, None);
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) = plugin_failed::<TRACE>(
                            &mut trace,
                            p.name(),
                            crate::plugins::hot::FILTER,
                            error,
                            policy,
                            req,
                        ) {
                            return (r, trace, None);
                        }
                    }
                }
            }
        }

        let name = trace.name.clone();
        if !self.inner.sandbox && !skip_blocking {
            self.inner.top.record(&name, q.query_type, client);
        }
        let (group_hint, group_name) = match group_info {
            Some((g_gen, g_idx, g_name)) => (Some((g_gen, g_idx)), Some(g_name)),
            None => (None, None),
        };
        trace.group = group_name;

        // 1c. RFC 9462 DDR (`_dns.resolver.arpa` SVCB synthesis).
        if rt.ddr_enabled
            && name == "_dns.resolver.arpa"
            && let Some(tls) = rt.cfg.server.tls.as_ref()
        {
            let resp = synth_ddr(req, &q, tls);
            trace.decide_if::<TRACE>(
                Stage::Rewrite,
                "ddr",
                || Some("ddr:_dns.resolver.arpa".into()),
                || tls.ddr.hostname.clone(),
            );
            return (Outcome::Respond(resp), trace, pq);
        }

        // 2. Temporary rules.
        let mut temp_allow = skip_blocking;
        if !skip_blocking
            && let Some(r) =
                self.inner
                    .temp
                    .lookup_client(&name, trace.group.as_deref(), Some(client))
        {
            match r.action {
                TempAction::Block => {
                    let rule_str = format!("#{} block {}", r.id, r.domain);
                    let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                        .then(|| format!("blocked by temp rule {}", r.domain));
                    trace.decide_if::<TRACE>(
                        Stage::TempRules,
                        "nxdomain",
                        || Some(rule_str),
                        || None,
                    );
                    return (
                        Outcome::Respond(self.blocked_response(
                            req,
                            &q,
                            rt,
                            &trace,
                            false,
                            15,
                            ede_msg.as_deref(),
                        )),
                        trace,
                        pq,
                    );
                }
                TempAction::Allow => {
                    temp_allow = true;
                    trace.step_if::<TRACE>(
                        Stage::TempRules,
                        "allow",
                        || Some(format!("#{} allow {}", r.id, r.domain)),
                        || Some("blocking skipped".into()),
                    );
                }
            }
        }

        // 3. Authoritative zones (before rewrites).
        let mut local = false;
        let mut stub_servers: Option<Vec<Upstream>> = None;
        let mut stub_route: Option<String> = None;
        if zones_active {
            match self
                .inner
                .zones
                .resolve_for_client(&q, client, dnssec_ok(req))
            {
                Some(ZoneResolution::Authoritative { zone, mut message }) => {
                    message.metadata.id = req.metadata.id;
                    message.metadata.recursion_desired = req.metadata.recursion_desired;
                    message.metadata.checking_disabled = req.metadata.checking_disabled;
                    message.metadata.recursion_available = true;
                    if req.edns.is_some() {
                        let mut e = Edns::new();
                        e.set_max_payload(1232);
                        e.set_dnssec_ok(dnssec_ok(req));
                        message.set_edns(e);
                    }
                    let decision_owned;
                    let decision = match message.metadata.response_code {
                        ResponseCode::NoError if !message.answers.is_empty() => "answer",
                        ResponseCode::NoError if !message.metadata.authoritative => "referral",
                        ResponseCode::NoError => "nodata",
                        ResponseCode::NXDomain => "nxdomain",
                        rc => {
                            decision_owned = rc.to_string().to_lowercase();
                            &decision_owned
                        }
                    };
                    trace.decide_if::<TRACE>(
                        Stage::Authoritative,
                        decision,
                        || Some(format!("zone:{zone}")),
                        || None,
                    );
                    return (Outcome::Respond(message), trace, pq);
                }
                Some(ZoneResolution::StubForward { zone, servers }) => {
                    let ups: Vec<Upstream> = servers
                        .into_iter()
                        .filter_map(|sa| Upstream::parse(&format!("udp://{sa}")).ok())
                        .collect();
                    trace.step_if::<TRACE>(
                        Stage::Authoritative,
                        "stub",
                        || Some(format!("zone:{zone}")),
                        || Some(ups.iter().map(|s| s.label()).collect::<Vec<_>>().join(",")),
                    );
                    stub_route = Some(format!("stub:{zone}"));
                    stub_servers = Some(ups);
                    local = true;
                }
                Some(ZoneResolution::AnameFlatten {
                    zone,
                    owner,
                    target,
                    ttl,
                    qtype,
                }) => {
                    let depth = current_aname_depth();
                    if depth >= MAX_ANAME_DEPTH {
                        trace.decide_if::<TRACE>(
                            Stage::Authoritative,
                            "servfail",
                            || Some(format!("zone:{zone}")),
                            || Some(format!("aname loop depth exceeded -> {target}")),
                        );
                        return (
                            Outcome::Respond(response_for(req, ResponseCode::ServFail)),
                            trace,
                            pq,
                        );
                    }
                    let resolved = Box::pin(ANAME_DEPTH.scope(
                        depth + 1,
                        self.resolve_for_aname(target.clone(), qtype, client),
                    ))
                    .await;
                    let Some(sub_msg) = resolved else {
                        trace.decide_if::<TRACE>(
                            Stage::Authoritative,
                            "servfail",
                            || Some(format!("zone:{zone}")),
                            || Some(format!("aname dropped -> {target}")),
                        );
                        return (
                            Outcome::Respond(response_for(req, ResponseCode::ServFail)),
                            trace,
                            pq,
                        );
                    };
                    match sub_msg.metadata.response_code {
                        ResponseCode::NoError | ResponseCode::NXDomain => {
                            let mut msg = response_for(req, ResponseCode::NoError);
                            msg.metadata.authoritative = true;
                            for mut rec in sub_msg.answers {
                                if rec.record_type() == qtype {
                                    rec.name = owner.clone();
                                    rec.ttl = rec.ttl.min(ttl);
                                    msg.add_answer(rec);
                                }
                            }
                            if msg.answers.is_empty()
                                && let Some(z) =
                                    self.inner.zones.find_zone_for_client(&owner, client)
                                && let Some(soa_rec) = z.soa_record()
                            {
                                let mut neg_soa = soa_rec.clone();
                                if let RData::SOA(soa) = &soa_rec.data {
                                    neg_soa.ttl = soa_rec.ttl.min(soa.minimum).min(ttl);
                                }
                                msg.add_authority(neg_soa);
                            }
                            trace.decide_if::<TRACE>(
                                Stage::Authoritative,
                                "aname",
                                || Some(format!("zone:{zone}")),
                                || Some(format!("aname -> {target}")),
                            );
                            return (Outcome::Respond(msg), trace, pq);
                        }
                        rc => {
                            trace.decide_if::<TRACE>(
                                Stage::Authoritative,
                                "servfail",
                                || Some(format!("zone:{zone}")),
                                || Some(format!("aname failed ({rc}) -> {target}")),
                            );
                            return (
                                Outcome::Respond(response_for(req, ResponseCode::ServFail)),
                                trace,
                                pq,
                            );
                        }
                    }
                }
                None => trace.step_if::<TRACE>(Stage::Authoritative, "pass", || None, || None),
            }
        }

        // 3b. Rewrites.
        // Rewrite answers are never cached, so view-dependent answers need no cache-key change.
        if stub_servers.is_none() {
            let view = rt.view_for(client).map(|v| crate::rewrite::ViewCtx {
                name: &v.name,
                providers: (!v.providers.is_empty()).then_some(v.providers.as_slice()),
            });
            if let Some(v) = view {
                trace.step_if::<TRACE>(
                    Stage::Rewrite,
                    "view",
                    || Some(v.name.to_string()),
                    || None,
                );
            }
            match self.inner.rewrites.lookup_view(&name, view) {
                Some(m) => match &m.target {
                    RewriteTarget::Answer { ips, ttl } => {
                        let resp = match self.inner.rewrites.rich_for(&m.provider, &m.rule.pattern)
                        {
                            Some(rich) => self.synth_rich(req, &q, ips, *ttl, &rich),
                            None => self.synth(req, &q, ips, *ttl),
                        };
                        trace.decide_if::<TRACE>(
                            Stage::Rewrite,
                            "answer",
                            || Some(format!("{}:{}", m.provider, m.rule.pattern)),
                            || {
                                let mut detail = ips
                                    .iter()
                                    .map(|i| i.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",");
                                if let Some(v) = &m.view {
                                    detail.push_str(&format!(" (view {v})"));
                                }
                                Some(detail)
                            },
                        );
                        return (Outcome::Respond(resp), trace, pq);
                    }
                    RewriteTarget::Upstream => {
                        // PTR rules sit in the index as upstream placeholders (cold side table).
                        if let Some(p) = self.inner.rewrites.ptr_for(&m.provider, &m.rule.pattern) {
                            let resp = synth_ptr(req, &q, &p.name, p.ttl);
                            trace.decide_if::<TRACE>(
                                Stage::Rewrite,
                                "answer",
                                || Some(format!("{}:{}", m.provider, m.rule.pattern)),
                                || Some(format!("PTR {}", p.name)),
                            );
                            return (Outcome::Respond(resp), trace, pq);
                        }
                        trace.step_if::<TRACE>(
                            Stage::Rewrite,
                            "upstream",
                            || Some(format!("{}:{}", m.provider, m.rule.pattern)),
                            || None,
                        );
                    }
                },
                None => trace.step_if::<TRACE>(Stage::Rewrite, "pass", || None, || None),
            }

            // 3c. request.resolve.
            if let Some(pq) = &pq {
                for p in hot.iter().filter_map(|l| l.hot()) {
                    use crate::plugins::hot::{Hot, ex::request_resolve::ResolveAction as R};
                    match p.resolve(&pq.0).await {
                        Hot::Skipped => {}
                        Hot::Ok(R::Pass) => trace.step_if::<TRACE>(
                            Stage::Plugin,
                            "pass",
                            || Some(plugin_rule(p.name(), crate::plugins::hot::RESOLVE)),
                            || None,
                        ),
                        Hot::Ok(R::Answer(r)) => match from_plugin_response(req, &q, &r, &[]) {
                            Ok(m) => {
                                trace.decide_if::<TRACE>(
                                    Stage::Plugin,
                                    "answer",
                                    || Some(plugin_rule(p.name(), crate::plugins::hot::RESOLVE)),
                                    || {
                                        Some(
                                            m.answers
                                                .iter()
                                                .map(|a| a.data.to_string())
                                                .collect::<Vec<_>>()
                                                .join(","),
                                        )
                                    },
                                );
                                return (Outcome::Respond(m), trace, Some(pq.clone()));
                            }
                            Err(e) => {
                                if let Some(r) = plugin_failed::<TRACE>(
                                    &mut trace,
                                    p.name(),
                                    crate::plugins::hot::RESOLVE,
                                    format!("bad answer: {e:#}"),
                                    p.cfg.failure,
                                    req,
                                ) {
                                    return (r, trace, None);
                                }
                            }
                        },
                        Hot::Failed { error, policy } => {
                            if let Some(r) = plugin_failed::<TRACE>(
                                &mut trace,
                                p.name(),
                                crate::plugins::hot::RESOLVE,
                                error,
                                policy,
                                req,
                            ) {
                                return (r, trace, None);
                            }
                        }
                    }
                }
            }

            // 3d. Search-domain leaks (`search_leaks.answer`, opt-in).
            if let Some(sfx) = &rt.leak_answer
                && let Some(m) = self.leak_answer::<TRACE>(
                    req,
                    &q,
                    &name,
                    sfx,
                    rt.cfg.search_leaks.negative_ttl,
                    &mut trace,
                )
            {
                return (Outcome::Respond(m), trace, pq);
            }
        }

        // 4. Conditional forwarders (or stub zone primaries).
        let mut servers = &rt.upstreams;
        let mut route = "";
        if let Some(ref ups) = stub_servers {
            servers = ups;
            route = stub_route.as_deref().unwrap_or("");
        } else if let Some(f) = rt
            .forwarders
            .iter()
            .find(|f| f.matches(&name, q.query_type))
            .filter(|f| f.adguard.is_none() || !f.servers.is_empty())
        {
            servers = &f.servers;
            route = &f.route;
            local = true;
            trace.step_if::<TRACE>(
                Stage::Forwarder,
                "forward",
                || Some(f.zone.clone()),
                || {
                    Some(
                        f.servers
                            .iter()
                            .map(|s| s.label())
                            .collect::<Vec<_>>()
                            .join(","),
                    )
                },
            );
        } else {
            trace.step_if::<TRACE>(Stage::Forwarder, "pass", || None, || None);
        }

        // 5a. request.block (local zones and temp-allowed names are never blocked).
        let mut plugin_allow = false;
        if let Some(pq) = &pq
            && !temp_allow
            && !local
        {
            for p in hot.iter().filter_map(|l| l.hot()) {
                use crate::plugins::hot::{Hot, ex::request_block::BlockAction as B};
                let rule = || plugin_rule(p.name(), crate::plugins::hot::BLOCK);
                match p.block(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(B::Pass) => {
                        trace.step_if::<TRACE>(Stage::Plugin, "pass", || Some(rule()), || None)
                    }
                    Hot::Ok(B::Allow) => {
                        trace.step_if::<TRACE>(
                            Stage::Plugin,
                            "allow",
                            || Some(rule()),
                            || Some("built-in blocking skipped".into()),
                        );
                        plugin_allow = true;
                        break;
                    }
                    Hot::Ok(B::Block) => {
                        let r = rule();
                        let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                            .then(|| format!("blocked by {r}"));
                        let detail = if TRACE {
                            trace.group.as_deref().map(|g| format!("group {g}"))
                        } else {
                            None
                        };
                        trace.decide_if::<TRACE>(Stage::Plugin, "nxdomain", || Some(r), || detail);
                        return (
                            Outcome::Respond(self.blocked_response(
                                req,
                                &q,
                                rt,
                                &trace,
                                false,
                                15,
                                ede_msg.as_deref(),
                            )),
                            trace,
                            Some(pq.clone()),
                        );
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) = plugin_failed::<TRACE>(
                            &mut trace,
                            p.name(),
                            crate::plugins::hot::BLOCK,
                            error,
                            policy,
                            req,
                        ) {
                            return (r, trace, None);
                        }
                    }
                }
            }
        }

        // 5b. Built-in blocking (local zones are never blocked).
        let filter = rt.cfg.blocking.enabled && !temp_allow && !local && !plugin_allow;
        if filter {
            let stage5 = self.inner.blocker.evaluate_stage5(
                group_hint,
                trace.group.as_deref(),
                &name,
                q.query_type,
                TRACE,
            );
            if TRACE && !stage5.active_schedules.is_empty() {
                let detail = trace
                    .group
                    .as_deref()
                    .map(|g| format!("active schedules (group {g})"));
                trace.step(
                    Stage::Blocking,
                    "schedule",
                    Some(stage5.active_schedules.join(",")),
                    detail,
                );
            }
            match stage5.outcome {
                Stage5Outcome::BlockQtype => {
                    let qt = q.query_type.to_string();
                    let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                        .then(|| format!("blocked qtype {qt}"));
                    let detail = if TRACE {
                        trace.group.as_deref().map(|g| format!("group {g}"))
                    } else {
                        None
                    };
                    trace.decide_if::<TRACE>(
                        Stage::Blocking,
                        "block_qtype",
                        || Some(format!("qtype:{qt}")),
                        || detail,
                    );
                    let ttl = self.blocked_ttl(rt, &trace);
                    let mut m = response_for(req, ResponseCode::NoError);
                    m.add_authority(soa_record(&q.name, ttl));
                    if let Some(msg) = ede_msg.as_deref() {
                        attach_ede(req, &mut m, 17, Some(msg));
                    }
                    return (Outcome::Respond(m), trace, pq);
                }
                Stage5Outcome::Blocked { rule, source } => {
                    let force_nx = is_forced_nxdomain_canary(rt, &name);
                    let ede_code = if source == "blocked"
                        || source.starts_with("schedule:")
                        || source == "default_deny"
                    {
                        17
                    } else {
                        15
                    };
                    let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                        .then(|| format!("blocked by {rule}"));
                    let detail = if TRACE {
                        trace
                            .group
                            .as_deref()
                            .map(|g| format!("{source} (group {g})"))
                    } else {
                        None
                    };
                    trace.decide_if::<TRACE>(Stage::Blocking, "nxdomain", || Some(rule), || detail);
                    return (
                        Outcome::Respond(self.blocked_response(
                            req,
                            &q,
                            rt,
                            &trace,
                            force_nx,
                            ede_code,
                            ede_msg.as_deref(),
                        )),
                        trace,
                        pq,
                    );
                }
                Stage5Outcome::Allowed { rule, safesearch } => {
                    if TRACE {
                        let detail = trace.group.as_deref().map(|g| format!("group {g}"));
                        trace.step(Stage::Blocking, "allow", rule, detail);
                    }
                    if let Some(target) = safesearch {
                        let resp = synth_cname(req, &q, target, 300);
                        let detail = if TRACE {
                            trace.group.as_deref().map(|g| format!("group {g}"))
                        } else {
                            None
                        };
                        trace.decide_if::<TRACE>(
                            Stage::Blocking,
                            "safesearch",
                            || Some(format!("safesearch:{target}")),
                            || detail,
                        );
                        return (Outcome::Respond(resp), trace, pq);
                    }
                }
                Stage5Outcome::Pass { audit, safesearch } => {
                    if let Some((rule, list)) = audit {
                        if !self.inner.sandbox
                            && let Some(g_name) = trace.group.as_deref()
                        {
                            crate::metrics::global().blocking_shadow_hit(g_name, &list);
                        }
                        trace.tags |= TAG_WOULD_BLOCK;
                        if TRACE {
                            let detail = trace
                                .group
                                .as_deref()
                                .map(|g| format!("audit list:{list} (group {g})"));
                            trace.step(Stage::Blocking, "would_block", Some(rule), detail);
                        }
                    } else if TRACE {
                        let detail = trace.group.as_deref().map(|g| format!("group {g}"));
                        trace.step(Stage::Blocking, "pass", None, detail);
                    }
                    if let Some(target) = safesearch {
                        let resp = synth_cname(req, &q, target, 300);
                        let detail = if TRACE {
                            trace.group.as_deref().map(|g| format!("group {g}"))
                        } else {
                            None
                        };
                        trace.decide_if::<TRACE>(
                            Stage::Blocking,
                            "safesearch",
                            || Some(format!("safesearch:{target}")),
                            || detail,
                        );
                        return (Outcome::Respond(resp), trace, pq);
                    }
                }
                Stage5Outcome::NotApplicable => trace.step_if::<TRACE>(
                    Stage::Blocking,
                    "pass",
                    || None,
                    || Some("no group".into()),
                ),
            }
        }

        // Per-group upstream pool (non-forwarded queries only).
        let mut pool_name: Option<&str> = None;
        let mut fetch_opts = FetchOpts {
            strategy: None,
            timeout: Duration::from_millis(rt.cfg.upstream.timeout_ms),
            fallbacks: if !local && route.is_empty() {
                rt.fallback_upstreams.clone()
            } else {
                Vec::new()
            },
            ecs: None,
        };
        if !local
            && !rt.group_pools.is_empty()
            && let Some(g_name) = trace.group.as_deref()
            && let Some((_, pname)) = rt.group_pools.iter().find(|(g, _)| g == g_name)
            && let Some(pool) = rt.pools.get(pname)
        {
            servers = &pool.servers;
            route = pname;
            pool_name = Some(pname.as_str());
            fetch_opts.strategy = pool.strategy;
            fetch_opts.timeout = pool.timeout;
            fetch_opts.fallbacks = pool.fallback_servers.clone();
        }
        let ecs = ecs_subnet(rt.cfg.upstream.ecs.as_ref(), client);
        fetch_opts.ecs = ecs.map(|(net, _)| net);

        // 6. Cache, then upstream. DO, CD, pool and client-derived ECS are cached separately.
        let dnssec = dnssec_ok(req);
        let cd = req.metadata.checking_disabled;
        let allow_ad = dnssec || req.metadata.authentic_data;
        let key = cache_key(
            &name,
            &q,
            dnssec,
            cd,
            pool_name,
            ecs.and_then(|(net, derived)| derived.then_some(net)),
        );
        if rt.cfg.cache.predictive.enabled
            && !self.inner.sandbox
            && !cd
            && pool_name.is_none()
            && ecs.is_none()
        {
            self.predict_record(&key, route, &q, dnssec, local);
        }
        if let Some(hit) = rt.cache.get(&key) {
            if hit.predicted {
                crate::cache::predict::HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let label = match hit.freshness {
                Freshness::Fresh => "hit",
                Freshness::Prefetch => "hit_prefetch",
                Freshness::Stale => "stale",
            };
            if hit.freshness != Freshness::Fresh && !self.inner.sandbox {
                self.spawn_refresh(
                    key.clone(),
                    route,
                    q.clone(),
                    dnssec,
                    cd,
                    servers.clone(),
                    local,
                    fetch_opts.clone(),
                    rt.clone(),
                );
            }
            if filter
                && let Some((g_gen, g_idx)) = group_hint
                && let Some(g_name) = trace.group.as_deref()
                && let Some(b) = self.inner.blocker.check_answer_indexed(
                    g_gen,
                    g_idx,
                    g_name,
                    &hit.info,
                    hit.verdict,
                )
            {
                let ede_msg =
                    (rt.cfg.blocking.ede && req.edns.is_some()).then(|| answer_block_detail(&b));
                trace.step_if::<TRACE>(Stage::Cache, label, || None, || None);
                answer_blocked::<TRACE>(&mut trace, b);
                return (
                    Outcome::Respond(self.blocked_response(
                        req,
                        &q,
                        rt,
                        &trace,
                        false,
                        15,
                        ede_msg.as_deref(),
                    )),
                    trace,
                    pq,
                );
            }
            trace.decide_if::<TRACE>(Stage::Cache, label, || None, || None);
            let ans = CachedAnswer {
                hit,
                id: req.metadata.id,
                rd: req.metadata.recursion_desired,
                cd,
                allow_ad,
                edns: req.edns.is_some(),
                dnssec_ok: dnssec,
            };
            return (Outcome::Cached(Box::new(ans)), trace, pq);
        }
        trace.step_if::<TRACE>(Stage::Cache, "miss", || None, || None);

        let (res, joined) = self
            .fetch_coalesced(
                key,
                route,
                q.clone(),
                dnssec,
                cd,
                servers.clone(),
                local,
                fetch_opts,
                rt.clone(),
            )
            .await;
        match res {
            Ok(f) => {
                let f = Arc::unwrap_or_clone(f);
                trace.decide_if::<TRACE>(
                    Stage::Upstream,
                    &f.msg.metadata.response_code.to_string().to_lowercase(),
                    || Some(f.label),
                    || joined.then(|| "coalesced".into()),
                );
                // Rebinding runs after the upstream decision so `decided_by` stays Upstream.
                if TRACE {
                    let decided = trace.decided_by;
                    trace.steps.extend(f.steps);
                    trace.decided_by = decided;
                }
                if filter
                    && let Some((g_gen, g_idx)) = group_hint
                    && let Some(g_name) = trace.group.as_deref()
                    && let Some(b) = self
                        .inner
                        .blocker
                        .check_answer_indexed(g_gen, g_idx, g_name, &f.info, f.verdict)
                {
                    let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                        .then(|| answer_block_detail(&b));
                    answer_blocked::<TRACE>(&mut trace, b);
                    return (
                        Outcome::Respond(self.blocked_response(
                            req,
                            &q,
                            rt,
                            &trace,
                            false,
                            15,
                            ede_msg.as_deref(),
                        )),
                        trace,
                        pq,
                    );
                }
                let up = f.msg;
                let mut resp = response_for(req, up.metadata.response_code);
                resp.metadata.authentic_data = allow_ad && up.metadata.authentic_data;
                resp.answers = up.answers;
                resp.authorities = up.authorities;
                resp.additionals = up.additionals;
                (Outcome::Respond(resp), trace, pq)
            }
            Err(e) => {
                trace.decide_if::<TRACE>(
                    Stage::Upstream,
                    "servfail",
                    || None,
                    || Some(e.to_string()),
                );
                (
                    Outcome::Respond(response_for(req, ResponseCode::ServFail)),
                    trace,
                    pq,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch(
        &self,
        rt: &Runtime,
        q: &Query,
        dnssec: bool,
        cd: bool,
        servers: &[Upstream],
        default_route: bool,
        opts: &FetchOpts,
    ) -> Result<(Message, String)> {
        if default_route && let Some(rec) = rt.recursor.as_ref() {
            return match rec.query(q, dnssec, cd, opts.timeout).await {
                Ok(msg) => Ok((msg, "recursive".into())),
                Err(_) if !opts.fallbacks.is_empty() => {
                    let up_req = build_upstream_query(q, dnssec, cd, opts.ecs);
                    upstream::race_with_strategy(
                        &opts.fallbacks,
                        &up_req,
                        opts.timeout,
                        opts.strategy,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
        }
        let up_req = build_upstream_query(q, dnssec, cd, opts.ecs);
        match upstream::race_with_strategy(servers, &up_req, opts.timeout, opts.strategy).await {
            Err(_) if !opts.fallbacks.is_empty() => {
                upstream::race_with_strategy(&opts.fallbacks, &up_req, opts.timeout, opts.strategy)
                    .await
            }
            result => result,
        }
    }

    /// Fetch + rebinding + cache insert, coalesced per (cache key, route). Returns
    /// the shared result and whether this caller joined an in-flight fetch.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_coalesced(
        &self,
        key: String,
        route: &str,
        q: Query,
        dnssec: bool,
        cd: bool,
        servers: Vec<Upstream>,
        local: bool,
        opts: FetchOpts,
        rt: Arc<Runtime>,
    ) -> (Flight, bool) {
        self.fetch_coalesced_origin(key, route, q, dnssec, cd, servers, local, opts, rt, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_coalesced_origin(
        &self,
        key: String,
        route: &str,
        q: Query,
        dnssec: bool,
        cd: bool,
        servers: Vec<Upstream>,
        local: bool,
        opts: FetchOpts,
        rt: Arc<Runtime>,
        predicted: bool,
    ) -> (Flight, bool) {
        let me = self.clone();
        let default_route = !local && route.is_empty();
        let fkey = format!("{key}@{route}");
        let (res, joined) = self
            .inner
            .flights
            .run(fkey, move || async move {
                let (mut up, label) = me
                    .fetch(&rt, &q, dnssec, cd, &servers, default_route, &opts)
                    .await
                    .map_err(|e| Arc::<str>::from(format!("{e:#}")))?;
                let name = normalize(&q.name.to_ascii());
                let mut scratch = Trace {
                    name: name.clone(),
                    qtype: String::new(),
                    client: IpAddr::from([0, 0, 0, 0]),
                    group: None,
                    steps: vec![],
                    decided_by: None,
                    tags: 0,
                };
                me.rebinding(&mut up, &name, local, &rt, &mut scratch);
                let info = Arc::new(crate::cache::AnswerInfo::from_message(&up));
                // Per-group verdict computed once here; cache hits then test a single bit.
                let verdict = (!info.is_empty()).then(|| me.inner.blocker.answer_verdict(&info));
                if !me.inner.sandbox {
                    rt.cache
                        .insert_origin(key, &up, info.clone(), verdict, predicted);
                }
                Ok(Arc::new(Fetched {
                    msg: up,
                    label,
                    steps: scratch.steps,
                    info,
                    verdict,
                }))
            })
            .await;
        if joined && !self.inner.sandbox {
            crate::metrics::global().upstream_coalesced();
        }
        (res, joined)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_refresh(
        &self,
        key: String,
        route: &str,
        q: Query,
        dnssec: bool,
        cd: bool,
        servers: Vec<Upstream>,
        local: bool,
        opts: FetchOpts,
        rt: Arc<Runtime>,
    ) {
        // Cheap pre-check; `run` dedups anyway if two refreshes race here.
        let route = route.to_string();
        if self.inner.flights.in_flight(&format!("{key}@{route}")) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let _ = me
                .fetch_coalesced(key, &route, q, dnssec, cd, servers, local, opts, rt)
                .await;
        });
    }

    /// Count a cache-eligible query for predictive prefetch; starts the loop on first use.
    fn predict_record(&self, key: &str, route: &str, q: &Query, dnssec: bool, local: bool) {
        let ctx = || PredictCtx {
            route: route.to_string(),
            q: q.clone(),
            dnssec,
            local,
        };
        self.inner
            .predictor
            .record(key, ctx, crate::cache::predict::now());
        if !self
            .inner
            .predictor_started
            .swap(true, std::sync::atomic::Ordering::Relaxed)
            && let Ok(h) = tokio::runtime::Handle::try_current()
        {
            h.spawn(self.clone().predict_loop());
        }
    }

    /// Background loop: drains queued observations every 250 ms and, every `interval_secs`,
    /// refreshes names expected in the current or next hour-of-week whose cache entry is
    /// missing or expires within `lead_secs`. Rate limited.
    /// Holds only a weak handle so a dropped resolver ends the loop.
    async fn predict_loop(self) {
        let weak = Arc::downgrade(&self.inner);
        drop(self);
        let mut next_pass = std::time::Instant::now();
        loop {
            let now = std::time::Instant::now();
            {
                let Some(inner) = weak.upgrade() else { return };
                let me = Resolver { inner };
                me.inner.predictor.drain();
                if now >= next_pass {
                    let rt = me.rt();
                    let pc = rt.cfg.cache.predictive.clone();
                    if pc.enabled {
                        me.predict_pass(&rt, &pc).await;
                    }
                    next_pass =
                        std::time::Instant::now() + Duration::from_secs(pc.interval_secs.max(1));
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// One prediction pass. Returns the number of refreshes issued.
    async fn predict_pass(&self, rt: &Arc<Runtime>, pc: &crate::config::PredictiveConfig) -> usize {
        let t = crate::cache::predict::now();
        let limit = crate::cache::predict::RateLimit::new(pc.max_qps);
        let budget = (pc.max_qps as u64 * pc.interval_secs.max(1)) as usize;
        let mut n = 0;
        for (key, ctx, _) in self.inner.predictor.candidates(t, pc.min_count, budget) {
            if rt.cache.ttl_left(&key).is_some_and(|l| l > pc.lead_secs) {
                continue;
            }
            // Upstream set for the route as of now (forwarder zones may have changed on reload).
            let servers = match rt.forwarders.iter().find(|f| f.route == ctx.route) {
                Some(f) => f.servers.clone(),
                None if ctx.route.is_empty() => rt.upstreams.clone(),
                None => continue,
            };
            while !limit.try_take() {
                tokio::time::sleep(Duration::from_millis(1000 / pc.max_qps.max(1) as u64)).await;
            }
            crate::cache::predict::PREFETCHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            n += 1;
            let opts = FetchOpts {
                strategy: None,
                timeout: Duration::from_millis(rt.cfg.upstream.timeout_ms),
                fallbacks: if !ctx.local && ctx.route.is_empty() {
                    rt.fallback_upstreams.clone()
                } else {
                    Vec::new()
                },
                ecs: None,
            };
            let me = self.clone();
            let rt = rt.clone();
            tokio::spawn(async move {
                let _ = me
                    .fetch_coalesced_origin(
                        key, &ctx.route, ctx.q, ctx.dnssec, false, servers, ctx.local, opts, rt,
                        true,
                    )
                    .await;
            });
        }
        n
    }

    /// Stage 7: strip private addresses (A/AAAA and SVCB/HTTPS hints) from public answers and
    /// additionals, and drop dangling CNAME chains left without a final target record.
    fn rebinding(&self, m: &mut Message, name: &str, local: bool, rt: &Runtime, trace: &mut Trace) {
        if !rt.cfg.rebinding.enabled || local {
            return;
        }
        if let Some(d) = rt.private_domains.iter().find(|d| in_zone(name, d)) {
            trace.step(Stage::Rebinding, "exempt", Some(d.clone()), None);
            return;
        }
        let mut stripped = vec![];
        let ans_before = stripped.len();
        m.answers
            .retain_mut(|r| strip_private_record(r, &mut stripped));
        let ans_stripped = stripped.len() > ans_before;
        m.additionals
            .retain_mut(|r| strip_private_record(r, &mut stripped));
        if ans_stripped
            && !m.answers.is_empty()
            && m.queries.first().map(|q| q.query_type) != Some(RecordType::CNAME)
            && m.answers
                .iter()
                .all(|r| matches!(r.record_type(), RecordType::CNAME | RecordType::RRSIG))
        {
            m.answers.clear();
        }
        if !stripped.is_empty() {
            m.metadata.authentic_data = false;
            trace.step(Stage::Rebinding, "stripped", None, Some(stripped.join(",")));
        }
    }

    fn synth(&self, req: &Message, q: &Query, ips: &[IpAddr], ttl: u32) -> Message {
        let mut m = response_for(req, ResponseCode::NoError);
        m.metadata.authoritative = true;
        for ip in ips {
            let data = match (ip, q.query_type) {
                (IpAddr::V4(v4), RecordType::A) => RData::A(A(*v4)),
                (IpAddr::V6(v6), RecordType::AAAA) => RData::AAAA(AAAA(*v6)),
                _ => continue,
            };
            m.add_answer(Record::from_rdata(q.name.clone(), ttl, data));
        }
        if m.answers.is_empty() {
            m.add_authority(soa_record(&q.name, ttl));
        }
        m
    }

    /// Synthesize answers for static rewrites that include non-A/AAAA records
    /// (`cname`, `txt`, `mx`, `srv`, `ptr`, `caa`).
    #[cold]
    #[inline(never)]
    fn synth_rich(
        &self,
        req: &Message,
        q: &Query,
        ips: &[IpAddr],
        ttl: u32,
        rich: &RichRecords,
    ) -> Message {
        let mut m = response_for(req, ResponseCode::NoError);
        m.metadata.authoritative = true;
        let rttl = rich.ttl;
        match q.query_type {
            RecordType::A => {
                for ip in ips {
                    if let IpAddr::V4(v4) = ip {
                        m.add_answer(Record::from_rdata(q.name.clone(), ttl, RData::A(A(*v4))));
                    }
                }
            }
            RecordType::AAAA => {
                for ip in ips {
                    if let IpAddr::V6(v6) = ip {
                        m.add_answer(Record::from_rdata(
                            q.name.clone(),
                            ttl,
                            RData::AAAA(AAAA(*v6)),
                        ));
                    }
                }
            }
            RecordType::CNAME => {
                if let Some(target) = &rich.cname
                    && let Ok(n) = to_fqdn(target)
                {
                    m.add_answer(Record::from_rdata(
                        q.name.clone(),
                        rttl,
                        RData::CNAME(CNAME(n)),
                    ));
                }
            }
            RecordType::TXT => {
                for s in &rich.txt {
                    let chunks: Vec<Vec<u8>> = if s.is_empty() {
                        vec![Vec::new()]
                    } else {
                        s.as_bytes().chunks(255).map(|c| c.to_vec()).collect()
                    };
                    if let Ok(t) = TXT::try_new(chunks.into_iter()) {
                        m.add_answer(Record::from_rdata(q.name.clone(), rttl, RData::TXT(t)));
                    }
                }
            }
            RecordType::MX => {
                for mx in &rich.mx {
                    if let Ok(ex) = to_fqdn(&mx.exchange) {
                        m.add_answer(Record::from_rdata(
                            q.name.clone(),
                            rttl,
                            RData::MX(MX::new(mx.preference, ex)),
                        ));
                    }
                }
            }
            RecordType::SRV => {
                for srv in &rich.srv {
                    if let Ok(target) = to_fqdn(&srv.target) {
                        m.add_answer(Record::from_rdata(
                            q.name.clone(),
                            rttl,
                            RData::SRV(SRV::new(srv.priority, srv.weight, srv.port, target)),
                        ));
                    }
                }
            }
            RecordType::PTR => {
                if let Some(target) = &rich.ptr
                    && let Ok(n) = to_fqdn(target)
                {
                    m.add_answer(Record::from_rdata(q.name.clone(), rttl, RData::PTR(PTR(n))));
                }
            }
            RecordType::CAA => {
                for c in &rich.caa {
                    let mut caa = CAA::new_issue(c.flags & 0x80 != 0, None, vec![]);
                    caa.reserved_flags = c.flags & 0x7f;
                    caa.tag = c.tag.clone();
                    caa.value = c.value.as_bytes().to_vec();
                    m.add_answer(Record::from_rdata(q.name.clone(), rttl, RData::CAA(caa)));
                }
            }
            _ => {}
        }
        // RFC 1034 §3.6.2: a CNAME-only rewrite returns its CNAME for A/AAAA/any query.
        if m.answers.is_empty()
            && ips.is_empty()
            && q.query_type != RecordType::CNAME
            && let Some(target) = &rich.cname
            && let Ok(n) = to_fqdn(target)
        {
            m.add_answer(Record::from_rdata(
                q.name.clone(),
                rttl,
                RData::CNAME(CNAME(n)),
            ));
        }
        if m.answers.is_empty() {
            m.add_authority(soa_record(&q.name, rttl));
        }
        m
    }

    fn blocked_ttl(&self, rt: &Runtime, trace: &Trace) -> u32 {
        match rt.fixed_blocked_ttl {
            Some(t) => t,
            None => {
                let c = match trace.client {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(trace.client),
                    c => c,
                };
                self.blocked_ttl_slow(rt, trace.group.as_deref(), c, &trace.name)
            }
        }
    }

    /// Build a blocked response honoring `blocking.response_mode`, per-group overrides,
    /// `blocking.nxdomain_ttl` / `groups[].blocked_ttl` / `adaptive_ttl`, and optional RFC 8914 EDE.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn blocked_response(
        &self,
        req: &Message,
        q: &Query,
        rt: &Runtime,
        trace: &Trace,
        force_nxdomain: bool,
        ede_code: u16,
        ede_text: Option<&str>,
    ) -> Message {
        let ttl = self.blocked_ttl(rt, trace);
        let (mode, custom_ips): (BlockResponseMode, &[IpAddr]) = if force_nxdomain {
            (BlockResponseMode::Nxdomain, &[])
        } else if let Some(g) = trace.group.as_deref()
            && let Some((_, gm, gips)) = rt.group_responses.iter().find(|(n, _, _)| n == g)
        {
            let mode = gm.unwrap_or(rt.cfg.blocking.response_mode);
            let ips = if gips.is_empty() {
                rt.cfg.blocking.response_ip.as_slice()
            } else {
                gips.as_slice()
            };
            (mode, ips)
        } else {
            (
                rt.cfg.blocking.response_mode,
                rt.cfg.blocking.response_ip.as_slice(),
            )
        };
        let mut m = match mode {
            BlockResponseMode::Nxdomain => self.nxdomain(req, q, ttl),
            BlockResponseMode::ZeroIp => {
                let mut m = response_for(req, ResponseCode::NoError);
                match q.query_type {
                    RecordType::A => {
                        m.add_answer(Record::from_rdata(
                            q.name.clone(),
                            ttl,
                            RData::A(A(Ipv4Addr::UNSPECIFIED)),
                        ));
                    }
                    RecordType::AAAA => {
                        m.add_answer(Record::from_rdata(
                            q.name.clone(),
                            ttl,
                            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                        ));
                    }
                    _ => {
                        m.add_authority(soa_record(&q.name, ttl));
                    }
                }
                m
            }
            BlockResponseMode::Nodata => {
                let mut m = response_for(req, ResponseCode::NoError);
                m.add_authority(soa_record(&q.name, ttl));
                m
            }
            BlockResponseMode::Refused => response_for(req, ResponseCode::Refused),
            BlockResponseMode::CustomIp => {
                let mut m = response_for(req, ResponseCode::NoError);
                for ip in custom_ips {
                    match (ip, q.query_type) {
                        (IpAddr::V4(v4), RecordType::A) => {
                            m.add_answer(Record::from_rdata(q.name.clone(), ttl, RData::A(A(*v4))));
                        }
                        (IpAddr::V6(v6), RecordType::AAAA) => {
                            m.add_answer(Record::from_rdata(
                                q.name.clone(),
                                ttl,
                                RData::AAAA(AAAA(*v6)),
                            ));
                        }
                        _ => {}
                    }
                }
                if m.answers.is_empty() {
                    m.add_authority(soa_record(&q.name, ttl));
                }
                m
            }
        };
        if rt.cfg.blocking.ede {
            attach_ede(req, &mut m, ede_code, ede_text);
        }
        m
    }

    #[cold]
    #[inline(never)]
    fn blocked_ttl_slow(
        &self,
        rt: &Runtime,
        group: Option<&str>,
        client: IpAddr,
        name: &str,
    ) -> u32 {
        let base = group
            .and_then(|g| rt.group_ttls.iter().find(|(n, _)| n == g))
            .map(|(_, t)| *t)
            .unwrap_or(rt.cfg.blocking.nxdomain_ttl);
        match rt
            .cfg
            .blocking
            .adaptive_ttl
            .as_ref()
            .filter(|a| a.enabled && !self.inner.sandbox)
        {
            Some(a) => self.inner.adaptive.ttl(client, name, base, a.ttl),
            None => base,
        }
    }

    /// Adaptive TTL counters (`/status`, metrics).
    pub fn adaptive_ttl(&self) -> &crate::blocking::adaptive::Adaptive {
        &self.inner.adaptive
    }

    /// NXDOMAIN for `<public fqdn>.<search suffix>` without asking a forwarder / upstream.
    #[cold]
    #[inline(never)]
    fn leak_answer<const TRACE: bool>(
        &self,
        req: &Message,
        q: &Query,
        name: &str,
        sfx: &[String],
        ttl: u32,
        trace: &mut Trace,
    ) -> Option<Message> {
        let (fqdn, suffix) = crate::search_leak::leaked(name, sfx)?;
        trace.decide_if::<TRACE>(
            Stage::Rewrite,
            "nxdomain",
            || Some(format!("search_leak:{suffix}")),
            || Some(format!("{fqdn} + search suffix .{suffix}")),
        );
        Some(self.nxdomain(req, q, ttl))
    }

    fn nxdomain(&self, req: &Message, q: &Query, ttl: u32) -> Message {
        let mut m = response_for(req, ResponseCode::NXDomain);
        m.add_authority(soa_record(&q.name, ttl));
        m
    }

    /// Resolve `name` as if `client` asked, returning the trace and answers.
    pub async fn explain(&self, name: &str, qtype: RecordType, client: IpAddr) -> Result<Explain> {
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(
            Name::from_ascii(format!("{}.", normalize(name)))?,
            qtype,
        ));
        let (out, mut trace) = self.handle(client, &req).await;
        if trace.decided_by == Some(Stage::Rewrite)
            || trace
                .steps
                .iter()
                .any(|s| s.stage == Stage::Rewrite && s.decision == "upstream")
        {
            let sup = self.inner.rewrites.suppressed_for(&normalize(name));
            // The hot index still serves a redundant rule from its own slot (same answer by
            // definition); explain reports the rule that covers it.
            for step in trace.steps.iter_mut().filter(|s| s.stage == Stage::Rewrite) {
                if let Some(s) = sup.iter().find(|s| {
                    step.rule.as_deref() == Some(&format!("{}:{}", s.provider, s.rule.pattern))
                }) {
                    step.rule = Some(s.covered_by.clone());
                }
            }
            for s in sup {
                let rule = Some(format!("{}:{}", s.provider, s.rule.pattern));
                trace.steps.push(TraceStep {
                    stage: Stage::Rewrite,
                    decision: "suppressed".into(),
                    rule,
                    detail: Some(format!("redundant, covered by {}", s.covered_by)),
                });
            }
        }
        let (rcode, answers) = match out.into_message() {
            None => ("DROPPED".to_string(), vec![]),
            Some(m) => (
                m.metadata.response_code.to_string(),
                m.answers.iter().map(|r| r.to_string()).collect(),
            ),
        };
        Ok(Explain {
            trace,
            rcode,
            answers,
        })
    }
}

fn same_forwarders(
    a: &[crate::config::ForwarderConfig],
    b: &[crate::config::ForwarderConfig],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            normalize(&x.zone) == normalize(&y.zone)
                && x.adguard == y.adguard
                && x.servers == y.servers
        })
}

fn same_rebinding(a: &crate::config::RebindingConfig, b: &crate::config::RebindingConfig) -> bool {
    a.enabled == b.enabled
        && a.private_domains.len() == b.private_domains.len()
        && a.private_domains
            .iter()
            .zip(&b.private_domains)
            .all(|(x, y)| normalize(x) == normalize(y))
}

fn strip_private_record(r: &mut Record, stripped: &mut Vec<String>) -> bool {
    if let Some(ip) = r.data.ip_addr() {
        if is_private(ip) {
            stripped.push(ip.to_string());
            return false;
        }
        return true;
    }
    let svcb = match &mut r.data {
        RData::SVCB(s) => Some(s),
        RData::HTTPS(h) => Some(&mut h.0),
        _ => None,
    };
    if let Some(s) = svcb {
        s.svc_params.retain_mut(|(_, val)| match val {
            SvcParamValue::Ipv4Hint(h) => {
                h.0.retain(|a| {
                    let ip = IpAddr::V4(a.0);
                    if is_private(ip) {
                        stripped.push(ip.to_string());
                        false
                    } else {
                        true
                    }
                });
                !h.0.is_empty()
            }
            SvcParamValue::Ipv6Hint(h) => {
                h.0.retain(|a| {
                    let ip = IpAddr::V6(a.0);
                    if is_private(ip) {
                        stripped.push(ip.to_string());
                        false
                    } else {
                        true
                    }
                });
                !h.0.is_empty()
            }
            _ => true,
        });
    }
    true
}

/// Record a post-resolution block (decision `cname` / `ip` feeds the metric action label).
fn answer_blocked<const TRACE: bool>(trace: &mut Trace, b: crate::blocking::AnswerBlock) {
    use crate::blocking::AnswerBlock;
    match b {
        AnswerBlock::Cname {
            group,
            hop,
            target,
            rule,
            source,
        } => {
            trace.decide_if::<TRACE>(
                Stage::Blocking,
                "cname",
                || Some(rule),
                || {
                    Some(format!(
                        "cname hop {hop} {target}: {source} (group {group})"
                    ))
                },
            );
        }
        AnswerBlock::Ip { group, ip, net } => {
            trace.decide_if::<TRACE>(
                Stage::Blocking,
                "ip",
                || Some(net),
                || Some(format!("answer {ip} (group {group})")),
            );
        }
    }
}

/// What predictive prefetch needs to re-issue a query.
#[derive(Clone)]
struct PredictCtx {
    route: String,
    q: Query,
    dnssec: bool,
    local: bool,
}

/// Cache key: `name|qtype`, plus `|CLASS` for non-IN, `|do` for DNSSEC OK, `|cd` for CD=1,
/// `|<pool>` for per-group upstream pools, and `|ecs=<net>` for client-derived ECS.
fn cache_key(
    name: &str,
    q: &Query,
    dnssec: bool,
    cd: bool,
    pool: Option<&str>,
    ecs: Option<IpNet>,
) -> String {
    let mut k = cache::key(name, q.query_type);
    if q.query_class != hickory_proto::rr::DNSClass::IN {
        k.push('|');
        k.push_str(&q.query_class.to_string());
    }
    if dnssec {
        k.push_str("|do");
    }
    if cd {
        k.push_str("|cd");
    }
    if let Some(p) = pool {
        k.push('|');
        k.push_str(p);
    }
    if let Some(net) = ecs {
        k.push_str("|ecs=");
        k.push_str(&net.to_string());
    }
    k
}

fn to_fqdn(s: &str) -> Result<Name> {
    if s == "." {
        return Ok(Name::root());
    }
    Ok(Name::from_ascii(format!("{}.", normalize(s)))?)
}

fn synth_cname(req: &Message, q: &Query, target: &str, ttl: u32) -> Message {
    let mut m = response_for(req, ResponseCode::NoError);
    m.metadata.authoritative = true;
    if let Ok(n) = to_fqdn(target) {
        m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::CNAME(CNAME(n)),
        ));
    } else {
        m.add_authority(soa_record(&q.name, ttl));
    }
    m
}

fn is_forced_nxdomain_canary(rt: &Runtime, name: &str) -> bool {
    (rt.cfg.blocking.firefox_canary && name == crate::blocking::FIREFOX_CANARY)
        || (rt.cfg.blocking.icloud_private_relay
            && crate::blocking::ICLOUD_PRIVATE_RELAY_DOMAINS.contains(&name))
}

fn answer_block_detail(b: &crate::blocking::AnswerBlock) -> String {
    match b {
        crate::blocking::AnswerBlock::Cname { target, rule, .. } => {
            format!("blocked cname {target} by {rule}")
        }
        crate::blocking::AnswerBlock::Ip { ip, net, .. } => {
            format!("blocked ip {ip} in {net}")
        }
    }
}

/// Attach RFC 8914 Extended DNS Error (EDNS0 option 15) when the client sent EDNS0.
fn attach_ede(req: &Message, resp: &mut Message, info_code: u16, extra: Option<&str>) {
    if req.edns.is_none() {
        return;
    }
    let Some(edns) = resp.edns.as_mut() else {
        return;
    };
    let mut data = Vec::with_capacity(2 + extra.map_or(0, str::len));
    data.extend_from_slice(&info_code.to_be_bytes());
    if let Some(txt) = extra {
        data.extend_from_slice(txt.as_bytes());
    }
    edns.options_mut().insert(EdnsOption::Unknown(15, data));
}

fn build_upstream_query(q: &Query, dnssec: bool, cd: bool, ecs: Option<IpNet>) -> Message {
    let mut up_req = Message::query();
    up_req.metadata.recursion_desired = true;
    up_req.metadata.checking_disabled = cd;
    // Request AD from validating upstreams so cached responses can report AD to clients
    // that ask with AD=1/DO=1 (RFC 6840 §5.7 strips AD for clients that set neither).
    up_req.metadata.authentic_data = true;
    up_req.add_query(q.clone());
    let mut e = Edns::new();
    e.set_max_payload(1232);
    e.set_dnssec_ok(dnssec);
    if let Some(net) = ecs {
        e.options_mut().insert(EdnsOption::Subnet(ClientSubnet::new(
            net.network(),
            net.prefix_len(),
            0,
        )));
    }
    up_req.set_edns(e);
    up_req
}

static COOKIE_KEY: std::sync::LazyLock<ring::hmac::Key> = std::sync::LazyLock::new(|| {
    let mut secret = [0u8; 16];
    getrandom::fill(&mut secret).expect("OS CSPRNG for DNS cookies");
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret)
});

/// Compute an RFC 7873 8-byte Server Cookie keyed by a per-process 128-bit secret.
fn server_cookie(client_cookie: &[u8; 8], client_ip: IpAddr) -> [u8; 8] {
    let client_ip = match client_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client_ip),
        c => c,
    };
    let mut ctx = ring::hmac::Context::with_key(&COOKIE_KEY);
    ctx.update(client_cookie);
    match client_ip {
        IpAddr::V4(v4) => ctx.update(&v4.octets()),
        IpAddr::V6(v6) => ctx.update(&v6.octets()),
    }
    let tag = ctx.sign();
    let mut out = [0u8; 8];
    out.copy_from_slice(&tag.as_ref()[..8]);
    out
}

enum CookieState {
    None,
    Valid([u8; 8]),
    Malformed,
}

fn parse_request_cookie(req: &Message) -> CookieState {
    let Some(edns) = req.edns.as_ref() else {
        return CookieState::None;
    };
    let Some(opt) = edns.options().get(EdnsCode::Cookie) else {
        return CookieState::None;
    };
    let EdnsOption::Unknown(_, data) = opt else {
        return CookieState::Malformed;
    };
    let len = data.len();
    if len == 8 || (16..=40).contains(&len) {
        let mut cc = [0u8; 8];
        cc.copy_from_slice(&data[..8]);
        CookieState::Valid(cc)
    } else {
        CookieState::Malformed
    }
}

fn attach_cookie(resp: &mut Message, client_cookie: &[u8; 8], client_ip: IpAddr) {
    if let Some(edns) = resp.edns.as_mut() {
        let sc = server_cookie(client_cookie, client_ip);
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(client_cookie);
        payload.extend_from_slice(&sc);
        edns.options_mut().insert(EdnsOption::Unknown(10, payload));
    }
}

fn req_wants_nsid(req: &Message) -> bool {
    req.edns
        .as_ref()
        .is_some_and(|e| e.options().get(EdnsCode::NSID).is_some())
}

fn attach_nsid(resp: &mut Message, nsid: &str) {
    if let Some(edns) = resp.edns.as_mut()
        && let Ok(payload) = NSIDPayload::new(nsid.as_bytes().to_vec())
    {
        edns.options_mut().insert(EdnsOption::NSID(payload));
    }
}

#[cold]
#[inline(never)]
fn apply_edns_response_options(
    rt: &Runtime,
    client: IpAddr,
    req: &Message,
    out: Outcome,
) -> Outcome {
    let want_nsid = rt
        .cfg
        .server
        .nsid
        .as_deref()
        .filter(|_| req_wants_nsid(req));
    let want_cookie = if rt.cfg.server.dns_cookies {
        match parse_request_cookie(req) {
            CookieState::Valid(cc) => Some(cc),
            CookieState::None | CookieState::Malformed => None,
        }
    } else {
        None
    };
    if want_nsid.is_none() && want_cookie.is_none() {
        return out;
    }
    let mut m = match out {
        Outcome::Respond(m) => m,
        Outcome::Cached(c) => c.message(),
        Outcome::Drop => return Outcome::Drop,
        Outcome::Raw(w) => return Outcome::Raw(w),
    };
    if let Some(nsid) = want_nsid {
        attach_nsid(&mut m, nsid);
    }
    if let Some(cc) = want_cookie {
        attach_cookie(&mut m, &cc, client);
    }
    Outcome::Respond(m)
}

/// Compute the RFC 7871 Client Subnet `(truncated_net, is_client_derived)` for upstream queries.
fn ecs_subnet(cfg: Option<&EcsConfig>, client: IpAddr) -> Option<(IpNet, bool)> {
    let cfg = cfg.filter(|c| c.enabled)?;
    let (ip, derived) = match cfg.custom_ip {
        Some(custom) => (custom, false),
        None if !is_private(client) => (client, true),
        None => return None,
    };
    let prefix = match ip {
        IpAddr::V4(_) => cfg.ipv4_prefix.min(32),
        IpAddr::V6(_) => cfg.ipv6_prefix.min(128),
    };
    let net = IpNet::new(ip, prefix).ok()?.trunc();
    Some((net, derived))
}

/// Synthesize RFC 9462 DDR (`_dns.resolver.arpa`) SVCB records for configured encrypted transports.
#[cold]
#[inline(never)]
fn synth_ddr(req: &Message, q: &Query, tls: &crate::tls_listen::TlsConfig) -> Message {
    let ddr = &tls.ddr;
    let ttl = ddr.ttl;
    let mut m = response_for(req, ResponseCode::NoError);
    m.metadata.authoritative = true;
    if !matches!(q.query_type, RecordType::SVCB | RecordType::ANY) {
        m.add_authority(soa_record(&q.name, ttl));
        return m;
    }
    let Some(target) = ddr.hostname.as_deref().and_then(|h| to_fqdn(h).ok()) else {
        m.add_authority(soa_record(&q.name, ttl));
        return m;
    };
    let mut prio: u16 = 1;
    let push_hints = |params: &mut Vec<(SvcParamKey, SvcParamValue)>| {
        if !ddr.ipv4.is_empty() {
            params.push((
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(ddr.ipv4.iter().copied().map(A).collect())),
            ));
        }
        if !ddr.ipv6.is_empty() {
            params.push((
                SvcParamKey::Ipv6Hint,
                SvcParamValue::Ipv6Hint(IpHint(ddr.ipv6.iter().copied().map(AAAA).collect())),
            ));
        }
    };
    // DoT (alpn="dot")
    if ddr.dot_port.is_some() || !tls.dot_listen.is_empty() {
        let port = ddr
            .dot_port
            .or_else(|| tls.dot_listen.first().map(|a| a.port()))
            .unwrap_or(853);
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["dot".into()])),
        )];
        params.push((SvcParamKey::Port, SvcParamValue::Port(port)));
        push_hints(&mut params);
        m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::SVCB(SVCB::new(prio, target.clone(), params)),
        ));
        prio += 1;
    }
    // DoH (alpn="h2", dohpath)
    if ddr.doh_port.is_some() || !tls.doh_listen.is_empty() {
        let port = ddr
            .doh_port
            .or_else(|| tls.doh_listen.first().map(|a| a.port()))
            .unwrap_or(443);
        let raw_path = ddr.doh_path.as_deref().unwrap_or(&tls.doh_path);
        let dohpath = if raw_path.contains("{?dns}") {
            raw_path.to_string()
        } else {
            format!("{raw_path}{{?dns}}")
        };
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["h2".into()])),
        )];
        params.push((SvcParamKey::Port, SvcParamValue::Port(port)));
        push_hints(&mut params);
        // RFC 9461 SvcParamKey 7 = dohpath
        params.push((
            SvcParamKey::Unknown(7),
            SvcParamValue::Unknown(Unknown(dohpath.into_bytes())),
        ));
        m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::SVCB(SVCB::new(prio, target.clone(), params)),
        ));
        prio += 1;
    }
    // DoH3 (alpn="h3", dohpath)
    if !tls.doh3_listen.is_empty() {
        let port = ddr
            .doh_port
            .or_else(|| tls.doh3_listen.first().map(|a| a.port()))
            .unwrap_or(443);
        let raw_path = ddr.doh_path.as_deref().unwrap_or(&tls.doh_path);
        let dohpath = if raw_path.contains("{?dns}") {
            raw_path.to_string()
        } else {
            format!("{raw_path}{{?dns}}")
        };
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["h3".into()])),
        )];
        params.push((SvcParamKey::Port, SvcParamValue::Port(port)));
        push_hints(&mut params);
        // RFC 9461 SvcParamKey 7 = dohpath
        params.push((
            SvcParamKey::Unknown(7),
            SvcParamValue::Unknown(Unknown(dohpath.into_bytes())),
        ));
        m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::SVCB(SVCB::new(prio, target.clone(), params)),
        ));
        prio += 1;
    }
    // DoQ (alpn="doq")
    if ddr.doq_port.is_some() || !tls.doq_listen.is_empty() {
        let port = ddr
            .doq_port
            .or_else(|| tls.doq_listen.first().map(|a| a.port()))
            .unwrap_or(853);
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec!["doq".into()])),
        )];
        params.push((SvcParamKey::Port, SvcParamValue::Port(port)));
        push_hints(&mut params);
        m.add_answer(Record::from_rdata(
            q.name.clone(),
            ttl,
            RData::SVCB(SVCB::new(prio, target, params)),
        ));
    }
    if m.answers.is_empty() {
        m.add_authority(soa_record(&q.name, ttl));
    }
    m
}

/// Plugin view of the query (cheap to clone into hooks).
#[derive(Clone)]
struct PQuery(crate::plugins::hot::Query);

/// Handle that does not keep the resolver alive (plugins hold it for `dns.resolve`).
#[derive(Clone)]
pub struct WeakResolver(std::sync::Weak<Inner>);

impl WeakResolver {
    pub fn upgrade(&self) -> Option<Resolver> {
        self.0.upgrade().map(|inner| Resolver { inner })
    }
}

fn plugin_rule(name: &str, hook: &str) -> String {
    format!("plugin:{name}:{hook}")
}

/// Record a failed hot call; returns the response to send for `fail_closed`.
fn plugin_failed<const TRACE: bool>(
    trace: &mut Trace,
    name: &str,
    hook: &str,
    error: String,
    policy: crate::plugins::config::FailurePolicy,
    req: &Message,
) -> Option<Outcome> {
    use crate::plugins::config::FailurePolicy;
    match policy {
        FailurePolicy::FailOpen => {
            trace.step_if::<TRACE>(
                Stage::Plugin,
                "error_fail_open",
                || Some(plugin_rule(name, hook)),
                || Some(error),
            );
            None
        }
        FailurePolicy::FailClosed => {
            trace.decide_if::<TRACE>(
                Stage::Plugin,
                "servfail",
                || Some(plugin_rule(name, hook)),
                || Some(format!("fail_closed: {error}")),
            );
            Some(Outcome::Respond(response_for(req, ResponseCode::ServFail)))
        }
    }
}

/// Final stage: `response.post` for every plugin in order.
async fn plugin_post<const TRACE: bool>(
    hot: &[Arc<crate::plugins::runtime::Loaded>],
    pq: &PQuery,
    mut m: Message,
    req: &Message,
    trace: &mut Trace,
) -> Message {
    use crate::plugins::hot::{Hot, POST};
    let Some(q) = req.queries.first().cloned() else {
        return m;
    };
    for p in hot
        .iter()
        .filter_map(|l| l.hot())
        .filter(|p| p.exports.post)
    {
        let view = to_plugin_response(&m);
        match p.post(&pq.0, &view).await {
            Hot::Skipped => {}
            Hot::Ok(None) => trace.step_if::<TRACE>(
                Stage::Plugin,
                "unchanged",
                || Some(plugin_rule(p.name(), POST)),
                || None,
            ),
            Hot::Ok(Some(r)) => match from_plugin_response(&m, &q, &r, &m.answers) {
                Ok(mut new) => {
                    new.authorities = std::mem::take(&mut m.authorities);
                    new.additionals = std::mem::take(&mut m.additionals);
                    new.metadata.authoritative = m.metadata.authoritative;
                    let old_len = m.answers.len();
                    trace.step_if::<TRACE>(
                        Stage::Plugin,
                        "modified",
                        || Some(plugin_rule(p.name(), POST)),
                        || {
                            Some(format!(
                                "rcode {}, {} -> {} answers",
                                new.metadata.response_code,
                                old_len,
                                new.answers.len()
                            ))
                        },
                    );
                    m = new;
                }
                Err(e) => {
                    if let Some(Outcome::Respond(r)) = plugin_failed::<TRACE>(
                        trace,
                        p.name(),
                        POST,
                        format!("bad response: {e:#}"),
                        p.cfg.failure,
                        req,
                    ) {
                        return r;
                    }
                }
            },
            Hot::Failed { error, policy } => {
                if let Some(Outcome::Respond(r)) =
                    plugin_failed::<TRACE>(trace, p.name(), POST, error, policy, req)
                {
                    return r;
                }
            }
        }
    }
    m
}

/// Presentation form of record data for plugins.
fn rdata_text(d: &RData) -> String {
    match d {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(a) => a.0.to_string(),
        RData::CNAME(n) => normalize(&n.0.to_ascii()),
        RData::NS(n) => normalize(&n.0.to_ascii()),
        RData::PTR(n) => normalize(&n.0.to_ascii()),
        RData::TXT(t) => t
            .txt_data
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect::<Vec<_>>()
            .join(""),
        other => other.to_string(),
    }
}

pub fn to_plugin_records(rs: &[Record]) -> Vec<crate::plugins::hot::DnsRecord> {
    rs.iter()
        .map(|r| crate::plugins::hot::DnsRecord {
            name: normalize(&r.name.to_ascii()),
            rtype: u16::from(r.record_type()),
            ttl: r.ttl,
            data: rdata_text(&r.data),
        })
        .collect()
}

fn to_plugin_response(m: &Message) -> crate::plugins::hot::Response {
    crate::plugins::hot::Response {
        rcode: u16::from(m.metadata.response_code),
        answers: to_plugin_records(&m.answers),
    }
}

/// Build a response from a plugin's records. Opaque types must match an `original` record.
fn from_plugin_response(
    req: &Message,
    q: &Query,
    r: &crate::plugins::hot::Response,
    original: &[Record],
) -> Result<Message> {
    let mut m = response_for(req, <ResponseCode as From<u16>>::from(r.rcode));
    m.metadata.authoritative = true;
    if r.answers.len() > 256 {
        anyhow::bail!("too many answers ({})", r.answers.len());
    }
    for a in &r.answers {
        let owner = if a.name.is_empty() {
            q.name.clone()
        } else {
            Name::from_ascii(format!("{}.", normalize(&a.name)))?
        };
        let rt = RecordType::from(a.rtype);
        let name_rd =
            || -> Result<Name> { Ok(Name::from_ascii(format!("{}.", normalize(&a.data)))?) };
        let data = match rt {
            RecordType::A => RData::A(A(a.data.parse()?)),
            RecordType::AAAA => RData::AAAA(AAAA(a.data.parse()?)),
            RecordType::CNAME => RData::CNAME(hickory_proto::rr::rdata::CNAME(name_rd()?)),
            RecordType::NS => RData::NS(hickory_proto::rr::rdata::NS(name_rd()?)),
            RecordType::PTR => RData::PTR(hickory_proto::rr::rdata::PTR(name_rd()?)),
            RecordType::TXT => RData::TXT(hickory_proto::rr::rdata::TXT::try_new(
                std::iter::once(a.data.as_bytes().to_vec()),
            )?),
            _ => original
                .iter()
                .find(|o| o.record_type() == rt && rdata_text(&o.data) == a.data)
                .map(|o| o.data.clone())
                .ok_or_else(|| {
                    anyhow::anyhow!("record type {rt} can only be kept or dropped, not created")
                })?,
        };
        m.add_answer(Record::from_rdata(owner, a.ttl, data));
    }
    Ok(m)
}

#[derive(Debug, Serialize)]
pub struct Explain {
    #[serde(flatten)]
    pub trace: Trace,
    pub rcode: String,
    pub answers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges() {
        for p in [
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "127.0.0.1",
            "0.1.2.3",
            "100.64.1.1",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "::10.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2002:c0a8:101::1",
            "2001::1",
        ] {
            assert!(is_private(p.parse().unwrap()), "{p}");
        }
        for p in [
            "1.1.1.1",
            "192.0.1.1",
            "198.20.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2001:db8::1",
            "100.128.0.1",
        ] {
            assert!(!is_private(p.parse().unwrap()), "{p}");
        }
    }

    #[test]
    fn rebinding_strips_additionals_svcb_hints_and_dangling_cnames() {
        use hickory_proto::rr::rdata::{
            CNAME, HTTPS, SVCB,
            svcb::{IpHint, SvcParamKey},
        };
        let cfg = Config::default();
        let r = Resolver::new(&cfg).unwrap();
        let rt = r.rt();

        // 1. Dangling CNAME left when all target A records are private -> cleared.
        let mut m = Message::response(1, OpCode::Query);
        let qn = Name::from_ascii("evil.example.").unwrap();
        let tn = Name::from_ascii("router.internal.").unwrap();
        m.add_query(Query::query(qn.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            qn.clone(),
            60,
            RData::CNAME(CNAME(tn.clone())),
        ));
        m.add_answer(Record::from_rdata(
            tn.clone(),
            60,
            RData::A(A("192.168.1.1".parse().unwrap())),
        ));
        m.add_additional(Record::from_rdata(
            tn.clone(),
            60,
            RData::AAAA(AAAA("64:ff9b::10.0.0.1".parse().unwrap())),
        ));
        m.metadata.authentic_data = true;
        let mut tr = Trace {
            name: "evil.example".into(),
            qtype: "A".into(),
            client: IpAddr::from([127, 0, 0, 1]),
            group: None,
            steps: vec![],
            decided_by: None,
            tags: 0,
        };
        r.rebinding(&mut m, "evil.example", false, &rt, &mut tr);
        assert!(m.answers.is_empty(), "dangling CNAME must be cleared");
        assert!(
            m.additionals.is_empty(),
            "private additional must be stripped"
        );
        assert!(!m.metadata.authentic_data);

        // 2. CNAME kept when at least one public A survives; SVCB/HTTPS private hints stripped.
        let mut m2 = Message::response(2, OpCode::Query);
        m2.add_query(Query::query(qn.clone(), RecordType::HTTPS));
        let svcb = SVCB::new(
            1,
            Name::root(),
            vec![
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![
                        A("10.0.0.1".parse().unwrap()),
                        A("203.0.113.5".parse().unwrap()),
                    ])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("64:ff9b::1".parse().unwrap())])),
                ),
            ],
        );
        m2.add_answer(Record::from_rdata(qn, 60, RData::HTTPS(HTTPS(svcb))));
        r.rebinding(&mut m2, "evil.example", false, &rt, &mut tr);
        assert_eq!(m2.answers.len(), 1);
        let RData::HTTPS(h) = &m2.answers[0].data else {
            panic!("expected HTTPS");
        };
        assert_eq!(h.0.svc_params.len(), 1, "empty ipv6hint param removed");
        let SvcParamValue::Ipv4Hint(v4) = &h.0.svc_params[0].1 else {
            panic!("expected ipv4hint");
        };
        assert_eq!(v4.0, vec![A("203.0.113.5".parse().unwrap())]);
    }
    /// UDP upstream answering A 203.0.113.9 (TTL 60), counting queries.
    async fn counting_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req = Message::from_vec(&buf[..len]).unwrap();
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                let q = req.queries[0].clone();
                resp.add_query(q.clone());
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    q.name.clone(),
                    60,
                    RData::A(A("203.0.113.9".parse().unwrap())),
                ));
                sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        (format!("udp://{addr}"), n)
    }

    fn a_query(name: &str, id: u16) -> Message {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(
            hickory_proto::rr::Name::from_ascii(name).unwrap(),
            RecordType::A,
        ));
        m
    }

    #[tokio::test]
    async fn predictive_prefetch_refreshes_expected_names() {
        let (up, count) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up];
        cfg.blocking.enabled = false;
        cfg.cache.predictive = crate::config::PredictiveConfig {
            enabled: true,
            interval_secs: 3600,
            lead_secs: 300,
            min_count: 3,
            max_qps: 100,
            max_names: 100,
        };
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();
        // Popular name (3 queries this hour) and a one-off.
        for i in 0..3 {
            r.handle(client, &a_query("popular.test.", i)).await;
        }
        r.handle(client, &a_query("rare.test.", 9)).await;
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one upstream fetch per name"
        );
        let rt = r.rt();
        let pc = rt.cfg.cache.predictive.clone();
        // Cached entry has 60s left (< lead_secs): popular is refreshed, rare is below min_count.
        let before = crate::cache::predict::prefetched_total();
        assert_eq!(r.predict_pass(&rt, &pc).await, 1);
        assert!(crate::cache::predict::prefetched_total() > before);
        for _ in 0..100 {
            if count.load(std::sync::atomic::Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
        // Hit on the predicted entry is attributed.
        let hits = crate::cache::predict::hits_total();
        for _ in 0..100 {
            if r.cache().get("popular.test|A").is_some_and(|h| h.predicted) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, trace) = r.handle(client, &a_query("popular.test.", 10)).await;
        assert_eq!(trace.decided_by, Some(Stage::Cache));
        assert!(crate::cache::predict::hits_total() > hits);
        // With a long lead time not needed (entry fresh beyond lead), nothing is refreshed.
        let pc2 = crate::config::PredictiveConfig {
            lead_secs: 10,
            ..pc
        };
        assert_eq!(r.predict_pass(&rt, &pc2).await, 0);
    }

    #[tokio::test]
    async fn predictive_disabled_records_nothing() {
        let (up, _) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up];
        cfg.blocking.enabled = false;
        let r = Resolver::new(&cfg).unwrap();
        r.handle("127.0.0.1".parse().unwrap(), &a_query("x.test.", 1))
            .await;
        assert!(r.inner.predictor.is_empty());
        assert!(
            !r.inner
                .predictor_started
                .load(std::sync::atomic::Ordering::Relaxed)
        );
    }

    #[tokio::test]
    async fn cache_hit_strips_opt_enforces_ad_and_partitions_cd() {
        use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let saw_cd = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let saw_cd2 = saw_cd.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let req = Message::from_vec(&buf[..len]).unwrap();
                saw_cd2.lock().unwrap().push(req.metadata.checking_disabled);
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                resp.metadata.authoritative = true;
                resp.metadata.authentic_data = !req.metadata.checking_disabled;
                let q = req.queries[0].clone();
                resp.add_query(q.clone());
                let ip = if req.metadata.checking_disabled {
                    "203.0.113.2"
                } else {
                    "203.0.113.1"
                };
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    90,
                    RData::A(A(ip.parse().unwrap())),
                ));
                let mut e = Edns::new();
                e.set_max_payload(4096);
                e.options_mut().insert(EdnsOption::Unknown(
                    u16::from(EdnsCode::NSID),
                    b"leak".to_vec(),
                ));
                resp.set_edns(e);
                sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
            }
        });

        let mut cfg = Config::default();
        cfg.upstream.servers = vec![format!("udp://{addr}")];
        cfg.blocking.enabled = false;
        cfg.cache.min_ttl = 0;
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Plain non-EDNS query (AD=0, DO=0, CD=0): miss then cache hit.
        let q_plain = a_query("secure.test.", 1);
        let w1 = r
            .handle_bytes_meta(&q_plain.to_vec().unwrap(), client)
            .await
            .unwrap();
        assert_eq!(w1.client_udp_max, 512);
        assert_eq!(w1.min_ttl, 90);
        let m1 = Message::from_vec(&w1.bytes).unwrap();
        assert!(m1.edns.is_none(), "miss: no OPT for non-EDNS client");
        assert!(
            !m1.metadata.authentic_data,
            "miss: AD cleared when AD=0 & DO=0"
        );
        assert!(!m1.metadata.authoritative);

        let w2 = r
            .handle_bytes_meta(&q_plain.to_vec().unwrap(), client)
            .await
            .unwrap();
        assert!(w2.min_ttl <= 90 && w2.min_ttl > 0);
        let m2 = Message::from_vec(&w2.bytes).unwrap();
        assert!(m2.edns.is_none(), "hit: no OPT for non-EDNS client");
        assert!(
            !m2.metadata.authentic_data,
            "hit: AD cleared when AD=0 & DO=0"
        );
        assert!(!m2.metadata.authoritative);

        // 2. EDNS client with AD=1 hits same cache entry: gets clean OPT (no NSID) + AD=1.
        let mut q_ad = a_query("secure.test.", 2);
        q_ad.metadata.authentic_data = true;
        let mut e = Edns::new();
        e.set_max_payload(1400);
        q_ad.set_edns(e);
        let w3 = r
            .handle_bytes_meta(&q_ad.to_vec().unwrap(), client)
            .await
            .unwrap();
        assert_eq!(w3.client_udp_max, 1400);
        let m3 = Message::from_vec(&w3.bytes).unwrap();
        assert!(
            m3.metadata.authentic_data,
            "hit: AD preserved for AD=1 client"
        );
        let opt = m3.edns.as_ref().expect("clean OPT for EDNS client");
        assert!(
            opt.options().options.is_empty(),
            "upstream NSID must not leak"
        );

        // 3. CD=1 client misses CD=0 cache, forwards CD=1 upstream, gets separate cached answer.
        let mut q_cd = a_query("secure.test.", 3);
        q_cd.metadata.checking_disabled = true;
        let w4 = r
            .handle_bytes_meta(&q_cd.to_vec().unwrap(), client)
            .await
            .unwrap();
        let m4 = Message::from_vec(&w4.bytes).unwrap();
        assert!(m4.metadata.checking_disabled);
        assert_eq!(
            m4.answers[0].data.ip_addr(),
            Some("203.0.113.2".parse().unwrap())
        );
        assert_eq!(*saw_cd.lock().unwrap(), vec![false, true]);
    }

    #[tokio::test]
    async fn reload_invalidates_cache_on_forwarder_or_rebinding_change() {
        let (up, count) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up.clone()];
        cfg.blocking.enabled = false;
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();

        r.handle(client, &a_query("a.test.", 1)).await;
        r.handle(client, &a_query("a.test.", 2)).await;
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Changing rebinding.private_domains invalidates cache.
        cfg.rebinding.private_domains.push("corp.example".into());
        r.reload(&cfg).unwrap();
        r.handle(client, &a_query("a.test.", 3)).await;
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Changing forwarders invalidates cache.
        cfg.forwarders.push(crate::config::ForwarderConfig {
            zone: "corp.example".into(),
            adguard: None,
            servers: vec![up],
        });
        r.reload(&cfg).unwrap();
        r.handle(client, &a_query("a.test.", 4)).await;
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    fn query_of(name: &str, qtype: RecordType, id: u16) -> Message {
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        m
    }

    #[tokio::test]
    async fn rich_static_rewrites_synthesize_all_record_types() {
        let cfg = Config::from_jsonc(
            r#"{
              "blocking": { "enabled": false },
              "rewrites": [
                { "name": "alias.lan", "cname": "target.lan", "ttl": 120 },
                { "name": "mail.lan", "answer": "192.168.1.10", "txt": ["v=spf1 -all", "extra"], "mx": [{"preference": 10, "exchange": "mx1.lan"}], "caa": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}], "ttl": 60 },
                { "name": "_sip._tcp.lan", "srv": [{"priority": 5, "weight": 10, "port": 5060, "target": "sip.lan"}], "ttl": 90 },
                { "name": "10.1.168.192.in-addr.arpa", "ptr": "mail.lan", "ttl": 45 }
              ]
            }"#,
            "t.jsonc",
        )
        .unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();

        // CNAME-only returns CNAME for A, AAAA, and CNAME queries.
        for qt in [RecordType::A, RecordType::AAAA, RecordType::CNAME] {
            let (out, _) = r.handle(client, &query_of("alias.lan.", qt, 1)).await;
            let m = out.into_message().unwrap();
            assert_eq!(m.metadata.response_code, ResponseCode::NoError);
            assert_eq!(m.answers.len(), 1);
            assert_eq!(m.answers[0].ttl, 120);
            assert_eq!(m.answers[0].record_type(), RecordType::CNAME);
            assert_eq!(m.answers[0].data.to_string(), "target.lan.");
        }

        // Combined A + TXT + MX + CAA
        let m = r
            .handle(client, &query_of("mail.lan.", RecordType::A, 2))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(
            m.answers[0].data.ip_addr(),
            Some("192.168.1.10".parse().unwrap())
        );
        let m = r
            .handle(client, &query_of("mail.lan.", RecordType::TXT, 3))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[0].record_type(), RecordType::TXT);
        let m = r
            .handle(client, &query_of("mail.lan.", RecordType::MX, 4))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::MX);
        let m = r
            .handle(client, &query_of("mail.lan.", RecordType::CAA, 5))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::CAA);
        // Mismatched qtype -> NODATA with SOA
        let m = r
            .handle(client, &query_of("mail.lan.", RecordType::AAAA, 6))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.answers.is_empty());
        assert_eq!(m.authorities.len(), 1);

        // SRV
        let m = r
            .handle(client, &query_of("_sip._tcp.lan.", RecordType::SRV, 7))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::SRV);
        assert_eq!(m.answers[0].ttl, 90);

        // PTR
        let m = r
            .handle(
                client,
                &query_of("10.1.168.192.in-addr.arpa.", RecordType::PTR, 8),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::PTR);
        assert_eq!(m.answers[0].data.to_string(), "mail.lan.");
    }

    #[tokio::test]
    async fn block_response_modes_ede_and_icloud_private_relay() {
        let cfg = Config::from_jsonc(
            r#"{
              "acl": { "allow": ["10.0.0.0/8"] },
              "blocking": {
                "enabled": true,
                "nxdomain_ttl": 45,
                "response_mode": "zero_ip",
                "ede": true,
                "icloud_private_relay": true,
                "groups": [
                  { "name": "default_zero", "clients": ["10.0.1.0/24"], "block": ["ads.test"] },
                  { "name": "nodata_g", "clients": ["10.0.2.0/24"], "block": ["ads.test"], "response_mode": "nodata" },
                  { "name": "refused_g", "clients": ["10.0.3.0/24"], "block": ["ads.test"], "response_mode": "refused" },
                  { "name": "custom_g", "clients": ["10.0.4.0/24"], "block": ["ads.test"], "response_mode": "custom_ip", "response_ip": ["192.0.2.55"] }
                ]
              }
            }"#,
            "t.jsonc",
        )
        .unwrap();
        let r = Resolver::new(&cfg).unwrap();

        // ZeroIp + EDNS0 -> 0.0.0.0 (A), :: (AAAA), NODATA (TXT), plus EDE code 17 (Filtered for group block)
        let mut req_edns = query_of("ads.test.", RecordType::A, 1);
        req_edns.set_edns(Edns::new());
        let m = r
            .handle("10.0.1.5".parse().unwrap(), &req_edns)
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            m.answers[0].data.ip_addr(),
            Some("0.0.0.0".parse().unwrap())
        );
        assert_eq!(m.answers[0].ttl, 45);
        let ede = m
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Unknown(15))
            .expect("EDE option present");
        let EdnsOption::Unknown(15, data) = ede else {
            panic!("expected Unknown(15)");
        };
        assert_eq!(u16::from_be_bytes([data[0], data[1]]), 17);

        let m6 = r
            .handle(
                "10.0.1.5".parse().unwrap(),
                &query_of("ads.test.", RecordType::AAAA, 2),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m6.answers[0].data.ip_addr(), Some("::".parse().unwrap()));
        assert!(m6.edns.is_none(), "no EDE without client EDNS0");

        // iCloud Private Relay ALWAYS answers NXDOMAIN even under zero_ip!
        for canary in ["mask.icloud.com.", "mask-h2.icloud.com."] {
            let m = r
                .handle(
                    "10.0.1.5".parse().unwrap(),
                    &query_of(canary, RecordType::A, 3),
                )
                .await
                .0
                .into_message()
                .unwrap();
            assert_eq!(
                m.metadata.response_code,
                ResponseCode::NXDomain,
                "{canary} must be NXDOMAIN"
            );
        }

        // Per-group overrides: nodata, refused, custom_ip
        let m = r
            .handle(
                "10.0.2.5".parse().unwrap(),
                &query_of("ads.test.", RecordType::A, 4),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.answers.is_empty() && m.authorities.len() == 1);

        let m = r
            .handle(
                "10.0.3.5".parse().unwrap(),
                &query_of("ads.test.", RecordType::A, 5),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);

        let m = r
            .handle(
                "10.0.4.5".parse().unwrap(),
                &query_of("ads.test.", RecordType::A, 6),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            m.answers[0].data.ip_addr(),
            Some("192.0.2.55".parse().unwrap())
        );
        // CustomIp IPv6 fallback to NODATA when only IPv4 configured
        let m6 = r
            .handle(
                "10.0.4.5".parse().unwrap(),
                &query_of("ads.test.", RecordType::AAAA, 7),
            )
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(m6.metadata.response_code, ResponseCode::NoError);
        assert!(m6.answers.is_empty());
    }

    #[tokio::test]
    async fn safesearch_and_block_qtypes() {
        let cfg = Config::from_jsonc(
            r#"{
              "acl": { "allow": ["10.0.0.0/8"] },
              "blocking": {
                "enabled": true,
                "groups": [
                  {
                    "name": "kids",
                    "clients": ["10.0.1.0/24"],
                    "safesearch": { "enabled": true, "youtube": "strict" },
                    "block_qtypes": ["AAAA", "HTTPS"]
                  },
                  {
                    "name": "teens",
                    "clients": ["10.0.2.0/24"],
                    "safesearch": { "enabled": true, "youtube": "moderate" }
                  }
                ]
              }
            }"#,
            "t.jsonc",
        )
        .unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let kids: IpAddr = "10.0.1.9".parse().unwrap();
        let teens: IpAddr = "10.0.2.9".parse().unwrap();

        // block_qtypes returns clean NODATA
        let (out, tr) = r
            .handle(kids, &query_of("example.com.", RecordType::AAAA, 1))
            .await;
        let m = out.into_message().unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.answers.is_empty());
        assert_eq!(tr.decided_by, Some(Stage::Blocking));
        assert_eq!(tr.steps.last().unwrap().decision, "block_qtype");

        // SafeSearch CNAMEs
        for (domain, expected) in [
            ("www.google.com.", "forcesafesearch.google.com."),
            ("google.co.uk.", "forcesafesearch.google.com."),
            ("www.bing.com.", "strict.bing.com."),
            ("duckduckgo.com.", "safe.duckduckgo.com."),
            ("www.youtube.com.", "restrict.youtube.com."),
            ("youtubei.googleapis.com.", "restrict.youtube.com."),
        ] {
            let (out, tr) = r.handle(kids, &query_of(domain, RecordType::A, 2)).await;
            let m = out.into_message().unwrap();
            assert_eq!(m.answers.len(), 1, "{domain}");
            assert_eq!(m.answers[0].record_type(), RecordType::CNAME);
            assert_eq!(m.answers[0].data.to_string(), expected, "{domain}");
            assert_eq!(tr.steps.last().unwrap().decision, "safesearch");
        }
        // Moderate YouTube
        let m = r
            .handle(teens, &query_of("www.youtube.com.", RecordType::A, 3))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(
            m.answers[0].data.to_string(),
            "restrictmoderate.youtube.com."
        );
    }

    /// Fake UDP upstream answering a fixed IP and recording received ECS subnets.
    async fn fixed_ip_upstream(
        ip: &'static str,
    ) -> (String, Arc<std::sync::Mutex<Vec<Option<ClientSubnet>>>>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let req = Message::from_vec(&buf[..len]).unwrap();
                let ecs = req
                    .edns
                    .as_ref()
                    .and_then(|e| e.options().get(EdnsCode::Subnet))
                    .and_then(|o| match o {
                        EdnsOption::Subnet(s) => Some(*s),
                        _ => None,
                    });
                seen2.lock().unwrap().push(ecs);
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                let q = req.queries[0].clone();
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    120,
                    RData::A(A(ip.parse().unwrap())),
                ));
                sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        (format!("udp://{addr}"), seen)
    }

    #[tokio::test]
    async fn upstream_pools_ecs_nsid_client_id_and_ddr() {
        let (default_up, default_ecs) = fixed_ip_upstream("203.0.113.10").await;
        let (family_up, family_ecs) = fixed_ip_upstream("203.0.113.20").await;
        let json = format!(
            r#"{{
              "server": {{
                "nsid": "warren-node-1",
                "tls": {{
                  "cert_file": "c.pem",
                  "key_file": "k.pem",
                  "dot_listen": ["0.0.0.0:853"],
                  "doh_listen": ["0.0.0.0:443"],
                  "doq_listen": ["0.0.0.0:853"],
                  "ddr": {{
                    "enabled": true,
                    "hostname": "dns.example.test",
                    "ipv4": ["192.0.2.1"],
                    "ipv6": ["2001:db8::1"],
                    "ttl": 1800
                  }}
                }}
              }},
              "acl": {{ "allow": ["0.0.0.0/0"] }},
              "upstream": {{
                "servers": ["{default_up}"],
                "pools": {{
                  "family": {{ "servers": ["{family_up}"], "strategy": "strict_order" }}
                }},
                "ecs": {{ "enabled": true, "ipv4_prefix": 24 }}
              }},
              "blocking": {{
                "enabled": true,
                "groups": [
                  {{ "name": "lan", "clients": ["192.168.0.0/16"] }},
                  {{ "name": "kids", "clients": ["10.0.0.0/8"], "client_ids": ["kids-ipad"], "upstream": "family" }}
                ]
              }}
            }}"#
        );
        let cfg = Config::from_jsonc(&json, "t.jsonc").unwrap();
        let r = Resolver::new(&cfg).unwrap();

        // 1. Per-group pool routing + cache isolation + ClientID priority over IP CIDR!
        let m_lan = r
            .handle("192.168.1.5".parse().unwrap(), &a_query("shared.test.", 1))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(
            m_lan.answers[0].data.ip_addr(),
            Some("203.0.113.10".parse().unwrap())
        );
        // Same LAN IP, but with client_id="kids-ipad" -> routed to kids group -> family pool!
        let (out_cid, tr_cid) = r
            .handle_with_client_id(
                "192.168.1.5".parse().unwrap(),
                &a_query("shared.test.", 2),
                Some("kids-ipad"),
            )
            .await;
        assert_eq!(tr_cid.group.as_deref(), Some("kids"));
        let m_cid = out_cid.into_message().unwrap();
        assert_eq!(
            m_cid.answers[0].data.ip_addr(),
            Some("203.0.113.20".parse().unwrap()),
            "pool answer must not be polluted by default cache"
        );
        // Private IP sent no ECS upstream.
        assert_eq!(*default_ecs.lock().unwrap(), vec![None]);
        assert_eq!(*family_ecs.lock().unwrap(), vec![None]);

        // 2. Public client IP sends truncated /24 ECS and partitions cache per subnet.
        let pub1: IpAddr = "198.51.100.42".parse().unwrap();
        let pub2: IpAddr = "198.51.101.7".parse().unwrap();
        r.handle(pub1, &a_query("geo.test.", 3)).await;
        r.handle(pub2, &a_query("geo.test.", 4)).await;
        let seen = default_ecs.lock().unwrap().clone();
        assert_eq!(
            seen[1],
            Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0))
        );
        assert_eq!(
            seen[2],
            Some(ClientSubnet::new("198.51.101.0".parse().unwrap(), 24, 0))
        );

        // 3. NSID returned on cache hit ONLY when client requests EDNS0 NSID option.
        let mut q_nsid = a_query("shared.test.", 5);
        let mut e = Edns::new();
        e.options_mut()
            .insert(EdnsOption::NSID(NSIDPayload::new(vec![]).unwrap()));
        q_nsid.set_edns(e);
        let m_nsid = r
            .handle("192.168.1.5".parse().unwrap(), &q_nsid)
            .await
            .0
            .into_message()
            .unwrap();
        let Some(EdnsOption::NSID(payload)) = m_nsid
            .edns
            .as_ref()
            .and_then(|e| e.options().get(EdnsCode::NSID))
        else {
            panic!("expected NSID option on cached response");
        };
        assert_eq!(payload.as_ref(), b"warren-node-1");

        // 4. DDR `_dns.resolver.arpa` SVCB synthesis (DoT, DoH, DoQ) + wire round-trip.
        let (out_ddr, tr_ddr) = r
            .handle(
                "192.168.1.5".parse().unwrap(),
                &query_of("_dns.resolver.arpa.", RecordType::SVCB, 6),
            )
            .await;
        assert_eq!(tr_ddr.steps.last().unwrap().decision, "ddr");
        let wire = out_ddr.to_wire().expect("DDR SVCB must encode cleanly");
        let m_ddr = Message::from_vec(&wire).expect("DDR SVCB must decode cleanly");
        assert_eq!(m_ddr.answers.len(), 3);
        assert!(m_ddr.answers.iter().all(|a| a.ttl == 1800));
        let alpns: Vec<String> = m_ddr
            .answers
            .iter()
            .filter_map(|a| match &a.data {
                RData::SVCB(s) => s.svc_params.iter().find_map(|(_, v)| match v {
                    SvcParamValue::Alpn(alpn) => alpn.0.first().cloned(),
                    _ => None,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(alpns, vec!["dot", "h2", "doq"]);
    }

    #[tokio::test]
    async fn default_deny_and_audit_lists_shadow_mode() {
        let (up, _) = counting_upstream().await;
        let dir = std::env::temp_dir().join(format!(
            "warren-w5-hooks-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_file = dir.join("audit.txt");
        std::fs::write(&audit_file, "shadow.example\n").unwrap();

        let json = format!(
            r#"{{
              "acl": {{ "allow": ["10.0.0.0/8"] }},
              "upstream": {{ "servers": ["{up}"] }},
              "rewrites": [{{ "name": "local.lan", "answer": "10.0.0.5" }}],
              "blocking": {{
                "enabled": true,
                "lists": {{ "trial": {{ "path": "{}" }} }},
                "groups": [
                  {{ "name": "strict", "clients": ["10.0.1.0/24"], "default_action": "block", "allow": ["good.example"] }},
                  {{ "name": "audit", "clients": ["10.0.2.0/24"], "audit_lists": ["trial"] }}
                ]
              }}
            }}"#,
            audit_file.display()
        );
        let cfg = Config::from_jsonc(&json, "t.jsonc").unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let parsed = crate::blocking::parse::parse(
            "shadow.example\n",
            crate::blocking::parse::Format::Domains,
        );
        r.blocker().set_list("trial", parsed);

        // Zero-trust default_action: block
        let strict: IpAddr = "10.0.1.5".parse().unwrap();
        let (out_bad, tr_bad) = r.handle(strict, &a_query("unknown.example.", 1)).await;
        assert_eq!(
            out_bad.into_message().unwrap().metadata.response_code,
            ResponseCode::NXDomain
        );
        assert_eq!(
            tr_bad.steps.last().unwrap().rule.as_deref(),
            Some("default_deny:strict")
        );
        // Group allow passes
        let (out_good, _) = r.handle(strict, &a_query("good.example.", 2)).await;
        assert_eq!(
            out_good.into_message().unwrap().metadata.response_code,
            ResponseCode::NoError
        );
        // Rewrite passes
        let (out_rw, _) = r.handle(strict, &a_query("local.lan.", 3)).await;
        assert_eq!(
            out_rw.into_message().unwrap().answers[0].data.ip_addr(),
            Some("10.0.0.5".parse().unwrap())
        );

        // Audit-mode blocklist does NOT block, tags TAG_WOULD_BLOCK, records trace step + metric
        let audit: IpAddr = "10.0.2.5".parse().unwrap();
        let (out_sh, tr_sh) = r.handle(audit, &a_query("sub.shadow.example.", 4)).await;
        assert_eq!(
            out_sh.into_message().unwrap().metadata.response_code,
            ResponseCode::NoError
        );
        assert_ne!(tr_sh.tags & TAG_WOULD_BLOCK, 0);
        assert!(
            tr_sh
                .steps
                .iter()
                .any(|s| s.stage == Stage::Blocking && s.decision == "would_block"),
            "{:?}",
            tr_sh.steps
        );
        let metrics_text = crate::metrics::global().render(None, &[], "", 0);
        assert!(
            metrics_text
                .contains("warren_blocking_shadow_hits_total{group=\"audit\",list=\"trial\"} 1\n"),
            "{metrics_text}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dns_cookies_valid_malformed_and_cache_hit() {
        let (up, _) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up];
        cfg.blocking.enabled = false;
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();

        let make_cookie_q = |name: &str, id: u16, cookie: Vec<u8>| {
            let mut m = a_query(name, id);
            let mut e = Edns::new();
            e.set_max_payload(1232);
            e.options_mut().insert(EdnsOption::Unknown(10, cookie));
            m.set_edns(e);
            m
        };

        // 1. Valid 8-byte client cookie on cache miss -> 16-byte [client_cookie, server_cookie].
        let cc = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let resp1 = r
            .handle(client, &make_cookie_q("cookie.test.", 1, cc.to_vec()))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(resp1.metadata.response_code, ResponseCode::NoError);
        let EdnsOption::Unknown(10, c1) = resp1
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Cookie)
            .unwrap()
        else {
            panic!("expected cookie option");
        };
        assert_eq!(c1.len(), 16);
        assert_eq!(&c1[..8], &cc);
        let expected_sc = server_cookie(&cc, client);
        assert_eq!(&c1[8..16], &expected_sc);

        // 2. Cache hit with same cookie returns the same 16-byte cookie, while plain query has no cookie.
        let (out_hit, tr_hit) = r
            .handle(client, &make_cookie_q("cookie.test.", 2, c1.clone()))
            .await;
        assert_eq!(tr_hit.decided_by, Some(Stage::Cache));
        let resp2 = out_hit.into_message().unwrap();
        let EdnsOption::Unknown(10, c2) = resp2
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Cookie)
            .unwrap()
        else {
            panic!("expected cookie option on cache hit");
        };
        assert_eq!(c2, c1);

        let plain = r
            .handle(client, &a_query("cookie.test.", 3))
            .await
            .0
            .into_message()
            .unwrap();
        assert!(plain.edns.is_none());

        // 3. Malformed cookie lengths (< 8, 9..=15, > 40) MUST return FORMERR without cookie.
        for bad_len in [0usize, 4, 7, 9, 15, 41] {
            let bad_resp = r
                .handle(
                    client,
                    &make_cookie_q("cookie.test.", 10, vec![0xAB; bad_len]),
                )
                .await
                .0
                .into_message()
                .unwrap();
            assert_eq!(
                bad_resp.metadata.response_code,
                ResponseCode::FormErr,
                "len {bad_len} should return FORMERR"
            );
            assert!(
                bad_resp
                    .edns
                    .as_ref()
                    .and_then(|e| e.options().get(EdnsCode::Cookie))
                    .is_none()
            );
        }

        // 4. Disabled dns_cookies ignores Cookie option completely.
        let mut off_cfg = cfg.clone();
        off_cfg.server.dns_cookies = false;
        let r_off = Resolver::new(&off_cfg).unwrap();
        let off_resp = r_off
            .handle(client, &make_cookie_q("cookie.test.", 20, vec![1; 4]))
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(off_resp.metadata.response_code, ResponseCode::NoError);
        assert!(
            off_resp
                .edns
                .as_ref()
                .and_then(|e| e.options().get(EdnsCode::Cookie))
                .is_none()
        );
    }

    #[tokio::test]
    async fn recursive_mode_config_validation_and_ddr_h3() {
        // Forward mode with empty servers is rejected.
        assert!(
            Config::from_jsonc(
                r#"{"upstream": {"mode": "forward", "servers": []}}"#,
                "t.jsonc"
            )
            .is_err()
        );
        // Recursive mode allows empty servers and initializes LocalRecursor.
        let rec_cfg = Config::from_jsonc(
            r#"{
              "server": {
                "tls": {
                  "cert_file": "c.pem",
                  "key_file": "k.pem",
                  "doh3_listen": ["0.0.0.0:443"],
                  "ddr": { "enabled": true, "hostname": "dns.example.test" }
                }
              },
              "upstream": {
                "mode": "recursive",
                "servers": [],
                "recursor": { "dnssec": true, "ns_cache_size": 512, "record_cache_size": 512, "max_recursion_depth": 16 }
              }
            }"#,
            "rec.jsonc",
        )
        .unwrap();
        assert_eq!(rec_cfg.upstream.mode, UpstreamMode::Recursive);
        let r = Resolver::new(&rec_cfg).unwrap();
        assert!(r.rt().recursor.is_some());

        // DDR advertises alpn="h3" when doh3_listen is configured.
        let mut svcb_q = Message::query();
        svcb_q.metadata.recursion_desired = true;
        svcb_q.add_query(Query::query(
            Name::from_ascii("_dns.resolver.arpa.").unwrap(),
            RecordType::SVCB,
        ));
        let ddr_resp = r
            .handle("127.0.0.1".parse().unwrap(), &svcb_q)
            .await
            .0
            .into_message()
            .unwrap();
        let alpns: Vec<String> = ddr_resp
            .answers
            .iter()
            .filter_map(|rec| match &rec.data {
                RData::SVCB(svcb) => svcb.svc_params.iter().find_map(|(_, v)| match v {
                    SvcParamValue::Alpn(alpn) => alpn.0.first().cloned(),
                    _ => None,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(alpns, vec!["h3"]);

        // Invalid recursor bounds rejected.
        assert!(
            Config::from_jsonc(
                r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"ns_cache_size": 0}}}"#,
                "bad.jsonc"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn aname_flattening_and_view_scoped_zones_end_to_end() {
        // Fake UDP upstream returning A (TTL 600) and AAAA (TTL 600) for `edge.cdn.test.`.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.add_query(q.clone());
                if q.name.to_ascii().eq_ignore_ascii_case("edge.cdn.test.") {
                    match q.query_type {
                        RecordType::A => {
                            resp.add_answer(Record::from_rdata(
                                q.name,
                                600,
                                RData::A(A(Ipv4Addr::new(198, 51, 100, 42))),
                            ));
                        }
                        RecordType::AAAA => {
                            resp.add_answer(Record::from_rdata(
                                q.name,
                                600,
                                RData::AAAA(AAAA("2001:db8::42".parse::<Ipv6Addr>().unwrap())),
                            ));
                        }
                        _ => {}
                    }
                }
                let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let cfg = Config::from_jsonc(
            &format!(
                r#"{{
                  "acl": {{ "allow": ["127.0.0.0/8", "10.0.0.0/8"] }},
                  "upstream": {{ "servers": ["udp://{up_addr}"] }},
                  "blocking": {{
                    "enabled": true,
                    "groups": [
                      {{ "name": "all", "clients": ["0.0.0.0/0"], "block": ["cdn.test"] }}
                    ]
                  }},
                  "views": [
                    {{ "name": "corp", "clients": ["10.10.0.0/16"] }}
                  ],
                  "zones": [
                    {{
                      "name": "example.test",
                      "views": ["corp"],
                      "records": [
                        {{ "name": "@", "rtype": "A", "ttl": 300, "value": "10.10.0.1" }}
                      ]
                    }},
                    {{
                      "name": "example.test",
                      "default_ttl": 3600,
                      "records": [
                        {{ "name": "@", "rtype": "NS", "value": "ns1.example.test." }},
                        {{ "name": "@", "rtype": "TXT", "value": "\"v=spf1 -all\"" }},
                        {{ "name": "@", "rtype": "ANAME", "ttl": 120, "value": "edge.cdn.test." }},
                        {{ "name": "loopa", "rtype": "ANAME", "ttl": 60, "value": "loopb.example.test." }},
                        {{ "name": "loopb", "rtype": "ANAME", "ttl": 60, "value": "loopa.example.test." }}
                      ]
                    }}
                  ]
                }}"#
            ),
            "aname-e2e.jsonc",
        )
        .unwrap();
        let r = Resolver::new(&cfg).unwrap();

        let mk_q = |name: &str, qt: RecordType| {
            let mut m = Message::query();
            m.metadata.id = 42;
            m.metadata.recursion_desired = true;
            m.add_query(Query::query(Name::from_ascii(name).unwrap(), qt));
            m
        };

        let pub_client: IpAddr = "127.0.0.1".parse().unwrap();
        let corp_client: IpAddr = "10.10.0.5".parse().unwrap();

        // 1. Apex ANAME flattens A from upstream (skipping blocking on `cdn.test`), clamping TTL 600 -> 120.
        let (out, trace) = r
            .handle(pub_client, &mk_q("example.test.", RecordType::A))
            .await;
        let msg = out.into_message().unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert!(msg.metadata.authoritative);
        assert!(msg.metadata.recursion_available);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(
            msg.answers[0].name,
            Name::from_ascii("example.test.").unwrap()
        );
        assert_eq!(msg.answers[0].ttl, 120);
        assert_eq!(
            msg.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 42)))
        );
        assert_eq!(trace.decided_by, Some(Stage::Authoritative));
        let last_step = trace.steps.last().unwrap();
        assert_eq!(last_step.decision, "aname");
        assert_eq!(last_step.rule.as_deref(), Some("zone:example.test."));
        assert_eq!(last_step.detail.as_deref(), Some("aname -> edge.cdn.test."));

        // 2. Apex ANAME flattens AAAA as well.
        let (out_v6, _) = r
            .handle(pub_client, &mk_q("example.test.", RecordType::AAAA))
            .await;
        let msg_v6 = out_v6.into_message().unwrap();
        assert_eq!(msg_v6.metadata.response_code, ResponseCode::NoError);
        assert!(msg_v6.metadata.authoritative);
        assert_eq!(msg_v6.answers.len(), 1);
        assert_eq!(
            msg_v6.answers[0].name,
            Name::from_ascii("example.test.").unwrap()
        );
        assert_eq!(msg_v6.answers[0].ttl, 120);
        assert_eq!(
            msg_v6.answers[0].data,
            RData::AAAA(AAAA("2001:db8::42".parse::<Ipv6Addr>().unwrap()))
        );

        // 3. Apex TXT still answers authoritatively.
        let (out_txt, _) = r
            .handle(pub_client, &mk_q("example.test.", RecordType::TXT))
            .await;
        let msg_txt = out_txt.into_message().unwrap();
        assert_eq!(msg_txt.metadata.response_code, ResponseCode::NoError);
        assert!(msg_txt.metadata.authoritative);
        assert_eq!(msg_txt.answers.len(), 1);

        // 4. View-scoped client gets the `corp` zone's direct A record instead of the default ANAME.
        let (out_corp, _) = r
            .handle(corp_client, &mk_q("example.test.", RecordType::A))
            .await;
        let msg_corp = out_corp.into_message().unwrap();
        assert_eq!(msg_corp.metadata.response_code, ResponseCode::NoError);
        assert!(msg_corp.metadata.authoritative);
        assert_eq!(
            msg_corp.answers[0].data,
            RData::A(A(Ipv4Addr::new(10, 10, 0, 1)))
        );

        // 5. ANAME loop (`loopa -> loopb -> loopa`) hits depth guard and returns SERVFAIL.
        let (out_loop, trace_loop) = r
            .handle(pub_client, &mk_q("loopa.example.test.", RecordType::A))
            .await;
        let msg_loop = out_loop.into_message().unwrap();
        assert_eq!(msg_loop.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(trace_loop.decided_by, Some(Stage::Authoritative));
        assert_eq!(trace_loop.steps.last().unwrap().decision, "servfail");

        up_task.abort();
    }
}
