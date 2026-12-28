//! The resolution pipeline. Each request flows through ordered stages; every
//! stage appends a [`TraceStep`] so `explain` can show exactly who decided.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use crossbeam_queue::ArrayQueue;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption, NSIDPayload};
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue, Unknown};
use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, PTR, SOA, SRV, SVCB, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::Serialize;
use tokio::sync::mpsc;

use warren_blocking::{Blocker, BlockerGuard, Stage5Outcome};
use warren_config::{
    BlockResponseMode, Config, EcsConfig, UpstreamMode, UpstreamStrategy, ZoneKind,
};
use warren_dns_data::cache::predict::Predictor;
use warren_dns_data::cache::{Cache, CacheHit, CacheKeyParts, Freshness};
use warren_dns_data::rewrite::{
    RewriteRule, RewriteStore, RewriteTargetRef, RichRecords, STATIC_PROVIDER, in_zone, normalize,
};
use warren_dns_data::temp_rules::{TempAction, TempRules};
use warren_observability::events::{Inline, LogRecord, Transport};
use warren_upstream::{self as upstream, FailureReason, Upstream};
use warren_zones::tsig::TsigStore;
use warren_zones::{ZoneData, ZoneResolution, ZoneStore};
pub use warren_zones::{ZoneEvent, ZoneSyncStatus};

mod cache_diagnostics;
mod popularity;
mod retry;
pub use popularity::WarmHint;
pub mod contract_test;

pub use warren_observability::events::{Stage, TAG_WOULD_BLOCK, Trace, TraceStep};

/// Maximum recursive resolution depth for `ANAME` / `ALIAS` apex flattening.
const MAX_ANAME_DEPTH: u8 = 4;

static EMPTY_UPSTREAMS: LazyLock<Arc<[Upstream]>> = LazyLock::new(|| Arc::from([]));

tokio::task_local! {
    static ANAME_DEPTH: u8;
}

fn current_aname_depth() -> u8 {
    ANAME_DEPTH.try_with(|d| *d).unwrap_or(0)
}

/// Wire response plus metadata extracted without re-parsing wire bytes.
pub struct WireResponse {
    pub bytes: Vec<u8>,
    pub min_ttl: u32,
    pub client_udp_max: u16,
}

/// Outcome of the zero-parse synchronous wire fast path ([`Resolver::try_handle_bytes_sync`]).
pub enum SyncWireOutcome {
    /// Request was fully answered (or dropped) synchronously with zero async overhead.
    Done(Option<WireResponse>),
    /// Request requires full parsing or async execution (`handle_bytes_meta*`).
    NeedsAsync,
}

/// Internal outcome of `try_handle_bytes_sync_inner` so `handle_bytes_meta_with_client_id`
/// never double-counts cache hits or misses when falling through to the full pipeline.
enum SyncInternal {
    Done(Option<WireResponse>),
    CacheMiss { cache_ptr: usize },
    PreHit { cache_ptr: usize, hit: CacheHit },
    Fallback,
}

/// Cache state forwarded from the wire fast path into the full pipeline to avoid duplicate lookups.
enum PreCacheState {
    Normal,
    Miss { cache_ptr: usize },
    Hit { cache_ptr: usize, hit: CacheHit },
}

#[derive(Clone)]
enum FetchedBody {
    Cached(CacheHit),
    Message(Message),
}

/// Shared result of one coalesced upstream fetch: the post-rebinding upstream
/// message (or freshly-cached [`CacheHit`]), the winning upstream label and the rebinding trace steps.
#[derive(Clone)]
pub(crate) struct Fetched {
    body: FetchedBody,
    label: String,
    steps: Vec<TraceStep>,
    info: Arc<warren_dns_data::cache::AnswerInfo>,
    verdict: Option<(u64, u64)>,
}
type FetchError = (FailureReason, Arc<str>);
type FetchResult = Result<(Message, String), FetchError>;
type Flight = std::result::Result<Arc<Fetched>, FetchError>;

/// Whether the client set the EDNS DNSSEC OK bit.
fn dnssec_ok(req: &Message) -> bool {
    req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok)
}

/// Format a standard ASCII [`Name`] into a stack buffer as a normalized lowercase
/// domain without a trailing dot (matching [`warren_config::normalize`]).
/// Returns `None` if any label contains non-ASCII/escaped characters or exceeds 255 bytes.
#[inline]
fn name_to_norm_stack<'a>(name: &Name, buf: &'a mut [u8; 255]) -> Option<&'a str> {
    let mut len = 0usize;
    for (i, label) in name.iter().enumerate() {
        if i > 0 {
            if len >= buf.len() {
                return None;
            }
            buf[len] = b'.';
            len += 1;
        }
        if len + label.len() > buf.len() {
            return None;
        }
        for &b in label {
            if !b.is_ascii_graphic() || b == b'.' || b == b'\\' {
                return None;
            }
            buf[len] = b.to_ascii_lowercase();
            len += 1;
        }
    }
    std::str::from_utf8(&buf[..len]).ok()
}

/// Per-query metadata sink that allocates [`Trace`] ONLY when `TRACE == true`, and keeps the
/// hot server path (`TRACE == false`) free of `Vec<TraceStep>` and `String` allocations.
struct CoreMeta {
    trace: Option<Trace>,
    decided_by: Option<Stage>,
    decision: Inline<24>,
    rule: Option<Inline<96>>,
    group: Option<Arc<str>>,
    name: Inline<255>,
    tags: u32,
    logs_active: bool,
}

impl CoreMeta {
    #[inline]
    fn new<const TRACE: bool>(
        name: &str,
        q: Option<&Query>,
        client: IpAddr,
        logs_active: bool,
    ) -> Self {
        let trace = if TRACE {
            Some(Trace {
                name: name.to_string(),
                qtype: q.map(|q| q.query_type.to_string()).unwrap_or_default(),
                client,
                group: None,
                steps: vec![],
                decided_by: None,
                tags: 0,
            })
        } else {
            None
        };
        let inline_name = if !TRACE && logs_active {
            Inline::new(name)
        } else {
            Inline::new("")
        };
        Self {
            trace,
            decided_by: None,
            decision: Inline::new("none"),
            rule: None,
            group: None,
            name: inline_name,
            tags: 0,
            logs_active,
        }
    }

    #[inline(always)]
    fn set_group<const TRACE: bool>(&mut self, group: Option<Arc<str>>) {
        if TRACE && let Some(t) = self.trace.as_mut() {
            t.group = group.as_deref().map(str::to_owned);
        }
        self.group = group;
    }

    #[inline(always)]
    fn add_tag<const TRACE: bool>(&mut self, tag: u32) {
        self.tags |= tag;
        if TRACE && let Some(t) = self.trace.as_mut() {
            t.tags |= tag;
        }
    }

    #[inline(always)]
    fn step_if<const TRACE: bool>(
        &mut self,
        stage: Stage,
        decision: &str,
        rule: impl FnOnce() -> Option<String>,
        detail: impl FnOnce() -> Option<String>,
    ) {
        if TRACE && let Some(t) = self.trace.as_mut() {
            t.step(stage, decision, rule(), detail());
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
        self.decided_by = Some(stage);
        self.decision = Inline::new(decision);
        if TRACE {
            if let Some(t) = self.trace.as_mut() {
                t.decide(stage, decision, rule(), detail());
            }
        } else if self.logs_active {
            self.rule = rule().map(|r| Inline::new(&r));
        }
    }

    fn into_trace(self) -> Trace {
        self.trace.expect("CoreMeta created with TRACE=true")
    }
}

pub enum Outcome {
    /// Silently drop (ACL, ANY, malformed).
    Drop,
    Respond(Box<Message>),
    /// Cache hit for a request with this ID/RD. Kept unboxed so the server path can
    /// emit patched wire bytes without decoding, re-encoding, or heap allocation.
    Cached(CachedAnswer),
    /// Pre-encoded raw wire response (e.g. TSIG-signed `UPDATE`/`NOTIFY`) that must be
    /// transmitted byte-for-byte without re-encoding.
    Raw(Vec<u8>),
}

pub struct CachedAnswer {
    pub hit: CacheHit,
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub allow_ad: bool,
    pub edns: bool,
    pub dnssec_ok: bool,
    pub nsid: Option<Arc<[u8]>>,
    pub cookie: Option<[u8; 16]>,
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
            if let Some(nsid) = &self.nsid
                && let Ok(payload) = NSIDPayload::new(nsid.to_vec())
            {
                e.options_mut().insert(EdnsOption::NSID(payload));
            }
            if let Some(cookie) = self.cookie {
                e.options_mut()
                    .insert(EdnsOption::Unknown(10, cookie.to_vec()));
            }
            m.set_edns(e);
        } else {
            m.edns = None;
        }
        m
    }

    /// Encode this cached answer directly to wire bytes with patched header, TTLs, and
    /// optional EDNS0 OPT record (carrying NSID / DNS Cookie when requested).
    pub fn to_wire(&self) -> Vec<u8> {
        self.hit.to_wire_for_with_options(
            self.id,
            self.rd,
            self.cd,
            self.allow_ad,
            self.edns,
            self.dnssec_ok,
            self.nsid.as_deref(),
            self.cookie.as_ref().map(|x| x.as_slice()),
        )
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
            Outcome::Respond(m) => Some(*m),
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
            Outcome::Cached(c) => Some(c.to_wire()),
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
    adguard: Option<warren_config::AdguardMatch>,
    servers: Arc<[Upstream]>,
}

impl Forwarder {
    fn matches(&self, name: &str, qtype: RecordType) -> bool {
        use warren_config::AdguardMatch;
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
    tier: Arc<retry::Tier>,
    servers: Arc<[Upstream]>,
    fallback_servers: Arc<[Upstream]>,
    strategy: Option<UpstreamStrategy>,
    timeout: Duration,
}

#[derive(Clone)]
struct FetchOpts {
    flight: Arc<str>,
    tier: Option<Arc<retry::Tier>>,
    strategy: Option<UpstreamStrategy>,
    timeout: Duration,
    fallbacks: Arc<[Upstream]>,
    ecs: Option<IpNet>,
}

/// Canonical SHA-256 fingerprint (truncated to `u64` little-endian) of all resolution-affecting
/// configuration fields. Used to invalidate cached entries across config reloads and restarts.
pub fn cache_policy_hash(cfg: &Config) -> u64 {
    #[derive(Serialize)]
    struct ForwarderPolicy<'a> {
        zone: String,
        adguard: Option<warren_config::AdguardMatch>,
        servers: &'a [String],
    }

    #[derive(Serialize)]
    struct RebindingPolicy {
        enabled: bool,
        private_domains: Vec<String>,
    }

    #[derive(Serialize)]
    struct CacheTtlPolicy {
        min_ttl: u32,
        max_ttl: u32,
        negative_ttl: u32,
        serve_stale_secs: u64,
    }

    #[derive(Serialize)]
    struct ZonePolicy<'a> {
        name: String,
        kind: ZoneKind,
        views: &'a [String],
        clients: &'a [String],
        // Invalidate legacy unqualified stub entries, including for clients
        // outside the stub scope, without invalidating unrelated deployments.
        #[serde(skip_serializing_if = "Option::is_none")]
        stub_primaries: Option<&'a [String]>,
    }

    #[derive(Serialize)]
    struct PolicyFingerprint<'a> {
        upstream_mode: UpstreamMode,
        upstream_servers: &'a [String],
        upstream_fallback_servers: &'a [String],
        upstream_bootstrap_servers: &'a [String],
        upstream_strategy: UpstreamStrategy,
        upstream_pools: &'a BTreeMap<String, warren_config::UpstreamPoolConfig>,
        upstream_ecs: &'a Option<EcsConfig>,
        upstream_recursor: &'a warren_config::RecursorConfig,
        upstream_dnssec_check: &'a warren_config::DnssecCheckConfig,
        #[serde(skip_serializing_if = "warren_config::DnscryptConfig::is_default")]
        upstream_dnscrypt: &'a warren_config::DnscryptConfig,
        forwarders: Vec<ForwarderPolicy<'a>>,
        rebinding: RebindingPolicy,
        cache: CacheTtlPolicy,
        enabled_zones: Vec<ZonePolicy<'a>>,
    }

    let forwarders = cfg
        .forwarders
        .iter()
        .map(|f| ForwarderPolicy {
            zone: normalize(&f.zone),
            adguard: f.adguard,
            servers: &f.servers,
        })
        .collect();
    let rebinding = RebindingPolicy {
        enabled: cfg.rebinding.enabled,
        private_domains: cfg
            .rebinding
            .private_domains
            .iter()
            .map(|d| normalize(d))
            .collect(),
    };
    let mut enabled_zones: Vec<ZonePolicy<'_>> = cfg
        .zones
        .iter()
        .filter(|z| z.enabled)
        .map(|z| ZonePolicy {
            name: normalize(&z.name),
            kind: z.kind,
            views: &z.views,
            clients: &z.clients,
            stub_primaries: (z.kind == ZoneKind::Stub).then_some(&z.primaries),
        })
        .collect();
    enabled_zones.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
            .then_with(|| a.views.cmp(b.views))
            .then_with(|| a.clients.cmp(b.clients))
    });

    let fp = PolicyFingerprint {
        upstream_mode: cfg.upstream.mode,
        upstream_servers: &cfg.upstream.servers,
        upstream_fallback_servers: &cfg.upstream.fallback_servers,
        upstream_bootstrap_servers: &cfg.upstream.bootstrap_servers,
        upstream_strategy: cfg.upstream.strategy,
        upstream_pools: &cfg.upstream.pools,
        upstream_ecs: &cfg.upstream.ecs,
        upstream_recursor: &cfg.upstream.recursor,
        upstream_dnssec_check: &cfg.upstream.dnssec_check,
        upstream_dnscrypt: &cfg.upstream.dnscrypt,
        forwarders,
        rebinding,
        cache: CacheTtlPolicy {
            min_ttl: cfg.cache.min_ttl,
            max_ttl: cfg.cache.max_ttl,
            negative_ttl: cfg.cache.negative_ttl,
            serve_stale_secs: cfg.cache.serve_stale_secs,
        },
        enabled_zones,
    };

    let bytes =
        serde_json::to_vec(&fp).expect("cache policy fingerprint serialization is infallible");
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    u64::from_le_bytes(
        digest.as_ref()[..8]
            .try_into()
            .expect("SHA-256 digest has 32 bytes"),
    )
}

/// Config-derived parts swapped atomically on reload.
type GroupResponseOverride = (String, Option<BlockResponseMode>, Vec<IpAddr>);

struct Runtime {
    failures: retry::Failures,
    tier: Arc<retry::Tier>,
    cfg: Config,
    /// The cache generation travels with this runtime snapshot, so lookups need no
    /// extra lock or atomic load. Reload changes policy by replacing this Arc.
    cache: Arc<Cache>,
    /// Queued observations and learned routes retire with their cache, even
    /// when an old query records its observation after the reload.
    predictor: Arc<Predictor<PredictCtx>>,
    counters: Arc<cache_diagnostics::Counters>,
    stale_names: Mutex<HashMap<String, u64>>,
    privacy: warren_dns_data::querylog::PrivacyFilter,
    tagger: warren_dns_data::log_sinks::Tagger,
    /// Resolution-affecting policy fingerprint used for cache isolation across reloads/restarts.
    pub policy_hash: u64,
    /// Monotonic runtime generation bumped on every `reload` to isolate singleflight keys.
    pub generation: u64,
    /// Pre-encoded `server.nsid` bytes (RFC 5001) so cache hits attach NSID with zero allocs.
    nsid_bytes: Option<Arc<[u8]>>,
    acl: Vec<IpNet>,
    /// `acl.deny`: clients dropped even when inside `acl.allow`.
    deny: Vec<IpNet>,
    upstreams: Arc<[Upstream]>,
    fallback_upstreams: Arc<[Upstream]>,
    /// Named upstream pools (`upstream.pools`).
    pools: BTreeMap<String, UpstreamPool>,
    /// Group name -> upstream pool name (empty unless configured).
    group_pools: Box<[(String, String)]>,
    /// Per-group block response overrides `(group, mode, ips)`.
    group_responses: Box<[GroupResponseOverride]>,
    forwarders: Vec<Forwarder>,
    private_domains: Vec<String>,
    /// Split-horizon views in config order (first match wins).
    views: Vec<warren_config::ViewConfig>,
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
    recursor: Option<Arc<warren_upstream::recursor::LocalRecursor>>,
}

impl Runtime {
    /// The client's view: first view whose `clients` contains it (empty `clients` = any).
    fn view_for(&self, client: IpAddr) -> Option<&warren_config::ViewConfig> {
        self.views
            .iter()
            .find(|v| v.clients.is_empty() || v.clients.iter().any(|n| n.contains(&client)))
    }

    fn new(
        cfg: &Config,
        reuse_cache: Option<&Runtime>,
        reuse_recursor: Option<Arc<warren_upstream::recursor::LocalRecursor>>,
        policy_hash: u64,
        generation: u64,
    ) -> Result<Self> {
        upstream::set_idle_timeout(Duration::from_millis(cfg.upstream.idle_timeout_ms));
        upstream::score::configure(&cfg.upstream);
        let recursor = match cfg.upstream.mode {
            UpstreamMode::Forward => None,
            UpstreamMode::Recursive => match reuse_recursor {
                Some(r) => Some(r),
                None => Some(Arc::new(warren_upstream::recursor::LocalRecursor::new(
                    &cfg.upstream.recursor,
                )?)),
            },
        };
        let parse = |v: &[String]| -> Result<Arc<[Upstream]>> {
            let parsed = v
                .iter()
                .map(|s| {
                    Upstream::parse_with_dnscrypt(
                        s,
                        &cfg.upstream.bootstrap_servers,
                        &cfg.upstream.dnscrypt,
                        cfg.upstream.timeout_ms,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Arc::from(parsed))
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
                f.adguard == Some(warren_config::AdguardMatch::Subdomains),
            ))
        });
        let mut pools = BTreeMap::new();
        for (name, p) in &cfg.upstream.pools {
            pools.insert(
                name.clone(),
                UpstreamPool {
                    tier: Default::default(),
                    servers: parse(&p.servers)?,
                    fallback_servers: parse(&p.fallback_servers)?,
                    strategy: p.strategy,
                    timeout: Duration::from_millis(p.timeout_ms.unwrap_or(cfg.upstream.timeout_ms)),
                },
            );
        }
        Ok(Self {
            cfg: cfg.clone(),
            failures: Default::default(),
            tier: Default::default(),
            cache: reuse_cache
                .map_or_else(|| Arc::new(Cache::new(&cfg.cache)), |rt| rt.cache.clone()),
            counters: reuse_cache
                .map(|rt| rt.counters.clone())
                .unwrap_or_default(),
            stale_names: Default::default(),
            privacy: warren_dns_data::querylog::PrivacyFilter::from_config(&cfg.querylog),
            tagger: warren_dns_data::log_sinks::Tagger::new(cfg),
            // No client identities are retained, so exclusions cannot be applied retroactively.
            predictor: reuse_cache
                .filter(|rt| {
                    rt.cfg.stats.system == cfg.stats.system
                        && rt.cfg.querylog == cfg.querylog
                        && rt.cfg.cache.predictive.share_popularity
                            == cfg.cache.predictive.share_popularity
                        && rt.cfg.cache.predictive.enabled == cfg.cache.predictive.enabled
                })
                .map_or_else(
                    || Arc::new(Predictor::new(cfg.cache.predictive.max_names)),
                    |rt| rt.predictor.clone(),
                ),
            policy_hash,
            generation,
            nsid_bytes: cfg
                .server
                .nsid
                .as_deref()
                .map(|s| Arc::<[u8]>::from(s.as_bytes())),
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
                    warren_config::search_leak::normalize_suffixes(&cfg.search_leaks.suffixes)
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
    /// Monotonic counter bumped on every `reload` to populate `Runtime::generation`.
    runtime_gen: AtomicU64,
    rewrites: RewriteStore,
    blocker: Blocker,
    temp: TempRules,
    /// In-flight upstream fetches keyed by cache key + forwarder zone. Only touched on cache miss / refresh.
    flights: warren_dns_data::singleflight::Group<Arc<str>, Flight>,
    retry_counts: retry::Counters,
    /// Recently queried `name|qtype` counts (feeds `diff` and cache warming).
    top: TopNames,
    /// Predictive prefetch loop started (lazily, on the first recorded query).
    predictor_started: std::sync::atomic::AtomicBool,
    standby_limit: warren_dns_data::cache::predict::RateLimit,
    /// Sandbox resolvers (used by `diff`) never cache, prefetch, count or emit metrics.
    sandbox: bool,
    /// Hot-hook plugins (empty for sandboxes: `diff` never runs plugins).
    hot: warren_dns_data::log_sinks::HotSet,
    /// Per-client rate limit (disabled for sandboxes).
    ratelimit: warren_dns_data::ratelimit::RateLimiter,
    /// Adaptive blocked-answer TTL (`blocking.adaptive_ttl`; off for sandboxes).
    adaptive: Arc<warren_dns_data::adaptive::Adaptive>,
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
pub use warren_config::is_private_ip;

fn is_private(ip: IpAddr) -> bool {
    is_private_ip(ip)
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
    static MNAME: LazyLock<Name> = LazyLock::new(|| Name::from_ascii("warren.invalid.").unwrap());
    static RNAME: LazyLock<Name> =
        LazyLock::new(|| Name::from_ascii("hostmaster.warren.invalid.").unwrap());
    let soa = SOA::new(MNAME.clone(), RNAME.clone(), 1, 3600, 600, 86400, ttl);
    Record::from_rdata(zone.clone(), ttl, RData::SOA(soa))
}

/// Stable action keys for traces, metrics and query logs. Display strings are
/// human-readable descriptions, not DNS mnemonics. Bound unassigned wire codes.
fn rcode_action(rcode: ResponseCode) -> &'static str {
    match rcode {
        ResponseCode::NoError => "noerror",
        ResponseCode::FormErr => "formerr",
        ResponseCode::ServFail => "servfail",
        ResponseCode::NXDomain => "nxdomain",
        ResponseCode::NotImp => "notimp",
        ResponseCode::Refused => "refused",
        ResponseCode::YXDomain => "yxdomain",
        ResponseCode::YXRRSet => "yxrrset",
        ResponseCode::NXRRSet => "nxrrset",
        ResponseCode::NotAuth => "notauth",
        ResponseCode::NotZone => "notzone",
        ResponseCode::BADVERS => "badvers",
        ResponseCode::BADSIG => "badsig",
        ResponseCode::BADKEY => "badkey",
        ResponseCode::BADTIME => "badtime",
        ResponseCode::BADMODE => "badmode",
        ResponseCode::BADNAME => "badname",
        ResponseCode::BADALG => "badalg",
        ResponseCode::BADTRUNC => "badtrunc",
        ResponseCode::BADCOOKIE => "badcookie",
        ResponseCode::Unknown(_) => "unknown",
    }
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
    if name.contains('[') {
        return name.trim().to_string();
    }
    warren_zones::parse_fqdn(name)
        .map(|n| warren_zones::canonical_name(&n).to_string())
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
                let cache_path = warren_zones::transfer::secondary_cache_path(&zone, state_dir);
                if cache_path.is_file() {
                    match warren_zones::bind::parse_bind_zone_file(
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
                let zkey = warren_zones::zone_key(&zone.config);
                warren_zones::dnssec::sign_and_apply_by_key(zones, &zkey, state_dir, now)
                    .with_context(|| format!("DNSSEC signing primary zone `{zkey}`"))?;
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
        let policy_hash = cache_policy_hash(cfg);
        let me = Self {
            inner: Arc::new(Inner {
                rt: ArcSwap::from_pointee(Runtime::new(cfg, None, None, policy_hash, 1)?),
                runtime_gen: AtomicU64::new(1),
                blocker: {
                    let b = Blocker::new(&cfg.blocking);
                    b.spawn_schedule_ticker();
                    b
                },
                temp: TempRules::default(),
                flights: Default::default(),
                retry_counts: Default::default(),
                rewrites,
                top: Default::default(),
                predictor_started: Default::default(),
                standby_limit: warren_dns_data::cache::predict::RateLimit::new(1),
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
            warren_dns_data::log_sinks::Tagger::new(cfg).with_adaptive(&me.inner.adaptive, cfg),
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
            || current.cfg.server.state_dir != cfg.server.state_dir
            || self.inner.zones.primary_files_changed(&cfg.zones);
        let tsig_changed = current.cfg.tsig_keys != cfg.tsig_keys;
        let new_tsig = if tsig_changed || !cfg.tsig_keys.is_empty() {
            Some(TsigStore::from_config(&cfg.tsig_keys)?)
        } else {
            None
        };
        let new_policy_hash = cache_policy_hash(cfg);
        let reuse_cache = (current.policy_hash == new_policy_hash
            && current.cache.matches_policy(&cfg.cache)
            && !zones_changed)
            .then_some(current.as_ref());
        let reuse_recursor = if same_recursor {
            current.recursor.clone()
        } else {
            None
        };
        let next_gen = self.inner.runtime_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let rt = Runtime::new(cfg, reuse_cache, reuse_recursor, new_policy_hash, next_gen)?;
        if zones_changed {
            self.inner.zones.reload(cfg)?;
            if !self.inner.sandbox
                && let Err(e) = init_zones_post_load(&self.inner.zones, &cfg.server.state_dir)
            {
                let _ = self.inner.zones.reload(&current.cfg);
                let _ = init_zones_post_load(&self.inner.zones, &current.cfg.server.state_dir);
                return Err(e);
            }
        }
        if let Some(tsig) = new_tsig {
            self.inner.tsig.store(Arc::new(tsig));
        }
        self.publish_static(cfg);
        self.inner.blocker.configure(&cfg.blocking);
        rt.predictor.set_max_names(cfg.cache.predictive.max_names);
        if !self.inner.sandbox {
            self.inner
                .ratelimit
                .configure(&cfg.ratelimit, &cfg.cluster.peers);
            self.inner
                .adaptive
                .configure(cfg.blocking.adaptive_ttl.as_ref());
            self.inner.hot.logs.set_tagger(
                warren_dns_data::log_sinks::Tagger::new(cfg)
                    .with_adaptive(&self.inner.adaptive, cfg),
            );
        }
        self.inner.rt.store(Arc::new(rt));
        Ok(())
    }

    pub fn config(&self) -> Config {
        self.rt().cfg.clone()
    }

    #[inline]
    fn rt(&self) -> arc_swap::Guard<Arc<Runtime>> {
        self.inner.rt.load()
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
    /// Current cache policy fingerprint (computed from resolution-affecting config fields).
    pub fn cache_policy_hash(&self) -> u64 {
        self.rt().policy_hash
    }
    /// Atomically snapshot the active cache and its matching policy fingerprint from one runtime.
    pub fn cache_and_policy(&self) -> (Arc<Cache>, u64) {
        let rt = self.rt();
        (rt.cache.clone(), rt.policy_hash)
    }
    /// Active native recursive resolver, if `upstream.mode` is `recursive`.
    pub fn recursor(&self) -> Option<Arc<warren_upstream::recursor::LocalRecursor>> {
        self.rt().recursor.clone()
    }
    pub fn temp_rules(&self) -> &TempRules {
        &self.inner.temp
    }
    pub fn top_names(&self) -> &TopNames {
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
        if !rt.acl.iter().any(|n| n.contains(&client)) {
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
        Some(warren_zones::transfer::handle_transfer(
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
    pub fn plugin_hot_set(&self) -> &warren_dns_data::log_sinks::HotSet {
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
        self.handle_with_raw_meta::<false>(
            IpAddr::from([127, 0, 0, 1]),
            &req,
            None,
            false,
            None,
            PreCacheState::Normal,
            false,
        )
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
        let (out, _) = self
            .handle_with_raw_meta::<false>(
                client,
                &req,
                None,
                false,
                None,
                PreCacheState::Normal,
                true,
            )
            .await;
        out.into_message()
    }

    /// Detached resolver for `cfg` that shares nothing mutable with `self`:
    /// copies the live dynamic rewrites (non-static providers), downloaded lists
    /// and temp rules. Uses a fresh isolated cache so candidate diffs never mask
    /// upstream changes with live cache hits or mutate live cache stats/entries,
    /// never prefetches, and does not count queries.
    pub fn sandbox(&self, cfg: &Config) -> Result<Resolver> {
        let rewrites = self.inner.rewrites.detached_copy();
        let blocker = Blocker::new(&cfg.blocking);
        blocker.copy_lists_from(&self.inner.blocker);
        let zones = ZoneStore::from_config(cfg)?;
        let tsig = TsigStore::from_config(&cfg.tsig_keys)?;
        let policy_hash = cache_policy_hash(cfg);
        let me = Self {
            inner: Arc::new(Inner {
                // Fresh isolated cache so candidate diffing neither mutates live stats nor hides upstream diffs.
                rt: ArcSwap::from_pointee(Runtime::new(cfg, None, None, policy_hash, 1)?),
                runtime_gen: AtomicU64::new(1),
                blocker,
                temp: self.inner.temp.detached_copy(),
                flights: Default::default(),
                retry_counts: Default::default(),
                rewrites,
                top: Default::default(),
                predictor_started: Default::default(),
                standby_limit: warren_dns_data::cache::predict::RateLimit::new(1),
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
    pub fn ratelimit(&self) -> &warren_dns_data::ratelimit::RateLimiter {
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
            let resp = warren_dns_data::ratelimit::respond(action, bytes, !is_udp)?;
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

    /// Zero-parse synchronous wire fast path for simple single-question fresh cache hits.
    ///
    /// Designed for `warren-server`'s UDP receive loop (avoids `tokio::spawn`, packet copy,
    /// and `hickory_proto::op::Message::from_vec` on cache hits).
    ///
    /// Returns [`SyncWireOutcome::NeedsAsync`] whenever rate limiting is enabled (so the caller's
    /// rate-limited path owns token accounting and TC/REFUSED/drop handling without double-charging),
    /// when hot plugins are loaded, when EDNS0 carries unknown/malformed options or non-zero
    /// version, when any local stage matches (ACL drop, temp rules, authoritative, rewrite,
    /// blocking/audit/safesearch, search-leak), or when the cache entry is missing/stale/prefetch.
    pub fn try_handle_bytes_sync(
        &self,
        bytes: &[u8],
        client: IpAddr,
        _transport: Transport,
    ) -> SyncWireOutcome {
        if self.inner.ratelimit.enabled() {
            return SyncWireOutcome::NeedsAsync;
        }
        let t0 = std::time::Instant::now();
        match self.try_handle_bytes_sync_inner(bytes, client, t0, true) {
            SyncInternal::Done(res) => SyncWireOutcome::Done(res),
            SyncInternal::CacheMiss { .. }
            | SyncInternal::PreHit { .. }
            | SyncInternal::Fallback => SyncWireOutcome::NeedsAsync,
        }
    }

    /// Internal zero-parse wire fast path.
    ///
    /// When `peek_first` is `true` (external callers like `try_handle_bytes_sync`), peeks the
    /// cache with `ttl_left` before calling `get_parts` so falling back to `NeedsAsync` never
    /// double-increments `misses` / `hits` / `stale_hits`. When `false` (internal call from
    /// `handle_bytes_meta_with_client_id`), does a single `get_parts` lookup and passes any
    /// `CacheMiss` / `PreHit` through to the full pipeline.
    fn try_handle_bytes_sync_inner(
        &self,
        bytes: &[u8],
        client: IpAddr,
        t0: std::time::Instant,
        peek_first: bool,
    ) -> SyncInternal {
        if !self.inner.hot.is_empty_fast() {
            return SyncInternal::Fallback;
        }
        // 1. Parse 12-byte DNS header strictly without heap allocation.
        if bytes.len() < 12 {
            return SyncInternal::Fallback;
        }
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let flags_hi = bytes[2];
        let flags_lo = bytes[3];
        // Require QR=0 (query), OPCODE=0 (standard query), TC=0, RCODE=0.
        if (flags_hi & 0xFA) != 0 || (flags_lo & 0x0F) != 0 {
            return SyncInternal::Fallback;
        }
        let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
        let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
        let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
        let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);
        if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > 1 {
            return SyncInternal::Fallback;
        }
        let rd = (flags_hi & 0x01) != 0;
        let ad = (flags_lo & 0x20) != 0;
        let cd = (flags_lo & 0x10) != 0;

        // 2. Parse question QNAME directly into stack buffer (lowercased, no trailing dot).
        let mut pos = 12usize;
        let mut name_buf = [0u8; 255];
        let mut name_len = 0usize;
        loop {
            let Some(&label_len) = bytes.get(pos) else {
                return SyncInternal::Fallback;
            };
            pos += 1;
            if label_len == 0 {
                break;
            }
            if (label_len & 0xC0) != 0 || label_len > 63 {
                return SyncInternal::Fallback;
            }
            let llen = usize::from(label_len);
            let Some(label) = bytes.get(pos..pos + llen) else {
                return SyncInternal::Fallback;
            };
            pos += llen;
            if name_len > 0 {
                if name_len >= name_buf.len() {
                    return SyncInternal::Fallback;
                }
                name_buf[name_len] = b'.';
                name_len += 1;
            }
            if name_len + llen > name_buf.len() {
                return SyncInternal::Fallback;
            }
            for &b in label {
                if !b.is_ascii_graphic() || b == b'.' || b == b'\\' {
                    return SyncInternal::Fallback;
                }
                name_buf[name_len] = b.to_ascii_lowercase();
                name_len += 1;
            }
        }
        if pos + 4 > bytes.len() {
            return SyncInternal::Fallback;
        }
        let qtype_code = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let qclass_code = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;
        // Require IN class and exclude ANY(255), AXFR(252), IXFR(251), OPT(41), reserved(0).
        if qclass_code != 1 || matches!(qtype_code, 0 | 41 | 251 | 252 | 255) {
            return SyncInternal::Fallback;
        }
        let Ok(name) = std::str::from_utf8(&name_buf[..name_len]) else {
            return SyncInternal::Fallback;
        };

        // 3. Parse optional single trailing OPT RR (arcount == 1).
        let mut want_edns = false;
        let mut want_do = false;
        let mut client_udp_max = 512u16;
        let mut req_nsid = false;
        let mut req_cookie: Option<[u8; 8]> = None;
        if arcount == 0 {
            if pos != bytes.len() {
                return SyncInternal::Fallback;
            }
        } else {
            if pos + 11 > bytes.len() {
                return SyncInternal::Fallback;
            }
            // Root name (0x00), TYPE=OPT(41), EDNS version == 0.
            if bytes[pos] != 0x00
                || u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) != 41
                || bytes[pos + 6] != 0
            {
                return SyncInternal::Fallback;
            }
            want_edns = true;
            client_udp_max = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]).max(512);
            want_do = (bytes[pos + 7] & 0x80) != 0;
            let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 9], bytes[pos + 10]]));
            pos += 11;
            if pos + rdlen != bytes.len() {
                return SyncInternal::Fallback;
            }
            let opt_end = pos + rdlen;
            while pos < opt_end {
                if pos + 4 > opt_end {
                    return SyncInternal::Fallback;
                }
                let code = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                let olen = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
                pos += 4;
                if pos + olen > opt_end {
                    return SyncInternal::Fallback;
                }
                let odata = &bytes[pos..pos + olen];
                pos += olen;
                match code {
                    3 if olen == 0 => {
                        req_nsid = true;
                    }
                    10 if olen == 8 || (16..=40).contains(&olen) => {
                        let mut cc = [0u8; 8];
                        cc.copy_from_slice(&odata[..8]);
                        req_cookie = Some(cc);
                    }
                    _ => return SyncInternal::Fallback,
                }
            }
        }

        // 4. Wait-free Runtime + Blocker snapshots and fast synchronous stage checks.
        let rt = self.rt();
        if !rt.cfg.cache.enabled || (rt.cfg.cache.predictive.enabled && !self.inner.sandbox) {
            return SyncInternal::Fallback;
        }
        let norm_client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        // Stage 1: ACL deny/allow (fall back on drop so slow path records exact drop metrics/logs).
        if (!rt.deny.is_empty() && rt.deny.iter().any(|n| n.contains(&norm_client)))
            || !rt.acl.iter().any(|n| n.contains(&norm_client))
        {
            return SyncInternal::Fallback;
        }
        // Stage 1c: DDR.
        if rt.ddr_enabled && name == "_dns.resolver.arpa" {
            return SyncInternal::Fallback;
        }
        let blocker = self.inner.blocker.snapshot();
        let group = blocker.lookup_group(norm_client, None);
        let group_name = group.map(|(_, n)| n);

        // Stage 2: Temp rules (1 atomic load when empty).
        if self
            .inner
            .temp
            .lookup_client(name, group_name, Some(norm_client))
            .is_some()
        {
            return SyncInternal::Fallback;
        }
        // Stage 3: Authoritative zones (1 atomic bool load when inactive).
        let view = rt.view_for(norm_client);
        if self.inner.zones.is_active()
            && self
                .inner
                .zones
                .find_zone_for_client_str(name, norm_client, view.map(|v| v.name.as_str()))
                .is_some()
        {
            return SyncInternal::Fallback;
        }
        // Stage 3b: Rewrites.
        let view_ctx = view.map(|v| warren_dns_data::rewrite::ViewCtx {
            name: &v.name,
            providers: (!v.providers.is_empty()).then_some(v.providers.as_slice()),
        });
        if self
            .inner
            .rewrites
            .lookup_view_with(name, view_ctx, |_| ())
            .is_some()
        {
            return SyncInternal::Fallback;
        }
        // Stage 3d: Search-domain leaks.
        if let Some(sfx) = &rt.leak_answer
            && warren_config::search_leak::leaked(name, sfx).is_some()
        {
            return SyncInternal::Fallback;
        }

        let qtype = RecordType::from(qtype_code);
        // Stage 4: Conditional forwarders.
        let local = rt
            .forwarders
            .iter()
            .find(|f| f.matches(name, qtype))
            .is_some_and(|f| f.adguard.is_none() || !f.servers.is_empty());

        // Stage 5b: Built-in blocking.
        let filter = rt.cfg.blocking.enabled && !local;
        if filter && let Some((gi, _)) = group {
            let stage5 = blocker.evaluate_stage5_idx(gi, name, qtype, false);
            match stage5.outcome {
                Stage5Outcome::Pass {
                    audit: None,
                    safesearch: None,
                }
                | Stage5Outcome::Allowed {
                    safesearch: None, ..
                }
                | Stage5Outcome::NotApplicable => {}
                _ => return SyncInternal::Fallback,
            }
        }

        // Per-group upstream pool & ECS.
        let pool_name = if !local
            && !rt.group_pools.is_empty()
            && let Some(g_name) = group_name
        {
            rt.group_pools
                .iter()
                .find(|(g, _)| g == g_name)
                .and_then(|(_, pname)| rt.pools.contains_key(pname).then_some(pname.as_str()))
        } else {
            None
        };
        let ecs = ecs_subnet(rt.cfg.upstream.ecs.as_ref(), norm_client);

        // Stage 6: Cache lookup with zero-alloc CacheKeyParts.
        let key_parts = CacheKeyParts {
            name,
            qtype,
            qclass: DNSClass::IN,
            dnssec: want_do,
            cd,
            pool: pool_name,
            stub: None, // Stage 3 falls back before probing any matching zone.
            ecs: ecs.and_then(|(net, derived)| derived.then_some(net)),
        };
        if peek_first {
            let prefetch_secs = u64::from(rt.cfg.cache.prefetch_secs);
            let Some(left) = key_parts.with_str(|k| rt.cache.ttl_left(k)) else {
                return SyncInternal::Fallback;
            };
            if left <= prefetch_secs {
                return SyncInternal::Fallback;
            }
        }
        let cache_ptr = Arc::as_ptr(&rt.cache) as usize;
        let Some(hit) = rt.cache.get_parts(&key_parts) else {
            return if peek_first {
                SyncInternal::Fallback
            } else {
                SyncInternal::CacheMiss { cache_ptr }
            };
        };
        if hit.freshness != Freshness::Fresh {
            return if peek_first {
                SyncInternal::Fallback
            } else {
                SyncInternal::PreHit { cache_ptr, hit }
            };
        }
        if filter
            && let Some((gi, _)) = group
            && let Some(b) = blocker.check_answer_idx(gi, &hit.info, hit.verdict)
        {
            return self.finish_sync_answer_blocked(
                &rt,
                bytes,
                client,
                norm_client,
                group_name,
                name,
                qtype_code,
                client_udp_max,
                t0,
                b,
            );
        }

        // Fresh cache hit! Record TopNames, metrics, optional log, and emit patched wire bytes.
        if hit.predicted && !self.inner.sandbox {
            key_parts.with_str(|k| rt.cache.predictions.served(k, &hit));
        }
        if !self.inner.sandbox {
            self.inner.top.record_code(name, qtype_code, norm_client);
        }
        let allow_ad = want_do || ad;
        let nsid = if req_nsid {
            rt.nsid_bytes.as_deref()
        } else {
            None
        };
        let cookie_arr = if rt.cfg.server.dns_cookies {
            req_cookie.map(|cc| make_cookie_payload(&cc, norm_client))
        } else {
            None
        };
        let wire = hit.to_wire_for_with_options(
            id,
            rd,
            cd,
            allow_ad,
            want_edns,
            want_do,
            nsid,
            cookie_arr.as_ref().map(|x| x.as_slice()),
        );
        let elapsed = t0.elapsed();
        warren_observability::metrics::global().query_fields(
            Some(Stage::Cache),
            "hit",
            group_name,
            qtype_code,
            elapsed,
        );
        self.inner.hot.logs.send(|| {
            let mut answers = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 8];
            let mut answers_n = 0u8;
            let stored = hit.stored();
            for a in stored
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .take(8)
            {
                answers[answers_n as usize] = a;
                answers_n += 1;
            }
            LogRecord {
                sink: 0,
                timestamp_ms: warren_observability::events::now_ms(),
                latency_us: elapsed.as_micros().min(u32::MAX as u128) as u32,
                qtype: qtype_code,
                rcode: Some(u16::from(stored.metadata.response_code)),
                client,
                stage: Some(Stage::Cache),
                name: Inline::new(name),
                decision: Inline::new("hit"),
                rule: None,
                group: group_name.map(Inline::new),
                answers_n,
                answers,
                tags: 0,
            }
        });
        SyncInternal::Done(Some(WireResponse {
            bytes: wire,
            min_ttl: hit.remaining,
            client_udp_max,
        }))
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn finish_sync_answer_blocked(
        &self,
        rt: &Runtime,
        bytes: &[u8],
        client: IpAddr,
        norm_client: IpAddr,
        group_name: Option<&str>,
        name: &str,
        qtype_code: u16,
        client_udp_max: u16,
        t0: std::time::Instant,
        b: warren_blocking::AnswerBlock,
    ) -> SyncInternal {
        let Ok(req) = Message::from_vec(bytes) else {
            return SyncInternal::Done(None);
        };
        let Some(q) = req.queries.first() else {
            return SyncInternal::Done(None);
        };
        if !self.inner.sandbox {
            self.inner.top.record_code(name, qtype_code, norm_client);
        }
        let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some()).then(|| answer_block_detail(&b));
        let (decision, rule_str) = match &b {
            warren_blocking::AnswerBlock::Cname { rule, .. } => ("cname", rule.as_str()),
            warren_blocking::AnswerBlock::Ip { net, .. } => ("ip", net.as_str()),
        };
        let resp = self.blocked_response(
            &req,
            q,
            rt,
            norm_client,
            group_name,
            name,
            false,
            15,
            ede_msg.as_deref(),
        );
        let mut out = Outcome::Respond(Box::new(resp));
        if req
            .edns
            .as_ref()
            .is_some_and(|e| !e.options().as_ref().is_empty())
        {
            out = apply_edns_response_options(rt, norm_client, &req, out);
        }
        let elapsed = t0.elapsed();
        warren_observability::metrics::global().query_fields(
            Some(Stage::Blocking),
            decision,
            group_name,
            qtype_code,
            elapsed,
        );
        let min_ttl = out.min_ttl();
        let wire = out.to_wire();
        self.inner.hot.logs.send(|| {
            let mut answers = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 8];
            let mut answers_n = 0u8;
            let rcode = out.view().map(|m| {
                for a in m.answers.iter().filter_map(|r| r.data.ip_addr()).take(8) {
                    answers[answers_n as usize] = a;
                    answers_n += 1;
                }
                u16::from(m.metadata.response_code)
            });
            LogRecord {
                sink: 0,
                timestamp_ms: warren_observability::events::now_ms(),
                latency_us: elapsed.as_micros().min(u32::MAX as u128) as u32,
                qtype: qtype_code,
                rcode,
                client,
                stage: Some(Stage::Blocking),
                name: Inline::new(name),
                decision: Inline::new(decision),
                rule: Some(Inline::new(rule_str)),
                group: group_name.map(Inline::new),
                answers_n,
                answers,
                tags: 0,
            }
        });
        SyncInternal::Done(wire.map(|bytes| WireResponse {
            bytes,
            min_ttl,
            client_udp_max,
        }))
    }

    /// Handle a raw wire request with an optional ClientID (DoH path / DoT+DoQ wildcard SNI).
    pub async fn handle_bytes_meta_with_client_id(
        &self,
        bytes: &[u8],
        client: IpAddr,
        client_id: Option<&str>,
    ) -> Option<WireResponse> {
        let t0 = std::time::Instant::now();
        let mut pre_cache = PreCacheState::Normal;
        if client_id.is_none() {
            match self.try_handle_bytes_sync_inner(bytes, client, t0, false) {
                SyncInternal::Done(res) => return res,
                SyncInternal::CacheMiss { cache_ptr } => {
                    pre_cache = PreCacheState::Miss { cache_ptr };
                }
                SyncInternal::PreHit { cache_ptr, hit } => {
                    pre_cache = PreCacheState::Hit { cache_ptr, hit };
                }
                SyncInternal::Fallback => {}
            }
        }
        let req = Message::from_vec(bytes).ok()?;
        let client_udp_max = req
            .edns
            .as_ref()
            .map(|e| e.max_payload().max(512))
            .unwrap_or(512);
        let (out, meta) = self
            .handle_with_raw_meta::<false>(
                client,
                &req,
                Some(bytes),
                true,
                client_id,
                pre_cache,
                false,
            )
            .await;
        let elapsed = t0.elapsed();
        let qtype_code = req
            .queries
            .first()
            .map(|q| u16::from(q.query_type()))
            .unwrap_or(0);
        warren_observability::metrics::global().query_fields(
            meta.decided_by,
            meta.decision.as_str(),
            meta.group.as_deref(),
            qtype_code,
            elapsed,
        );
        let min_ttl = out.min_ttl();
        let wire = out.to_wire();
        // Fixed-size copy, no allocation; formatting happens on the drain thread.
        self.inner.hot.logs.send(|| {
            log_record_for_meta(
                &meta,
                client,
                &out,
                qtype_code,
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
        let (out, meta) = self
            .handle_with_raw_meta::<true>(
                client,
                req,
                None,
                true,
                None,
                PreCacheState::Normal,
                false,
            )
            .await;
        (out, meta.into_trace())
    }

    /// Run the full pipeline for one request with an optional ClientID.
    pub async fn handle_with_client_id(
        &self,
        client: IpAddr,
        req: &Message,
        client_id: Option<&str>,
    ) -> (Outcome, Trace) {
        let (out, meta) = self
            .handle_with_raw_meta::<true>(
                client,
                req,
                None,
                true,
                client_id,
                PreCacheState::Normal,
                false,
            )
            .await;
        (out, meta.into_trace())
    }

    /// Pipeline with plugins on or off (off for plugin `dns.resolve` / ANAME lookups), carrying
    /// optional original raw wire bytes for TSIG verification on `UPDATE`/`NOTIFY`.
    #[allow(clippy::too_many_arguments)]
    async fn handle_with_raw_meta<const TRACE: bool>(
        &self,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        plugins: bool,
        client_id: Option<&str>,
        pre_cache: PreCacheState,
        skip_blocking: bool,
    ) -> (Outcome, CoreMeta) {
        if plugins && !self.inner.hot.is_empty_fast() {
            let hot = self.inner.hot.get();
            if !hot.is_empty() {
                return self
                    .handle_with_plugins::<TRACE>(
                        client,
                        req,
                        raw_wire,
                        &hot,
                        client_id,
                        pre_cache,
                        skip_blocking,
                    )
                    .await;
            }
        }
        // Fast path: no hot plugins loaded. Run all synchronous stages while holding wait-free
        // `Guard<Arc<Runtime>>` and a single `BlockerGuard` (zero `Arc` refcount RMWs).
        match self.handle_no_plugins_sync::<TRACE>(
            client,
            req,
            raw_wire,
            client_id,
            pre_cache,
            skip_blocking,
        ) {
            SyncPipelineResult::Done(out, meta) => (out, meta),
            SyncPipelineResult::AnameFlatten {
                mut meta,
                norm_client,
                zone,
                owner,
                target,
                ttl,
                qtype,
            } => {
                let mut out = self
                    .finish_aname::<TRACE>(
                        req,
                        norm_client,
                        &zone,
                        owner,
                        target,
                        ttl,
                        qtype,
                        &mut meta,
                    )
                    .await;
                if req
                    .edns
                    .as_ref()
                    .is_some_and(|e| !e.options().as_ref().is_empty())
                {
                    let rt = self.rt();
                    out = apply_edns_response_options(&rt, norm_client, req, out);
                }
                (out, meta)
            }
            SyncPipelineResult::CacheMiss {
                mut meta,
                norm_client,
                plan,
            } => {
                let mut out = self
                    .stage6_miss_async::<TRACE>(req, norm_client, plan, &mut meta)
                    .await;
                if req
                    .edns
                    .as_ref()
                    .is_some_and(|e| !e.options().as_ref().is_empty())
                {
                    let rt = self.rt();
                    out = apply_edns_response_options(&rt, norm_client, req, out);
                }
                (out, meta)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_no_plugins_sync<const TRACE: bool>(
        &self,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        client_id: Option<&str>,
        pre_cache: PreCacheState,
        skip_blocking: bool,
    ) -> SyncPipelineResult {
        let q = req.queries.first();
        let mut name_buf = [0u8; 255];
        let mut name_fallback: Option<String> = None;
        let name: &str = match q {
            Some(q) => match name_to_norm_stack(&q.name, &mut name_buf) {
                Some(s) => s,
                None => name_fallback.insert(normalize(&q.name.to_ascii())).as_str(),
            },
            None => "",
        };
        let logs_active = !TRACE && self.inner.hot.logs.is_active();
        let mut meta = CoreMeta::new::<TRACE>(name, q, client, logs_active);

        let rt = self.rt();
        let norm_client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        let zones_active = self.inner.zones.is_active();
        if let Some(out) = self.stage1_acl_and_special::<TRACE>(
            &rt,
            norm_client,
            req,
            q,
            raw_wire,
            zones_active,
            &mut meta,
        ) {
            return SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta);
        }
        let q = q.expect("stage1 verified question present");

        // Single BlockerGuard reused across group lookup, Stage 5b blocking, and cache-hit answer check.
        let blocker = self.inner.blocker.snapshot();
        let group = blocker.lookup_group(norm_client, client_id);
        let group_name = group.map(|(_, n)| n);
        meta.set_group::<TRACE>(group.and_then(|(gi, _)| blocker.group_name_arc(gi)));

        if !self.inner.sandbox && !skip_blocking {
            self.inner.top.record(name, q.query_type, norm_client);
        }

        // 1c. RFC 9462 DDR (`_dns.resolver.arpa` SVCB synthesis).
        if rt.ddr_enabled
            && name == "_dns.resolver.arpa"
            && let Some(tls) = rt.cfg.server.tls.as_ref()
        {
            let resp = synth_ddr(req, q, tls);
            meta.decide_if::<TRACE>(
                Stage::Rewrite,
                "ddr",
                || Some("ddr:_dns.resolver.arpa".into()),
                || tls.ddr.hostname.clone(),
            );
            return SyncPipelineResult::Done(
                finish_edns(&rt, norm_client, req, Outcome::Respond(Box::new(resp))),
                meta,
            );
        }

        // 2. Temporary rules.
        let temp_allow = if skip_blocking {
            true
        } else {
            match self.stage2_temp_rules::<TRACE>(
                &rt,
                norm_client,
                req,
                q,
                name,
                group_name,
                &mut meta,
            ) {
                Ok(allow) => allow,
                Err(out) => {
                    return SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta);
                }
            }
        };

        let view = rt.view_for(norm_client);

        // 3. Authoritative zones (before rewrites).
        let mut local = false;
        let mut stub_servers: Option<Arc<[Upstream]>> = None;
        let mut stub_route: Option<String> = None;
        if zones_active {
            match self.stage3_authoritative_sync::<TRACE>(
                norm_client,
                req,
                q,
                name,
                view.map(|v| v.name.as_str()),
                &mut meta,
            ) {
                AuthSyncOutcome::Pass => {}
                AuthSyncOutcome::Done(out) => {
                    return SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta);
                }
                AuthSyncOutcome::Stub { servers, route } => {
                    stub_servers = Some(servers);
                    stub_route = Some(route);
                    local = true;
                }
                AuthSyncOutcome::Aname {
                    zone,
                    owner,
                    target,
                    ttl,
                    qtype,
                } => {
                    return SyncPipelineResult::AnameFlatten {
                        meta,
                        norm_client,
                        zone,
                        owner,
                        target,
                        ttl,
                        qtype,
                    };
                }
            }
        }

        // 3b & 3d. Rewrites and search-domain leaks.
        if stub_servers.is_none() {
            if let Some(out) = self.stage3b_rewrites::<TRACE>(req, q, name, view, &mut meta) {
                return SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta);
            }
            if let Some(sfx) = &rt.leak_answer
                && let Some(m) = self.leak_answer::<TRACE>(
                    req,
                    q,
                    name,
                    sfx,
                    rt.cfg.search_leaks.negative_ttl,
                    &mut meta,
                )
            {
                return SyncPipelineResult::Done(
                    finish_edns(&rt, norm_client, req, Outcome::Respond(Box::new(m))),
                    meta,
                );
            }
        }

        // 4. Conditional forwarders (or stub zone primaries).
        let (servers, route, local) = self.stage4_forwarders::<TRACE>(
            &rt,
            name,
            q.query_type,
            stub_servers.as_ref(),
            stub_route.as_deref(),
            local,
            &mut meta,
        );

        // 5b. Built-in blocking (local zones are never blocked).
        let filter = rt.cfg.blocking.enabled && !temp_allow && !local;
        if filter
            && let Some(out) = self.stage5b_blocking::<TRACE>(
                &rt,
                &blocker,
                group,
                norm_client,
                req,
                q,
                name,
                &mut meta,
            )
        {
            return SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta);
        }

        // 6. Cache lookup (FetchOpts deferred past cache hit).
        match self.stage6_cache_sync::<TRACE>(
            &rt,
            &blocker,
            group,
            norm_client,
            req,
            q,
            name,
            servers,
            route,
            local,
            filter,
            pre_cache,
            &mut meta,
        ) {
            CacheSyncOutcome::Hit(out) => {
                SyncPipelineResult::Done(finish_edns(&rt, norm_client, req, out), meta)
            }
            CacheSyncOutcome::Miss(plan) => SyncPipelineResult::CacheMiss {
                meta,
                norm_client,
                plan,
            },
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    async fn handle_with_plugins<const TRACE: bool>(
        &self,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        hot: &[Arc<dyn warren_observability::events::HotPlugin>],
        client_id: Option<&str>,
        pre_cache: PreCacheState,
        skip_blocking: bool,
    ) -> (Outcome, CoreMeta) {
        let rt = self.inner.rt.load_full();
        let q = req.queries.first();
        let mut name_buf = [0u8; 255];
        let mut name_fallback: Option<String> = None;
        let name: &str = match q {
            Some(q) => match name_to_norm_stack(&q.name, &mut name_buf) {
                Some(s) => s,
                None => name_fallback.insert(normalize(&q.name.to_ascii())).as_str(),
            },
            None => "",
        };
        let logs_active = !TRACE && self.inner.hot.logs.is_active();
        let mut meta = CoreMeta::new::<TRACE>(name, q, client, logs_active);

        let norm_client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        let zones_active = self.inner.zones.is_active();
        if let Some(out) = self.stage1_acl_and_special::<TRACE>(
            &rt,
            norm_client,
            req,
            q,
            raw_wire,
            zones_active,
            &mut meta,
        ) {
            return (finish_edns(&rt, norm_client, req, out), meta);
        }
        let q = q.expect("stage1 verified question present");

        let group_lookup = self.inner.blocker.lookup_group_arc(norm_client, client_id);
        let group_hint = group_lookup.as_ref().map(|g| (g.generation, g.index));
        let group_arc = group_lookup.map(|g| g.name);
        let pq = PQuery(warren_observability::events::PluginQuery {
            name: name.to_string(),
            qtype: u16::from(q.query_type),
            client: norm_client.to_string(),
            group: group_arc.as_deref().map(str::to_owned),
        });

        // 1b. request.filter.
        for p in hot {
            use warren_config::plugins::FILTER;
            use warren_observability::events::{FilterDecision as F, HotResult as Hot};
            match p.filter(&pq.0).await {
                Hot::Skipped => {}
                Hot::Ok(F::Allow) => meta.step_if::<TRACE>(
                    Stage::Plugin,
                    "allow",
                    || Some(plugin_rule(p.name(), FILTER)),
                    || None,
                ),
                Hot::Ok(F::Drop) => {
                    meta.decide_if::<TRACE>(
                        Stage::Plugin,
                        "drop",
                        || Some(plugin_rule(p.name(), FILTER)),
                        || None,
                    );
                    return (Outcome::Drop, meta);
                }
                Hot::Ok(F::Refuse) => {
                    meta.decide_if::<TRACE>(
                        Stage::Plugin,
                        "refused",
                        || Some(plugin_rule(p.name(), FILTER)),
                        || None,
                    );
                    return (
                        finish_edns(
                            &rt,
                            norm_client,
                            req,
                            Outcome::Respond(Box::new(response_for(req, ResponseCode::Refused))),
                        ),
                        meta,
                    );
                }
                Hot::Ok(F::Rcode(c)) => {
                    let rc = <ResponseCode as From<u16>>::from(c);
                    meta.decide_if::<TRACE>(
                        Stage::Plugin,
                        rcode_action(rc),
                        || Some(plugin_rule(p.name(), FILTER)),
                        || None,
                    );
                    return (
                        finish_edns(
                            &rt,
                            norm_client,
                            req,
                            Outcome::Respond(Box::new(response_for(req, rc))),
                        ),
                        meta,
                    );
                }
                Hot::Failed { error, policy } => {
                    if let Some(r) =
                        plugin_failed::<TRACE>(&mut meta, p.name(), FILTER, error, policy, req)
                    {
                        return (finish_edns(&rt, norm_client, req, r), meta);
                    }
                }
            }
        }

        if !self.inner.sandbox && !skip_blocking {
            self.inner.top.record(name, q.query_type, norm_client);
        }
        meta.set_group::<TRACE>(group_arc);

        // 1c. RFC 9462 DDR.
        if rt.ddr_enabled
            && name == "_dns.resolver.arpa"
            && let Some(tls) = rt.cfg.server.tls.as_ref()
        {
            let resp = synth_ddr(req, q, tls);
            meta.decide_if::<TRACE>(
                Stage::Rewrite,
                "ddr",
                || Some("ddr:_dns.resolver.arpa".into()),
                || tls.ddr.hostname.clone(),
            );
            return finish_with_post::<TRACE>(
                &rt,
                hot,
                &pq,
                norm_client,
                req,
                Outcome::Respond(Box::new(resp)),
                meta,
            )
            .await;
        }

        // 2. Temporary rules.
        let temp_allow = if skip_blocking {
            true
        } else {
            let group_clone = meta.group.clone();
            match self.stage2_temp_rules::<TRACE>(
                &rt,
                norm_client,
                req,
                q,
                name,
                group_clone.as_deref(),
                &mut meta,
            ) {
                Ok(allow) => allow,
                Err(out) => {
                    return finish_with_post::<TRACE>(&rt, hot, &pq, norm_client, req, out, meta)
                        .await;
                }
            }
        };

        let view = rt.view_for(norm_client);

        // 3. Authoritative zones.
        let mut local = false;
        let mut stub_servers: Option<Arc<[Upstream]>> = None;
        let mut stub_route: Option<String> = None;
        if zones_active {
            match self.stage3_authoritative_sync::<TRACE>(
                norm_client,
                req,
                q,
                name,
                view.map(|v| v.name.as_str()),
                &mut meta,
            ) {
                AuthSyncOutcome::Pass => {}
                AuthSyncOutcome::Done(out) => {
                    return finish_with_post::<TRACE>(&rt, hot, &pq, norm_client, req, out, meta)
                        .await;
                }
                AuthSyncOutcome::Stub { servers, route } => {
                    stub_servers = Some(servers);
                    stub_route = Some(route);
                    local = true;
                }
                AuthSyncOutcome::Aname {
                    zone,
                    owner,
                    target,
                    ttl,
                    qtype,
                } => {
                    let out = self
                        .finish_aname::<TRACE>(
                            req,
                            norm_client,
                            &zone,
                            owner,
                            target,
                            ttl,
                            qtype,
                            &mut meta,
                        )
                        .await;
                    return finish_with_post::<TRACE>(&rt, hot, &pq, norm_client, req, out, meta)
                        .await;
                }
            }
        }

        // 3b, 3c, 3d. Rewrites, request.resolve, search-domain leaks.
        if stub_servers.is_none() {
            if let Some(out) = self.stage3b_rewrites::<TRACE>(req, q, name, view, &mut meta) {
                return finish_with_post::<TRACE>(&rt, hot, &pq, norm_client, req, out, meta).await;
            }
            for p in hot {
                use warren_config::plugins::RESOLVE;
                use warren_observability::events::{HotResult as Hot, ResolveDecision as R};
                match p.resolve(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(R::Pass) => meta.step_if::<TRACE>(
                        Stage::Plugin,
                        "pass",
                        || Some(plugin_rule(p.name(), RESOLVE)),
                        || None,
                    ),
                    Hot::Ok(R::Answer(r)) => match from_plugin_response(req, q, &r, &[]) {
                        Ok(m) => {
                            meta.decide_if::<TRACE>(
                                Stage::Plugin,
                                match m.metadata.response_code {
                                    ResponseCode::NoError => "answer",
                                    rc => rcode_action(rc),
                                },
                                || Some(plugin_rule(p.name(), RESOLVE)),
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
                            return finish_with_post::<TRACE>(
                                &rt,
                                hot,
                                &pq,
                                norm_client,
                                req,
                                Outcome::Respond(Box::new(m)),
                                meta,
                            )
                            .await;
                        }
                        Err(e) => {
                            if let Some(r) = plugin_failed::<TRACE>(
                                &mut meta,
                                p.name(),
                                RESOLVE,
                                format!("bad answer: {e:#}"),
                                p.failure_policy(),
                                req,
                            ) {
                                return (finish_edns(&rt, norm_client, req, r), meta);
                            }
                        }
                    },
                    Hot::Failed { error, policy } => {
                        if let Some(r) =
                            plugin_failed::<TRACE>(&mut meta, p.name(), RESOLVE, error, policy, req)
                        {
                            return (finish_edns(&rt, norm_client, req, r), meta);
                        }
                    }
                }
            }
            if let Some(sfx) = &rt.leak_answer
                && let Some(m) = self.leak_answer::<TRACE>(
                    req,
                    q,
                    name,
                    sfx,
                    rt.cfg.search_leaks.negative_ttl,
                    &mut meta,
                )
            {
                return finish_with_post::<TRACE>(
                    &rt,
                    hot,
                    &pq,
                    norm_client,
                    req,
                    Outcome::Respond(Box::new(m)),
                    meta,
                )
                .await;
            }
        }

        // 4. Conditional forwarders.
        let (servers, route, local) = self.stage4_forwarders::<TRACE>(
            &rt,
            name,
            q.query_type,
            stub_servers.as_ref(),
            stub_route.as_deref(),
            local,
            &mut meta,
        );

        // 5a. request.block (local zones and temp-allowed names are never blocked).
        let mut plugin_allow = false;
        if !temp_allow && !local {
            for p in hot {
                use warren_config::plugins::BLOCK;
                use warren_observability::events::{BlockDecision as B, HotResult as Hot};
                let rule = || plugin_rule(p.name(), BLOCK);
                match p.block(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(B::Pass) => {
                        meta.step_if::<TRACE>(Stage::Plugin, "pass", || Some(rule()), || None)
                    }
                    Hot::Ok(B::Allow) => {
                        meta.step_if::<TRACE>(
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
                        let g_ref = meta.group.clone();
                        let detail = if TRACE {
                            g_ref.as_deref().map(|g| format!("group {g}"))
                        } else {
                            None
                        };
                        meta.decide_if::<TRACE>(Stage::Plugin, "nxdomain", || Some(r), || detail);
                        let resp = self.blocked_response(
                            req,
                            q,
                            &rt,
                            norm_client,
                            g_ref.as_deref(),
                            name,
                            false,
                            15,
                            ede_msg.as_deref(),
                        );
                        return finish_with_post::<TRACE>(
                            &rt,
                            hot,
                            &pq,
                            norm_client,
                            req,
                            Outcome::Respond(Box::new(resp)),
                            meta,
                        )
                        .await;
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) =
                            plugin_failed::<TRACE>(&mut meta, p.name(), BLOCK, error, policy, req)
                        {
                            return (finish_edns(&rt, norm_client, req, r), meta);
                        }
                    }
                }
            }
        }

        // 5b & 6a. Blocking + cache lookup under a single BlockerGuard (dropped before any .await).
        let filter = rt.cfg.blocking.enabled && !temp_allow && !local && !plugin_allow;
        let cache_outcome = {
            let blocker = self.inner.blocker.snapshot();
            let group_for_guard: Option<(usize, &str)> = match group_hint {
                Some((g_gen, g_idx)) if blocker.generation() == g_gen => {
                    blocker.group_name(g_idx).map(|n| (g_idx, n))
                }
                _ => blocker.lookup_group(norm_client, client_id),
            };
            if filter
                && let Some(out) = self.stage5b_blocking::<TRACE>(
                    &rt,
                    &blocker,
                    group_for_guard,
                    norm_client,
                    req,
                    q,
                    name,
                    &mut meta,
                )
            {
                CacheSyncOutcome::Hit(out)
            } else {
                self.stage6_cache_sync::<TRACE>(
                    &rt,
                    &blocker,
                    group_for_guard,
                    norm_client,
                    req,
                    q,
                    name,
                    servers,
                    route,
                    local,
                    filter,
                    pre_cache,
                    &mut meta,
                )
            }
        };

        let out = match cache_outcome {
            CacheSyncOutcome::Hit(out) => out,
            CacheSyncOutcome::Miss(plan) => {
                self.stage6_miss_async::<TRACE>(req, norm_client, plan, &mut meta)
                    .await
            }
        };
        finish_with_post::<TRACE>(&rt, hot, &pq, norm_client, req, out, meta).await
    }

    #[allow(clippy::too_many_arguments)]
    fn stage1_acl_and_special<const TRACE: bool>(
        &self,
        rt: &Runtime,
        client: IpAddr,
        req: &Message,
        q: Option<&Query>,
        raw_wire: Option<&[u8]>,
        zones_active: bool,
        meta: &mut CoreMeta,
    ) -> Option<Outcome> {
        if !rt.deny.is_empty() && rt.deny.iter().any(|n| n.contains(&client)) {
            meta.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("client in acl.deny".into()),
            );
            return Some(Outcome::Drop);
        }
        if !rt.acl.iter().any(|n| n.contains(&client)) {
            meta.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("client not in acl.allow".into()),
            );
            return Some(Outcome::Drop);
        }
        if zones_active
            && req.metadata.message_type == MessageType::Query
            && matches!(req.metadata.op_code, OpCode::Update | OpCode::Notify)
        {
            return Some(self.handle_update_or_notify::<TRACE>(rt, client, req, raw_wire, meta));
        }
        let Some(q) = q else {
            meta.decide_if::<TRACE>(Stage::Acl, "drop", || None, || Some("no question".into()));
            return Some(Outcome::Drop);
        };
        if req.metadata.message_type != MessageType::Query
            || req.metadata.op_code != OpCode::Query
            || req.queries.len() != 1
        {
            meta.decide_if::<TRACE>(
                Stage::Acl,
                "drop",
                || None,
                || Some("malformed or unsupported opcode".into()),
            );
            return Some(Outcome::Drop);
        }
        if q.query_type == RecordType::AXFR {
            meta.decide_if::<TRACE>(
                Stage::Acl,
                "refused",
                || None,
                || Some("AXFR requires TCP".into()),
            );
            return Some(Outcome::Respond(Box::new(response_for(
                req,
                ResponseCode::Refused,
            ))));
        }
        if rt.cfg.acl.drop_any && q.query_type == RecordType::ANY {
            meta.decide_if::<TRACE>(Stage::Acl, "drop", || None, || Some("ANY query".into()));
            return Some(Outcome::Drop);
        }
        // RFC 7873 §5.2.2: reject malformed DNS Cookie option lengths with FORMERR.
        if rt.cfg.server.dns_cookies
            && req
                .edns
                .as_ref()
                .is_some_and(|e| !e.options().as_ref().is_empty())
            && matches!(parse_request_cookie(req), CookieState::Malformed)
        {
            meta.decide_if::<TRACE>(
                Stage::Acl,
                "formerr",
                || None,
                || Some("malformed DNS cookie option length".into()),
            );
            return Some(Outcome::Respond(Box::new(response_for(
                req,
                ResponseCode::FormErr,
            ))));
        }
        meta.step_if::<TRACE>(Stage::Acl, "pass", || None, || None);
        None
    }

    #[cold]
    #[inline(never)]
    fn handle_update_or_notify<const TRACE: bool>(
        &self,
        rt: &Runtime,
        client: IpAddr,
        req: &Message,
        raw_wire: Option<&[u8]>,
        meta: &mut CoreMeta,
    ) -> Outcome {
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
                let outcome = warren_zones::update::handle_update(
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
                    let zkey = if let Some(z) = self.inner.zones.get_zone(zname) {
                        let key = z.zone_key();
                        if z.config.dnssec.enabled
                            && let Err(e) = warren_zones::dnssec::sign_and_apply_by_key(
                                &self.inner.zones,
                                &key,
                                &rt.cfg.server.state_dir,
                                now_unix_secs(),
                            )
                        {
                            tracing::error!(
                                zone = %key,
                                error = %e,
                                "failed to re-sign zone after dynamic UPDATE"
                            );
                        }
                        key
                    } else {
                        zname.clone()
                    };
                    self.emit_zone_event(ZoneEvent::NotifySecondaries(zkey));
                }
                meta.decide_if::<TRACE>(
                    Stage::Authoritative,
                    rcode_action(outcome.rcode),
                    || outcome.zone.as_deref().map(|z| format!("update:{z}")),
                    || outcome.new_serial.map(|s| format!("serial {s}")),
                );
                Outcome::Raw(outcome.wire)
            }
            OpCode::Notify => {
                let outcome = warren_zones::transfer::handle_notify(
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
                meta.decide_if::<TRACE>(
                    Stage::Authoritative,
                    rcode_action(outcome.rcode),
                    || outcome.wake_zone.as_deref().map(|z| format!("notify:{z}")),
                    || None,
                );
                Outcome::Raw(outcome.wire)
            }
            _ => unreachable!(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage2_temp_rules<const TRACE: bool>(
        &self,
        rt: &Runtime,
        norm_client: IpAddr,
        req: &Message,
        q: &Query,
        name: &str,
        group_name: Option<&str>,
        meta: &mut CoreMeta,
    ) -> std::result::Result<bool, Outcome> {
        let Some(r) = self
            .inner
            .temp
            .lookup_client(name, group_name, Some(norm_client))
        else {
            return Ok(false);
        };
        match r.action {
            TempAction::Block => {
                let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                    .then(|| format!("blocked by temp rule {}", r.domain));
                meta.decide_if::<TRACE>(
                    Stage::TempRules,
                    "nxdomain",
                    || Some(format!("#{} block {}", r.id, r.domain)),
                    || None,
                );
                Err(Outcome::Respond(Box::new(self.blocked_response(
                    req,
                    q,
                    rt,
                    norm_client,
                    group_name,
                    name,
                    false,
                    15,
                    ede_msg.as_deref(),
                ))))
            }
            TempAction::Allow => {
                meta.step_if::<TRACE>(
                    Stage::TempRules,
                    "allow",
                    || Some(format!("#{} allow {}", r.id, r.domain)),
                    || Some("blocking skipped".into()),
                );
                Ok(true)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage3_authoritative_sync<const TRACE: bool>(
        &self,
        client: IpAddr,
        req: &Message,
        q: &Query,
        name: &str,
        view_name: Option<&str>,
        meta: &mut CoreMeta,
    ) -> AuthSyncOutcome {
        let Some(zone_data) = self
            .inner
            .zones
            .find_zone_for_query_str(name, q, client, view_name)
        else {
            meta.step_if::<TRACE>(Stage::Authoritative, "pass", || None, || None);
            return AuthSyncOutcome::Pass;
        };
        match zone_data.resolve(q, dnssec_ok(req)) {
            ZoneResolution::Authoritative { zone, mut message } => {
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
                let decision = match message.metadata.response_code {
                    ResponseCode::NoError if !message.answers.is_empty() => "answer",
                    ResponseCode::NoError if !message.metadata.authoritative => "referral",
                    ResponseCode::NoError => "nodata",
                    rc => rcode_action(rc),
                };
                meta.decide_if::<TRACE>(
                    Stage::Authoritative,
                    decision,
                    || Some(format!("zone:{zone}")),
                    || None,
                );
                AuthSyncOutcome::Done(Outcome::Respond(Box::new(message)))
            }
            ZoneResolution::StubForward { zone, servers } => {
                // ZonePrimary normalizes literal addresses (including IPv6 and default
                // ports), but does not distinguish bare addresses from explicit TCP.
                let ups: Arc<[Upstream]> = Arc::from(
                    servers
                        .into_iter()
                        .zip(&zone_data.config.primaries)
                        .filter_map(|(sa, primary)| {
                            let scheme = if primary.trim_start().starts_with("tcp://") {
                                "tcp"
                            } else {
                                "udp"
                            };
                            Upstream::parse(&format!("{scheme}://{sa}")).ok()
                        })
                        .collect::<Vec<_>>(),
                );
                meta.step_if::<TRACE>(
                    Stage::Authoritative,
                    "stub",
                    || Some(format!("zone:{zone}")),
                    || Some(ups.iter().map(|s| s.label()).collect::<Vec<_>>().join(",")),
                );
                AuthSyncOutcome::Stub {
                    servers: ups,
                    route: format!("stub:{}", zone_data.zone_key()),
                }
            }
            ZoneResolution::AnameFlatten {
                zone,
                owner,
                target,
                ttl,
                qtype,
            } => AuthSyncOutcome::Aname {
                zone,
                owner,
                target,
                ttl,
                qtype,
            },
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    async fn finish_aname<const TRACE: bool>(
        &self,
        req: &Message,
        client: IpAddr,
        zone: &str,
        owner: Name,
        target: Name,
        ttl: u32,
        qtype: RecordType,
        meta: &mut CoreMeta,
    ) -> Outcome {
        let depth = current_aname_depth();
        if depth >= MAX_ANAME_DEPTH {
            meta.decide_if::<TRACE>(
                Stage::Authoritative,
                "servfail",
                || Some(format!("zone:{zone}")),
                || Some(format!("aname loop depth exceeded -> {target}")),
            );
            return Outcome::Respond(Box::new(response_for(req, ResponseCode::ServFail)));
        }
        let resolved = Box::pin(ANAME_DEPTH.scope(
            depth + 1,
            self.resolve_for_aname(target.clone(), qtype, client),
        ))
        .await;
        let Some(sub_msg) = resolved else {
            meta.decide_if::<TRACE>(
                Stage::Authoritative,
                "servfail",
                || Some(format!("zone:{zone}")),
                || Some(format!("aname dropped -> {target}")),
            );
            return Outcome::Respond(Box::new(response_for(req, ResponseCode::ServFail)));
        };
        match sub_msg.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => {
                let mut msg = response_for(req, ResponseCode::NoError);
                msg.metadata.authoritative = true;
                // Flattening hides the alias chain; the result depends on every hop.
                let ttl = sub_msg
                    .answers
                    .iter()
                    .filter(|rec| rec.record_type() == RecordType::CNAME)
                    .fold(ttl, |ttl, rec| ttl.min(rec.ttl));
                for mut rec in sub_msg.answers {
                    if rec.record_type() == qtype {
                        rec.name = owner.clone();
                        rec.ttl = rec.ttl.min(ttl);
                        msg.add_answer(rec);
                    }
                }
                if msg.answers.is_empty()
                    && let Some(z) = self.inner.zones.find_zone_for_client(&owner, client)
                    && let Some(soa_rec) = z.soa_record()
                {
                    let mut neg_soa = soa_rec.clone();
                    if let RData::SOA(soa) = &soa_rec.data {
                        neg_soa.ttl = soa_rec.ttl.min(soa.minimum).min(ttl);
                    }
                    msg.add_authority(neg_soa);
                }
                meta.decide_if::<TRACE>(
                    Stage::Authoritative,
                    "aname",
                    || Some(format!("zone:{zone}")),
                    || Some(format!("aname -> {target}")),
                );
                Outcome::Respond(Box::new(msg))
            }
            rc => {
                meta.decide_if::<TRACE>(
                    Stage::Authoritative,
                    "servfail",
                    || Some(format!("zone:{zone}")),
                    || Some(format!("aname failed ({rc}) -> {target}")),
                );
                Outcome::Respond(Box::new(response_for(req, ResponseCode::ServFail)))
            }
        }
    }

    fn stage3b_rewrites<const TRACE: bool>(
        &self,
        req: &Message,
        q: &Query,
        name: &str,
        view: Option<&warren_config::ViewConfig>,
        meta: &mut CoreMeta,
    ) -> Option<Outcome> {
        let view_ctx = view.map(|v| warren_dns_data::rewrite::ViewCtx {
            name: &v.name,
            providers: (!v.providers.is_empty()).then_some(v.providers.as_slice()),
        });
        if let Some(v) = view_ctx {
            meta.step_if::<TRACE>(Stage::Rewrite, "view", || Some(v.name.to_string()), || None);
        }
        match self.inner.rewrites.lookup_view_with(name, view_ctx, |m| {
            match m.target {
                RewriteTargetRef::Answer { ips, ttl } => {
                    let resp = match self.inner.rewrites.rich_for(m.provider, m.pattern) {
                        Some(rich) => self.synth_rich(req, q, ips, ttl, &rich),
                        None => self.synth(req, q, ips, ttl),
                    };
                    meta.decide_if::<TRACE>(
                        Stage::Rewrite,
                        "answer",
                        || Some(format!("{}:{}", m.provider, m.pattern)),
                        || {
                            let mut detail = ips
                                .iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(",");
                            if let Some(v) = m.view {
                                detail.push_str(&format!(" (view {v})"));
                            }
                            Some(detail)
                        },
                    );
                    Some(Outcome::Respond(Box::new(resp)))
                }
                RewriteTargetRef::Upstream => {
                    // PTR rules sit in the index as upstream placeholders (cold side table).
                    if let Some(p) = self.inner.rewrites.ptr_for(m.provider, m.pattern) {
                        let resp = synth_ptr(req, q, &p.name, p.ttl);
                        meta.decide_if::<TRACE>(
                            Stage::Rewrite,
                            "answer",
                            || Some(format!("{}:{}", m.provider, m.pattern)),
                            || Some(format!("PTR {}", p.name)),
                        );
                        Some(Outcome::Respond(Box::new(resp)))
                    } else {
                        meta.step_if::<TRACE>(
                            Stage::Rewrite,
                            "upstream",
                            || Some(format!("{}:{}", m.provider, m.pattern)),
                            || None,
                        );
                        None
                    }
                }
            }
        }) {
            Some(Some(out)) => Some(out),
            Some(None) => None,
            None => {
                meta.step_if::<TRACE>(Stage::Rewrite, "pass", || None, || None);
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage4_forwarders<'a, const TRACE: bool>(
        &self,
        rt: &'a Runtime,
        name: &str,
        qtype: RecordType,
        stub_servers: Option<&'a Arc<[Upstream]>>,
        stub_route: Option<&'a str>,
        mut local: bool,
        meta: &mut CoreMeta,
    ) -> (&'a Arc<[Upstream]>, &'a str, bool) {
        let mut servers = &rt.upstreams;
        let mut route = "";
        if let Some(ups) = stub_servers {
            servers = ups;
            route = stub_route.unwrap_or("");
        } else if let Some(f) = rt
            .forwarders
            .iter()
            .find(|f| f.matches(name, qtype))
            .filter(|f| f.adguard.is_none() || !f.servers.is_empty())
        {
            servers = &f.servers;
            route = &f.route;
            local = true;
            meta.step_if::<TRACE>(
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
            meta.step_if::<TRACE>(Stage::Forwarder, "pass", || None, || None);
        }
        (servers, route, local)
    }

    #[allow(clippy::too_many_arguments)]
    fn stage5b_blocking<const TRACE: bool>(
        &self,
        rt: &Runtime,
        blocker: &BlockerGuard<'_>,
        group: Option<(usize, &str)>,
        norm_client: IpAddr,
        req: &Message,
        q: &Query,
        name: &str,
        meta: &mut CoreMeta,
    ) -> Option<Outcome> {
        let Some((gi, g_name)) = group else {
            meta.step_if::<TRACE>(Stage::Blocking, "pass", || None, || Some("no group".into()));
            return None;
        };
        let stage5 = blocker.evaluate_stage5_idx(gi, name, q.query_type, TRACE);
        if TRACE && !stage5.active_schedules.is_empty() {
            meta.step_if::<TRACE>(
                Stage::Blocking,
                "schedule",
                || Some(stage5.active_schedules.join(",")),
                || Some(format!("active schedules (group {g_name})")),
            );
        }
        match stage5.outcome {
            Stage5Outcome::BlockQtype => {
                let qt = q.query_type.to_string();
                let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                    .then(|| format!("blocked qtype {qt}"));
                meta.decide_if::<TRACE>(
                    Stage::Blocking,
                    "block_qtype",
                    || Some(format!("qtype:{qt}")),
                    || Some(format!("group {g_name}")),
                );
                let ttl = self.blocked_ttl(rt, norm_client, Some(g_name), name);
                let mut m = response_for(req, ResponseCode::NoError);
                m.add_authority(soa_record(&q.name, ttl));
                if let Some(msg) = ede_msg.as_deref() {
                    attach_ede(req, &mut m, 17, Some(msg));
                }
                Some(Outcome::Respond(Box::new(m)))
            }
            Stage5Outcome::Blocked { rule, source } => {
                let force_nx = is_forced_nxdomain_canary(rt, name);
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
                meta.decide_if::<TRACE>(
                    Stage::Blocking,
                    "nxdomain",
                    || Some(rule),
                    || Some(format!("{source} (group {g_name})")),
                );
                Some(Outcome::Respond(Box::new(self.blocked_response(
                    req,
                    q,
                    rt,
                    norm_client,
                    Some(g_name),
                    name,
                    force_nx,
                    ede_code,
                    ede_msg.as_deref(),
                ))))
            }
            Stage5Outcome::Allowed { rule, safesearch } => {
                meta.step_if::<TRACE>(
                    Stage::Blocking,
                    "allow",
                    || rule,
                    || Some(format!("group {g_name}")),
                );
                if let Some(target) = safesearch {
                    let resp = synth_cname(req, q, target, 300);
                    meta.decide_if::<TRACE>(
                        Stage::Blocking,
                        "safesearch",
                        || Some(format!("safesearch:{target}")),
                        || Some(format!("group {g_name}")),
                    );
                    return Some(Outcome::Respond(Box::new(resp)));
                }
                None
            }
            Stage5Outcome::Pass { audit, safesearch } => {
                if let Some((rule, list)) = audit {
                    if !self.inner.sandbox {
                        warren_observability::metrics::global().blocking_shadow_hit(g_name, &list);
                    }
                    meta.add_tag::<TRACE>(TAG_WOULD_BLOCK);
                    meta.step_if::<TRACE>(
                        Stage::Blocking,
                        "would_block",
                        || Some(rule),
                        || Some(format!("audit list:{list} (group {g_name})")),
                    );
                } else {
                    meta.step_if::<TRACE>(
                        Stage::Blocking,
                        "pass",
                        || None,
                        || Some(format!("group {g_name}")),
                    );
                }
                if let Some(target) = safesearch {
                    let resp = synth_cname(req, q, target, 300);
                    meta.decide_if::<TRACE>(
                        Stage::Blocking,
                        "safesearch",
                        || Some(format!("safesearch:{target}")),
                        || Some(format!("group {g_name}")),
                    );
                    return Some(Outcome::Respond(Box::new(resp)));
                }
                None
            }
            Stage5Outcome::NotApplicable => {
                meta.step_if::<TRACE>(Stage::Blocking, "pass", || None, || Some("no group".into()));
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage6_cache_sync<'a, const TRACE: bool>(
        &self,
        rt: &'a Arc<Runtime>,
        blocker: &BlockerGuard<'_>,
        group: Option<(usize, &str)>,
        norm_client: IpAddr,
        req: &Message,
        q: &Query,
        name: &str,
        mut servers: &'a Arc<[Upstream]>,
        mut route: &'a str,
        local: bool,
        filter: bool,
        pre_cache: PreCacheState,
        meta: &mut CoreMeta,
    ) -> CacheSyncOutcome {
        // Per-group upstream pool (non-forwarded queries only).
        let mut pool_name: Option<&str> = None;
        let mut pool_ref: Option<&UpstreamPool> = None;
        if !local
            && !rt.group_pools.is_empty()
            && let Some((_, g_name)) = group
            && let Some((_, pname)) = rt.group_pools.iter().find(|(g, _)| g == g_name)
            && let Some(pool) = rt.pools.get(pname)
        {
            servers = &pool.servers;
            route = pname;
            pool_name = Some(pname.as_str());
            pool_ref = Some(pool);
        }
        let ecs = ecs_subnet(rt.cfg.upstream.ecs.as_ref(), norm_client);

        // 6. Cache, then upstream. Local stub routes also need their selected
        // variant in the cache key; the same name can use the public route.
        let dnssec = dnssec_ok(req);
        let cd = req.metadata.checking_disabled;
        let allow_ad = dnssec || req.metadata.authentic_data;
        let key_parts = CacheKeyParts {
            name,
            qtype: q.query_type,
            qclass: q.query_class,
            dnssec,
            cd,
            pool: pool_name,
            stub: if local {
                route.strip_prefix("stub:")
            } else {
                None
            },
            ecs: ecs.and_then(|(net, derived)| derived.then_some(net)),
        };
        if rt.cfg.cache.predictive.enabled
            && rt.cfg.cache.enabled
            && !self.inner.sandbox
            && !cd
            && pool_name.is_none()
            && ecs.is_none()
            && rt.may_learn(norm_client, name)
        {
            key_parts.with_str(|key| {
                rt.predictor.record(
                    key,
                    || PredictCtx {
                        route: route.to_string(),
                        servers: Arc::clone(servers),
                        q: q.clone(),
                        dnssec,
                        local,
                    },
                    warren_dns_data::cache::predict::now(),
                );
            });
            self.start_predict_loop();
        }

        let cache_ptr = Arc::as_ptr(&rt.cache) as usize;
        // Early wire probes never include a stub key. Do not consume one if
        // zone selection changed between the probe and this lookup.
        let hit = match pre_cache {
            _ if key_parts.stub.is_some() => rt.cache.get_parts(&key_parts),
            PreCacheState::Hit { cache_ptr: p, hit } if p == cache_ptr => Some(hit),
            PreCacheState::Miss { cache_ptr: p } if p == cache_ptr => None,
            _ => rt.cache.get_parts(&key_parts),
        };

        // Both cold fetches and refreshes must use exactly the same retry identity.
        let prepare = || {
            let key = key_parts.to_key_string();
            let flight = retry::identity(rt, &key, route, q, Some(req));
            let opts =
                build_fetch_opts(rt, local, route, pool_ref, ecs.map(|(net, _)| net), flight);
            (key, opts)
        };
        if let Some(hit) = hit {
            let label = match hit.freshness {
                Freshness::Fresh => "hit",
                Freshness::Prefetch => "hit_prefetch",
                Freshness::Stale => "stale",
            };
            if hit.freshness != Freshness::Fresh && !self.inner.sandbox {
                // H6: FetchOpts built lazily only when refresh is actually needed.
                let (key, fetch_opts) = prepare();
                self.spawn_refresh(
                    key,
                    route,
                    q.clone(),
                    dnssec,
                    cd,
                    Arc::clone(servers),
                    local,
                    fetch_opts,
                    Arc::clone(rt),
                );
            }
            if filter
                && let Some((gi, g_name)) = group
                && let Some(b) = blocker.check_answer_idx(gi, &hit.info, hit.verdict)
            {
                let ede_msg =
                    (rt.cfg.blocking.ede && req.edns.is_some()).then(|| answer_block_detail(&b));
                meta.step_if::<TRACE>(Stage::Cache, label, || None, || None);
                answer_blocked::<TRACE>(meta, b);
                return CacheSyncOutcome::Hit(Outcome::Respond(Box::new(self.blocked_response(
                    req,
                    q,
                    rt,
                    norm_client,
                    Some(g_name),
                    name,
                    false,
                    15,
                    ede_msg.as_deref(),
                ))));
            }
            meta.decide_if::<TRACE>(Stage::Cache, label, || None, || None);
            if !self.inner.sandbox {
                if hit.predicted {
                    key_parts.with_str(|k| rt.cache.predictions.served(k, &hit));
                }
                if hit.freshness == Freshness::Stale {
                    rt.served_stale(hit.stale_age_secs, norm_client, name);
                }
            }
            let ans = CachedAnswer {
                hit,
                id: req.metadata.id,
                rd: req.metadata.recursion_desired,
                cd,
                allow_ad,
                edns: req.edns.is_some(),
                dnssec_ok: dnssec,
                nsid: None,
                cookie: None,
            };
            return CacheSyncOutcome::Hit(Outcome::Cached(ans));
        }
        meta.step_if::<TRACE>(Stage::Cache, "miss", || None, || None);

        // H6: Build FetchOpts and materialize key String ONLY on cache miss.
        let (key, fetch_opts) = prepare();
        CacheSyncOutcome::Miss(CacheMissPlan {
            rt: Arc::clone(rt),
            key,
            route: route.to_string(),
            q: q.clone(),
            name: name.to_string(),
            dnssec,
            cd,
            allow_ad,
            servers: Arc::clone(servers),
            local,
            fetch_opts,
            filter,
            group_hint: group.map(|(gi, _)| (blocker.generation(), gi)),
        })
    }

    async fn stage6_miss_async<const TRACE: bool>(
        &self,
        req: &Message,
        norm_client: IpAddr,
        plan: CacheMissPlan,
        meta: &mut CoreMeta,
    ) -> Outcome {
        let CacheMissPlan {
            rt,
            key,
            route,
            q,
            name,
            dnssec,
            cd,
            allow_ad,
            servers,
            local,
            fetch_opts,
            filter,
            group_hint,
        } = plan;
        let (res, joined) = self
            .fetch_coalesced(
                key,
                &route,
                q.clone(),
                dnssec,
                cd,
                servers,
                local,
                fetch_opts,
                Arc::clone(&rt),
            )
            .await;
        match res {
            Ok(f) => {
                let rcode = match &f.body {
                    FetchedBody::Cached(h) => h.stored().metadata.response_code,
                    FetchedBody::Message(m) => m.metadata.response_code,
                };
                if rcode == ResponseCode::ServFail && !self.inner.sandbox {
                    if f.label == "recursive" {
                        FailureReason::Recursive.record();
                    } else {
                        FailureReason::Returned.record();
                    }
                }
                meta.decide_if::<TRACE>(
                    Stage::Upstream,
                    rcode_action(rcode),
                    || Some(f.label.clone()),
                    || joined.then(|| "coalesced".into()),
                );
                // Rebinding runs after the upstream decision so `decided_by` stays Upstream.
                if TRACE && let Some(t) = meta.trace.as_mut() {
                    let decided = t.decided_by;
                    t.steps.extend(f.steps.iter().cloned());
                    t.decided_by = decided;
                }
                if filter
                    && let Some((g_gen, g_idx)) = group_hint
                    && let Some(g_name) = meta.group.clone()
                    && let Some(b) = self
                        .inner
                        .blocker
                        .check_answer_indexed(g_gen, g_idx, &g_name, &f.info, f.verdict)
                {
                    let ede_msg = (rt.cfg.blocking.ede && req.edns.is_some())
                        .then(|| answer_block_detail(&b));
                    answer_blocked::<TRACE>(meta, b);
                    return Outcome::Respond(Box::new(self.blocked_response(
                        req,
                        &q,
                        &rt,
                        norm_client,
                        Some(&g_name),
                        &name,
                        false,
                        15,
                        ede_msg.as_deref(),
                    )));
                }
                match &f.body {
                    FetchedBody::Cached(hit) => Outcome::Cached(CachedAnswer {
                        hit: hit.clone(),
                        id: req.metadata.id,
                        rd: req.metadata.recursion_desired,
                        cd,
                        allow_ad,
                        edns: req.edns.is_some(),
                        dnssec_ok: dnssec,
                        nsid: None,
                        cookie: None,
                    }),
                    FetchedBody::Message(_) => {
                        let FetchedBody::Message(up) = Arc::unwrap_or_clone(f).body else {
                            unreachable!();
                        };
                        let mut resp = response_for(req, up.metadata.response_code);
                        resp.metadata.authentic_data = allow_ad && up.metadata.authentic_data;
                        resp.answers = up.answers;
                        resp.authorities = up.authorities;
                        resp.additionals = up.additionals;
                        Outcome::Respond(Box::new(resp))
                    }
                }
            }
            Err((reason, e)) => {
                if !self.inner.sandbox {
                    reason.record();
                }
                meta.decide_if::<TRACE>(
                    Stage::Upstream,
                    "servfail",
                    || None,
                    || Some(e.to_string()),
                );
                Outcome::Respond(Box::new(response_for(req, ResponseCode::ServFail)))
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
    ) -> FetchResult {
        let race_error = |e: anyhow::Error| {
            (
                FailureReason::from_race_error(&e),
                Arc::<str>::from(format!("{e:#}")),
            )
        };
        let mut request = None;
        let primary = if default_route && let Some(rec) = rt.recursor.as_ref() {
            rec.query(q, dnssec, cd, opts.timeout)
                .await
                .map(|msg| (msg, "recursive".into()))
                .map_err(|e| (FailureReason::Recursive, Arc::from(format!("{e:#}"))))
        } else {
            let req = request.insert(build_upstream_query(q, dnssec, cd, opts.ecs));
            upstream::race_with_strategy(servers, req, opts.timeout, opts.strategy)
                .await
                .map_err(race_error)
        };
        // Only missing responses permit fallback. In particular a recursive
        // DNSSEC SERVFAIL is terminal, never retried through a forwarder.
        if primary.is_ok() || opts.fallbacks.is_empty() {
            return primary;
        }
        let attempt = if !self.inner.sandbox
            && let Some(tier) = &opts.tier
        {
            let Some(permit) = tier.admit() else {
                self.inner
                    .retry_counts
                    .fallback_deferred
                    .fetch_add(1, Ordering::Relaxed);
                return primary;
            };
            Some(permit)
        } else {
            None
        };
        let req = request.get_or_insert_with(|| build_upstream_query(q, dnssec, cd, opts.ecs));
        let result =
            upstream::race_with_strategy(&opts.fallbacks, req, opts.timeout, opts.strategy)
                .await
                .map_err(race_error);
        if let Some(attempt) = attempt {
            attempt.finish(&result);
        }
        result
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
        servers: Arc<[Upstream]>,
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
        servers: Arc<[Upstream]>,
        local: bool,
        opts: FetchOpts,
        rt: Arc<Runtime>,
        predicted: bool,
    ) -> (Flight, bool) {
        // Answer retries without creating a singleflight task on every packet.
        if let Some(error) = self.retry_error(&rt, &opts) {
            return (Err(error), false);
        }
        let me = self.clone();
        let default_route = !local && route.is_empty();
        let (res, joined) = self
            .inner
            .flights
            .run(opts.flight.clone(), move || async move {
                // Recheck inside the flight: another leader may have finished
                // between the cache probe and a scheduled refresh starting.
                if let Some(error) = me.retry_error(&rt, &opts) {
                    return Err(error);
                }
                let result = me
                    .fetch(&rt, &q, dnssec, cd, &servers, default_route, &opts)
                    .await;
                if !me.inner.sandbox {
                    opts.record(&rt, &q, &result);
                }
                let (mut up, label) = result?;
                let mut name_buf = [0u8; 255];
                let mut name_fallback: Option<String> = None;
                let name: &str = match name_to_norm_stack(&q.name, &mut name_buf) {
                    Some(s) => s,
                    None => name_fallback.insert(normalize(&q.name.to_ascii())).as_str(),
                };
                let mut scratch = Trace {
                    name: String::new(),
                    qtype: String::new(),
                    client: IpAddr::from([0, 0, 0, 0]),
                    group: None,
                    steps: vec![],
                    decided_by: None,
                    tags: 0,
                };
                me.rebinding(&mut up, name, local, &rt, &mut scratch);
                let info = Arc::new(warren_dns_data::cache::AnswerInfo::from_message(&up));
                // Per-group verdict computed once here; cache hits then test a single bit.
                let verdict = (!info.is_empty()).then(|| me.inner.blocker.answer_verdict(&info));
                let body = if !me.inner.sandbox {
                    match rt
                        .cache
                        .insert_origin_owned(key, up, info.clone(), verdict, predicted)
                    {
                        Ok(hit) => FetchedBody::Cached(hit),
                        Err(up) => FetchedBody::Message(*up),
                    }
                } else {
                    FetchedBody::Message(up)
                };
                Ok(Arc::new(Fetched {
                    body,
                    label,
                    steps: scratch.steps,
                    info,
                    verdict,
                }))
            })
            .await;
        if joined && !self.inner.sandbox {
            warren_observability::metrics::global().upstream_coalesced();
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
        servers: Arc<[Upstream]>,
        local: bool,
        opts: FetchOpts,
        rt: Arc<Runtime>,
    ) {
        // Cheap pre-check; `run` dedups anyway if two refreshes race here.
        if self.defer_refresh(&rt, &opts) || self.inner.flights.in_flight(&opts.flight) {
            return;
        }
        let route = route.to_string();
        let me = self.clone();
        tokio::spawn(async move {
            let counters = rt.counters.clone();
            let (result, joined) = me
                .fetch_coalesced(key, &route, q, dnssec, cd, servers, local, opts, rt)
                .await;
            counters.refresh(&result, joined);
        });
    }

    fn defer_refresh(&self, rt: &Runtime, opts: &FetchOpts) -> bool {
        if opts.tier.as_ref().is_some_and(|t| t.outage())
            || rt.failures.active(&opts.flight).is_some()
        {
            self.inner
                .retry_counts
                .refresh_deferred
                .fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    fn start_predict_loop(&self) {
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
                let rt = me.inner.rt.load_full();
                rt.predictor.drain();
                if now >= next_pass {
                    let pc = rt.cfg.cache.predictive.clone();
                    if pc.enabled && rt.cfg.cache.enabled {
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
    async fn predict_pass(&self, rt: &Arc<Runtime>, pc: &warren_config::PredictiveConfig) -> usize {
        let t = warren_dns_data::cache::predict::now();
        let role = vrrp();
        if matches!(role.as_deref(), Some("FAULT" | "STOP")) || pc.max_qps == 0 || rt.tier.outage()
        {
            return 0;
        }
        let backup = role.as_deref() == Some("BACKUP");
        let qps = if backup { 1 } else { pc.max_qps };
        let limit = warren_dns_data::cache::predict::RateLimit::new(qps);
        let budget = u64::from(qps).saturating_mul(pc.interval_secs.max(1)) as usize;
        let candidates = rt.predictor.ranked(t, pc.min_count, budget, |key, demand| {
            rt.cache.predictions.score(key, demand)
        });
        let mut n = 0;
        for (key, ctx, _) in candidates {
            if rt.cache.ttl_left(&key).is_some_and(|l| l > pc.lead_secs) {
                continue;
            }
            if backup {
                // Don't queue behind a peer hint or delay promotion for a long pass.
                if !self.inner.standby_limit.try_take() {
                    break;
                }
            } else {
                while !limit.try_take() {
                    tokio::time::sleep(Duration::from_millis((1000 / u64::from(qps)).max(1))).await;
                }
            }
            if vrrp() != role || self.rt().generation != rt.generation || rt.tier.outage() {
                break;
            }
            n += usize::from(self.spawn_prediction(rt, key, ctx, backup));
        }
        n
    }

    fn spawn_prediction(
        &self,
        rt: &Arc<Runtime>,
        key: String,
        ctx: PredictCtx,
        backup: bool,
    ) -> bool {
        let flight = retry::identity(rt, &key, &ctx.route, &ctx.q, None);
        let opts = build_fetch_opts(rt, ctx.local, &ctx.route, None, None, flight);
        if self.defer_refresh(rt, &opts) {
            return false;
        }
        rt.counters.issued.fetch_add(1, Ordering::Relaxed);
        warren_dns_data::cache::predict::PREFETCHED.fetch_add(1, Ordering::Relaxed);
        let me = self.clone();
        let rt = rt.clone();
        tokio::spawn(async move {
            let role = vrrp();
            if matches!(role.as_deref(), Some("FAULT" | "STOP"))
                || backup != (role.as_deref() == Some("BACKUP"))
                || me.rt().generation != rt.generation
            {
                return;
            }
            let counters = rt.counters.clone();
            let (result, joined) = me
                .fetch_coalesced_origin(
                    key,
                    &ctx.route,
                    ctx.q,
                    ctx.dnssec,
                    false,
                    ctx.servers,
                    ctx.local,
                    opts,
                    rt,
                    true,
                )
                .await;
            counters.refresh(&result, joined);
        });
        true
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

    fn blocked_ttl(&self, rt: &Runtime, client: IpAddr, group: Option<&str>, name: &str) -> u32 {
        match rt.fixed_blocked_ttl {
            Some(t) => t,
            None => self.blocked_ttl_slow(rt, group, client, name),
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
        client: IpAddr,
        group: Option<&str>,
        name: &str,
        force_nxdomain: bool,
        ede_code: u16,
        ede_text: Option<&str>,
    ) -> Message {
        let ttl = self.blocked_ttl(rt, client, group, name);
        let (mode, custom_ips): (BlockResponseMode, &[IpAddr]) = if force_nxdomain {
            (BlockResponseMode::Nxdomain, &[])
        } else if let Some(g) = group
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
    pub fn adaptive_ttl(&self) -> &warren_dns_data::adaptive::Adaptive {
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
        meta: &mut CoreMeta,
    ) -> Option<Message> {
        let (fqdn, suffix) = warren_config::search_leak::leaked(name, sfx)?;
        meta.decide_if::<TRACE>(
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

enum SyncPipelineResult {
    Done(Outcome, CoreMeta),
    AnameFlatten {
        meta: CoreMeta,
        norm_client: IpAddr,
        zone: Arc<str>,
        owner: Name,
        target: Name,
        ttl: u32,
        qtype: RecordType,
    },
    CacheMiss {
        meta: CoreMeta,
        norm_client: IpAddr,
        plan: CacheMissPlan,
    },
}

enum AuthSyncOutcome {
    Pass,
    Done(Outcome),
    Stub {
        servers: Arc<[Upstream]>,
        route: String,
    },
    Aname {
        zone: Arc<str>,
        owner: Name,
        target: Name,
        ttl: u32,
        qtype: RecordType,
    },
}

enum CacheSyncOutcome {
    Hit(Outcome),
    Miss(CacheMissPlan),
}

struct CacheMissPlan {
    rt: Arc<Runtime>,
    key: String,
    route: String,
    q: Query,
    name: String,
    dnssec: bool,
    cd: bool,
    allow_ad: bool,
    servers: Arc<[Upstream]>,
    local: bool,
    fetch_opts: FetchOpts,
    filter: bool,
    group_hint: Option<(u64, usize)>,
}

#[inline]
fn build_fetch_opts(
    rt: &Runtime,
    local: bool,
    route: &str,
    pool: Option<&UpstreamPool>,
    ecs: Option<IpNet>,
    flight: Arc<str>,
) -> FetchOpts {
    if let Some(p) = pool {
        FetchOpts {
            flight,
            tier: Some(p.tier.clone()),
            strategy: p.strategy,
            timeout: p.timeout,
            fallbacks: Arc::clone(&p.fallback_servers),
            ecs,
        }
    } else {
        FetchOpts {
            flight,
            tier: (!local && route.is_empty()).then(|| rt.tier.clone()),
            strategy: None,
            timeout: Duration::from_millis(rt.cfg.upstream.timeout_ms),
            fallbacks: if !local && route.is_empty() {
                Arc::clone(&rt.fallback_upstreams)
            } else {
                Arc::clone(&EMPTY_UPSTREAMS)
            },
            ecs,
        }
    }
}

#[inline]
fn finish_edns(rt: &Runtime, client: IpAddr, req: &Message, out: Outcome) -> Outcome {
    if req
        .edns
        .as_ref()
        .is_some_and(|e| !e.options().as_ref().is_empty())
    {
        apply_edns_response_options(rt, client, req, out)
    } else {
        out
    }
}

async fn finish_with_post<const TRACE: bool>(
    rt: &Runtime,
    hot: &[Arc<dyn warren_observability::events::HotPlugin>],
    pq: &PQuery,
    norm_client: IpAddr,
    req: &Message,
    out: Outcome,
    mut meta: CoreMeta,
) -> (Outcome, CoreMeta) {
    let out = match out {
        out @ (Outcome::Respond(_) | Outcome::Cached(_)) => {
            let m = out.into_message().expect("not drop");
            let m = plugin_post::<TRACE>(hot, pq, m, req, &mut meta).await;
            Outcome::Respond(Box::new(m))
        }
        other => other,
    };
    (finish_edns(rt, norm_client, req, out), meta)
}

/// Record a post-resolution block (decision `cname` / `ip` feeds the metric action label).
fn answer_blocked<const TRACE: bool>(meta: &mut CoreMeta, b: warren_blocking::AnswerBlock) {
    use warren_blocking::AnswerBlock;
    match b {
        AnswerBlock::Cname {
            group,
            hop,
            target,
            rule,
            source,
        } => {
            meta.decide_if::<TRACE>(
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
            meta.decide_if::<TRACE>(
                Stage::Blocking,
                "ip",
                || Some(net),
                || Some(format!("answer {ip} (group {group})")),
            );
        }
    }
}

fn vrrp() -> Option<String> {
    warren_observability::metrics::global().current_vrrp_state()
}

/// What predictive prefetch needs to re-issue a query.
#[derive(Clone)]
struct PredictCtx {
    route: String,
    servers: Arc<[Upstream]>,
    q: Query,
    dnssec: bool,
    local: bool,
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
    (rt.cfg.blocking.firefox_canary && name == warren_blocking::FIREFOX_CANARY)
        || (rt.cfg.blocking.icloud_private_relay
            && warren_blocking::ICLOUD_PRIVATE_RELAY_DOMAINS.contains(&name))
}

fn answer_block_detail(b: &warren_blocking::AnswerBlock) -> String {
    match b {
        warren_blocking::AnswerBlock::Cname { target, rule, .. } => {
            format!("blocked cname {target} by {rule}")
        }
        warren_blocking::AnswerBlock::Ip { ip, net, .. } => {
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

fn make_cookie_payload(client_cookie: &[u8; 8], client_ip: IpAddr) -> [u8; 16] {
    let sc = server_cookie(client_cookie, client_ip);
    let mut payload = [0u8; 16];
    payload[..8].copy_from_slice(client_cookie);
    payload[8..16].copy_from_slice(&sc);
    payload
}

fn attach_cookie(resp: &mut Message, client_cookie: &[u8; 8], client_ip: IpAddr) {
    if let Some(edns) = resp.edns.as_mut() {
        let payload = make_cookie_payload(client_cookie, client_ip);
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, payload.to_vec()));
    }
}

fn req_wants_nsid(req: &Message) -> bool {
    req.edns
        .as_ref()
        .is_some_and(|e| e.options().get(EdnsCode::NSID).is_some())
}

fn attach_nsid_bytes(resp: &mut Message, nsid: &[u8]) {
    if let Some(edns) = resp.edns.as_mut()
        && let Ok(payload) = NSIDPayload::new(nsid.to_vec())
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
    mut out: Outcome,
) -> Outcome {
    let want_nsid = rt.nsid_bytes.as_ref().filter(|_| req_wants_nsid(req));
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
    match &mut out {
        Outcome::Cached(c) => {
            if let Some(nsid) = want_nsid {
                c.nsid = Some(Arc::clone(nsid));
            }
            if let Some(cc) = want_cookie {
                c.cookie = Some(make_cookie_payload(&cc, client));
            }
            out
        }
        Outcome::Respond(m) => {
            if let Some(nsid) = want_nsid {
                attach_nsid_bytes(m, nsid);
            }
            if let Some(cc) = want_cookie {
                attach_cookie(m, &cc, client);
            }
            out
        }
        Outcome::Drop | Outcome::Raw(_) => out,
    }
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
fn synth_ddr(req: &Message, q: &Query, tls: &warren_config::TlsConfig) -> Message {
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

/// Build a fixed-size [`LogRecord`] from [`CoreMeta`] and pipeline outcome (first 8 A/AAAA IPs).
#[inline]
fn log_record_for_meta(
    meta: &CoreMeta,
    client: IpAddr,
    out: &Outcome,
    qtype: u16,
    latency_us: u32,
) -> LogRecord {
    let mut answers = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 8];
    let mut answers_n = 0u8;
    let rcode = out.view().map(|m| {
        for a in m.answers.iter().filter_map(|r| r.data.ip_addr()).take(8) {
            answers[answers_n as usize] = a;
            answers_n += 1;
        }
        u16::from(m.metadata.response_code)
    });
    LogRecord {
        sink: 0,
        timestamp_ms: warren_observability::events::now_ms(),
        latency_us,
        qtype,
        rcode,
        client,
        stage: meta.decided_by,
        name: meta.name,
        decision: meta.decision,
        rule: meta.rule,
        group: meta.group.as_deref().map(Inline::new),
        answers_n,
        answers,
        tags: meta.tags,
    }
}

/// Plugin view of the query (cheap to clone into hooks).
#[derive(Clone)]
struct PQuery(warren_observability::events::PluginQuery);

#[derive(Debug, Clone, PartialEq, Eq)]
struct TopKey(String, RecordType);

trait KeyLike {
    fn key(&self) -> (&str, RecordType);
}

impl KeyLike for TopKey {
    fn key(&self) -> (&str, RecordType) {
        (&self.0, self.1)
    }
}

impl KeyLike for (&str, RecordType) {
    fn key(&self) -> (&str, RecordType) {
        *self
    }
}

impl Hash for TopKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl<'a> Borrow<dyn KeyLike + 'a> for TopKey {
    fn borrow(&self) -> &(dyn KeyLike + 'a) {
        self
    }
}

impl PartialEq for dyn KeyLike + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn KeyLike + '_ {}

impl Hash for dyn KeyLike + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

const TOP_QUEUE_CAP: usize = 4096;

#[derive(Clone, Copy)]
struct TopSample {
    name: Inline<255>,
    qtype: u16,
    client: IpAddr,
}

/// Bounded counter of recently queried `(name, qtype)` pairs. Keeps the last
/// client seen so `diff` can evaluate names in the right blocking group.
///
/// Hot-path [`TopNames::record`] pushes into a lock-free bounded queue with zero
/// heap allocation and zero mutex contention; the `HashMap` is drained lazily on
/// [`TopNames::top`] / [`TopNames::len`] (and opportunistically via non-blocking
/// `try_lock` when the queue exceeds 75% capacity).
pub struct TopNames {
    cap: usize,
    queue: ArrayQueue<TopSample>,
    inner: Mutex<HashMap<TopKey, (u64, IpAddr)>>,
}

impl Default for TopNames {
    fn default() -> Self {
        Self::with_capacity(5000)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TopEntry {
    pub name: String,
    pub qtype: String,
    pub count: u64,
    pub client: IpAddr,
}

impl TopNames {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            queue: ArrayQueue::new(TOP_QUEUE_CAP),
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn apply_sample(&self, m: &mut HashMap<TopKey, (u64, IpAddr)>, s: TopSample) {
        let name = s.name.as_str();
        if name.is_empty() {
            return;
        }
        let qtype = RecordType::from(s.qtype);
        let lookup: &(dyn KeyLike + '_) = &(name, qtype);
        if let Some(e) = m.get_mut(lookup) {
            e.0 += 1;
            e.1 = s.client;
            return;
        }
        m.insert(TopKey(name.to_string(), qtype), (1, s.client));
        if m.len() > self.cap * 2 {
            // Keep the top `cap` and halve their counts so old favourites decay.
            let mut v: Vec<_> = m.drain().collect();
            v.sort_by_key(|e| std::cmp::Reverse(e.1.0));
            v.truncate(self.cap);
            m.extend(v.into_iter().map(|(k, (c, ip))| (k, (c.div_ceil(2), ip))));
        }
    }

    fn drain_locked(&self, m: &mut HashMap<TopKey, (u64, IpAddr)>, limit: usize) {
        for _ in 0..limit {
            let Some(s) = self.queue.pop() else { break };
            self.apply_sample(m, s);
        }
    }

    #[cold]
    #[inline(never)]
    fn try_drain(&self) {
        if let Ok(mut m) = self.inner.try_lock() {
            self.drain_locked(&mut m, TOP_QUEUE_CAP);
        }
    }

    pub fn len(&self) -> usize {
        let mut m = self.inner.lock().unwrap();
        self.drain_locked(&mut m, TOP_QUEUE_CAP * 2);
        m.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn record(&self, name: &str, qtype: RecordType, client: IpAddr) {
        self.record_code(name, u16::from(qtype), client);
    }

    #[inline]
    pub fn record_code(&self, name: &str, qtype: u16, client: IpAddr) {
        if name.is_empty() {
            return;
        }
        let sample = TopSample {
            name: Inline::new(name),
            qtype,
            client,
        };
        if self.queue.push(sample).is_err() {
            // Queue full: try non-blocking drain once; drop under extreme contention.
            self.try_drain();
            let _ = self.queue.push(sample);
        } else if self.queue.len() >= (TOP_QUEUE_CAP * 3) / 4 {
            self.try_drain();
        }
    }

    /// Most queried first (ties by name for stable output).
    pub fn top(&self, n: usize) -> Vec<TopEntry> {
        let mut m = self.inner.lock().unwrap();
        self.drain_locked(&mut m, TOP_QUEUE_CAP * 2);
        let mut v: Vec<_> = m
            .iter()
            .map(|(TopKey(name, t), (c, ip))| TopEntry {
                name: name.clone(),
                qtype: t.to_string(),
                count: *c,
                client: *ip,
            })
            .collect();
        v.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.qtype.cmp(&b.qtype))
        });
        v.truncate(n);
        v
    }
}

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
    meta: &mut CoreMeta,
    name: &str,
    hook: &str,
    error: String,
    policy: warren_config::plugins::FailurePolicy,
    req: &Message,
) -> Option<Outcome> {
    use warren_config::plugins::FailurePolicy;
    match policy {
        FailurePolicy::FailOpen => {
            meta.step_if::<TRACE>(
                Stage::Plugin,
                "error_fail_open",
                || Some(plugin_rule(name, hook)),
                || Some(error),
            );
            None
        }
        FailurePolicy::FailClosed => {
            meta.decide_if::<TRACE>(
                Stage::Plugin,
                "servfail",
                || Some(plugin_rule(name, hook)),
                || Some(format!("fail_closed: {error}")),
            );
            Some(Outcome::Respond(Box::new(response_for(
                req,
                ResponseCode::ServFail,
            ))))
        }
    }
}

/// Final stage: `response.post` for every plugin in order.
async fn plugin_post<const TRACE: bool>(
    hot: &[Arc<dyn warren_observability::events::HotPlugin>],
    pq: &PQuery,
    mut m: Message,
    req: &Message,
    meta: &mut CoreMeta,
) -> Message {
    use warren_config::plugins::POST;
    use warren_observability::events::HotResult as Hot;
    let Some(q) = req.queries.first() else {
        return m;
    };
    for p in hot.iter().filter(|p| p.has_post()) {
        let view = to_plugin_response(&m);
        match p.post(&pq.0, &view).await {
            Hot::Skipped => {}
            Hot::Ok(None) => meta.step_if::<TRACE>(
                Stage::Plugin,
                "unchanged",
                || Some(plugin_rule(p.name(), POST)),
                || None,
            ),
            Hot::Ok(Some(r)) => match from_plugin_response(&m, q, &r, &m.answers) {
                Ok(mut new) => {
                    new.authorities = std::mem::take(&mut m.authorities);
                    new.additionals = std::mem::take(&mut m.additionals);
                    new.metadata.authoritative = m.metadata.authoritative;
                    let old_len = m.answers.len();
                    meta.step_if::<TRACE>(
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
                        meta,
                        p.name(),
                        POST,
                        format!("bad response: {e:#}"),
                        p.failure_policy(),
                        req,
                    ) {
                        return *r;
                    }
                }
            },
            Hot::Failed { error, policy } => {
                if let Some(Outcome::Respond(r)) =
                    plugin_failed::<TRACE>(meta, p.name(), POST, error, policy, req)
                {
                    return *r;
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

pub fn to_plugin_records(rs: &[Record]) -> Vec<warren_observability::events::PluginDnsRecord> {
    rs.iter()
        .map(|r| warren_observability::events::PluginDnsRecord {
            name: normalize(&r.name.to_ascii()),
            rtype: u16::from(r.record_type()),
            ttl: r.ttl,
            data: rdata_text(&r.data),
        })
        .collect()
}

fn to_plugin_response(m: &Message) -> warren_observability::events::PluginResponse {
    warren_observability::events::PluginResponse {
        rcode: u16::from(m.metadata.response_code),
        answers: to_plugin_records(&m.answers),
    }
}

/// Build a response from a plugin's records. Opaque types must match an `original` record.
fn from_plugin_response(
    req: &Message,
    q: &Query,
    r: &warren_observability::events::PluginResponse,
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
    async fn upstream_actions_follow_wire_rcodes_including_returned_servfail() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![format!("udp://{}", sock.local_addr().unwrap())];
        cfg.upstream.timeout_ms = 250;
        cfg.blocking.enabled = false;
        let r = Resolver::new(&cfg).unwrap();
        let client = "127.0.0.1".parse().unwrap();
        let before = upstream::diagnostics();
        for (name, code, action) in [
            ("broken.test.", ResponseCode::ServFail, "servfail"),
            ("missing.test.", ResponseCode::NXDomain, "nxdomain"),
            ("empty.test.", ResponseCode::NoError, "noerror"),
            ("refused.test.", ResponseCode::Refused, "servfail"),
        ] {
            let req = a_query(name, 42);
            let reply = async {
                let mut buf = [0; 4096];
                let (n, peer) =
                    tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let query = Message::from_vec(&buf[..n]).unwrap();
                let msg = response_for(&query, code);
                sock.send_to(&msg.to_vec().unwrap(), peer).await.unwrap();
            };
            let ((out, trace), ()) = tokio::join!(r.handle(client, &req), reply);
            let expected = if code == ResponseCode::Refused {
                ResponseCode::ServFail
            } else {
                code
            };
            assert_eq!(out.into_message().unwrap().metadata.response_code, expected);
            assert_eq!(trace.decided_by, Some(Stage::Upstream));
            assert_eq!(trace.steps.last().unwrap().decision, action);
        }

        // Keep the socket open but do not reply. Exercise the non-tracing path too.
        let bytes = a_query("silent.test.", 43).to_vec().unwrap();
        let wire = r.handle_bytes(client, &bytes).await.unwrap();
        assert_eq!(
            Message::from_vec(&wire).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );

        // A peer that closes its TCP connection is not a timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.upstream.servers = vec![format!("tcp://{}", listener.local_addr().unwrap())];
        let tcp = Resolver::new(&cfg).unwrap();
        let close = async {
            let (conn, _) = listener.accept().await.unwrap();
            drop(conn);
        };
        let (_, (out, trace)) = tokio::time::timeout(Duration::from_secs(2), async {
            let req = a_query("closed.test.", 44);
            tokio::join!(close, tcp.handle(client, &req))
        })
        .await
        .unwrap();
        assert_eq!(
            out.into_message().unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        assert_eq!(trace.steps.last().unwrap().decision, "servfail");
        let after = upstream::diagnostics();
        for reason in ["returned", "refused", "timeout", "transport"] {
            assert!(
                after["failures"][reason].as_u64().unwrap()
                    > before["failures"][reason].as_u64().unwrap(),
                "{reason}: {after}"
            );
        }
    }

    #[tokio::test]
    async fn predictive_prefetch_refreshes_expected_names() {
        let (up, count) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up];
        cfg.blocking.enabled = false;
        cfg.cache.predictive = warren_config::PredictiveConfig {
            enabled: true,
            interval_secs: 3600,
            lead_secs: 300,
            min_count: 3,
            max_qps: 100,
            max_names: 100,
            share_popularity: false,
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
        let rt = Arc::clone(&r.rt());
        let pc = rt.cfg.cache.predictive.clone();
        let metrics = warren_observability::metrics::global();
        for role in ["FAULT", "STOP"] {
            metrics.vrrp_state(role);
            assert_eq!(r.predict_pass(&rt, &pc).await, 0);
        }
        metrics.vrrp_state("BACKUP");
        // Cached entry has 60s left (< lead_secs): popular is refreshed, rare is below min_count.
        let before = warren_dns_data::cache::predict::prefetched_total();
        assert_eq!(r.predict_pass(&rt, &pc).await, 1);
        assert!(warren_dns_data::cache::predict::prefetched_total() > before);
        assert_eq!(r.predict_pass(&rt, &pc).await, 0, "no second standby token");
        for _ in 0..100 {
            if count.load(std::sync::atomic::Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
        // Hit on the predicted entry is attributed.
        let hits = warren_dns_data::cache::predict::hits_total();
        for _ in 0..100 {
            if r.cache().get("popular.test|A").is_some_and(|h| h.predicted) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, trace) = r.handle(client, &a_query("popular.test.", 10)).await;
        assert_eq!(trace.decided_by, Some(Stage::Cache));
        assert!(warren_dns_data::cache::predict::hits_total() > hits);
        assert_eq!(r.cache_diagnostics()["predictive_hits"], 1);
        metrics.vrrp_state("MASTER");
        assert_eq!(
            r.predict_pass(&rt, &pc).await,
            1,
            "promotion restores the normal budget"
        );
        // With a long lead time not needed (entry fresh beyond lead), nothing is refreshed.
        let pc2 = warren_config::PredictiveConfig {
            lead_secs: 10,
            ..pc
        };
        assert_eq!(r.predict_pass(&rt, &pc2).await, 0);

        // A new conditional forwarder owns the previously default-routed name.
        // A prediction learned before reload must not race the first new lookup.
        let (forwarder, _) = fixed_ip_upstream("203.0.113.42").await;
        cfg.forwarders.push(warren_config::ForwarderConfig {
            zone: "popular.test".into(),
            adguard: None,
            servers: vec![forwarder],
        });
        r.reload(&cfg).unwrap();
        let current = Arc::clone(&r.rt());
        assert_eq!(r.predict_pass(&current, &cfg.cache.predictive).await, 0);
        let (out, _) = r.handle(client, &a_query("popular.test.", 11)).await;
        assert_eq!(
            out.into_message().unwrap().answers[0].data,
            RData::A(A("203.0.113.42".parse().unwrap()))
        );
    }

    #[tokio::test]
    async fn predictive_exclusions_and_reload_do_not_retain_private_observations() {
        let (up, _) = counting_upstream().await;
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![up];
        cfg.cache.predictive.enabled = true;
        cfg.acl.allow = vec!["127.0.0.0/8".parse().unwrap()];
        cfg.stats.system.clients = vec!["127.0.0.2/32".parse().unwrap()];
        cfg.querylog.exclude_clients = vec!["127.0.0.3/32".parse().unwrap()];
        cfg.stats.system.domains = vec!["Health.Example.com.".into()];
        cfg.querylog.exclude_domains = vec!["secret.example.com".into()];
        let r = Resolver::new(&cfg).unwrap();
        for (ip, name) in [
            (1, "a.health.example.com"),
            (1, "a.secret.example.com"),
            (2, "b.example.com"),
            (3, "c.example.com"),
            (1, "ok.example.com"),
        ] {
            let (_, trace) = r
                .handle(
                    [127, 0, 0, ip].into(),
                    &a_query(&format!("{name}."), ip.into()),
                )
                .await;
            assert_eq!(trace.decided_by, Some(Stage::Upstream));
        }
        assert_eq!(r.rt().predictor.len(), 1);
        cfg.querylog
            .exclude_clients
            .push("127.0.0.1/32".parse().unwrap());
        r.reload(&cfg).unwrap();
        assert!(r.rt().predictor.is_empty());
        assert!(r.cache().ttl_left("ok.example.com|A").is_some());
    }

    #[tokio::test]
    async fn served_stale_diagnostics_filter_names_and_count_failed_refreshes() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![format!("udp://{}", sock.local_addr().unwrap())];
        cfg.upstream.timeout_ms = 100;
        cfg.querylog.enabled = true;
        cfg.acl.allow = vec!["127.0.0.0/8".parse().unwrap()];
        cfg.querylog.exclude_domains = vec!["secret.test".into()];
        cfg.querylog.exclude_clients = vec!["127.0.0.2/32".parse().unwrap()];
        cfg.cache.min_ttl = 0;
        let r = Resolver::new(&cfg).unwrap();
        let samples = [
            (1, "public.test"),
            (2, "private.test"),
            (1, "a.secret.test"),
        ];
        // Advance the same cache probe forwarded by the wire fast path, without sleeping for TTL expiry.
        for (ip, name) in samples {
            let req = a_query(name, 42);
            let mut reply = response_for(&req, ResponseCode::NoError);
            reply.add_answer(Record::from_rdata(
                req.queries[0].name.clone(),
                60,
                RData::A(A([203, 0, 113, 7].into())),
            ));
            let key = format!("{name}|A");
            let cache = r.cache();
            cache.insert(key.clone(), &reply);
            let hit = cache
                .get_at(&key, warren_dns_data::cache::predict::now() + 100)
                .unwrap();
            assert_eq!(hit.freshness, Freshness::Stale);
            let probe = PreCacheState::Hit {
                cache_ptr: Arc::as_ptr(&cache) as usize,
                hit,
            };
            assert!(matches!(
                r.handle_no_plugins_sync::<false>(
                    [127, 0, 0, ip].into(),
                    &req,
                    None,
                    None,
                    probe,
                    false
                ),
                SyncPipelineResult::Done(Outcome::Cached(_), _)
            ));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while r.cache_diagnostics()["refresh_failed"] != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let d = r.cache_diagnostics();
        assert_eq!(d["stale"], 3);
        assert_eq!(d["refresh_ok"], 0);
        assert!((120..=123).contains(&d["stale_age_sum_secs"].as_u64().unwrap()));
        let ages = d["stale_age"].as_array().unwrap();
        assert_eq!(
            ages.last().unwrap(),
            &serde_json::json!({"le_secs":null,"count":3})
        );
        for bucket in ages {
            assert_eq!(
                bucket["count"],
                if bucket["le_secs"].as_u64().is_some_and(|le| le < 40) {
                    0
                } else {
                    3
                }
            );
        }
        assert_eq!(
            d["top_stale"],
            serde_json::json!([{"name":"public.test","count":1}])
        );
        cfg.querylog.anonymize_client_ip = true;
        r.reload(&cfg).unwrap();
        assert_eq!(r.cache_diagnostics()["top_stale"], serde_json::json!([]));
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
        assert!(r.rt().predictor.is_empty());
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
        cfg.forwarders.push(warren_config::ForwarderConfig {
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
    async fn scoped_stubs_isolate_cold_flights_and_warm_wire_answers() {
        let (one, seen_one) = fixed_ip_upstream("10.0.0.1").await;
        let (two, seen_two) = fixed_ip_upstream("10.0.0.2").await;
        let (default, seen_default) = fixed_ip_upstream("203.0.113.3").await;
        let cfg = Config::from_jsonc(&format!(r#"{{
            "acl": {{"allow": ["127.0.0.0/8"]}},
            "upstream": {{"servers": ["{default}"]}},
            "zones": [
                {{"name":"stub.test", "kind":"stub", "clients":["127.0.0.1/32"], "primaries":["{}"]}},
                {{"name":"stub.test", "kind":"stub", "clients":["127.0.0.2/32"], "primaries":["{}"]}}
            ]
        }}"#, one.trim_start_matches("udp://"), two.trim_start_matches("udp://")), "stub.jsonc").unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let wire = a_query("host.stub.test.", 1).to_vec().unwrap();
        let query = async |client, expected: &str| {
            let reply = r
                .handle_bytes(IpAddr::from([127, 0, 0, client]), &wire)
                .await
                .unwrap();
            let msg = Message::from_vec(&reply).unwrap();
            assert_eq!(
                msg.answers[0].data,
                RData::A(A(expected.parse().unwrap())),
                "client {client}"
            );
        };
        tokio::join!(query(1, "10.0.0.1"), query(2, "10.0.0.2"));
        query(3, "203.0.113.3").await;
        query(1, "10.0.0.1").await;
        query(2, "10.0.0.2").await;
        query(3, "203.0.113.3").await;
        for seen in [seen_one, seen_two, seen_default] {
            assert_eq!(seen.lock().unwrap().len(), 1);
        }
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
        let parsed = warren_blocking::parse::parse(
            "shadow.example\n",
            warren_blocking::parse::Format::Domains,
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
        let metrics_text = warren_observability::metrics::global().render_basic(&[], "", 0);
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

    #[test]
    fn reload_rebuilds_recursor_on_new_field_changes_and_wires_dnscrypt_config() {
        let base_cfg = Config::from_jsonc(
            r#"{
                "upstream": {
                    "mode": "recursive",
                    "servers": [],
                    "recursor": {
                        "dnssec": true,
                        "ipv4_only": true,
                        "qname_minimization": "relaxed",
                        "case_randomization": false,
                        "opportunistic_encryption": true,
                        "reprime_interval_secs": 3600,
                        "max_outbound_qps": 0
                    }
                }
            }"#,
            "rec.jsonc",
        )
        .unwrap();
        let resolver = Resolver::new(&base_cfg).unwrap();
        let rec0 = resolver.recursor().expect("recursor active");

        // Unchanged recursor config reuses the existing LocalRecursor instance.
        resolver.reload(&base_cfg).unwrap();
        let rec_same = resolver.recursor().unwrap();
        assert!(Arc::ptr_eq(&rec0, &rec_same));

        // Changing any new RecursorConfig field rebuilds LocalRecursor.
        for mutate in [
            |c: &mut Config| {
                c.upstream.recursor.qname_minimization =
                    warren_config::QNameMinimizationMode::Strict;
            },
            |c: &mut Config| {
                c.upstream.recursor.case_randomization = true;
            },
            |c: &mut Config| {
                c.upstream.recursor.opportunistic_encryption = false;
            },
            |c: &mut Config| {
                c.upstream.recursor.reprime_interval_secs = 7200;
            },
            |c: &mut Config| {
                c.upstream.recursor.max_outbound_qps = 250;
            },
        ] {
            let mut next = base_cfg.clone();
            mutate(&mut next);
            let prev = resolver.recursor().unwrap();
            resolver.reload(&next).unwrap();
            let rebuilt = resolver.recursor().unwrap();
            assert!(!Arc::ptr_eq(&prev, &rebuilt));
            resolver.reload(&base_cfg).unwrap();
        }

        // DNSCrypt config & timeout_ms flow into servers, fallback_servers, pools, and forwarders.
        let resolver_stamp = warren_upstream::stamp::encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [7u8; 32],
            true,
            true,
            false,
        );
        let relay_stamp =
            warren_upstream::stamp::encode_dnscrypt_relay_stamp("1.2.3.4:443".parse().unwrap());
        let mut dnscrypt_cfg = Config::default();
        dnscrypt_cfg.upstream.timeout_ms = 2345;
        dnscrypt_cfg.upstream.servers = vec![resolver_stamp.clone()];
        dnscrypt_cfg.upstream.fallback_servers = vec![resolver_stamp.clone()];
        dnscrypt_cfg.upstream.dnscrypt.cert_refresh_secs = 7200;
        dnscrypt_cfg.upstream.pools.insert(
            "anon".into(),
            warren_config::UpstreamPoolConfig {
                servers: vec![resolver_stamp.clone()],
                fallback_servers: vec![resolver_stamp.clone()],
                strategy: None,
                timeout_ms: None,
            },
        );
        dnscrypt_cfg
            .forwarders
            .push(warren_config::ForwarderConfig {
                zone: "corp.example".into(),
                adguard: None,
                servers: vec![resolver_stamp],
            });
        let r = Resolver::new(&dnscrypt_cfg).unwrap();

        // Predictions capture parsed servers, so DNSCrypt-only changes must retire them.
        let direct = r.rt();
        dnscrypt_cfg.upstream.dnscrypt.relays = vec![relay_stamp.clone()];
        r.reload(&dnscrypt_cfg).unwrap();
        let relayed = r.rt();
        assert!(!Arc::ptr_eq(&direct.predictor, &relayed.predictor));

        dnscrypt_cfg.upstream.dnscrypt.require_anonymized = true;
        r.reload(&dnscrypt_cfg).unwrap();
        let rt = r.rt();
        assert!(!Arc::ptr_eq(&relayed.predictor, &rt.predictor));
        let check = |up: &Upstream| match up {
            Upstream::Stamp {
                dnscrypt,
                timeout_ms,
                ..
            } => {
                assert_eq!(*timeout_ms, 2345);
                assert!(dnscrypt.require_anonymized);
                assert_eq!(dnscrypt.cert_refresh_secs, 7200);
                assert_eq!(dnscrypt.relays, vec![relay_stamp.clone()]);
            }
            other => panic!("expected Upstream::Stamp, got {other:?}"),
        };
        check(&rt.upstreams[0]);
        check(&rt.fallback_upstreams[0]);
        check(&rt.pools["anon"].servers[0]);
        check(&rt.pools["anon"].fallback_servers[0]);
        check(&rt.forwarders[0].servers[0]);
    }

    #[tokio::test]
    async fn hosted_child_ds_uses_delegating_parent_in_client_view() {
        let cfg = Config::from_jsonc(r#"{
            "acl": {"allow": ["127.0.0.0/8"]},
            "upstream": {"servers": ["127.0.0.1:9"]},
            "views": [{"name":"corp", "clients":["127.0.0.1/32"]}],
            "zones": [
                {"name":"parent.test", "views":["corp"], "records":[
                    {"name":"child", "rtype":"NS", "value":"ns.child.parent.test."},
                    {"name":"child", "rtype":"DS", "value":"60485 13 2 2BB183AF5F22588179A53B0A98631FAD1A2921182BB183AF5F22588179A53B0A"}
                ]},
                {"name":"parent.test", "records":[
                    {"name":"child", "rtype":"NS", "value":"ns.child.parent.test."}
                ]},
                {"name":"child.parent.test", "records":[
                    {"name":"@", "rtype":"A", "value":"10.0.0.1"}
                ]}
            ]
        }"#, "ds.jsonc").unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let child = "child.parent.test.";
        let ds = query_of(child, RecordType::DS, 1);
        let corp = IpAddr::from([127, 0, 0, 1]);
        let (out, _) = r.handle(corp, &ds).await;
        let msg = out.into_message().unwrap();
        assert!(msg.metadata.authoritative);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].record_type(), RecordType::DS);
        let (out, _) = r.handle(IpAddr::from([127, 0, 0, 2]), &ds).await;
        let msg = out.into_message().unwrap();
        assert!(msg.metadata.authoritative && msg.answers.is_empty());
        assert_eq!(
            msg.authorities[0].name,
            Name::from_ascii("parent.test.").unwrap()
        );
        let (out, _) = r.handle(corp, &a_query(child, 2)).await;
        assert_eq!(
            out.into_message().unwrap().answers[0].record_type(),
            RecordType::A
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
                        {{ "name": "flat", "rtype": "ANAME", "ttl": 120, "value": "first.example.test." }},
                        {{ "name": "first", "rtype": "CNAME", "ttl": 80, "value": "second.example.test." }},
                        {{ "name": "second", "rtype": "CNAME", "ttl": 15, "value": "end.example.test." }},
                        {{ "name": "end", "rtype": "A", "ttl": 600, "value": "192.0.2.10" }},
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

        // A flattened address must not outlive any intermediate alias.
        let (out, _) = r
            .handle(pub_client, &a_query("flat.example.test.", 43))
            .await;
        let flat = out.into_message().unwrap();
        assert_eq!(flat.answers.len(), 1);
        assert_eq!(flat.answers[0].record_type(), RecordType::A);
        assert_eq!(flat.answers[0].ttl, 15);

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

    #[tokio::test]
    async fn sync_wire_fast_path_fresh_hit_cookie_nsid_and_fallbacks() {
        let (up, up_count) = counting_upstream().await;
        let cfg = Config::from_jsonc(
            &format!(
                r#"{{
                  "server": {{ "nsid": "fast-node", "dns_cookies": true }},
                  "acl": {{ "allow": ["127.0.0.0/8"] }},
                  "upstream": {{ "servers": ["{up}"] }},
                  "blocking": {{
                    "enabled": true,
                    "groups": [
                      {{ "name": "lan", "clients": ["127.0.0.0/8"], "block": ["blocked.test"] }}
                    ]
                  }},
                  "rewrites": [
                    {{ "name": "local.test", "answer": "10.0.0.9" }}
                  ]
                }}"#
            ),
            "sync-fast-path.jsonc",
        )
        .unwrap();
        let r = Resolver::new(&cfg).unwrap();
        let client: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Cold miss via `try_handle_bytes_sync` returns NeedsAsync without bumping cache misses.
        let q_plain = a_query("fast.test.", 100).to_vec().unwrap();
        assert!(matches!(
            r.try_handle_bytes_sync(&q_plain, client, Transport::Udp),
            SyncWireOutcome::NeedsAsync
        ));
        assert_eq!(r.cache().stats().misses, 0);

        // 2. Miss via `handle_bytes_meta` bumps misses EXACTLY ONCE and populates cache.
        let miss_resp = r.handle_bytes_meta(&q_plain, client).await.unwrap();
        assert_eq!(r.cache().stats().misses, 1);
        assert_eq!(up_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        let m_miss = Message::from_vec(&miss_resp.bytes).unwrap();
        assert_eq!(m_miss.metadata.id, 100);
        assert_eq!(m_miss.answers.len(), 1);

        // 3. Fresh cache hit via `try_handle_bytes_sync` (plain query).
        let SyncWireOutcome::Done(Some(fast_plain)) =
            r.try_handle_bytes_sync(&q_plain, client, Transport::Udp)
        else {
            panic!("expected synchronous cache hit for plain query");
        };
        assert_eq!(fast_plain.client_udp_max, 512);
        assert!(fast_plain.min_ttl > 0);
        let m_fast = Message::from_vec(&fast_plain.bytes).unwrap();
        assert_eq!(m_fast.metadata.id, 100);
        assert!(m_fast.edns.is_none());
        assert_eq!(r.cache().stats().hits, 1);

        // 4. Fresh cache hit with EDNS0 Cookie + NSID + custom UDP payload + AD=1.
        let cc = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut q_opts = a_query("FAST.TEST.", 202);
        q_opts.metadata.authentic_data = true;
        let mut e = Edns::new();
        e.set_max_payload(1400);
        e.options_mut()
            .insert(EdnsOption::NSID(NSIDPayload::new(vec![]).unwrap()));
        e.options_mut().insert(EdnsOption::Unknown(10, cc.to_vec()));
        q_opts.set_edns(e);
        let q_opts_bytes = q_opts.to_vec().unwrap();

        let SyncWireOutcome::Done(Some(fast_opts)) =
            r.try_handle_bytes_sync(&q_opts_bytes, client, Transport::Udp)
        else {
            panic!("expected synchronous cache hit for EDNS0 Cookie+NSID query");
        };
        assert_eq!(fast_opts.client_udp_max, 1400);
        let m_opts = Message::from_vec(&fast_opts.bytes).unwrap();
        assert_eq!(m_opts.metadata.id, 202);
        let opt = m_opts.edns.as_ref().expect("OPT present");
        let Some(EdnsOption::NSID(nsid)) = opt.options().get(EdnsCode::NSID) else {
            panic!("expected NSID option on fast-path cache hit");
        };
        assert_eq!(nsid.as_ref(), b"fast-node");
        let Some(EdnsOption::Unknown(10, cookie)) = opt.options().get(EdnsCode::Cookie) else {
            panic!("expected Cookie option on fast-path cache hit");
        };
        assert_eq!(cookie.len(), 16);
        assert_eq!(&cookie[..8], &cc);
        assert_eq!(&cookie[8..16], &server_cookie(&cc, client));

        // 5. `handle()` preserves `Outcome::Cached` (no `c.message()` fallback) when attaching NSID + Cookie.
        let (out_cached, tr_cached) = r.handle(client, &q_opts).await;
        assert_eq!(tr_cached.decided_by, Some(Stage::Cache));
        let Outcome::Cached(ref cached) = out_cached else {
            panic!("expected Outcome::Cached with NSID+Cookie attached directly");
        };
        assert_eq!(cached.nsid.as_deref(), Some(b"fast-node".as_slice()));
        assert!(cached.cookie.is_some());
        let wire_from_cached = out_cached.to_wire().unwrap();
        let decoded_wire = Message::from_vec(&wire_from_cached).unwrap();
        let decoded_msg = out_cached.into_message().unwrap();
        assert_eq!(
            decoded_wire
                .edns
                .as_ref()
                .and_then(|e| e.options().get(EdnsCode::Cookie)),
            decoded_msg
                .edns
                .as_ref()
                .and_then(|e| e.options().get(EdnsCode::Cookie))
        );

        // 6. Malformed cookie -> NeedsAsync, slow path answers FORMERR.
        let mut q_bad_cookie = a_query("fast.test.", 303);
        let mut e_bad = Edns::new();
        e_bad
            .options_mut()
            .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
        q_bad_cookie.set_edns(e_bad);
        let q_bad_bytes = q_bad_cookie.to_vec().unwrap();
        assert!(matches!(
            r.try_handle_bytes_sync(&q_bad_bytes, client, Transport::Udp),
            SyncWireOutcome::NeedsAsync
        ));
        let bad_resp =
            Message::from_vec(&r.handle_bytes(client, &q_bad_bytes).await.unwrap()).unwrap();
        assert_eq!(bad_resp.metadata.response_code, ResponseCode::FormErr);

        // 7. Rewrite and blocked names fall back cleanly to NeedsAsync.
        let q_rw = a_query("local.test.", 404).to_vec().unwrap();
        assert!(matches!(
            r.try_handle_bytes_sync(&q_rw, client, Transport::Udp),
            SyncWireOutcome::NeedsAsync
        ));
        let q_blk = a_query("blocked.test.", 405).to_vec().unwrap();
        assert!(matches!(
            r.try_handle_bytes_sync(&q_blk, client, Transport::Udp),
            SyncWireOutcome::NeedsAsync
        ));

        // 8. TopNames recorded fast.test via lock-free queue and drains on `top()`.
        let top = r.top_names().top(5);
        assert!(
            top.iter().any(|e| e.name == "fast.test" && e.count >= 4),
            "expected fast.test in top_names, got {top:?}"
        );
    }

    #[test]
    fn top_names_lockfree_queue_drains_and_decays() {
        let top = TopNames::with_capacity(4);
        let c: IpAddr = "127.0.0.1".parse().unwrap();
        top.record("", RecordType::A, c);
        assert!(top.is_empty());

        for _ in 0..5000 {
            top.record("hot.example", RecordType::A, c);
        }
        for _ in 0..1000 {
            top.record("warm.example", RecordType::AAAA, c);
        }
        for i in 0..30 {
            top.record(&format!("cold-{i}.example"), RecordType::A, c);
        }
        let entries = top.top(3);
        assert_eq!(entries[0].name, "hot.example");
        assert_eq!(entries[0].qtype, "A");
        assert_eq!(entries[1].name, "warm.example");
        assert_eq!(entries[1].qtype, "AAAA");
        assert!(top.len() <= 8);
    }

    #[test]
    fn cache_policy_hash_tracks_resolution_fields_only() {
        let base = Config::default();
        let h0 = cache_policy_hash(&base);
        assert_eq!(h0, cache_policy_hash(&base));

        // Non-resolution persistence/metadata tweaks keep the same policy hash.
        let mut same = base.clone();
        same.cache.persist = !same.cache.persist;
        same.cache.persist_interval_secs = 999;
        same.server.nsid = Some("node-1".into());
        assert_eq!(cache_policy_hash(&same), h0);

        // Changing any resolution-affecting field changes the fingerprint.
        let mut c = base.clone();
        c.upstream.servers = vec!["udp://127.0.0.1:5353".into()];
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.upstream.fallback_servers = vec!["udp://127.0.0.1:5354".into()];
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.upstream.bootstrap_servers = vec!["1.1.1.1".into()];
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.upstream.strategy = UpstreamStrategy::StrictOrder;
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.rebinding.enabled = !c.rebinding.enabled;
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.cache.max_ttl += 1;
        assert_ne!(cache_policy_hash(&c), h0);

        let mut c = base.clone();
        c.upstream.dnssec_check.enabled = !c.upstream.dnssec_check.enabled;
        assert_ne!(cache_policy_hash(&c), h0);
    }

    #[test]
    fn reload_retires_cache_on_upstream_change_and_sandbox_isolates_cache() {
        let mut cfg = Config::default();
        cfg.upstream.servers = vec!["udp://127.0.0.1:9".into()];
        cfg.cache.enabled = true;
        let r = Resolver::new(&cfg).unwrap();
        let gen1 = r.rt().generation;

        // Populate the live cache directly.
        let mut ans = Message::response(1, OpCode::Query);
        let qn = Name::from_ascii("isolated.test.").unwrap();
        ans.add_query(Query::query(qn.clone(), RecordType::A));
        ans.add_answer(Record::from_rdata(
            qn,
            120,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
        ));
        r.cache().insert("isolated.test|A".into(), &ans);
        assert_eq!(r.cache().stats().entries, 1);

        // Sandbox must use a fresh isolated cache and never share the live Arc<Cache>.
        let sb = r.sandbox(&cfg).unwrap();
        assert!(!Arc::ptr_eq(&r.cache(), &sb.cache()));
        assert_eq!(sb.cache().stats().entries, 0);
        assert!(sb.cache().get("isolated.test|A").is_none());
        assert_eq!(r.cache().stats().hits, 0);
        assert_eq!(r.cache().stats().misses, 0);

        // Unchanged policy preserves the cache Arc while bumping runtime generation.
        r.reload(&cfg).unwrap();
        let gen2 = r.rt().generation;
        assert_eq!(gen2, gen1 + 1);
        assert_eq!(r.cache().stats().entries, 1);

        // Changing upstream.servers retires the cache immediately.
        let mut cfg2 = cfg.clone();
        cfg2.upstream.servers = vec!["udp://127.0.0.1:10".into()];
        r.reload(&cfg2).unwrap();
        assert_eq!(r.rt().generation, gen2 + 1);
        assert_eq!(r.cache().stats().entries, 0);
        assert_ne!(r.cache_policy_hash(), cache_policy_hash(&cfg));
    }

    #[tokio::test]
    async fn acl_allow_enforced_before_update_notify_and_transfer() {
        let mut cfg = Config::default();
        cfg.acl.allow = vec!["10.0.0.0/8".parse().unwrap()];
        cfg.zones.push(warren_config::ZoneConfig {
            name: "acltest.example.".into(),
            kind: warren_config::ZoneKind::Primary,
            enabled: true,
            default_ttl: 300,
            file: None,
            soa: None,
            records: vec![warren_config::ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.1".into(),
            }],
            allow_transfer: vec![warren_config::ZoneAclEntry {
                cidr: Some("0.0.0.0/0".into()),
                tsig_key: None,
            }],
            allow_update: vec![warren_config::ZoneAclEntry {
                cidr: Some("0.0.0.0/0".into()),
                tsig_key: None,
            }],
            also_notify: vec![],
            primaries: vec![],
            primary_tsig: None,
            dnssec: Default::default(),
            views: vec![],
            clients: vec![],
        });
        let r = Resolver::new(&cfg).unwrap();
        let disallowed = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let allowed = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));

        // AXFR/IXFR: disallowed IP dropped before zone/TSIG handling; allowed IP succeeds.
        let mut axfr = Message::query();
        axfr.metadata.id = 10;
        axfr.add_query(Query::query(
            Name::from_ascii("acltest.example.").unwrap(),
            RecordType::AXFR,
        ));
        let axfr_raw = axfr.to_vec().unwrap();
        assert!(
            r.handle_transfer(disallowed, &axfr_raw).is_none(),
            "AXFR from client outside acl.allow must be dropped"
        );
        assert!(
            r.handle_transfer(allowed, &axfr_raw).is_some(),
            "AXFR from client inside acl.allow should proceed"
        );

        // UPDATE: disallowed IP dropped before update dispatch.
        let mut upd = Message::query();
        upd.metadata.id = 11;
        upd.metadata.op_code = OpCode::Update;
        upd.add_query(Query::query(
            Name::from_ascii("acltest.example.").unwrap(),
            RecordType::SOA,
        ));
        let upd_raw = upd.to_vec().unwrap();
        assert!(
            r.handle_bytes(disallowed, &upd_raw).await.is_none(),
            "UPDATE from client outside acl.allow must be dropped"
        );
        assert!(
            r.handle_bytes(allowed, &upd_raw).await.is_some(),
            "UPDATE from client inside acl.allow should be processed"
        );

        // NOTIFY: disallowed IP dropped before notify dispatch.
        let mut ntfy = Message::query();
        ntfy.metadata.id = 12;
        ntfy.metadata.op_code = OpCode::Notify;
        ntfy.add_query(Query::query(
            Name::from_ascii("acltest.example.").unwrap(),
            RecordType::SOA,
        ));
        let ntfy_raw = ntfy.to_vec().unwrap();
        assert!(
            r.handle_bytes(disallowed, &ntfy_raw).await.is_none(),
            "NOTIFY from client outside acl.allow must be dropped"
        );
        assert!(
            r.handle_bytes(allowed, &ntfy_raw).await.is_some(),
            "NOTIFY from client inside acl.allow should be processed"
        );
    }
}
