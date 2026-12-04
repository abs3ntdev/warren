//! The resolution pipeline. Each request flows through ordered stages; every
//! stage appends a [`TraceStep`] so `explain` can show exactly who decided.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::Serialize;

use crate::blocking::{BlockDecision, Blocker};
use crate::cache::{self, Cache, Freshness};
use crate::config::Config;
use crate::rewrite::{
    RewriteRule, RewriteStore, RewriteTarget, STATIC_PROVIDER, in_zone, normalize,
};
use crate::temp_rules::{TempAction, TempRules};
use crate::upstream::{self, Upstream};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Acl,
    TempRules,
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
}

pub struct CachedAnswer {
    pub hit: crate::cache::CacheHit,
    pub id: u16,
    pub rd: bool,
}

impl CachedAnswer {
    pub fn message(&self) -> Message {
        let mut m = self.hit.message();
        m.metadata.id = self.id;
        m.metadata.recursion_desired = self.rd;
        m
    }
}

impl Outcome {
    /// Owned response message (materializes cache hits). `None` for `Drop`.
    pub fn into_message(self) -> Option<Message> {
        match self {
            Outcome::Drop => None,
            Outcome::Respond(m) => Some(m),
            Outcome::Cached(c) => Some(c.message()),
        }
    }

    /// Response code and answer records without copying for cache hits (TTLs not clamped).
    pub fn view(&self) -> Option<&Message> {
        match self {
            Outcome::Drop => None,
            Outcome::Respond(m) => Some(m),
            Outcome::Cached(c) => Some(c.hit.stored()),
        }
    }

    /// Wire response. Cache hits are copied and patched in place.
    pub fn to_wire(&self) -> Option<Vec<u8>> {
        match self {
            Outcome::Drop => None,
            Outcome::Respond(m) => m.to_vec().ok(),
            Outcome::Cached(c) => Some(c.hit.to_wire(c.id, c.rd)),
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

/// Config-derived parts swapped atomically on reload.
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
}

impl Runtime {
    /// The client's view: first view whose `clients` contains it (empty `clients` = any).
    fn view_for(&self, client: IpAddr) -> Option<&crate::config::ViewConfig> {
        self.views
            .iter()
            .find(|v| v.clients.is_empty() || v.clients.iter().any(|n| n.contains(&client)))
    }

    fn new(cfg: &Config, cache: Arc<Cache>) -> Result<Self> {
        upstream::set_idle_timeout(Duration::from_millis(cfg.upstream.idle_timeout_ms));
        upstream::score::configure(&cfg.upstream);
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
        Ok(Self {
            cfg: cfg.clone(),
            cache,
            acl: cfg.acl.allow.clone(),
            deny: cfg.acl.deny.clone(),
            upstreams: parse(&cfg.upstream.servers)?,
            fallback_upstreams: parse(&cfg.upstream.fallback_servers)?,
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
        })
    }
}

struct Inner {
    rt: RwLock<Arc<Runtime>>,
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
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // 100.64.0.0/10 (CGNAT / Tailscale)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

/// Answer for a PTR rewrite: the PTR record for PTR/ANY questions, NODATA otherwise.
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

impl Resolver {
    pub fn new(cfg: &Config) -> Result<Self> {
        let rewrites = RewriteStore::default();
        let me = Self {
            inner: Arc::new(Inner {
                rt: RwLock::new(Arc::new(Runtime::new(
                    cfg,
                    Arc::new(Cache::new(&cfg.cache)),
                )?)),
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
        let views: Vec<(&str, &[String])> = cfg
            .views
            .iter()
            .map(|v| (v.name.as_str(), v.providers.as_slice()))
            .collect();
        self.inner.rewrites.configure(cfg.rewrite.dedupe, &views);
        self.inner.rewrites.sink(STATIC_PROVIDER).publish(rules);
    }

    /// Apply a new config (does not rebind listeners).
    /// Cache policy/capacity changes start a cold cache with reset cache counters.
    /// Unchanged cache policy keeps warm entries. Requests, refreshes and persistence
    /// already using an older runtime may finish against its retired cache, but cannot
    /// populate the new generation.
    pub fn reload(&self, cfg: &Config) -> Result<()> {
        let current = self.rt();
        let cache = if current.cache.matches_policy(&cfg.cache) {
            current.cache.clone()
        } else {
            Arc::new(Cache::new(&cfg.cache))
        };
        let rt = Runtime::new(cfg, cache)?;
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
        *self.inner.rt.write().unwrap() = Arc::new(rt);
        Ok(())
    }

    pub fn config(&self) -> Config {
        self.rt().cfg.clone()
    }

    fn rt(&self) -> Arc<Runtime> {
        self.inner.rt.read().unwrap().clone()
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
    pub fn temp_rules(&self) -> &TempRules {
        &self.inner.temp
    }
    pub fn top_names(&self) -> &crate::snapshot::TopNames {
        &self.inner.top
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
        self.handle_with(IpAddr::from([127, 0, 0, 1]), &req, false)
            .await
            .0
            .into_message()
            .context("dropped")
    }

    /// Detached resolver for `cfg` that shares nothing mutable with `self`:
    /// copies the live dynamic rewrites (non-static providers), downloaded lists
    /// and temp rules. It reads the live cache but never writes it, never
    /// prefetches and does not count queries.
    pub fn sandbox(&self, cfg: &Config) -> Result<Resolver> {
        let rewrites = self.inner.rewrites.detached_copy();
        let blocker = Blocker::new(&cfg.blocking);
        blocker.copy_lists_from(&self.inner.blocker);
        let me = Self {
            inner: Arc::new(Inner {
                // Read-only view of the live cache so both sides of a diff see the same upstream answers.
                rt: RwLock::new(Arc::new(Runtime::new(cfg, self.cache())?)),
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
        if let Some(action) = self.inner.ratelimit.check(client) {
            return crate::ratelimit::respond(action, bytes, stream);
        }
        self.handle_bytes(client, bytes).await
    }

    /// Handle a raw wire request (the unlimited query path).
    pub async fn handle_bytes(&self, client: IpAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_vec(bytes).ok()?;
        let t0 = std::time::Instant::now();
        let (out, trace) = self.handle(client, &req).await;
        let elapsed = t0.elapsed();
        crate::metrics::global().query(&trace, elapsed);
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
        wire
    }

    /// Run the full pipeline for one request.
    pub async fn handle(&self, client: IpAddr, req: &Message) -> (Outcome, Trace) {
        self.handle_with(client, req, true).await
    }

    /// Pipeline with plugins on or off (off for plugin `dns.resolve` lookups).
    async fn handle_with(&self, client: IpAddr, req: &Message, plugins: bool) -> (Outcome, Trace) {
        let hot = if plugins {
            self.inner.hot.get()
        } else {
            Arc::new(vec![])
        };
        let (out, mut trace, pq) = self.handle_core(client, req, &hot).await;
        match (out, pq) {
            (out @ (Outcome::Respond(_) | Outcome::Cached(_)), Some(pq)) if !hot.is_empty() => {
                let m = out.into_message().expect("not drop");
                let m = plugin_post(&hot, &pq, m, req, &mut trace).await;
                (Outcome::Respond(m), trace)
            }
            (out, _) => (out, trace),
        }
    }

    async fn handle_core(
        &self,
        client: IpAddr,
        req: &Message,
        hot: &[Arc<crate::plugins::runtime::Loaded>],
    ) -> (Outcome, Trace, Option<PQuery>) {
        let rt = self.rt();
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
        };

        // 1. ACL / ANY / malformed.
        let client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        if !rt.acl.iter().any(|n| n.contains(&client)) {
            trace.decide(
                Stage::Acl,
                "drop",
                None,
                Some("client not in acl.allow".into()),
            );
            return (Outcome::Drop, trace, None);
        }
        if !rt.deny.is_empty() && rt.deny.iter().any(|n| n.contains(&client)) {
            trace.decide(Stage::Acl, "drop", None, Some("client in acl.deny".into()));
            return (Outcome::Drop, trace, None);
        }
        let Some(q) = q else {
            trace.decide(Stage::Acl, "drop", None, Some("no question".into()));
            return (Outcome::Drop, trace, None);
        };
        if req.metadata.message_type != MessageType::Query
            || req.metadata.op_code != OpCode::Query
            || req.queries.len() != 1
        {
            trace.decide(
                Stage::Acl,
                "drop",
                None,
                Some("malformed or unsupported opcode".into()),
            );
            return (Outcome::Drop, trace, None);
        }
        if rt.cfg.acl.drop_any && q.query_type == RecordType::ANY {
            trace.decide(Stage::Acl, "drop", None, Some("ANY query".into()));
            return (Outcome::Drop, trace, None);
        }
        trace.step(Stage::Acl, "pass", None, None);
        let group_early = self.inner.blocker.group_for(client);
        // Query view for plugins (built only when hot plugins exist).
        let pq = (!hot.is_empty()).then(|| {
            PQuery(crate::plugins::hot::Query {
                name: trace.name.clone(),
                qtype: u16::from(q.query_type),
                client: client.to_string(),
                group: group_early.clone(),
            })
        });

        // 1b. request.filter.
        if let Some(pq) = &pq {
            for p in hot.iter().filter_map(|l| l.hot()) {
                use crate::plugins::hot::{Hot, ex::request_filter::FilterAction as F};
                match p.filter(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(F::Allow) => trace.step(
                        Stage::Plugin,
                        "allow",
                        Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                        None,
                    ),
                    Hot::Ok(F::Drop) => {
                        trace.decide(
                            Stage::Plugin,
                            "drop",
                            Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            None,
                        );
                        return (Outcome::Drop, trace, None);
                    }
                    Hot::Ok(F::Refuse) => {
                        trace.decide(
                            Stage::Plugin,
                            "refused",
                            Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            None,
                        );
                        return (
                            Outcome::Respond(response_for(req, ResponseCode::Refused)),
                            trace,
                            None,
                        );
                    }
                    Hot::Ok(F::Rcode(c)) => {
                        let rc = <ResponseCode as From<u16>>::from(c);
                        trace.decide(
                            Stage::Plugin,
                            &rc.to_string().to_lowercase(),
                            Some(plugin_rule(p.name(), crate::plugins::hot::FILTER)),
                            None,
                        );
                        return (Outcome::Respond(response_for(req, rc)), trace, None);
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) = plugin_failed(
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
        if !self.inner.sandbox {
            self.inner.top.record(&name, q.query_type, client);
        }
        let group = group_early;
        trace.group = group.clone();

        // 2. Temporary rules.
        let mut temp_allow = false;
        if let Some(r) = self
            .inner
            .temp
            .lookup_client(&name, group.as_deref(), Some(client))
        {
            match r.action {
                TempAction::Block => {
                    trace.decide(
                        Stage::TempRules,
                        "nxdomain",
                        Some(format!("#{} block {}", r.id, r.domain)),
                        None,
                    );
                    return (
                        Outcome::Respond(self.nxdomain_blocked(req, &q, &rt, &trace)),
                        trace,
                        pq,
                    );
                }
                TempAction::Allow => {
                    temp_allow = true;
                    trace.step(
                        Stage::TempRules,
                        "allow",
                        Some(format!("#{} allow {}", r.id, r.domain)),
                        Some("blocking skipped".into()),
                    );
                }
            }
        }

        // 3. Rewrites.
        // Rewrite answers are never cached, so view-dependent answers need no cache-key change.
        let mut local = false;
        let view = rt.view_for(client).map(|v| crate::rewrite::ViewCtx {
            name: &v.name,
            providers: (!v.providers.is_empty()).then_some(v.providers.as_slice()),
        });
        if let Some(v) = view {
            trace.step(Stage::Rewrite, "view", Some(v.name.to_string()), None);
        }
        match self.inner.rewrites.lookup_view(&name, view) {
            Some(m) => match &m.target {
                RewriteTarget::Answer { ips, ttl } => {
                    let resp = self.synth(req, &q, ips, *ttl);
                    let mut detail = ips
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    if let Some(v) = &m.view {
                        detail.push_str(&format!(" (view {v})"));
                    }
                    trace.decide(
                        Stage::Rewrite,
                        "answer",
                        Some(format!("{}:{}", m.provider, m.rule.pattern)),
                        Some(detail),
                    );
                    return (Outcome::Respond(resp), trace, pq);
                }
                RewriteTarget::Upstream => {
                    // PTR rules sit in the index as upstream placeholders (cold side table).
                    if let Some(p) = self.inner.rewrites.ptr_for(&m.provider, &m.rule.pattern) {
                        let resp = synth_ptr(req, &q, &p.name, p.ttl);
                        trace.decide(
                            Stage::Rewrite,
                            "answer",
                            Some(format!("{}:{}", m.provider, m.rule.pattern)),
                            Some(format!("PTR {}", p.name)),
                        );
                        return (Outcome::Respond(resp), trace, pq);
                    }
                    trace.step(
                        Stage::Rewrite,
                        "upstream",
                        Some(format!("{}:{}", m.provider, m.rule.pattern)),
                        None,
                    );
                }
            },
            None => trace.step(Stage::Rewrite, "pass", None, None),
        }

        // 3b. request.resolve.
        if let Some(pq) = &pq {
            for p in hot.iter().filter_map(|l| l.hot()) {
                use crate::plugins::hot::{Hot, ex::request_resolve::ResolveAction as R};
                match p.resolve(&pq.0).await {
                    Hot::Skipped => {}
                    Hot::Ok(R::Pass) => trace.step(
                        Stage::Plugin,
                        "pass",
                        Some(plugin_rule(p.name(), crate::plugins::hot::RESOLVE)),
                        None,
                    ),
                    Hot::Ok(R::Answer(r)) => {
                        let rule = plugin_rule(p.name(), crate::plugins::hot::RESOLVE);
                        match from_plugin_response(req, &q, &r, &[]) {
                            Ok(m) => {
                                let detail = m
                                    .answers
                                    .iter()
                                    .map(|a| a.data.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",");
                                trace.decide(Stage::Plugin, "answer", Some(rule), Some(detail));
                                return (Outcome::Respond(m), trace, Some(pq.clone()));
                            }
                            Err(e) => {
                                if let Some(r) = plugin_failed(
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
                        }
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) = plugin_failed(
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

        // 3c. Search-domain leaks (`search_leaks.answer`, opt-in).
        if let Some(sfx) = &rt.leak_answer
            && let Some(m) = self.leak_answer(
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

        // 4. Conditional forwarders.
        let mut servers = &rt.upstreams;
        let mut route = "";
        if let Some(f) = rt
            .forwarders
            .iter()
            .find(|f| f.matches(&name, q.query_type))
            .filter(|f| f.adguard.is_none() || !f.servers.is_empty())
        {
            servers = &f.servers;
            route = &f.route;
            local = true;
            trace.step(
                Stage::Forwarder,
                "forward",
                Some(f.zone.clone()),
                Some(
                    f.servers
                        .iter()
                        .map(|s| s.label())
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            );
        } else {
            trace.step(Stage::Forwarder, "pass", None, None);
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
                    Hot::Ok(B::Pass) => trace.step(Stage::Plugin, "pass", Some(rule()), None),
                    Hot::Ok(B::Allow) => {
                        trace.step(
                            Stage::Plugin,
                            "allow",
                            Some(rule()),
                            Some("built-in blocking skipped".into()),
                        );
                        plugin_allow = true;
                        break;
                    }
                    Hot::Ok(B::Block) => {
                        trace.decide(
                            Stage::Plugin,
                            "nxdomain",
                            Some(rule()),
                            group.as_ref().map(|g| format!("group {g}")),
                        );
                        return (
                            Outcome::Respond(self.nxdomain_blocked(req, &q, &rt, &trace)),
                            trace,
                            Some(pq.clone()),
                        );
                    }
                    Hot::Failed { error, policy } => {
                        if let Some(r) = plugin_failed(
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
            if let Some(g) = group.as_deref() {
                let active = self.inner.blocker.active_schedules(g);
                if !active.is_empty() {
                    trace.step(
                        Stage::Blocking,
                        "schedule",
                        Some(active.join(",")),
                        Some(format!("active schedules (group {g})")),
                    );
                }
            }
            match self.inner.blocker.check(group.as_deref(), &name) {
                BlockDecision::Blocked {
                    rule,
                    source,
                    group,
                } => {
                    trace.decide(
                        Stage::Blocking,
                        "nxdomain",
                        Some(rule),
                        Some(format!("{source} (group {group})")),
                    );
                    return (
                        Outcome::Respond(self.nxdomain_blocked(req, &q, &rt, &trace)),
                        trace,
                        pq,
                    );
                }
                BlockDecision::Allowed { rule, group } => trace.step(
                    Stage::Blocking,
                    "allow",
                    Some(rule),
                    Some(format!("group {group}")),
                ),
                BlockDecision::Pass { group } => trace.step(
                    Stage::Blocking,
                    "pass",
                    None,
                    Some(format!("group {group}")),
                ),
                BlockDecision::NotApplicable => {
                    trace.step(Stage::Blocking, "pass", None, Some("no group".into()))
                }
            }
        }

        // 6. Cache, then upstream. DO and non-DO answers are cached separately.
        let dnssec = dnssec_ok(req);
        let key = cache_key(&name, &q, dnssec);
        if rt.cfg.cache.predictive.enabled && !self.inner.sandbox {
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
                    servers.clone(),
                    local,
                    rt.clone(),
                );
            }
            if filter
                && let Some(b) =
                    self.inner
                        .blocker
                        .check_answer(group.as_deref(), &hit.info, hit.verdict)
            {
                trace.step(Stage::Cache, label, None, None);
                answer_blocked(&mut trace, b);
                return (
                    Outcome::Respond(self.nxdomain_blocked(req, &q, &rt, &trace)),
                    trace,
                    pq,
                );
            }
            trace.decide(Stage::Cache, label, None, None);
            let ans = CachedAnswer {
                hit,
                id: req.metadata.id,
                rd: req.metadata.recursion_desired,
            };
            return (Outcome::Cached(Box::new(ans)), trace, pq);
        }
        trace.step(Stage::Cache, "miss", None, None);

        let (res, joined) = self
            .fetch_coalesced(
                key,
                route,
                q.clone(),
                dnssec,
                servers.clone(),
                local,
                rt.clone(),
            )
            .await;
        match res {
            Ok(f) => {
                let f = Arc::unwrap_or_clone(f);
                trace.decide(
                    Stage::Upstream,
                    &f.msg.metadata.response_code.to_string().to_lowercase(),
                    Some(f.label),
                    joined.then(|| "coalesced".into()),
                );
                // Rebinding runs after the upstream decision so `decided_by` stays Upstream.
                let decided = trace.decided_by;
                trace.steps.extend(f.steps);
                trace.decided_by = decided;
                if filter
                    && let Some(b) =
                        self.inner
                            .blocker
                            .check_answer(group.as_deref(), &f.info, f.verdict)
                {
                    answer_blocked(&mut trace, b);
                    return (
                        Outcome::Respond(self.nxdomain_blocked(req, &q, &rt, &trace)),
                        trace,
                        pq,
                    );
                }
                let up = f.msg;
                let mut resp = response_for(req, up.metadata.response_code);
                resp.metadata.authentic_data = up.metadata.authentic_data;
                resp.answers = up.answers;
                resp.authorities = up.authorities;
                resp.additionals = up.additionals;
                (Outcome::Respond(resp), trace, pq)
            }
            Err(e) => {
                trace.decide(Stage::Upstream, "servfail", None, Some(e.to_string()));
                (
                    Outcome::Respond(response_for(req, ResponseCode::ServFail)),
                    trace,
                    pq,
                )
            }
        }
    }

    async fn fetch(
        &self,
        q: &Query,
        dnssec: bool,
        servers: &[Upstream],
        default_route: bool,
        rt: &Runtime,
    ) -> Result<(Message, String)> {
        let mut up_req = Message::query();
        up_req.metadata.recursion_desired = true;
        up_req.add_query(q.clone());
        let mut e = Edns::new();
        e.set_max_payload(1232);
        e.set_dnssec_ok(dnssec);
        up_req.set_edns(e);
        let timeout = Duration::from_millis(rt.cfg.upstream.timeout_ms);
        match upstream::race(servers, &up_req, timeout).await {
            Err(_) if default_route && !rt.fallback_upstreams.is_empty() => {
                upstream::race(&rt.fallback_upstreams, &up_req, timeout).await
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
        servers: Vec<Upstream>,
        local: bool,
        rt: Arc<Runtime>,
    ) -> (Flight, bool) {
        self.fetch_coalesced_origin(key, route, q, dnssec, servers, local, rt, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_coalesced_origin(
        &self,
        key: String,
        route: &str,
        q: Query,
        dnssec: bool,
        servers: Vec<Upstream>,
        local: bool,
        rt: Arc<Runtime>,
        predicted: bool,
    ) -> (Flight, bool) {
        let me = self.clone();
        let fkey = format!("{key}@{route}");
        let default_route = !local && route.is_empty();
        let (res, joined) = self
            .inner
            .flights
            .run(fkey, move || async move {
                let (mut up, label) = me
                    .fetch(&q, dnssec, &servers, default_route, &rt)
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
        servers: Vec<Upstream>,
        local: bool,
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
                .fetch_coalesced(key, &route, q, dnssec, servers, local, rt)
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

    /// Background loop: every `interval_secs`, refresh names expected in the current or next
    /// hour-of-week whose cache entry is missing or expires within `lead_secs`. Rate limited.
    /// Holds only a weak handle so a dropped resolver ends the loop.
    async fn predict_loop(self) {
        let weak = Arc::downgrade(&self.inner);
        drop(self);
        loop {
            let interval = {
                let Some(inner) = weak.upgrade() else { return };
                let me = Resolver { inner };
                let rt = me.rt();
                let pc = rt.cfg.cache.predictive.clone();
                if pc.enabled {
                    me.predict_pass(&rt, &pc).await;
                }
                Duration::from_secs(pc.interval_secs.max(1))
            };
            tokio::time::sleep(interval).await;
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
            let me = self.clone();
            let rt = rt.clone();
            tokio::spawn(async move {
                let _ = me
                    .fetch_coalesced_origin(
                        key, &ctx.route, ctx.q, ctx.dnssec, servers, ctx.local, rt, true,
                    )
                    .await;
            });
        }
        n
    }

    /// 7. Strip private addresses from public answers.
    fn rebinding(&self, m: &mut Message, name: &str, local: bool, rt: &Runtime, trace: &mut Trace) {
        if !rt.cfg.rebinding.enabled || local {
            return;
        }
        if let Some(d) = rt.private_domains.iter().find(|d| in_zone(name, d)) {
            trace.step(Stage::Rebinding, "exempt", Some(d.clone()), None);
            return;
        }
        let before = m.answers.len();
        let mut stripped = vec![];
        m.answers.retain(|r| match r.data.ip_addr() {
            Some(ip) if is_private(ip) => {
                stripped.push(ip.to_string());
                false
            }
            _ => true,
        });
        if m.answers.len() != before {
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

    /// NXDOMAIN for a blocked name. TTL: `blocking.nxdomain_ttl`, a group's `blocked_ttl`, raised
    /// by `adaptive_ttl` for retry storms (group and client from the trace). Out of line so the
    /// lookup path's code is unchanged; without those options the TTL is one field read.
    #[inline(never)]
    fn nxdomain_blocked(&self, req: &Message, q: &Query, rt: &Runtime, trace: &Trace) -> Message {
        let ttl = match rt.fixed_blocked_ttl {
            Some(t) => t,
            None => {
                let c = match trace.client {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(trace.client),
                    c => c,
                };
                self.blocked_ttl_slow(rt, trace.group.as_deref(), c, &trace.name)
            }
        };
        self.nxdomain(req, q, ttl)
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
    fn leak_answer(
        &self,
        req: &Message,
        q: &Query,
        name: &str,
        sfx: &[String],
        ttl: u32,
        trace: &mut Trace,
    ) -> Option<Message> {
        let (fqdn, suffix) = crate::search_leak::leaked(name, sfx)?;
        trace.decide(
            Stage::Rewrite,
            "nxdomain",
            Some(format!("search_leak:{suffix}")),
            Some(format!("{fqdn} + search suffix .{suffix}")),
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

/// Record a post-resolution block (decision `cname` / `ip` feeds the metric action label).
fn answer_blocked(trace: &mut Trace, b: crate::blocking::AnswerBlock) {
    use crate::blocking::AnswerBlock;
    match b {
        AnswerBlock::Cname {
            group,
            hop,
            target,
            rule,
            source,
        } => {
            trace.decide(
                Stage::Blocking,
                "cname",
                Some(rule),
                Some(format!(
                    "cname hop {hop} {target}: {source} (group {group})"
                )),
            );
        }
        AnswerBlock::Ip { group, ip, net } => {
            trace.decide(
                Stage::Blocking,
                "ip",
                Some(net),
                Some(format!("answer {ip} (group {group})")),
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

/// Cache key: `name|qtype`, plus `|CLASS` for non-IN and `|do` for DNSSEC OK queries.
fn cache_key(name: &str, q: &Query, dnssec: bool) -> String {
    let mut k = cache::key(name, q.query_type);
    if q.query_class != hickory_proto::rr::DNSClass::IN {
        k.push('|');
        k.push_str(&q.query_class.to_string());
    }
    if dnssec {
        k.push_str("|do");
    }
    k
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
fn plugin_failed(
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
            trace.step(
                Stage::Plugin,
                "error_fail_open",
                Some(plugin_rule(name, hook)),
                Some(error),
            );
            None
        }
        FailurePolicy::FailClosed => {
            trace.decide(
                Stage::Plugin,
                "servfail",
                Some(plugin_rule(name, hook)),
                Some(format!("fail_closed: {error}")),
            );
            Some(Outcome::Respond(response_for(req, ResponseCode::ServFail)))
        }
    }
}

/// Final stage: `response.post` for every plugin in order.
async fn plugin_post(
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
            Hot::Ok(None) => trace.step(
                Stage::Plugin,
                "unchanged",
                Some(plugin_rule(p.name(), POST)),
                None,
            ),
            Hot::Ok(Some(r)) => match from_plugin_response(&m, &q, &r, &m.answers) {
                Ok(mut new) => {
                    new.authorities = std::mem::take(&mut m.authorities);
                    new.additionals = std::mem::take(&mut m.additionals);
                    new.metadata.authoritative = m.metadata.authoritative;
                    let detail = format!(
                        "rcode {}, {} -> {} answers",
                        new.metadata.response_code,
                        m.answers.len(),
                        new.answers.len()
                    );
                    trace.step(
                        Stage::Plugin,
                        "modified",
                        Some(plugin_rule(p.name(), POST)),
                        Some(detail),
                    );
                    m = new;
                }
                Err(e) => {
                    if let Some(Outcome::Respond(r)) = plugin_failed(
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
                    plugin_failed(trace, p.name(), POST, error, policy, req)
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
            "100.64.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(p.parse().unwrap()), "{p}");
        }
        for p in ["1.1.1.1", "2606:4700::1111", "100.128.0.1"] {
            assert!(!is_private(p.parse().unwrap()), "{p}");
        }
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
}
