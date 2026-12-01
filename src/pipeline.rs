//! The resolution pipeline. Each request flows through ordered stages; every
//! stage appends a [`TraceStep`] so `explain` can show exactly who decided.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Result;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use serde::Serialize;

use crate::blocking::{BlockDecision, Blocker};
use crate::cache::{self, Cache, Freshness};
use crate::config::Config;
use crate::rewrite::{RewriteRule, RewriteStore, RewriteTarget, STATIC_PROVIDER, in_zone, normalize};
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
        self.steps.push(TraceStep { stage, decision: decision.into(), rule, detail });
    }
    fn decide(&mut self, stage: Stage, decision: &str, rule: Option<String>, detail: Option<String>) {
        self.step(stage, decision, rule, detail);
        self.decided_by = Some(stage);
    }
}

pub enum Outcome {
    /// Silently drop (ACL, ANY, malformed).
    Drop,
    Respond(Message),
}

struct Forwarder {
    zone: String,
    servers: Vec<Upstream>,
}

/// Config-derived parts swapped atomically on reload.
struct Runtime {
    cfg: Config,
    acl: Vec<IpNet>,
    upstreams: Vec<Upstream>,
    forwarders: Vec<Forwarder>,
    private_domains: Vec<String>,
}

impl Runtime {
    fn new(cfg: &Config) -> Result<Self> {
        let parse = |v: &[String]| v.iter().map(|s| Upstream::parse(s)).collect::<Result<Vec<_>>>();
        let mut forwarders = cfg
            .forwarders
            .iter()
            .map(|f| Ok(Forwarder { zone: normalize(&f.zone), servers: parse(&f.servers)? }))
            .collect::<Result<Vec<_>>>()?;
        // Most specific zone first.
        forwarders.sort_by_key(|f| std::cmp::Reverse(f.zone.len()));
        Ok(Self {
            cfg: cfg.clone(),
            acl: cfg.acl.allow.clone(),
            upstreams: parse(&cfg.upstream.servers)?,
            forwarders,
            private_domains: cfg.rebinding.private_domains.iter().map(|d| normalize(d)).collect(),
        })
    }
}

struct Inner {
    rt: RwLock<Arc<Runtime>>,
    rewrites: RewriteStore,
    blocker: Blocker,
    cache: Arc<Cache>,
    temp: TempRules,
    refreshing: Mutex<HashSet<String>>,
    /// Recently queried `name|qtype` counts (feeds `diff` and cache warming).
    top: crate::snapshot::TopNames,
    /// Sandbox resolvers (used by `diff`) never cache, prefetch, count or emit metrics.
    sandbox: bool,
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
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

fn soa_record(zone: &Name, ttl: u32) -> Record {
    let soa = SOA::new(
        Name::from_ascii("splitdns.invalid.").unwrap(),
        Name::from_ascii("hostmaster.splitdns.invalid.").unwrap(),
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
        m.set_edns(e);
    }
    m
}

impl Resolver {
    pub fn new(cfg: &Config) -> Result<Self> {
        let rewrites = RewriteStore::default();
        let me = Self {
            inner: Arc::new(Inner {
                rt: RwLock::new(Arc::new(Runtime::new(cfg)?)),
                blocker: Blocker::new(&cfg.blocking),
                cache: Arc::new(Cache::new(&cfg.cache)),
                temp: TempRules::default(),
                refreshing: Mutex::new(HashSet::new()),
                rewrites,
                top: Default::default(),
                sandbox: false,
            }),
        };
        me.publish_static(cfg);
        Ok(me)
    }

    fn publish_static(&self, cfg: &Config) {
        // Static rules are published synchronously so they are live before the first query.
        let rules: Vec<RewriteRule> = cfg.rewrites.iter().map(RewriteRule::from_config).collect();
        self.inner.rewrites.sink(STATIC_PROVIDER).publish(rules);
    }

    /// Apply a new config (does not rebind listeners).
    pub fn reload(&self, cfg: &Config) -> Result<()> {
        let rt = Runtime::new(cfg)?;
        self.publish_static(cfg);
        self.inner.blocker.set_groups(&cfg.blocking.groups);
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
    pub fn cache(&self) -> &Cache {
        &self.inner.cache
    }
    pub fn temp_rules(&self) -> &TempRules {
        &self.inner.temp
    }
    pub fn top_names(&self) -> &crate::snapshot::TopNames {
        &self.inner.top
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
                rt: RwLock::new(Arc::new(Runtime::new(cfg)?)),
                blocker,
                // Read-only view of the live cache so both sides of a diff see the same upstream answers.
                cache: self.inner.cache.clone(),
                temp: self.inner.temp.detached_copy(),
                refreshing: Mutex::new(HashSet::new()),
                rewrites,
                top: Default::default(),
                sandbox: true,
            }),
        };
        me.publish_static(cfg);
        Ok(me)
    }

    /// Handle a raw wire request.
    pub async fn handle_bytes(&self, client: IpAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_vec(bytes).ok()?;
        let t0 = std::time::Instant::now();
        let (out, trace) = self.handle(client, &req).await;
        crate::metrics::global().query(&trace, t0.elapsed());
        match out {
            Outcome::Drop => None,
            Outcome::Respond(m) => m.to_vec().ok(),
        }
    }

    /// Run the full pipeline for one request.
    pub async fn handle(&self, client: IpAddr, req: &Message) -> (Outcome, Trace) {
        let rt = self.rt();
        let q = req.queries.first().cloned();
        let mut trace = Trace {
            name: q.as_ref().map(|q| normalize(&q.name.to_ascii())).unwrap_or_default(),
            qtype: q.as_ref().map(|q| q.query_type.to_string()).unwrap_or_default(),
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
            trace.decide(Stage::Acl, "drop", None, Some("client not in acl.allow".into()));
            return (Outcome::Drop, trace);
        }
        let Some(q) = q else {
            trace.decide(Stage::Acl, "drop", None, Some("no question".into()));
            return (Outcome::Drop, trace);
        };
        if req.metadata.message_type != MessageType::Query || req.metadata.op_code != OpCode::Query || req.queries.len() != 1 {
            trace.decide(Stage::Acl, "drop", None, Some("malformed or unsupported opcode".into()));
            return (Outcome::Drop, trace);
        }
        if rt.cfg.acl.drop_any && q.query_type == RecordType::ANY {
            trace.decide(Stage::Acl, "drop", None, Some("ANY query".into()));
            return (Outcome::Drop, trace);
        }
        trace.step(Stage::Acl, "pass", None, None);

        let name = trace.name.clone();
        if !self.inner.sandbox {
            self.inner.top.record(&name, q.query_type, client);
        }
        let group = self.inner.blocker.group_for(client);
        trace.group = group.clone();

        // 2. Temporary rules.
        let mut temp_allow = false;
        if let Some(r) = self.inner.temp.lookup(&name, group.as_deref()) {
            match r.action {
                TempAction::Block => {
                    trace.decide(Stage::TempRules, "nxdomain", Some(format!("#{} block {}", r.id, r.domain)), None);
                    return (Outcome::Respond(self.nxdomain(req, &q, rt.cfg.blocking.nxdomain_ttl)), trace);
                }
                TempAction::Allow => {
                    temp_allow = true;
                    trace.step(Stage::TempRules, "allow", Some(format!("#{} allow {}", r.id, r.domain)), Some("blocking skipped".into()));
                }
            }
        }

        // 3. Rewrites.
        let mut local = false;
        match self.inner.rewrites.lookup(&name) {
            Some(m) => match &m.rule.target {
                RewriteTarget::Answer { ips, ttl } => {
                    let resp = self.synth(req, &q, ips, *ttl);
                    trace.decide(
                        Stage::Rewrite,
                        "answer",
                        Some(format!("{}:{}", m.provider, m.rule.pattern)),
                        Some(ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")),
                    );
                    return (Outcome::Respond(resp), trace);
                }
                RewriteTarget::Upstream => {
                    trace.step(Stage::Rewrite, "upstream", Some(format!("{}:{}", m.provider, m.rule.pattern)), None);
                }
            },
            None => trace.step(Stage::Rewrite, "pass", None, None),
        }

        // 4. Conditional forwarders.
        let mut servers = &rt.upstreams;
        if let Some(f) = rt.forwarders.iter().find(|f| in_zone(&name, &f.zone)) {
            servers = &f.servers;
            local = true;
            trace.step(Stage::Forwarder, "forward", Some(f.zone.clone()), Some(f.servers.iter().map(|s| s.label()).collect::<Vec<_>>().join(",")));
        } else {
            trace.step(Stage::Forwarder, "pass", None, None);
        }

        // 5. Blocking (local zones are never blocked).
        if rt.cfg.blocking.enabled && !temp_allow && !local {
            match self.inner.blocker.check(group.as_deref(), &name) {
                BlockDecision::Blocked { rule, source, group } => {
                    trace.decide(Stage::Blocking, "nxdomain", Some(rule), Some(format!("{source} (group {group})")));
                    return (Outcome::Respond(self.nxdomain(req, &q, rt.cfg.blocking.nxdomain_ttl)), trace);
                }
                BlockDecision::Allowed { rule, group } => trace.step(Stage::Blocking, "allow", Some(rule), Some(format!("group {group}"))),
                BlockDecision::Pass { group } => trace.step(Stage::Blocking, "pass", None, Some(format!("group {group}"))),
                BlockDecision::NotApplicable => trace.step(Stage::Blocking, "pass", None, Some("no group".into())),
            }
        }

        // 6. Cache, then upstream.
        let key = cache::key(&name, q.query_type);
        if let Some(hit) = self.inner.cache.get(&key) {
            let label = match hit.freshness {
                Freshness::Fresh => "hit",
                Freshness::Prefetch => "hit_prefetch",
                Freshness::Stale => "stale",
            };
            if hit.freshness != Freshness::Fresh && !self.inner.sandbox {
                self.spawn_refresh(key.clone(), q.clone(), servers.clone(), local, rt.clone());
            }
            trace.decide(Stage::Cache, label, None, None);
            let mut resp = hit.message;
            resp.metadata.id = req.metadata.id;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            return (Outcome::Respond(resp), trace);
        }
        trace.step(Stage::Cache, "miss", None, None);

        match self.fetch(&q, servers, &rt).await {
            Ok((mut up, label)) => {
                trace.decide(Stage::Upstream, &up.metadata.response_code.to_string().to_lowercase(), Some(label), None);
                self.rebinding(&mut up, &name, local, &rt, &mut trace);
                if !self.inner.sandbox {
                    self.inner.cache.insert(key, &up);
                }
                let mut resp = response_for(req, up.metadata.response_code);
                resp.metadata.authentic_data = up.metadata.authentic_data;
                resp.answers = up.answers;
                resp.authorities = up.authorities;
                resp.additionals = up.additionals;
                (Outcome::Respond(resp), trace)
            }
            Err(e) => {
                trace.decide(Stage::Upstream, "servfail", None, Some(format!("{e:#}")));
                (Outcome::Respond(response_for(req, ResponseCode::ServFail)), trace)
            }
        }
    }

    async fn fetch(&self, q: &Query, servers: &[Upstream], rt: &Runtime) -> Result<(Message, String)> {
        let mut up_req = Message::query();
        up_req.metadata.recursion_desired = true;
        up_req.add_query(q.clone());
        let mut e = Edns::new();
        e.set_max_payload(1232);
        up_req.set_edns(e);
        upstream::race(servers, &up_req, Duration::from_millis(rt.cfg.upstream.timeout_ms)).await
    }

    fn spawn_refresh(&self, key: String, q: Query, servers: Vec<Upstream>, local: bool, rt: Arc<Runtime>) {
        if !self.inner.refreshing.lock().unwrap().insert(key.clone()) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            if let Ok((mut up, _)) = me.fetch(&q, &servers, &rt).await {
                let name = normalize(&q.name.to_ascii());
                let mut scratch = Trace { name: name.clone(), qtype: String::new(), client: IpAddr::from([0, 0, 0, 0]), group: None, steps: vec![], decided_by: None };
                me.rebinding(&mut up, &name, local, &rt, &mut scratch);
                me.inner.cache.insert(key.clone(), &up);
            }
            me.inner.refreshing.lock().unwrap().remove(&key);
        });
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

    fn nxdomain(&self, req: &Message, q: &Query, ttl: u32) -> Message {
        let mut m = response_for(req, ResponseCode::NXDomain);
        m.add_authority(soa_record(&q.name, ttl));
        m
    }

    /// Resolve `name` as if `client` asked, returning the trace and answers.
    pub async fn explain(&self, name: &str, qtype: RecordType, client: IpAddr) -> Result<Explain> {
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(Name::from_ascii(format!("{}.", normalize(name)))?, qtype));
        let (out, trace) = self.handle(client, &req).await;
        let (rcode, answers) = match out {
            Outcome::Drop => ("DROPPED".to_string(), vec![]),
            Outcome::Respond(m) => (m.metadata.response_code.to_string(), m.answers.iter().map(|r| r.to_string()).collect()),
        };
        Ok(Explain { trace, rcode, answers })
    }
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
        for p in ["10.1.2.3", "192.168.0.1", "172.16.0.1", "127.0.0.1", "100.64.1.1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(is_private(p.parse().unwrap()), "{p}");
        }
        for p in ["1.1.1.1", "2606:4700::1111", "100.128.0.1"] {
            assert!(!is_private(p.parse().unwrap()), "{p}");
        }
    }
}
