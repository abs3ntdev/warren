//! Split-DNS rewrite rules and the pluggable `RewriteProvider` interface.
//!
//! Providers (static config now, Pangolin and Docker in phase 2) publish full rule
//! snapshots into a shared [`RewriteStore`]. Lookups pick the most specific rule:
//! exact name > longer wildcard > shorter wildcard. Ties go to the provider
//! registered first (static config is always first).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwap;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};

use warren_config::{RewriteAction, RewriteConfig};

pub use warren_config::{in_zone, normalize, suffixes};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum RewriteTarget {
    Answer { ips: Vec<IpAddr>, ttl: u32 },
    Upstream,
}

/// Non-A/AAAA static record data (`cname`, `txt`, `mx`, `srv`, `ptr`, `caa`) for a rewrite rule.
/// Stored in the cold side table (like [`PtrRule`]) so [`RewriteRule`] and [`Index`] keep their
/// exact hot-path layout and zero overhead when unused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichRecords {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txt: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mx: Vec<warren_config::MxRecordConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv: Vec<warren_config::SrvRecordConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa: Vec<warren_config::CaaRecordConfig>,
    pub ttl: u32,
}

impl RichRecords {
    pub fn from_config(c: &RewriteConfig) -> Option<Self> {
        if !c.has_rich_records() {
            return None;
        }
        Some(Self {
            cname: c.cname.as_deref().map(normalize),
            txt: c.txt.clone(),
            mx: c.mx.clone(),
            srv: c.srv.clone(),
            ptr: c.ptr.as_deref().map(normalize),
            caa: c.caa.clone(),
            ttl: c.ttl.unwrap_or(300),
        })
    }
}

/// A PTR answer for a reverse name (`in-addr.arpa` / `ip6.arpa`), published by plugins with
/// `hooks.rules.ptr` ([`reverse_rules`]). Kept out of [`RewriteTarget`] so the lookup hot path
/// is unchanged: the index holds an `Upstream` placeholder for `pattern` and the PTR target
/// lives in the cold side table, read only when an upstream rule matched.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PtrRule {
    pub pattern: String,
    /// Target name, no trailing dot.
    pub name: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RewriteRule {
    /// Pattern as written: `host.example.com` or `*.example.com`.
    pub pattern: String,
    pub target: RewriteTarget,
    /// Split-horizon scoping (empty = every client, `target` answers).
    #[serde(default, skip_serializing_if = "ViewSpec::is_empty")]
    pub view: ViewSpec,
}

/// Which client views a rule applies to and per-view answers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ViewSpec {
    /// Views the rule applies in; empty = all clients (including clients in no view).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<String>,
    /// Per-view answer IPs overriding `target` (answer rules only).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub answers: BTreeMap<String, Vec<IpAddr>>,
}

impl ViewSpec {
    pub fn is_empty(&self) -> bool {
        self.views.is_empty() && self.answers.is_empty()
    }
}

/// The client's view for a lookup: its name and the providers allowed in it (`None` = all).
#[derive(Debug, Clone, Copy)]
pub struct ViewCtx<'a> {
    pub name: &'a str,
    pub providers: Option<&'a [String]>,
}

impl RewriteRule {
    pub fn from_config(c: &RewriteConfig) -> Self {
        let target = match c.action.unwrap_or(RewriteAction::Answer) {
            RewriteAction::Upstream => RewriteTarget::Upstream,
            RewriteAction::Answer => RewriteTarget::Answer {
                ips: c.answer.as_ref().map(|a| a.to_vec()).unwrap_or_default(),
                ttl: c.ttl.unwrap_or(300),
            },
        };
        let mut view = ViewSpec {
            views: c.views.clone(),
            answers: BTreeMap::new(),
        };
        let mut rule = Self {
            pattern: normalize(&c.name),
            target,
            view: ViewSpec::default(),
        };
        if let (Some(answers), RewriteTarget::Answer { ips, .. }) = (&c.answers, &mut rule.target) {
            for (v, a) in answers {
                if v == warren_config::DEFAULT_VIEW && ips.is_empty() {
                    *ips = a.to_vec();
                } else {
                    view.answers.insert(v.clone(), a.to_vec());
                }
            }
        }
        rule.view = view;
        rule
    }

    /// The target for `view`, or `None` if the rule does not apply there.
    pub fn target_for(&self, view: Option<&str>) -> Option<RewriteTarget> {
        self.target_ref_for(view).map(RewriteTargetRef::to_owned)
    }

    /// Borrowed equivalent of [`Self::target_for`] (zero `Vec<IpAddr>` clones).
    pub fn target_ref_for<'a>(&'a self, view: Option<&str>) -> Option<RewriteTargetRef<'a>> {
        if self.view.is_empty() {
            return Some(match &self.target {
                RewriteTarget::Answer { ips, ttl } => RewriteTargetRef::Answer {
                    ips: ips.as_slice(),
                    ttl: *ttl,
                },
                RewriteTarget::Upstream => RewriteTargetRef::Upstream,
            });
        }
        if !self.view.views.is_empty()
            && !view.is_some_and(|v| self.view.views.iter().any(|x| x == v))
        {
            return None;
        }
        match (&self.target, view.and_then(|v| self.view.answers.get(v))) {
            (RewriteTarget::Answer { ttl, .. }, Some(ips)) => Some(RewriteTargetRef::Answer {
                ips: ips.as_slice(),
                ttl: *ttl,
            }),
            // No answer for this view and no default: let less specific rules / upstream decide.
            (RewriteTarget::Answer { ips, .. }, None)
                if ips.is_empty() && !self.view.answers.is_empty() =>
            {
                None
            }
            (RewriteTarget::Answer { ips, ttl }, _) => Some(RewriteTargetRef::Answer {
                ips: ips.as_slice(),
                ttl: *ttl,
            }),
            (RewriteTarget::Upstream, _) => Some(RewriteTargetRef::Upstream),
        }
    }
}

/// Borrowed target of a matched rewrite rule (zero `Vec<IpAddr>` clones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteTargetRef<'a> {
    Answer { ips: &'a [IpAddr], ttl: u32 },
    Upstream,
}

impl RewriteTargetRef<'_> {
    pub fn to_owned(self) -> RewriteTarget {
        match self {
            Self::Answer { ips, ttl } => RewriteTarget::Answer {
                ips: ips.to_vec(),
                ttl,
            },
            Self::Upstream => RewriteTarget::Upstream,
        }
    }
}

/// Borrowed rewrite match passed to [`RewriteStore::lookup_view_with`] (zero `Vec`/`String` clones).
#[derive(Debug, Clone, Copy)]
pub struct RewriteMatchRef<'a> {
    pub provider: &'a str,
    pub pattern: &'a str,
    pub rule: &'a RewriteRule,
    /// `rule.target` resolved for the client's view.
    pub target: RewriteTargetRef<'a>,
    /// View the answer was chosen for, when the rule is view-dependent.
    pub view: Option<&'a str>,
}

impl RewriteMatchRef<'_> {
    pub fn to_owned(self) -> RewriteMatch {
        RewriteMatch {
            provider: self.provider.to_string(),
            rule: self.rule.clone(),
            target: self.target.to_owned(),
            view: self.view.map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RewriteMatch {
    pub provider: String,
    pub rule: RewriteRule,
    /// `rule.target` resolved for the client's view.
    pub target: RewriteTarget,
    /// View the answer was chosen for, when the rule is view-dependent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
}

/// Handle given to providers to publish their current rule set.
#[derive(Clone)]
pub struct RewriteSink {
    store: RewriteStore,
    provider: String,
}

impl RewriteSink {
    /// Replace this provider's rules atomically.
    pub fn publish(&self, rules: Vec<RewriteRule>) {
        self.store
            .set(&self.provider, rules, Vec::new(), Vec::new());
    }

    /// Replace this provider's rules and PTR rules atomically.
    pub fn publish_with_ptr(&self, rules: Vec<RewriteRule>, ptr: Vec<PtrRule>) {
        self.store.set(&self.provider, rules, ptr, Vec::new());
    }

    /// Replace this provider's rules and static rich record rules atomically.
    pub fn publish_with_rich(&self, rules: Vec<RewriteRule>, rich: Vec<(String, RichRecords)>) {
        self.store.set(&self.provider, rules, Vec::new(), rich);
    }
}

/// A source of rewrite rules (static config, Pangolin, Docker...).
pub trait RewriteProvider: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// Long-running task: publish snapshots via `sink` whenever the source changes.
    /// Returning ends the provider (its last snapshot stays published).
    fn run(self: Arc<Self>, sink: RewriteSink) -> BoxFuture<'static, anyhow::Result<()>>;
}

/// Provider name used for rules from the config file. Registered first, so it wins ties.
pub const STATIC_PROVIDER: &str = "static";

/// Static rules as a provider (reference implementation of the trait; the
/// resolver publishes config rules directly under [`STATIC_PROVIDER`]).
pub struct StaticProvider {
    pub rules: Vec<RewriteRule>,
}

impl RewriteProvider for StaticProvider {
    fn name(&self) -> &str {
        STATIC_PROVIDER
    }
    fn run(self: Arc<Self>, sink: RewriteSink) -> BoxFuture<'static, anyhow::Result<()>> {
        Box::pin(async move {
            sink.publish(self.rules.clone());
            Ok(())
        })
    }
}

/// One lookup context used for redundancy checks: `(view name, providers allowed)`.
/// `(None, None)` is the client in no view.
/// Providers are an `Arc<[String]>` so build-time code never clones a `Vec<String>`: that would
/// add a caller to the one the lookup path inlines and change its codegen.
pub type ViewContext = (Option<Arc<str>>, Option<Arc<[String]>>);

/// A specific rule dropped from the index because the rule that answers its name without it
/// gives an identical response in every view. Kept for explain/status only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suppressed {
    pub provider: String,
    pub rule: RewriteRule,
    /// `provider:pattern` of the rule that answers instead.
    pub covered_by: String,
}

type Entry = Vec<(usize, RewriteRule)>;

#[derive(Default)]
struct Index {
    /// Provider order (registration order = priority on ties).
    order: Vec<String>,
    rules: HashMap<String, Vec<RewriteRule>>,
    /// pattern -> (provider index, rule) in priority order. Several entries only when rules
    /// are view-scoped (a later one may apply where an earlier one does not).
    exact: HashMap<String, Entry>,
    wildcard: HashMap<String, Entry>,
}

/// Dedupe settings and results, kept apart from the lookup index (read by explain, the API and
/// status only). Always locked after `Index` when both are needed.
struct Side {
    /// Drop exact rules that are fully covered by a less specific rule.
    dedupe: bool,
    /// Every client context a lookup can run in (configured views plus no view).
    contexts: Vec<ViewContext>,
    /// Exact name -> suppressed rules.
    suppressed: HashMap<String, Vec<Suppressed>>,
    /// Exact names whose rules are all suppressed (not counted as active rules).
    aliases: usize,
    /// PTR rules per provider: reverse name -> rule (the index holds an `Upstream` placeholder).
    ptr: HashMap<String, HashMap<String, PtrRule>>,
    /// Rich static record rules per provider: normalized pattern -> records.
    rich: HashMap<String, HashMap<String, RichRecords>>,
}

impl Default for Side {
    fn default() -> Self {
        Self {
            dedupe: true,
            contexts: vec![(None, None)],
            suppressed: HashMap::new(),
            aliases: 0,
            ptr: HashMap::new(),
            rich: HashMap::new(),
        }
    }
}

/// Build-time twin of [`RewriteRule::target_for`]. Kept separate (and out of line) so the
/// lookup hot path keeps exactly one caller and its original inlining.
#[inline(never)]
fn cold_target(r: &RewriteRule, view: Option<&str>) -> Option<(Vec<IpAddr>, u32)> {
    let answer = |ips: &[IpAddr], ttl: u32| {
        let mut v = ips.to_vec();
        v.sort();
        v.dedup();
        Some((v, ttl))
    };
    if !r.view.is_empty()
        && !r.view.views.is_empty()
        && !view.is_some_and(|v| r.view.views.iter().any(|x| x == v))
    {
        return None;
    }
    match (
        &r.target,
        view.and_then(|v| r.view.answers.get(v))
            .filter(|_| !r.view.is_empty()),
    ) {
        (RewriteTarget::Answer { ttl, .. }, Some(ips)) => answer(ips, *ttl),
        (RewriteTarget::Answer { ips, .. }, None)
            if ips.is_empty() && !r.view.answers.is_empty() =>
        {
            None
        }
        (RewriteTarget::Answer { ips, ttl }, _) => answer(ips, *ttl),
        // Upstream: an empty sentinel distinct from any answer (answers always carry a TTL key).
        (RewriteTarget::Upstream, _) => Some((vec![], u32::MAX)),
    }
}

/// Reverse name (`in-addr.arpa` / `ip6.arpa`, no trailing dot) of an address.
pub fn reverse_name(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => {
            let mut s = String::with_capacity(73);
            for b in v.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa"
        }
    }
}

/// PTR rules for `rules`' exact A/AAAA answers (`hooks.rules.ptr`): the first rule naming an
/// address owns its PTR. Addresses in `skip` (claimed by explicit config rewrites) get none.
pub fn reverse_rules(
    rules: &[RewriteRule],
    skip: &std::collections::HashSet<IpAddr>,
) -> Vec<PtrRule> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for r in rules
        .iter()
        .filter(|r| !r.pattern.starts_with("*.") && r.view.is_empty())
    {
        let RewriteTarget::Answer { ips, ttl } = &r.target else {
            continue;
        };
        for ip in ips {
            if skip.contains(ip) || !seen.insert(*ip) {
                continue;
            }
            out.push(PtrRule {
                pattern: reverse_name(ip),
                name: r.pattern.clone(),
                ttl: *ttl,
            });
        }
    }
    out
}

/// What a lookup would answer, for redundancy checks: `(provider index, pattern, response)`.
/// `None` = no rule matches.
type Resolved<'a> = Option<(usize, &'a str, (Vec<IpAddr>, u32))>;

#[inline(never)]
fn cold_pick<'a>(
    order: &[String],
    c: &'a [(usize, RewriteRule)],
    view: Option<&str>,
    providers: Option<&[String]>,
) -> Resolved<'a> {
    c.iter().find_map(|(pi, r)| {
        if let Some(ps) = providers
            && !ps.iter().any(|p| *p == order[*pi])
        {
            return None;
        }
        Some((*pi, r.pattern.as_str(), cold_target(r, view)?))
    })
}

impl Index {
    /// Build-time resolution mirroring `RewriteStore::lookup_view` (`*.x` matches below `x`,
    /// not `x` itself; exact > longer wildcard > shorter).
    fn resolve<'a>(
        &'a self,
        exact: &'a [(usize, RewriteRule)],
        name: &str,
        view: Option<&str>,
        providers: Option<&[String]>,
    ) -> Resolved<'a> {
        cold_pick(&self.order, exact, view, providers).or_else(|| {
            suffixes(name).skip(1).find_map(|s| {
                self.wildcard
                    .get(s)
                    .and_then(|e| cold_pick(&self.order, e, view, providers))
            })
        })
    }

    fn rebuild(&mut self, side: &mut Side) {
        self.exact.clear();
        self.wildcard.clear();
        side.suppressed.clear();
        side.aliases = 0;
        let has_provider_filtered_views = side.contexts.iter().any(|(_, ps)| ps.is_some());
        for (pi, p) in self.order.iter().enumerate() {
            for r in self.rules.get(p).into_iter().flatten() {
                let (map, key) = match r.pattern.strip_prefix("*.") {
                    Some(base) => (&mut self.wildcard, base.to_string()),
                    None => (&mut self.exact, r.pattern.clone()),
                };
                let e = map.entry(key).or_default();
                // An unscoped rule shadows later rules; when provider-filtered views are
                // configured, lower-priority providers must stay so those views still see them.
                let keep = if has_provider_filtered_views {
                    e.last()
                        .is_none_or(|(prev_pi, l)| *prev_pi != pi || !l.view.is_empty())
                } else {
                    e.last().is_none_or(|(_, l)| !l.view.is_empty())
                };
                if keep {
                    e.push((pi, r.clone()));
                }
            }
        }
        if side.dedupe {
            self.dedupe_exact(side);
        }
    }

    /// Drop exact rules whose removal changes no answer in any view. Only exact rules are
    /// candidates: removing one only affects its own name, so the result is order independent
    /// across names. Within one name, rules are tried lowest priority first.
    fn dedupe_exact(&mut self, side: &mut Side) {
        // Configured views plus every view any rule mentions (a store used without
        // `configure` still never drops a view-specific answer), plus a view no rule names.
        let mut contexts: Vec<ViewContext> = side
            .contexts
            .iter()
            .map(|(n, p)| (n.clone(), p.clone()))
            .collect();
        let mentioned: std::collections::BTreeSet<&str> = self
            .rules
            .values()
            .flatten()
            .flat_map(|r| r.view.views.iter().chain(r.view.answers.keys()))
            .map(|s| s.as_str())
            .collect();
        for v in mentioned {
            if !contexts.iter().any(|(n, _)| n.as_deref() == Some(v)) {
                contexts.push((Some(Arc::from(v)), None));
            }
        }
        contexts.push((Some(Arc::from("\0unlisted")), None));
        let mut names: Vec<String> = self
            .exact
            .keys()
            .filter(|n| {
                !side.ptr.values().any(|m| m.contains_key(*n))
                    && !side.rich.values().any(|m| m.contains_key(*n))
            })
            .cloned()
            .collect();
        names.sort();
        for name in names {
            // Work on a copy: the hot map keeps every rule exactly as base builds it (a redundant
            // rule answers identically by definition). Suppression is side-table metadata only.
            let mut entry = self.exact[&name].clone();
            let mut i = entry.len();
            while i > 0 {
                i -= 1;
                let mut without = entry.clone();
                without.remove(i);
                let mut covered_by = None;
                let redundant = contexts.iter().all(|(v, ps)| {
                    let a = self.resolve(&entry, &name, v.as_deref(), ps.as_deref());
                    let b = self.resolve(&without, &name, v.as_deref(), ps.as_deref());
                    if covered_by.is_none() {
                        covered_by = b
                            .as_ref()
                            .map(|(pi, pat, _)| format!("{}:{pat}", self.order[*pi]));
                    }
                    a.map(|x| x.2) == b.map(|x| x.2)
                });
                // Never suppress a rule into "no rule at all": a lone rule that only applies
                // in views nobody is in still documents intent.
                if redundant && let Some(covered_by) = covered_by {
                    let (pi, rule) = entry.remove(i);
                    side.suppressed
                        .entry(name.clone())
                        .or_default()
                        .push(Suppressed {
                            provider: self.order[pi].clone(),
                            rule,
                            covered_by,
                        });
                }
            }
            if entry.is_empty() && side.suppressed.contains_key(&name) {
                side.aliases += 1;
            }
        }
        for v in side.suppressed.values_mut() {
            v.reverse();
        }
    }
}

#[derive(Clone, Default)]
pub struct RewriteStore {
    inner: Arc<ArcSwap<Index>>,
    /// Serializes writers (`sink`, `set`, `configure`) and stores cold dedupe/PTR/rich metadata.
    side: Arc<RwLock<Side>>,
    /// True when any provider published rich static records (avoids locking `side` on the hot path).
    has_rich: Arc<AtomicBool>,
}

impl RewriteStore {
    /// Place these providers after all others, preserving the order of built-ins.
    /// Rebuild even without new snapshots: a previously shadowed rule can now win.
    pub fn set_provider_tail(&self, providers: &[String]) {
        let mut side = self.side.write().unwrap();
        let old = self.inner.load();
        let mut order = old.order.clone();
        order.sort_by_key(|name| providers.iter().position(|p| p == name));
        if order == old.order {
            return;
        }
        let mut next = Index {
            order,
            rules: old.rules.clone(),
            ..Default::default()
        };
        next.rebuild(&mut side);
        self.inner.store(Arc::new(next));
    }

    pub fn sink(&self, provider: &str) -> RewriteSink {
        let _side = self.side.write().unwrap();
        let old = self.inner.load();
        if !old.order.iter().any(|p| p == provider) {
            let mut order = old.order.clone();
            order.push(provider.to_string());
            let next = Index {
                order,
                rules: old.rules.clone(),
                exact: old.exact.clone(),
                wildcard: old.wildcard.clone(),
            };
            self.inner.store(Arc::new(next));
        }
        RewriteSink {
            store: self.clone(),
            provider: provider.to_string(),
        }
    }

    fn set(
        &self,
        provider: &str,
        mut rules: Vec<RewriteRule>,
        ptr: Vec<PtrRule>,
        rich: Vec<(String, RichRecords)>,
    ) {
        let mut side = self.side.write().unwrap();
        let old = self.inner.load();
        let mut order = old.order.clone();
        if !order.iter().any(|p| p == provider) {
            order.push(provider.to_string());
        }
        if ptr.is_empty() {
            side.ptr.remove(provider);
        } else {
            let mut m = HashMap::with_capacity(ptr.len());
            for p in ptr {
                let pattern = normalize(&p.pattern);
                if rules.iter().any(|r| r.pattern == pattern) || m.contains_key(&pattern) {
                    continue;
                }
                rules.push(RewriteRule {
                    pattern: pattern.clone(),
                    target: RewriteTarget::Upstream,
                    view: ViewSpec::default(),
                });
                m.insert(pattern.clone(), PtrRule { pattern, ..p });
            }
            side.ptr.insert(provider.to_string(), m);
        }
        if rich.is_empty() {
            side.rich.remove(provider);
        } else {
            let mut m = HashMap::with_capacity(rich.len());
            for (pattern, rec) in rich {
                m.insert(normalize(&pattern), rec);
            }
            side.rich.insert(provider.to_string(), m);
        }
        self.has_rich
            .store(!side.rich.is_empty(), Ordering::Relaxed);
        let mut all_rules = old.rules.clone();
        all_rules.insert(provider.to_string(), rules);
        let mut next = Index {
            order,
            rules: all_rules,
            ..Default::default()
        };
        next.rebuild(&mut side);
        self.inner.store(Arc::new(next));
    }

    /// Rich static records for `provider:pattern` (zero lock when no rich records exist).
    #[inline]
    pub fn rich_for(&self, provider: &str, pattern: &str) -> Option<RichRecords> {
        if !self.has_rich.load(Ordering::Relaxed) {
            return None;
        }
        self.rich_for_cold(provider, pattern)
    }

    #[cold]
    #[inline(never)]
    fn rich_for_cold(&self, provider: &str, pattern: &str) -> Option<RichRecords> {
        self.side
            .read()
            .unwrap()
            .rich
            .get(provider)?
            .get(pattern)
            .cloned()
    }

    /// PTR target for an `Upstream` match of `provider:pattern` (cold: only after an upstream
    /// rule matched).
    #[cold]
    #[inline(never)]
    pub fn ptr_for(&self, provider: &str, pattern: &str) -> Option<PtrRule> {
        self.side
            .read()
            .unwrap()
            .ptr
            .get(provider)?
            .get(pattern)
            .cloned()
    }

    /// Every published PTR rule as `(provider, rule)`, providers in priority order.
    pub fn all_ptr(&self) -> Vec<(String, PtrRule)> {
        let side = self.side.read().unwrap();
        let idx = self.inner.load();
        let mut out = vec![];
        for p in &idx.order {
            let mut v: Vec<&PtrRule> = side
                .ptr
                .get(p)
                .into_iter()
                .flat_map(|m| m.values())
                .collect();
            v.sort_by(|a, b| a.pattern.cmp(&b.pattern));
            out.extend(v.into_iter().map(|r| (p.clone(), r.clone())));
        }
        out
    }

    /// Set redundancy suppression and the view contexts it must hold in, then rebuild.
    /// `views` are configured views as `(name, providers)`; empty providers = all.
    pub fn configure(&self, dedupe: bool, views: &[(&str, &[String])]) {
        let mut contexts: Vec<ViewContext> = vec![(None, None)];
        contexts.extend(views.iter().map(|(n, ps)| {
            (
                Some(Arc::from(*n)),
                (!ps.is_empty()).then(|| Arc::from(*ps)),
            )
        }));
        let mut side = self.side.write().unwrap();
        if side.dedupe == dedupe && side.contexts == contexts {
            return;
        }
        side.dedupe = dedupe;
        side.contexts = contexts;
        let old = self.inner.load();
        let mut next = Index {
            order: old.order.clone(),
            rules: old.rules.clone(),
            ..Default::default()
        };
        next.rebuild(&mut side);
        self.inner.store(Arc::new(next));
    }

    /// Start a provider as a background task.
    pub fn spawn(&self, provider: Arc<dyn RewriteProvider>) -> tokio::task::JoinHandle<()> {
        let sink = self.sink(provider.name());
        let name = provider.name().to_string();
        tokio::spawn(async move {
            if let Err(e) = provider.run(sink).await {
                tracing::error!(provider = %name, "rewrite provider failed: {e:#}");
            }
        })
    }

    /// Most specific rule for a normalized name (clients in no view).
    pub fn lookup(&self, name: &str) -> Option<RewriteMatch> {
        self.lookup_view(name, None)
    }

    /// Most specific rule that applies in `view`. Precedence is unchanged: exact > longer
    /// wildcard; within a pattern the earlier provider wins among rules that apply.
    pub fn lookup_view(&self, name: &str, view: Option<ViewCtx>) -> Option<RewriteMatch> {
        self.lookup_view_with(name, view, |m| m.to_owned())
    }

    /// Zero-clone lookup: invokes `f` with a borrowed [`RewriteMatchRef`] while holding the
    /// lock-free index snapshot guard (zero `Vec<IpAddr>` clones, zero `String` clones).
    #[inline]
    pub fn lookup_view_with<R>(
        &self,
        name: &str,
        view: Option<ViewCtx<'_>>,
        f: impl FnOnce(RewriteMatchRef<'_>) -> R,
    ) -> Option<R> {
        #[inline]
        fn pick<'a>(
            idx: &'a Index,
            c: &'a [(usize, RewriteRule)],
            view: Option<ViewCtx<'a>>,
        ) -> Option<RewriteMatchRef<'a>> {
            c.iter().find_map(|(pi, r)| {
                let provider = idx.order[*pi].as_str();
                if let Some(ps) = view.and_then(|v| v.providers)
                    && !ps.iter().any(|p| p == provider)
                {
                    return None;
                }
                let target = r.target_ref_for(view.map(|v| v.name))?;
                let matched_view = (!r.view.is_empty()).then(|| view.map(|v| v.name)).flatten();
                Some(RewriteMatchRef {
                    provider,
                    pattern: r.pattern.as_str(),
                    rule: r,
                    target,
                    view: matched_view,
                })
            })
        }

        let idx = self.inner.load();
        if idx.exact.is_empty() && idx.wildcard.is_empty() {
            return None;
        }
        // Short-circuit empty maps so misses avoid hashing and suffix scanning.
        let matched = if !idx.exact.is_empty() {
            idx.exact.get(name).and_then(|c| pick(&idx, c, view))
        } else {
            None
        }
        .or_else(|| {
            if idx.wildcard.is_empty() {
                return None;
            }
            // `*.example.com` matches `a.example.com` and deeper names, not the apex.
            suffixes(name)
                .skip(1)
                .find_map(|s| idx.wildcard.get(s).and_then(|c| pick(&idx, c, view)))
        });
        matched.map(f)
    }

    /// Rules suppressed as redundant for exactly `name` (for explain; not a hot path).
    pub fn suppressed_for(&self, name: &str) -> Vec<Suppressed> {
        self.side
            .read()
            .unwrap()
            .suppressed
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    /// Every suppressed rule, names sorted.
    pub fn suppressed(&self) -> Vec<Suppressed> {
        let side = self.side.read().unwrap();
        let mut v: Vec<_> = side.suppressed.values().flatten().cloned().collect();
        v.sort_by(|a, b| {
            a.rule
                .pattern
                .cmp(&b.rule.pattern)
                .then_with(|| a.provider.cmp(&b.provider))
        });
        v
    }

    /// Suppressed rule counts per provider.
    pub fn suppressed_by_provider(&self) -> BTreeMap<String, usize> {
        let side = self.side.read().unwrap();
        let mut m = BTreeMap::new();
        for s in side.suppressed.values().flatten() {
            *m.entry(s.provider.clone()).or_default() += 1;
        }
        m
    }

    pub fn suppressed_count(&self) -> usize {
        self.side
            .read()
            .unwrap()
            .suppressed
            .values()
            .map(Vec::len)
            .sum()
    }

    /// Independent copy of all providers' current rules (static included; it is
    /// republished by whoever uses the copy).
    pub fn detached_copy(&self) -> RewriteStore {
        let old = self.side.read().unwrap();
        let idx = self.inner.load();
        let mut side = Side {
            dedupe: old.dedupe,
            contexts: old
                .contexts
                .iter()
                .map(|(n, p)| (n.clone(), p.clone()))
                .collect(),
            suppressed: HashMap::new(),
            aliases: 0,
            ptr: old.ptr.clone(),
            rich: old.rich.clone(),
        };
        let has_rich = !side.rich.is_empty();
        let mut n = Index {
            order: idx.order.clone(),
            rules: idx.rules.clone(),
            ..Default::default()
        };
        n.rebuild(&mut side);
        RewriteStore {
            inner: Arc::new(ArcSwap::from_pointee(n)),
            side: Arc::new(RwLock::new(side)),
            has_rich: Arc::new(AtomicBool::new(has_rich)),
        }
    }

    /// Every published rule as `(provider, rule)`, providers in priority order (PTR
    /// placeholders excluded, see [`Self::all_ptr`]).
    pub fn all(&self) -> Vec<(String, RewriteRule)> {
        let side = self.side.read().unwrap();
        let idx = self.inner.load();
        let is_ptr = |p: &str, r: &RewriteRule| {
            r.target == RewriteTarget::Upstream
                && side.ptr.get(p).is_some_and(|m| m.contains_key(&r.pattern))
        };
        idx.order
            .iter()
            .flat_map(|p| {
                idx.rules
                    .get(p)
                    .into_iter()
                    .flatten()
                    .filter(move |r| !is_ptr(p, r))
                    .map(move |r| (p.clone(), r.clone()))
            })
            .collect()
    }

    /// Active (indexed) patterns; suppressed rules are not counted.
    pub fn len(&self) -> usize {
        let side = self.side.read().unwrap();
        let idx = self.inner.load();
        idx.exact.len() + idx.wildcard.len() - side.aliases
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(p: &str, ip: Option<&str>) -> RewriteRule {
        RewriteRule {
            pattern: p.into(),
            target: match ip {
                Some(ip) => RewriteTarget::Answer {
                    ips: vec![ip.parse().unwrap()],
                    ttl: 60,
                },
                None => RewriteTarget::Upstream,
            },
            view: ViewSpec::default(),
        }
    }

    #[test]
    fn most_specific_wins() {
        let s = RewriteStore::default();
        s.sink("static").publish(vec![
            rule("*.asdf.cafe", Some("192.168.0.229")),
            rule("*.x.asdf.cafe", Some("10.0.0.1")),
            rule("pangolin.asdf.cafe", None),
        ]);
        assert_eq!(
            s.lookup("pangolin.asdf.cafe").unwrap().rule.target,
            RewriteTarget::Upstream
        );
        assert_eq!(
            s.lookup("app.asdf.cafe").unwrap().rule.pattern,
            "*.asdf.cafe"
        );
        assert_eq!(
            s.lookup("a.b.asdf.cafe").unwrap().rule.pattern,
            "*.asdf.cafe"
        );
        assert_eq!(
            s.lookup("y.x.asdf.cafe").unwrap().rule.pattern,
            "*.x.asdf.cafe"
        );
        assert!(s.lookup("asdf.cafe").is_none());
        assert!(s.lookup("other.com").is_none());
    }

    #[test]
    fn earlier_provider_wins_ties() {
        let s = RewriteStore::default();
        let a = s.sink("static");
        let b = s.sink("docker");
        b.publish(vec![rule("app.asdf.cafe", Some("10.0.0.2"))]);
        a.publish(vec![rule("app.asdf.cafe", Some("10.0.0.1"))]);
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().provider, "static");
    }

    #[test]
    fn zone_helpers() {
        assert!(in_zone("a.lan", "lan"));
        assert!(in_zone("lan", "lan"));
        assert!(!in_zone("plan", "lan"));
        assert_eq!(suffixes("a.b.c").collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
    }

    fn ips(m: &RewriteMatch) -> Vec<String> {
        match &m.target {
            RewriteTarget::Answer { ips, .. } => ips.iter().map(|i| i.to_string()).collect(),
            RewriteTarget::Upstream => vec!["upstream".into()],
        }
    }

    #[test]
    fn reverse_rules_first_owner_and_skip() {
        let rules = vec![
            rule("a.lan", Some("192.168.0.5")),
            rule("b.lan", Some("192.168.0.5")),
            rule("*.w.lan", Some("192.168.0.6")),
            rule("c.lan", Some("fd00::1")),
            rule("d.lan", Some("192.168.0.7")),
        ];
        let skip = ["192.168.0.7".parse().unwrap()].into_iter().collect();
        let r = reverse_rules(&rules, &skip);
        let got: Vec<(String, String)> = r
            .iter()
            .map(|r| (r.pattern.clone(), r.name.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("5.0.168.192.in-addr.arpa".to_string(), "a.lan".to_string()),
                (
                    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
                        .to_string(),
                    "c.lan".to_string()
                ),
            ]
        );
        let s = RewriteStore::default();
        s.sink("static")
            .publish(vec![rule("*.168.192.in-addr.arpa", None)]);
        s.sink("plugin:x").publish_with_ptr(rules.clone(), r);
        let m = s.lookup("5.0.168.192.in-addr.arpa").unwrap();
        assert_eq!(
            (m.provider.as_str(), &m.target),
            ("plugin:x", &RewriteTarget::Upstream)
        );
        assert_eq!(
            s.ptr_for("plugin:x", "5.0.168.192.in-addr.arpa")
                .unwrap()
                .name,
            "a.lan"
        );
        assert_eq!(
            s.suppressed_count(),
            0,
            "PTR placeholders are never deduped into the wildcard"
        );
        assert!(
            s.all()
                .iter()
                .all(|(_, r)| !r.pattern.ends_with(".arpa") || r.pattern.starts_with("*."))
        );
        assert_eq!(s.all_ptr().len(), 2);
        s.sink("plugin:x").publish(rules);
        assert!(
            s.ptr_for("plugin:x", "5.0.168.192.in-addr.arpa").is_none()
                && s.lookup("5.0.168.192.in-addr.arpa").unwrap().provider == "static"
        );
    }

    #[test]
    fn views_answers_tags_and_providers() {
        let s = RewriteStore::default();
        let cfg: warren_config::RewriteConfig = serde_json::from_value(serde_json::json!(
            {"name": "jf.asdf.cafe", "answers": {"lan": "192.168.0.229", "tailnet": ["100.64.0.5"], "default": "203.0.113.1"}}
        ))
        .unwrap();
        let lan_only: warren_config::RewriteConfig = serde_json::from_value(
            serde_json::json!({"name": "*.lan-only.cafe", "answer": "10.0.0.1", "views": ["lan"]}),
        )
        .unwrap();
        let no_default: warren_config::RewriteConfig = serde_json::from_value(
            serde_json::json!({"name": "nd.asdf.cafe", "answers": {"lan": "10.0.0.2"}}),
        )
        .unwrap();
        s.sink("static").publish(vec![
            RewriteRule::from_config(&cfg),
            RewriteRule::from_config(&lan_only),
            RewriteRule::from_config(&no_default),
        ]);
        s.sink("docker").publish(vec![
            rule("nd.asdf.cafe", Some("10.9.9.9")),
            rule("x.lan-only.cafe", Some("10.8.8.8")),
        ]);
        let v = |n| {
            Some(ViewCtx {
                name: n,
                providers: None,
            })
        };
        assert_eq!(
            ips(&s.lookup_view("jf.asdf.cafe", v("lan")).unwrap()),
            ["192.168.0.229"]
        );
        assert_eq!(
            ips(&s.lookup_view("jf.asdf.cafe", v("tailnet")).unwrap()),
            ["100.64.0.5"]
        );
        assert_eq!(
            ips(&s.lookup_view("jf.asdf.cafe", v("default")).unwrap()),
            ["203.0.113.1"]
        );
        assert_eq!(ips(&s.lookup("jf.asdf.cafe").unwrap()), ["203.0.113.1"]);
        assert_eq!(
            s.lookup_view("jf.asdf.cafe", v("lan"))
                .unwrap()
                .view
                .as_deref(),
            Some("lan")
        );
        // Tagged wildcard: only in lan. Elsewhere the docker exact rule still wins as before.
        assert_eq!(
            ips(&s.lookup_view("a.lan-only.cafe", v("lan")).unwrap()),
            ["10.0.0.1"]
        );
        assert!(s.lookup_view("a.lan-only.cafe", v("default")).is_none());
        assert_eq!(
            ips(&s.lookup_view("x.lan-only.cafe", v("default")).unwrap()),
            ["10.8.8.8"]
        );
        // No answer for this view: the next provider's rule for the same name applies.
        assert_eq!(
            ips(&s.lookup_view("nd.asdf.cafe", v("lan")).unwrap()),
            ["10.0.0.2"]
        );
        assert_eq!(
            ips(&s.lookup_view("nd.asdf.cafe", v("default")).unwrap()),
            ["10.9.9.9"]
        );
        // View restricted to the docker provider.
        let only_docker = ["docker".to_string()];
        let d = Some(ViewCtx {
            name: "lan",
            providers: Some(&only_docker),
        });
        assert_eq!(s.lookup_view("nd.asdf.cafe", d).unwrap().provider, "docker");
        assert!(s.lookup_view("jf.asdf.cafe", d).is_none());
        // Serialized form round-trips (provider disk cache) and old entries still parse.
        let r = RewriteRule::from_config(&cfg);
        assert_eq!(
            serde_json::from_str::<RewriteRule>(&serde_json::to_string(&r).unwrap()).unwrap(),
            r
        );
        let old: RewriteRule =
            serde_json::from_str(r#"{"pattern":"a.b","target":{"kind":"upstream"}}"#).unwrap();
        assert!(old.view.is_empty());
    }

    fn rule_ttl(p: &str, ips: &[&str], ttl: u32) -> RewriteRule {
        RewriteRule {
            pattern: p.into(),
            target: RewriteTarget::Answer {
                ips: ips.iter().map(|i| i.parse().unwrap()).collect(),
                ttl,
            },
            view: ViewSpec::default(),
        }
    }

    fn base() -> RewriteStore {
        let s = RewriteStore::default();
        s.sink("static")
            .publish(vec![rule("*.asdf.cafe", Some("192.168.0.229"))]);
        s
    }

    #[test]
    fn dedupe_suppresses_identical_and_restores_on_wildcard_change() {
        let s = base();
        let d = s.sink("docker");
        d.publish(vec![
            rule("app.asdf.cafe", Some("192.168.0.229")),
            rule("db.asdf.cafe", Some("10.0.0.9")),
        ]);
        assert_eq!(s.suppressed_count(), 1);
        assert_eq!(s.suppressed_by_provider().get("docker"), Some(&1));
        let sup = s.suppressed_for("app.asdf.cafe");
        assert_eq!(sup[0].covered_by, "static:*.asdf.cafe");
        let m = s.lookup("app.asdf.cafe").unwrap();
        // Hot map is untouched: the rule's own slot answers (identical by definition).
        assert_eq!(
            (m.provider.as_str(), m.rule.pattern.as_str()),
            ("docker", "app.asdf.cafe")
        );
        assert_eq!(ips(&m), ["192.168.0.229"]);
        assert_eq!(ips(&s.lookup("db.asdf.cafe").unwrap()), ["10.0.0.9"]);
        assert_eq!(s.len(), 2);
        // Wildcard changes: the specific rule is back.
        s.sink("static")
            .publish(vec![rule("*.asdf.cafe", Some("192.168.0.1"))]);
        assert_eq!(s.suppressed_count(), 0);
        assert_eq!(ips(&s.lookup("app.asdf.cafe").unwrap()), ["192.168.0.229"]);
        // Wildcard removed: still there.
        s.sink("static").publish(vec![]);
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().provider, "docker");
        // All published rules are retained.
        assert_eq!(s.all().len(), 2);
    }

    #[test]
    fn dedupe_compares_ip_sets_and_ttl() {
        let s = RewriteStore::default();
        s.sink("static")
            .publish(vec![rule_ttl("*.asdf.cafe", &["10.0.0.1", "fd00::1"], 60)]);
        s.sink("docker").publish(vec![
            rule_ttl("a.asdf.cafe", &["fd00::1", "10.0.0.1", "10.0.0.1"], 60), // same set, reordered
            rule_ttl("b.asdf.cafe", &["10.0.0.1"], 60),                        // missing AAAA
            rule_ttl("c.asdf.cafe", &["10.0.0.1", "fd00::1"], 300),            // ttl differs
            rule_ttl("d.asdf.cafe", &["10.0.0.1", "fd00::1", "10.0.0.2"], 60), // superset
        ]);
        let names: Vec<_> = s.suppressed().into_iter().map(|x| x.rule.pattern).collect();
        assert_eq!(names, ["a.asdf.cafe"]);
    }

    #[test]
    fn dedupe_respects_intermediate_wildcards_and_apex() {
        let s = RewriteStore::default();
        s.sink("static").publish(vec![
            rule("*.asdf.cafe", Some("192.168.0.229")),
            rule("*.foo.asdf.cafe", Some("10.0.0.5")),
        ]);
        s.sink("docker").publish(vec![
            rule("x.foo.asdf.cafe", Some("192.168.0.229")), // the closer wildcard answers 10.0.0.5
            rule("y.foo.asdf.cafe", Some("10.0.0.5")),      // covered by *.foo
            rule("asdf.cafe", Some("192.168.0.229")),       // apex: wildcard does not match
            rule("a.b.asdf.cafe", Some("192.168.0.229")),   // deeper names are matched
        ]);
        let mut names: Vec<_> = s
            .suppressed()
            .into_iter()
            .map(|x| (x.rule.pattern, x.covered_by))
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                (
                    "a.b.asdf.cafe".to_string(),
                    "static:*.asdf.cafe".to_string()
                ),
                ("y.foo.asdf.cafe".into(), "static:*.foo.asdf.cafe".into())
            ]
        );
        assert_eq!(
            ips(&s.lookup("x.foo.asdf.cafe").unwrap()),
            ["192.168.0.229"]
        );
        assert_eq!(s.lookup("asdf.cafe").unwrap().provider, "docker");
    }

    #[test]
    fn dedupe_upstream_holes_and_upstream_rules() {
        let s = base();
        // An upstream hole under an answer wildcard is never redundant.
        s.sink("docker")
            .publish(vec![rule("pangolin.asdf.cafe", None)]);
        assert_eq!(s.suppressed_count(), 0);
        // An upstream rule under no wildcard changes nothing either (no rule vs upstream are
        // the same response) but is kept: nothing else answers, so it documents intent.
        s.sink("docker").publish(vec![rule("x.other.cafe", None)]);
        assert_eq!(s.suppressed_count(), 0);
    }

    #[test]
    fn dedupe_views_must_match_everywhere() {
        let s = RewriteStore::default();
        s.configure(
            true,
            &[
                ("lan", &[]),
                ("tailnet", &[]),
                ("guest", &["static".to_string()]),
            ],
        );
        let cfg =
            |v: serde_json::Value| RewriteRule::from_config(&serde_json::from_value(v).unwrap());
        s.sink("static").publish(vec![
            rule("*.asdf.cafe", Some("192.168.0.229")),
            cfg(serde_json::json!({"name": "*.v.cafe", "answers": {"lan": "192.168.0.229", "default": "203.0.113.1"}})),
        ]);
        s.sink("docker").publish(vec![
            // Per-view answers differ from the wildcard in tailnet: kept.
            cfg(serde_json::json!({"name": "a.asdf.cafe", "answers": {"tailnet": "100.64.0.5", "default": "192.168.0.229"}, "ttl": 60})),
            // Same in every view: suppressed.
            cfg(serde_json::json!({"name": "b.asdf.cafe", "answers": {"lan": "192.168.0.229", "default": "192.168.0.229"}, "ttl": 60})),
            // View-scoped rule identical where it applies: suppressed.
            cfg(serde_json::json!({"name": "c.asdf.cafe", "answer": "192.168.0.229", "views": ["lan"], "ttl": 60})),
            // Plain rule vs view-dependent wildcard: differs outside lan, kept.
            cfg(serde_json::json!({"name": "d.v.cafe", "answer": "192.168.0.229"})),
            // Matches the view-dependent wildcard in every view: suppressed.
            cfg(serde_json::json!({"name": "e.v.cafe", "answers": {"lan": "192.168.0.229", "default": "203.0.113.1"}})),
        ]);
        let mut names: Vec<_> = s.suppressed().into_iter().map(|x| x.rule.pattern).collect();
        names.sort();
        assert_eq!(names, ["b.asdf.cafe", "c.asdf.cafe", "e.v.cafe"]);
        let v = |n| {
            Some(ViewCtx {
                name: n,
                providers: None,
            })
        };
        assert_eq!(
            ips(&s.lookup_view("a.asdf.cafe", v("tailnet")).unwrap()),
            ["100.64.0.5"]
        );
        assert_eq!(
            ips(&s.lookup_view("d.v.cafe", v("tailnet")).unwrap()),
            ["192.168.0.229"]
        );
    }

    #[test]
    fn dedupe_view_provider_filter_keeps_rule() {
        // In a view that only allows docker, the static wildcard is invisible, so docker's
        // exact rule is the only answer there and must stay.
        let s = RewriteStore::default();
        s.configure(true, &[("iot", &["docker".to_string()])]);
        s.sink("static")
            .publish(vec![rule("*.asdf.cafe", Some("192.168.0.229"))]);
        s.sink("docker")
            .publish(vec![rule("app.asdf.cafe", Some("192.168.0.229"))]);
        assert_eq!(s.suppressed_count(), 0);
        let only = ["docker".to_string()];
        assert_eq!(
            s.lookup_view(
                "app.asdf.cafe",
                Some(ViewCtx {
                    name: "iot",
                    providers: Some(&only)
                })
            )
            .unwrap()
            .provider,
            "docker"
        );
    }

    #[test]
    fn dedupe_same_name_lower_priority_duplicate_and_precedence() {
        let s = RewriteStore::default();
        s.sink("static")
            .publish(vec![rule("app.asdf.cafe", Some("10.0.0.1"))]);
        s.sink("pangolin")
            .publish(vec![rule("app.asdf.cafe", Some("10.0.0.1"))]);
        s.sink("docker")
            .publish(vec![rule("app.asdf.cafe", Some("10.0.0.2"))]);
        // Unscoped static rule already shadows the others in the index; nothing to dedupe and
        // the winner is unchanged.
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().provider, "static");
        assert_eq!(ips(&s.lookup("app.asdf.cafe").unwrap()), ["10.0.0.1"]);
    }

    #[test]
    fn dedupe_can_be_disabled() {
        let s = base();
        s.sink("docker")
            .publish(vec![rule("app.asdf.cafe", Some("192.168.0.229"))]);
        assert_eq!(s.suppressed_count(), 1);
        s.configure(false, &[]);
        assert_eq!(s.suppressed_count(), 0);
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().provider, "docker");
        s.configure(true, &[]);
        assert_eq!(s.suppressed_count(), 1);
    }

    #[test]
    fn hot_index_layout_matches_base() {
        // Base layout: order + rules + exact + wildcard, nothing else. Dedupe state lives in `Side`.
        use std::mem::size_of;
        assert_eq!(
            size_of::<Index>(),
            size_of::<Vec<String>>() + 3 * size_of::<HashMap<String, Entry>>()
        );
        assert_eq!(
            size_of::<(usize, RewriteRule)>(),
            size_of::<usize>() + size_of::<RewriteRule>()
        );
        // The hot map is untouched by dedupe: a suppressed rule keeps its own exact slot.
        let s = base();
        s.sink("docker")
            .publish(vec![rule("app.asdf.cafe", Some("192.168.0.229"))]);
        assert_eq!(s.suppressed_count(), 1);
        let slot = s.inner.load().exact["app.asdf.cafe"].clone();
        assert_eq!(
            (slot.len(), slot[0].1.pattern.as_str()),
            (1, "app.asdf.cafe")
        );
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn provider_filtered_view_not_shadowed_by_unscoped_higher_priority_provider() {
        let s = RewriteStore::default();
        s.configure(true, &[("docker-only", &["docker".to_string()])]);
        s.sink("static").publish(vec![
            rule("app.asdf.cafe", Some("10.0.0.1")),
            rule("*.asdf.cafe", Some("10.0.0.99")),
        ]);
        s.sink("docker").publish(vec![
            rule("app.asdf.cafe", Some("10.0.0.2")),
            rule("*.asdf.cafe", Some("10.0.0.88")),
        ]);
        // Unscoped view still picks static (higher priority).
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().provider, "static");
        assert_eq!(ips(&s.lookup("app.asdf.cafe").unwrap()), ["10.0.0.1"]);
        // View restricted to docker must still find docker's exact and wildcard rules.
        let only_docker = ["docker".to_string()];
        let ctx = Some(ViewCtx {
            name: "docker-only",
            providers: Some(&only_docker),
        });
        let m = s.lookup_view("app.asdf.cafe", ctx).unwrap();
        assert_eq!(m.provider, "docker");
        assert_eq!(ips(&m), ["10.0.0.2"]);
        let w = s.lookup_view("other.asdf.cafe", ctx).unwrap();
        assert_eq!(w.provider, "docker");
        assert_eq!(ips(&w), ["10.0.0.88"]);
        // Because docker's exact rule is visible in docker-only with a different answer than
        // docker's wildcard, it must not be marked suppressed.
        assert_eq!(s.suppressed_count(), 0);
    }

    #[test]
    fn lookup_view_with_borrows_without_cloning_and_short_circuits_empty() {
        let s = RewriteStore::default();
        assert!(
            s.lookup_view_with("anything.example", None, |_| ())
                .is_none()
        );

        let view_cfg: warren_config::RewriteConfig = serde_json::from_value(serde_json::json!(
            {"name": "app.example", "answers": {"lan": ["192.168.0.10", "fd00::10"], "default": "203.0.113.1"}, "ttl": 120}
        ))
        .unwrap();
        s.sink("static").publish(vec![
            RewriteRule::from_config(&view_cfg),
            rule("*.wild.example", Some("10.0.0.1")),
            rule("hole.wild.example", None),
        ]);

        let lan = Some(ViewCtx {
            name: "lan",
            providers: None,
        });
        let got = s
            .lookup_view_with("app.example", lan, |m| {
                assert_eq!(m.provider, "static");
                assert_eq!(m.pattern, "app.example");
                assert_eq!(m.rule.pattern, "app.example");
                assert_eq!(m.view, Some("lan"));
                match m.target {
                    RewriteTargetRef::Answer { ips, ttl } => (ips.len(), ttl),
                    RewriteTargetRef::Upstream => panic!("expected answer"),
                }
            })
            .unwrap();
        assert_eq!(got, (2, 120));

        // Wildcard match
        let wild = s
            .lookup_view_with("sub.wild.example", None, |m| {
                assert_eq!(m.pattern, "*.wild.example");
                assert_eq!(m.view, None);
                matches!(m.target, RewriteTargetRef::Answer { ips, ttl: 60 } if ips.len() == 1)
            })
            .unwrap();
        assert!(wild);

        // Upstream hole match
        let hole = s
            .lookup_view_with("hole.wild.example", None, |m| {
                m.target == RewriteTargetRef::Upstream
            })
            .unwrap();
        assert!(hole);

        // Miss
        assert!(s.lookup_view_with("miss.example", None, |_| ()).is_none());
    }
}
