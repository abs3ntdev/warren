//! Split-DNS rewrite rules and the pluggable `RewriteProvider` interface.
//!
//! Providers (static config now, Pangolin and Docker in phase 2) publish full rule
//! snapshots into a shared [`RewriteStore`]. Lookups pick the most specific rule:
//! exact name > longer wildcard > shorter wildcard. Ties go to the provider
//! registered first (static config is always first).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::config::{RewriteAction, RewriteConfig};

/// Normalize a DNS name: lowercase, no trailing dot.
pub fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `a.b.c` -> `a.b.c`, `b.c`, `c`.
pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(name);
    std::iter::from_fn(move || {
        let cur = next?;
        next = cur.split_once('.').map(|(_, r)| r);
        Some(cur)
    })
}

/// Does `name` equal `zone` or sit below it?
pub fn in_zone(name: &str, zone: &str) -> bool {
    name == zone || (name.len() > zone.len() && name.ends_with(zone) && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum RewriteTarget {
    Answer { ips: Vec<IpAddr>, ttl: u32 },
    Upstream,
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
        let mut view = ViewSpec { views: c.views.clone(), answers: BTreeMap::new() };
        let mut rule = Self { pattern: normalize(&c.name), target, view: ViewSpec::default() };
        if let (Some(answers), RewriteTarget::Answer { ips, .. }) = (&c.answers, &mut rule.target) {
            for (v, a) in answers {
                if v == crate::config::DEFAULT_VIEW && ips.is_empty() {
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
        if self.view.is_empty() {
            return Some(self.target.clone());
        }
        if !self.view.views.is_empty() && !view.is_some_and(|v| self.view.views.iter().any(|x| x == v)) {
            return None;
        }
        match (&self.target, view.and_then(|v| self.view.answers.get(v))) {
            (RewriteTarget::Answer { ttl, .. }, Some(ips)) => Some(RewriteTarget::Answer { ips: ips.clone(), ttl: *ttl }),
            // No answer for this view and no default: let less specific rules / upstream decide.
            (RewriteTarget::Answer { ips, .. }, None) if ips.is_empty() => None,
            (t, _) => Some(t.clone()),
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
        self.store.set(&self.provider, rules);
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

#[derive(Default)]
struct Index {
    /// Provider order (registration order = priority on ties).
    order: Vec<String>,
    rules: HashMap<String, Vec<RewriteRule>>,
    /// pattern -> (provider index, rule) in priority order. Several entries only when rules
    /// are view-scoped (a later one may apply where an earlier one does not).
    exact: HashMap<String, Vec<(usize, RewriteRule)>>,
    wildcard: HashMap<String, Vec<(usize, RewriteRule)>>,
}

impl Index {
    fn rebuild(&mut self) {
        self.exact.clear();
        self.wildcard.clear();
        for (pi, p) in self.order.iter().enumerate() {
            for r in self.rules.get(p).into_iter().flatten() {
                let (map, key) = match r.pattern.strip_prefix("*.") {
                    Some(base) => (&mut self.wildcard, base.to_string()),
                    None => (&mut self.exact, r.pattern.clone()),
                };
                let e = map.entry(key).or_default();
                // An unscoped rule shadows everything after it.
                if e.last().is_none_or(|(_, l)| !l.view.is_empty()) {
                    e.push((pi, r.clone()));
                }
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct RewriteStore {
    inner: Arc<RwLock<Index>>,
}

impl RewriteStore {
    pub fn sink(&self, provider: &str) -> RewriteSink {
        let mut idx = self.inner.write().unwrap();
        if !idx.order.iter().any(|p| p == provider) {
            idx.order.push(provider.to_string());
        }
        RewriteSink { store: self.clone(), provider: provider.to_string() }
    }

    fn set(&self, provider: &str, rules: Vec<RewriteRule>) {
        let mut idx = self.inner.write().unwrap();
        if !idx.order.iter().any(|p| p == provider) {
            idx.order.push(provider.to_string());
        }
        idx.rules.insert(provider.to_string(), rules);
        idx.rebuild();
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
        let idx = self.inner.read().unwrap();
        let pick = |c: &Vec<(usize, RewriteRule)>| {
            c.iter().find_map(|(pi, r)| {
                let provider = &idx.order[*pi];
                if let Some(ps) = view.and_then(|v| v.providers)
                    && !ps.iter().any(|p| p == provider)
                {
                    return None;
                }
                let target = r.target_for(view.map(|v| v.name))?;
                let v = (!r.view.is_empty()).then(|| view.map(|v| v.name.to_string())).flatten();
                Some(RewriteMatch { provider: provider.clone(), rule: r.clone(), target, view: v })
            })
        };
        // `*.example.com` matches `a.example.com` and deeper names, not the apex.
        idx.exact.get(name).and_then(pick).or_else(|| suffixes(name).skip(1).find_map(|s| idx.wildcard.get(s).and_then(pick)))
    }

    /// Independent copy of all providers' current rules (static included; it is
    /// republished by whoever uses the copy).
    pub fn detached_copy(&self) -> RewriteStore {
        let idx = self.inner.read().unwrap();
        let mut n = Index { order: idx.order.clone(), rules: idx.rules.clone(), ..Default::default() };
        n.rebuild();
        RewriteStore { inner: Arc::new(RwLock::new(n)) }
    }

    /// Every published rule as `(provider, rule)`, providers in priority order.
    pub fn all(&self) -> Vec<(String, RewriteRule)> {
        let idx = self.inner.read().unwrap();
        idx.order.iter().flat_map(|p| idx.rules.get(p).into_iter().flatten().map(move |r| (p.clone(), r.clone()))).collect()
    }

    pub fn len(&self) -> usize {
        let idx = self.inner.read().unwrap();
        idx.exact.len() + idx.wildcard.len()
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
                Some(ip) => RewriteTarget::Answer { ips: vec![ip.parse().unwrap()], ttl: 60 },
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
        assert_eq!(s.lookup("pangolin.asdf.cafe").unwrap().rule.target, RewriteTarget::Upstream);
        assert_eq!(s.lookup("app.asdf.cafe").unwrap().rule.pattern, "*.asdf.cafe");
        assert_eq!(s.lookup("a.b.asdf.cafe").unwrap().rule.pattern, "*.asdf.cafe");
        assert_eq!(s.lookup("y.x.asdf.cafe").unwrap().rule.pattern, "*.x.asdf.cafe");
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
    fn views_answers_tags_and_providers() {
        let s = RewriteStore::default();
        let cfg: crate::config::RewriteConfig = serde_json::from_value(serde_json::json!(
            {"name": "jf.asdf.cafe", "answers": {"lan": "192.168.0.229", "tailnet": ["100.64.0.5"], "default": "203.0.113.1"}}
        ))
        .unwrap();
        let lan_only: crate::config::RewriteConfig = serde_json::from_value(serde_json::json!({"name": "*.lan-only.cafe", "answer": "10.0.0.1", "views": ["lan"]})).unwrap();
        let no_default: crate::config::RewriteConfig = serde_json::from_value(serde_json::json!({"name": "nd.asdf.cafe", "answers": {"lan": "10.0.0.2"}})).unwrap();
        s.sink("static").publish(vec![RewriteRule::from_config(&cfg), RewriteRule::from_config(&lan_only), RewriteRule::from_config(&no_default)]);
        s.sink("docker").publish(vec![rule("nd.asdf.cafe", Some("10.9.9.9")), rule("x.lan-only.cafe", Some("10.8.8.8"))]);
        let v = |n| Some(ViewCtx { name: n, providers: None });
        assert_eq!(ips(&s.lookup_view("jf.asdf.cafe", v("lan")).unwrap()), ["192.168.0.229"]);
        assert_eq!(ips(&s.lookup_view("jf.asdf.cafe", v("tailnet")).unwrap()), ["100.64.0.5"]);
        assert_eq!(ips(&s.lookup_view("jf.asdf.cafe", v("default")).unwrap()), ["203.0.113.1"]);
        assert_eq!(ips(&s.lookup("jf.asdf.cafe").unwrap()), ["203.0.113.1"]);
        assert_eq!(s.lookup_view("jf.asdf.cafe", v("lan")).unwrap().view.as_deref(), Some("lan"));
        // Tagged wildcard: only in lan. Elsewhere the docker exact rule still wins as before.
        assert_eq!(ips(&s.lookup_view("a.lan-only.cafe", v("lan")).unwrap()), ["10.0.0.1"]);
        assert!(s.lookup_view("a.lan-only.cafe", v("default")).is_none());
        assert_eq!(ips(&s.lookup_view("x.lan-only.cafe", v("default")).unwrap()), ["10.8.8.8"]);
        // No answer for this view: the next provider's rule for the same name applies.
        assert_eq!(ips(&s.lookup_view("nd.asdf.cafe", v("lan")).unwrap()), ["10.0.0.2"]);
        assert_eq!(ips(&s.lookup_view("nd.asdf.cafe", v("default")).unwrap()), ["10.9.9.9"]);
        // View restricted to the docker provider.
        let only_docker = ["docker".to_string()];
        let d = Some(ViewCtx { name: "lan", providers: Some(&only_docker) });
        assert_eq!(s.lookup_view("nd.asdf.cafe", d).unwrap().provider, "docker");
        assert!(s.lookup_view("jf.asdf.cafe", d).is_none());
        // Serialized form round-trips (provider disk cache) and old entries still parse.
        let r = RewriteRule::from_config(&cfg);
        assert_eq!(serde_json::from_str::<RewriteRule>(&serde_json::to_string(&r).unwrap()).unwrap(), r);
        let old: RewriteRule = serde_json::from_str(r#"{"pattern":"a.b","target":{"kind":"upstream"}}"#).unwrap();
        assert!(old.view.is_empty());
    }
}
