//! Split-DNS rewrite rules and the pluggable `RewriteProvider` interface.
//!
//! Providers (static config now, Pangolin and Docker in phase 2) publish full rule
//! snapshots into a shared [`RewriteStore`]. Lookups pick the most specific rule:
//! exact name > longer wildcard > shorter wildcard. Ties go to the provider
//! registered first (static config is always first).

use std::collections::HashMap;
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
        Self { pattern: normalize(&c.name), target }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RewriteMatch {
    pub provider: String,
    pub rule: RewriteRule,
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
    /// pattern -> (provider index, rule)
    exact: HashMap<String, (usize, RewriteRule)>,
    wildcard: HashMap<String, (usize, RewriteRule)>,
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
                map.entry(key).or_insert((pi, r.clone()));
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

    /// Most specific rule for a normalized name.
    pub fn lookup(&self, name: &str) -> Option<RewriteMatch> {
        let idx = self.inner.read().unwrap();
        let hit = idx.exact.get(name).or_else(|| {
            // `*.example.com` matches `a.example.com` and deeper names, not the apex.
            suffixes(name).skip(1).find_map(|s| idx.wildcard.get(s))
        })?;
        Some(RewriteMatch { provider: idx.order[hit.0].clone(), rule: hit.1.clone() })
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
}
