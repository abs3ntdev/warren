//! Temporary, expiring allow/block rules (pipeline stage 2).
//!
//! Managed via `warren allow|block <domain> --for 1h` and `warren temp list|remove`
//! over the control socket. When attached to a file ([`TempRules::attach`]) every
//! change is persisted so live rules survive restarts; expired rules are pruned.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::rewrite::in_zone;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TempAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempRule {
    pub id: u64,
    /// Suffix-matched domain.
    pub domain: String,
    pub action: TempAction,
    /// `None` = all groups.
    pub group: Option<String>,
    /// Only this client IP (`None` = every client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<IpAddr>,
    /// Unix seconds.
    pub expires_at: u64,
    /// Free-text note (who/why).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Rule ids are local API handles. An imported rule keeps its original (node, id)
/// across hops. `seen` records the highest observed id per origin, even after
/// deletion, so removing a rule doesn't require an unbounded list of tombstones.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TempContext {
    seen: BTreeMap<String, u64>,
    origins: BTreeMap<u64, (String, u64)>,
}

impl TempContext {
    /// Old replicas assigned different handles to the same rule. Give each distinct
    /// value its own origin so missing unrelated rules never imply deletion.
    fn legacy_node(rule: &TempRule) -> String {
        let value = serde_json::to_string(&(
            &rule.domain,
            rule.action,
            &rule.group,
            rule.client,
            rule.expires_at,
            &rule.reason,
        ))
        .expect("serializing legacy rule fields");
        format!("legacy:{}", crate::provider_state::key_hash(&[&value]))
    }

    fn migrate(rules: &[TempRule]) -> Self {
        let mut context = Self::default();
        for rule in rules {
            let node = Self::legacy_node(rule);
            // Keep duplicate copies distinct by occurrence, not by local handle.
            let count = context.seen.entry(node.clone()).or_default();
            *count += 1;
            context.origins.insert(rule.id, (node, *count));
        }
        context
    }

    fn origin(&self, node: &str, id: u64) -> (String, u64) {
        self.origins
            .get(&id)
            .cloned()
            .unwrap_or_else(|| (node.to_owned(), id))
    }

    fn observe(&mut self, node: String, id: u64) {
        let last = self.seen.entry(node).or_default();
        *last = (*last).max(id);
    }

    fn observed(&self, (node, id): &(String, u64)) -> bool {
        self.seen.get(node).is_some_and(|last| last >= id)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State<C = TempContext> {
    #[serde(default)]
    context: C,
    #[serde(default)]
    received: BTreeMap<String, u64>,
    #[serde(default)]
    generation: u64,
    next_id: u64,
    rules: Vec<TempRule>,
    #[serde(skip)]
    file: Option<PathBuf>,
}

/// Domain that matches every name: an `allow` on it pauses blocking (globally, per group or per client).
pub const ANY: &str = "*";
/// TTL used for "until resumed" (100 years).
pub const FOREVER: Duration = Duration::from_secs(100 * 365 * 86400);

#[derive(Clone, Default)]
pub struct TempRules {
    inner: Arc<RwLock<State>>,
    /// Largest `expires_at` across stored rules (`0` when empty or all rules have expired).
    /// `0` = the pipeline skips the clock and lock entirely (single atomic load).
    max_expires_at: Arc<AtomicU64>,
}

impl TempRules {
    /// Load rules from `path` (if present) and persist every future change there.
    pub fn attach(&self, path: &Path) -> Result<usize> {
        let mut g = self.inner.write().unwrap();
        if path.exists() {
            let s = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            // Only a missing context marks pre-upgrade state. A present, empty
            // context is normal for new local rules before the first snapshot.
            let loaded: State<Option<TempContext>> =
                serde_json::from_str(&s).with_context(|| format!("parsing {}", path.display()))?;
            let t = now();
            g.context = loaded
                .context
                .unwrap_or_else(|| TempContext::migrate(&loaded.rules));
            g.received = loaded.received;
            g.generation = loaded.generation;
            g.next_id = g
                .next_id
                .max(loaded.next_id)
                .max(g.context.seen.values().copied().max().unwrap_or(0));
            for r in loaded.rules.into_iter().filter(|r| r.expires_at > t) {
                if !g.rules.iter().any(|x| x.id == r.id) {
                    g.rules.push(r);
                }
            }
        }
        g.file = Some(path.to_path_buf());
        Self::save(&mut g, &self.max_expires_at);
        Ok(g.rules.len())
    }

    fn save(g: &mut State, max_expires_at: &AtomicU64) {
        let t = now();
        g.rules.retain(|r| r.expires_at > t);
        g.context
            .origins
            .retain(|id, _| g.rules.iter().any(|r| r.id == *id));
        let max_exp = g.rules.iter().map(|r| r.expires_at).max().unwrap_or(0);
        max_expires_at.store(max_exp, Ordering::Release);
        let Some(p) = g.file.clone() else { return };
        let res = (|| -> Result<()> {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&*g)?)?;
            std::fs::rename(&tmp, &p)?;
            Ok(())
        })();
        if let Err(e) = res {
            tracing::warn!("persisting temp rules to {} failed: {e:#}", p.display());
        }
    }

    pub fn add(
        &self,
        domain: &str,
        action: TempAction,
        group: Option<String>,
        ttl: Duration,
    ) -> TempRule {
        self.add_with_reason(domain, action, group, ttl, None)
    }

    pub fn add_with_reason(
        &self,
        domain: &str,
        action: TempAction,
        group: Option<String>,
        ttl: Duration,
        reason: Option<String>,
    ) -> TempRule {
        self.add_for_client(domain, action, group, None, ttl, reason)
    }

    /// Like [`Self::add_with_reason`], optionally scoped to one client IP. `domain` [`ANY`] matches every name.
    pub fn add_for_client(
        &self,
        domain: &str,
        action: TempAction,
        group: Option<String>,
        client: Option<IpAddr>,
        ttl: Duration,
        reason: Option<String>,
    ) -> TempRule {
        let mut g = self.inner.write().unwrap();
        g.next_id += 1;
        let r = TempRule {
            id: g.next_id,
            domain: crate::rewrite::normalize(domain),
            action,
            group,
            client,
            expires_at: now().saturating_add(ttl.as_secs()),
            reason,
        };
        g.rules.push(r.clone());
        Self::save(&mut g, &self.max_expires_at);
        r
    }

    pub fn remove(&self, id: u64) -> bool {
        let mut g = self.inner.write().unwrap();
        let before = g.rules.len();
        g.rules.retain(|r| r.id != id);
        let removed = g.rules.len() != before;
        Self::save(&mut g, &self.max_expires_at);
        removed
    }

    pub fn list(&self) -> Vec<TempRule> {
        let t = now();
        self.inner
            .read()
            .unwrap()
            .rules
            .iter()
            .filter(|r| r.expires_at > t)
            .cloned()
            .collect()
    }

    /// Assign the generation under the same lock as snapshot capture. A slow caller
    /// cannot label an earlier list with a later generation.
    pub fn sync_snapshot(&self, node: &str) -> (u64, Vec<TempRule>, TempContext) {
        let mut g = self.inner.write().unwrap();
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        g.generation = (g.generation + 1).max(millis << 16);
        let next_id = g.next_id;
        g.context.observe(node.to_owned(), next_id);
        Self::save(&mut g, &self.max_expires_at);
        (g.generation, g.rules.clone(), g.context.clone())
    }

    /// Merge a full observed set under the mutation lock. Absence means deletion
    /// only when that side has observed the addition. This works in either direction:
    /// a stale echo can't resurrect a locally deleted rule, even via a third node.
    pub fn merge_peer(
        &self,
        local: &str,
        peer: String,
        generation: Option<u64>,
        rules: Vec<TempRule>,
        context: Option<TempContext>,
    ) -> Option<(usize, usize)> {
        let mut g = self.inner.write().unwrap();
        if peer == local
            || g.received
                .get(&peer)
                .is_some_and(|last| generation.is_none_or(|n| n <= *last))
        {
            return None;
        }
        let t = now();
        let legacy = context.is_none();
        let mut remote = context.unwrap_or_default();
        if legacy {
            // Older snapshots can only speak for rules attributed to their sender.
            if let Some(last) = g.context.seen.get(&peer) {
                remote.observe(peer.clone(), *last);
            }
        }
        let mut incoming = BTreeMap::new();
        for mut rule in rules {
            rule.domain = crate::rewrite::normalize(&rule.domain);
            let mut origin = remote.origin(&peer, rule.id);
            if legacy {
                // A delayed pre-upgrade snapshot may echo a migrated rule even
                // after a resume. Only remap identities known from migration.
                let node = TempContext::legacy_node(&rule);
                let occurrence = remote.seen.get(&node).copied().unwrap_or(0) + 1;
                if g.context.seen.get(&node).is_some_and(|n| occurrence <= *n) {
                    origin = (node, occurrence);
                }
            }
            remote.observe(origin.0.clone(), origin.1);
            if rule.expires_at > t {
                incoming.insert(origin, rule);
            }
        }
        // Don't let a peer exhaust the local counter with a near-u64::MAX id.
        if remote.seen.values().any(|&id| id > i64::MAX as u64) {
            return None;
        }
        let next_id = g.next_id;
        g.context.observe(local.to_owned(), next_id);
        let mut removed = 0;
        let State { context, rules, .. } = &mut *g;
        rules.retain_mut(|rule| {
            let origin = context.origin(local, rule.id);
            if let Some(mut other) = incoming.remove(&origin) {
                if legacy && origin.0 != local {
                    other.id = rule.id;
                    *rule = other;
                }
                true
            } else if remote.observed(&origin) {
                removed += 1;
                false
            } else {
                true
            }
        });
        let mut added = 0;
        for (origin, mut rule) in incoming {
            if g.context.observed(&origin) || origin.0 == local {
                continue;
            }
            g.next_id += 1;
            rule.id = g.next_id;
            g.context.origins.insert(rule.id, origin);
            g.rules.push(rule);
            added += 1;
        }
        for (node, id) in remote.seen {
            if node != local {
                // Local ids double as a logical clock. The next addition must
                // sort after everything observed, including relayed updates.
                g.next_id = g.next_id.max(id);
                g.context.observe(node, id);
            }
        }
        if let Some(n) = generation {
            g.received.insert(peer, n);
        }
        // Equally specific rules use the last match. Break concurrent ties the
        // same way everywhere, independent of delivery order and local handles.
        let State { context, rules, .. } = &mut *g;
        rules.sort_by_cached_key(|rule| {
            let (node, id) = context.origin(local, rule.id);
            (id, node)
        });
        Self::save(&mut g, &self.max_expires_at);
        Some((added, removed))
    }

    /// Most specific live rule matching name + group (any client).
    pub fn lookup(&self, name: &str, group: Option<&str>) -> Option<TempRule> {
        self.lookup_client(name, group, None)
    }

    /// Most specific live rule for `name` / `group` / `client`: client-scoped beats unscoped,
    /// then the longest domain ([`ANY`] is the least specific). Costs one atomic load when the store is empty.
    #[inline]
    pub fn lookup_client(
        &self,
        name: &str,
        group: Option<&str>,
        client: Option<IpAddr>,
    ) -> Option<TempRule> {
        let max_exp = self.max_expires_at.load(Ordering::Acquire);
        if max_exp == 0 {
            return None;
        }
        let t = now();
        if t >= max_exp {
            // Every stored rule has expired; atomically return to the 1-load fast path without
            // acquiring `RwLock::read()`, and without clobbering a concurrent `add()`.
            let _ = self.max_expires_at.compare_exchange(
                max_exp,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            return None;
        }
        self.inner
            .read()
            .unwrap()
            .rules
            .iter()
            .filter(|r| r.expires_at > t && (r.domain == ANY || in_zone(name, &r.domain)))
            .filter(|r| r.group.is_none() || r.group.as_deref() == group)
            .filter(|r| r.client.is_none() || r.client == client)
            .max_by_key(|r| {
                (
                    r.client.is_some(),
                    if r.domain == ANY {
                        0
                    } else {
                        r.domain.len() + 1
                    },
                )
            })
            .cloned()
    }

    /// Live blocking pause: `allow` on [`ANY`] for exactly this scope.
    pub fn pause_for(&self, group: Option<&str>, client: Option<IpAddr>) -> Option<TempRule> {
        self.list()
            .into_iter()
            .filter(|r| {
                r.domain == ANY
                    && r.action == TempAction::Allow
                    && r.group.as_deref() == group
                    && r.client == client
            })
            .max_by_key(|r| r.expires_at)
    }

    /// Remove every pause for exactly this scope. Returns how many were removed.
    pub fn resume(&self, group: Option<&str>, client: Option<IpAddr>) -> usize {
        let mut g = self.inner.write().unwrap();
        let before = g.rules.len();
        g.rules.retain(|r| {
            !(r.domain == ANY
                && r.action == TempAction::Allow
                && r.group.as_deref() == group
                && r.client == client)
        });
        let n = before - g.rules.len();
        Self::save(&mut g, &self.max_expires_at);
        n
    }

    /// Copy of all live rules into a detached store (used by `diff` sandboxes).
    pub fn detached_copy(&self) -> TempRules {
        let g = self.inner.read().unwrap();
        let t = now();
        let rules: Vec<TempRule> = g
            .rules
            .iter()
            .filter(|r| r.expires_at > t)
            .cloned()
            .collect();
        let max_exp = rules.iter().map(|r| r.expires_at).max().unwrap_or(0);
        TempRules {
            inner: Arc::new(RwLock::new(State {
                next_id: g.next_id,
                rules,
                ..State::default()
            })),
            max_expires_at: Arc::new(AtomicU64::new(max_exp)),
        }
    }
}

/// Parse `90`, `30s`, `15m`, `1h`, `2d`, `1h30m` into a duration (humantime syntax,
/// plus bare seconds). Rejects zero and overflowing values.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let d = match s.parse::<u64>() {
        Ok(n) => Duration::from_secs(n),
        Err(_) => humantime::parse_duration(s).with_context(|| format!("bad duration {s:?}"))?,
    };
    anyhow::ensure!(!d.is_zero(), "bad duration {s:?}");
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_scoped_and_expiring() {
        let t = TempRules::default();
        t.add(
            "youtube.com",
            TempAction::Allow,
            Some("iot".into()),
            Duration::from_secs(3600),
        );
        t.add("expired.com", TempAction::Block, None, Duration::ZERO);
        assert!(t.lookup("www.youtube.com", Some("iot")).is_some());
        assert!(t.lookup("www.youtube.com", Some("guests")).is_none());
        assert!(t.lookup("expired.com", None).is_none());
    }

    #[test]
    fn persists_across_restart_and_drops_expired() {
        let p =
            std::env::temp_dir().join(format!("warren-temp-{}-{}.json", std::process::id(), now()));
        let _ = std::fs::remove_file(&p);
        let a = TempRules::default();
        a.attach(&p).unwrap();
        let live = a.add_with_reason(
            "youtube.com",
            TempAction::Allow,
            Some("iot".into()),
            Duration::from_secs(3600),
            Some("homework".into()),
        );
        a.add("gone.com", TempAction::Block, None, Duration::ZERO);
        // "Restart": a fresh store loads only the live rule and keeps ids monotonic.
        let b = TempRules::default();
        assert_eq!(b.attach(&p).unwrap(), 1);
        let l = b.list();
        assert_eq!(l[0].id, live.id);
        assert_eq!(l[0].reason.as_deref(), Some("homework"));
        assert!(
            b.add("x.com", TempAction::Block, None, Duration::from_secs(5))
                .id
                > live.id
        );
        assert!(b.remove(live.id));
        let c = TempRules::default();
        assert_eq!(c.attach(&p).unwrap(), 1);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn later_block_wins_on_both_peers_after_observing_a_high_id_allow() {
        let a = TempRules::default();
        let b = TempRules::default();
        for _ in 0..5 {
            a.add("expired.example", TempAction::Allow, None, Duration::ZERO);
        }
        a.add("ads.example", TempAction::Allow, None, FOREVER);
        let (n, rules, ctx) = a.sync_snapshot("alpha");
        b.merge_peer("beta", "alpha".into(), Some(n), rules, Some(ctx))
            .unwrap();
        b.add("ads.example", TempAction::Block, None, FOREVER);
        let (n, rules, ctx) = b.sync_snapshot("beta");
        a.merge_peer("alpha", "beta".into(), Some(n), rules, Some(ctx))
            .unwrap();
        for store in [&a, &b] {
            assert_eq!(
                store.lookup("ads.example", None).unwrap().action,
                TempAction::Block
            );
        }
    }

    #[test]
    fn resume_before_first_sync_removes_migrated_pause_despite_delayed_copies() {
        let expires = now() + 3600;
        let upgrade = |id, group| {
            let path = std::env::temp_dir()
                .join(format!("warren-legacy-{}-{id}.json", std::process::id()));
            let old = serde_json::json!({"next_id": id, "rules": [
                {"id": id - 1, "domain": "*", "action": "allow", "expires_at": expires},
                {"id": id, "domain": "*", "action": "allow", "expires_at": expires, "group": group},
            ]});
            std::fs::write(&path, old.to_string()).unwrap();
            let store = TempRules::default();
            store.attach(&path).unwrap();
            (store, path)
        };
        // Before origin tracking, each peer allocated its own local handle.
        let (a, pa) = upgrade(3, "lan");
        let (b, pb) = upgrade(27, "guests");
        let (n, delayed, ctx) = b.sync_snapshot("beta");
        assert_eq!(a.resume(None, None), 1);
        let restarted = TempRules::default();
        restarted.attach(&pa).unwrap();
        let (m, rules, context) = restarted.sync_snapshot("alpha");
        b.merge_peer("beta", "alpha".into(), Some(m), rules, Some(context))
            .unwrap();
        assert!(b.pause_for(None, None).is_none());
        restarted
            .merge_peer("alpha", "beta".into(), Some(n), delayed.clone(), Some(ctx))
            .unwrap();
        assert!(restarted.pause_for(None, None).is_none());
        b.merge_peer("beta", "old".into(), None, delayed, None)
            .unwrap();
        assert!(b.pause_for(None, None).is_none());
        for store in [&restarted, &b] {
            assert!(store.pause_for(Some("lan"), None).is_some());
            assert!(store.pause_for(Some("guests"), None).is_some());
            assert_eq!(store.list().len(), 2);
        }
        std::fs::remove_file(pa).unwrap();
        std::fs::remove_file(pb).unwrap();
    }

    #[test]
    fn client_scope_and_pause() {
        let t = TempRules::default();
        assert!(t.lookup_client("a.com", None, None).is_none());
        let c: IpAddr = "10.0.0.7".parse().unwrap();
        let other: IpAddr = "10.0.0.8".parse().unwrap();
        t.add_for_client(ANY, TempAction::Allow, None, Some(c), FOREVER, None);
        t.add_for_client(
            "ads.com",
            TempAction::Block,
            None,
            None,
            Duration::from_secs(60),
            None,
        );
        // Client-scoped pause beats an unscoped specific block.
        assert_eq!(
            t.lookup_client("x.ads.com", None, Some(c)).unwrap().action,
            TempAction::Allow
        );
        assert_eq!(
            t.lookup_client("x.ads.com", None, Some(other))
                .unwrap()
                .action,
            TempAction::Block
        );
        assert!(t.lookup_client("b.com", None, Some(other)).is_none());
        assert!(t.pause_for(None, Some(c)).is_some());
        assert!(t.pause_for(None, None).is_none());
        // Global pause is less specific than a domain block.
        t.add_for_client(
            ANY,
            TempAction::Allow,
            None,
            None,
            Duration::from_secs(60),
            None,
        );
        assert_eq!(
            t.lookup_client("ads.com", None, Some(other))
                .unwrap()
                .action,
            TempAction::Block
        );
        assert_eq!(
            t.lookup_client("b.com", None, Some(other)).unwrap().domain,
            ANY
        );
        assert_eq!(t.resume(None, Some(c)), 1);
        assert_eq!(t.resume(None, None), 1);
        assert!(t.pause_for(None, Some(c)).is_none());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1h").unwrap().as_secs(), 3600);
        assert_eq!(parse_duration("1h30m").unwrap().as_secs(), 5400);
        assert_eq!(parse_duration("45").unwrap().as_secs(), 45);
        assert!(parse_duration("1x").is_err());
        assert!(parse_duration("h").is_err());
        assert_eq!(parse_duration("30m").unwrap().as_secs(), 1800);
        assert_eq!(parse_duration("2d").unwrap().as_secs(), 172_800);
        assert_eq!(parse_duration("1w").unwrap().as_secs(), 604_800);
        assert_eq!(parse_duration(" 1h 30m ").unwrap().as_secs(), 5400);
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration("18446744073709551615w").is_err());
    }

    #[test]
    fn expired_rules_return_to_fast_path() {
        let t = TempRules::default();
        assert_eq!(t.max_expires_at.load(Ordering::Relaxed), 0);
        // Simulate a rule that was live when added and has now expired.
        {
            let mut g = t.inner.write().unwrap();
            let past = now().saturating_sub(1).max(1);
            g.rules.push(TempRule {
                id: 1,
                domain: "expired.example".into(),
                action: TempAction::Block,
                group: None,
                client: None,
                expires_at: past,
                reason: None,
            });
            t.max_expires_at.store(past, Ordering::Release);
        }
        assert_ne!(t.max_expires_at.load(Ordering::Relaxed), 0);
        // Lookup detects expiry without acquiring the read lock and resets the atomic to 0.
        assert!(t.lookup("expired.example", None).is_none());
        assert_eq!(t.max_expires_at.load(Ordering::Relaxed), 0);
        // Adding a live rule re-arms max_expires_at; removing it resets back to 0.
        let r = t.add(
            "live.example",
            TempAction::Allow,
            None,
            Duration::from_secs(60),
        );
        assert!(t.max_expires_at.load(Ordering::Relaxed) > now());
        assert!(t.remove(r.id));
        assert_eq!(t.max_expires_at.load(Ordering::Relaxed), 0);
    }
}
