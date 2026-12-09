//! Temporary, expiring allow/block rules (pipeline stage 2).
//!
//! Managed via `warren allow|block <domain> --for 1h` and `warren temp list|remove`
//! over the control socket. When attached to a file ([`TempRules::attach`]) every
//! change is persisted so live rules survive restarts; expired rules are pruned.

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

#[derive(Default, Serialize, Deserialize)]
struct State {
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
            let loaded: State =
                serde_json::from_str(&s).with_context(|| format!("parsing {}", path.display()))?;
            let t = now();
            g.next_id = g.next_id.max(loaded.next_id);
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
                file: None,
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
