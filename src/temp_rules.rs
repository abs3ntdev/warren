//! Temporary, expiring allow/block rules (pipeline stage 2).
//!
//! Phase 1 provides the store and pipeline hook; the CLI `allow ... --for 1h`
//! command lands later and will call [`TempRules::add`] over the control socket.

use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    /// Unix seconds.
    pub expires_at: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[derive(Clone, Default)]
pub struct TempRules {
    inner: Arc<RwLock<(u64, Vec<TempRule>)>>,
}

impl TempRules {
    pub fn add(&self, domain: &str, action: TempAction, group: Option<String>, ttl: Duration) -> TempRule {
        let mut g = self.inner.write().unwrap();
        g.0 += 1;
        let r = TempRule {
            id: g.0,
            domain: crate::rewrite::normalize(domain),
            action,
            group,
            expires_at: now() + ttl.as_secs(),
        };
        g.1.push(r.clone());
        r
    }

    pub fn remove(&self, id: u64) -> bool {
        let mut g = self.inner.write().unwrap();
        let before = g.1.len();
        g.1.retain(|r| r.id != id);
        g.1.len() != before
    }

    pub fn list(&self) -> Vec<TempRule> {
        let t = now();
        self.inner.read().unwrap().1.iter().filter(|r| r.expires_at > t).cloned().collect()
    }

    /// Most specific live rule matching name + group.
    pub fn lookup(&self, name: &str, group: Option<&str>) -> Option<TempRule> {
        let t = now();
        self.inner
            .read()
            .unwrap()
            .1
            .iter()
            .filter(|r| r.expires_at > t && in_zone(name, &r.domain))
            .filter(|r| r.group.is_none() || r.group.as_deref() == group)
            .max_by_key(|r| r.domain.len())
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_scoped_and_expiring() {
        let t = TempRules::default();
        t.add("youtube.com", TempAction::Allow, Some("iot".into()), Duration::from_secs(3600));
        t.add("expired.com", TempAction::Block, None, Duration::ZERO);
        assert!(t.lookup("www.youtube.com", Some("iot")).is_some());
        assert!(t.lookup("www.youtube.com", Some("guests")).is_none());
        assert!(t.lookup("expired.com", None).is_none());
    }
}
