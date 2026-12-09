//! Provider health status tracking and on-disk rewrite snapshot cache.
//!
//! Kept free of HTTP client dependencies so both built-in providers (`providers`) and
//! WASM rule plugins (`plugins`) share it without circular dependencies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::rewrite::RewriteRule;
use warren_observability::events::EventKind;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Health of one provider, shown in `/health` and `stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProviderStatus {
    /// `ok`, `cached` (serving the on-disk snapshot, no live success yet), `stale` (last
    /// refresh failed, serving last-good or cached snapshot), `error` or `starting`.
    pub state: String,
    pub rules: usize,
    pub last_success_unix: Option<u64>,
    pub last_attempt_unix: Option<u64>,
    pub last_error: Option<String>,
    /// `fetched_at` of the on-disk snapshot loaded at startup, if any.
    pub cached_at_unix: Option<u64>,
}

/// Shared status map for all providers.
#[derive(Clone, Default)]
pub struct ProviderStatuses(Arc<RwLock<BTreeMap<String, ProviderStatus>>>);

impl ProviderStatuses {
    pub fn register(&self, name: &str) {
        self.0.write().unwrap().insert(
            name.into(),
            ProviderStatus {
                state: "starting".into(),
                ..Default::default()
            },
        );
    }
    pub fn ok(&self, name: &str, rules: usize) {
        let t = now();
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        s.state = "ok".into();
        s.rules = rules;
        s.last_success_unix = Some(t);
        s.last_attempt_unix = Some(t);
        s.last_error = None;
    }
    /// Rules were loaded from the on-disk cache before the first fetch.
    pub fn cached(&self, name: &str, rules: usize, fetched_at: u64) {
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        s.state = "cached".into();
        s.rules = rules;
        s.cached_at_unix = Some(fetched_at);
    }
    pub fn failed(&self, name: &str, err: &anyhow::Error) {
        let mut m = self.0.write().unwrap();
        let s = m.entry(name.into()).or_default();
        if s.state != "stale" && s.state != "error" {
            warren_observability::events::emit(EventKind::ProviderFailed, name, format!("{err:#}"));
        }
        s.state = if s.last_success_unix.is_some() || s.cached_at_unix.is_some() {
            "stale"
        } else {
            "error"
        }
        .into();
        s.last_attempt_unix = Some(now());
        s.last_error = Some(format!("{err:#}"));
    }
    pub fn remove(&self, name: &str) {
        self.0.write().unwrap().remove(name);
    }
    pub fn get(&self, name: &str) -> Option<ProviderStatus> {
        self.0.read().unwrap().get(name).cloned()
    }
    pub fn snapshot(&self) -> BTreeMap<String, ProviderStatus> {
        self.0.read().unwrap().clone()
    }
}

pub const VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheFile {
    pub version: u32,
    pub fetched_at: u64,
    pub key_hash: String,
    pub rules: Vec<RewriteRule>,
}

/// FNV-1a 64 over the parts (NUL separated), hex.
pub fn key_hash(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for b in p.bytes().chain(std::iter::once(0)) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

pub struct SnapshotCache {
    path: PathBuf,
    key_hash: String,
    max_age_secs: Option<u64>,
    /// Rules and `fetched_at` unix timestamp last written (or loaded), to skip unchanged writes
    /// while periodically refreshing `fetched_at` when `max_age_secs` is configured.
    last: Mutex<Option<(Vec<RewriteRule>, u64)>>,
}

impl SnapshotCache {
    pub fn new(state_dir: &Path, name: &str, key_hash: String, max_age_secs: Option<u64>) -> Self {
        Self {
            path: state_dir.join("providers").join(format!("{name}.json")),
            key_hash,
            max_age_secs,
            last: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load a valid cache file: `(rules, fetched_at)`. Invalid files are ignored with a warning.
    pub fn load(&self) -> Option<(Vec<RewriteRule>, u64)> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!(path = %self.path.display(), "provider cache unreadable, ignoring: {e}");
                return None;
            }
        };
        let f: CacheFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(path = %self.path.display(), "provider cache corrupt, ignoring: {e}");
                return None;
            }
        };
        if f.version != VERSION {
            tracing::warn!(path = %self.path.display(), version = f.version, "provider cache version unknown, ignoring");
            return None;
        }
        if f.key_hash != self.key_hash {
            tracing::warn!(path = %self.path.display(), "provider cache is for a different source (hash mismatch), ignoring");
            return None;
        }
        if let Some(max) = self.max_age_secs
            && now().saturating_sub(f.fetched_at) > max
        {
            tracing::warn!(path = %self.path.display(), "provider cache older than cache_max_age_secs, ignoring");
            return None;
        }
        *self.last.lock().unwrap() = Some((f.rules.clone(), f.fetched_at));
        Some((f.rules, f.fetched_at))
    }

    /// Persist `rules` atomically if they differ from the last written/loaded snapshot, or if
    /// `max_age_secs` is configured and at least half of it has elapsed since the last write
    /// (preventing stable unchanged rules from expiring on disk). Returns whether a write happened.
    pub fn store(&self, rules: &[RewriteRule]) -> Result<bool> {
        let now = now();
        let mut last = self.last.lock().unwrap();
        if let Some((prev_rules, last_written)) = last.as_ref()
            && prev_rules.as_slice() == rules
        {
            let needs_refresh = self
                .max_age_secs
                .is_some_and(|max| now.saturating_sub(*last_written) >= (max / 2).max(1));
            if !needs_refresh {
                return Ok(false);
            }
        }
        let f = CacheFile {
            version: VERSION,
            fetched_at: now,
            key_hash: self.key_hash.clone(),
            rules: rules.to_vec(),
        };
        if let Some(p) = self.path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&f)?)?;
        std::fs::rename(&tmp, &self.path)?;
        *last = Some((rules.to_vec(), now));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rewrite::RewriteTarget;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("warren-pcache-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn rules() -> Vec<RewriteRule> {
        vec![RewriteRule {
            pattern: "a.example".into(),
            target: RewriteTarget::Upstream,
            view: Default::default(),
        }]
    }

    #[test]
    fn roundtrip_dedupe_and_rejects() {
        let d = dir("rt");
        let c = SnapshotCache::new(&d, "p", key_hash(&["e", "o"]), None);
        assert!(c.load().is_none());
        assert!(c.store(&rules()).unwrap());
        assert!(!c.store(&rules()).unwrap(), "unchanged -> no write");
        let c2 = SnapshotCache::new(&d, "p", key_hash(&["e", "o"]), None);
        assert_eq!(c2.load().unwrap().0, rules());
        // hash mismatch
        assert!(
            SnapshotCache::new(&d, "p", key_hash(&["e", "other"]), None)
                .load()
                .is_none()
        );
        // max age
        let mut f: CacheFile =
            serde_json::from_str(&std::fs::read_to_string(c.path()).unwrap()).unwrap();
        f.fetched_at -= 100;
        std::fs::write(c.path(), serde_json::to_string(&f).unwrap()).unwrap();
        assert!(
            SnapshotCache::new(&d, "p", key_hash(&["e", "o"]), Some(10))
                .load()
                .is_none()
        );
        assert!(
            SnapshotCache::new(&d, "p", key_hash(&["e", "o"]), Some(1000))
                .load()
                .is_some()
        );
        // unknown version
        f.version = 99;
        std::fs::write(c.path(), serde_json::to_string(&f).unwrap()).unwrap();
        assert!(c2.load().is_none());
        // corrupt
        std::fs::write(c.path(), "{not json").unwrap();
        assert!(c2.load().is_none());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn unchanged_rules_refresh_fetched_at_past_half_max_age() {
        let d = dir("refresh");
        let c = SnapshotCache::new(&d, "p", key_hash(&["e", "o"]), Some(100));
        assert!(c.store(&rules()).unwrap());
        assert!(!c.store(&rules()).unwrap(), "fresh -> no write");
        // Simulate an aged timestamp (> half of 100s) loaded from disk.
        let old_ts = now().saturating_sub(60);
        c.last.lock().unwrap().as_mut().unwrap().1 = old_ts;
        assert!(
            c.store(&rules()).unwrap(),
            "past half max_age_secs -> refreshes fetched_at"
        );
        let f: CacheFile =
            serde_json::from_str(&std::fs::read_to_string(c.path()).unwrap()).unwrap();
        assert!(f.fetched_at > old_ts);
        assert!(!c.store(&rules()).unwrap(), "fresh again -> no write");
        std::fs::remove_dir_all(&d).ok();
    }
}
