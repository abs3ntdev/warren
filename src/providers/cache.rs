//! On-disk snapshot cache for rewrite providers.
//!
//! After each successful refresh a provider writes its rules to
//! `<state_dir>/providers/<name>.json` (tmp file + rename, only when changed). On start the
//! file is loaded before the first fetch so rules are live immediately even if the source
//! is down. Files with an unknown `version`, a different `key_hash` (source identity such as
//! endpoint + org) or that fail to parse are ignored with a warning.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::rewrite::RewriteRule;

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
            && super::now().saturating_sub(f.fetched_at) > max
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
        let now = super::now();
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
        let old_ts = super::super::now().saturating_sub(60);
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
