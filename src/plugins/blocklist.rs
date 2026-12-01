//! `blocklist-source.fetch`: plugins supply a named blocklist on a timer.
//!
//! The plugin's result is normalized into [`ListData`] (structured [`ListEntry`]s plus raw list
//! texts for the host parser), cached at `state_dir/plugins/<name>/blocklist.json` (served at
//! startup before the first fetch, kept when a fetch fails) and handed to a [`ListSink`].
//! The sink is the only coupling to the blocking engine: [`BlockerSink`] adapts it to the
//! current `Blocker::set_list` (suffix block sets only); the compiled-set engine replaces it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::hot::ex::blocklist_source as wit;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Domain and everything below it.
    Suffix,
    /// Only the domain.
    Exact,
    /// Names below the domain, not the domain itself.
    SubdomainsOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListEntry {
    /// Lowercase, no trailing dot.
    pub domain: String,
    pub kind: EntryKind,
    #[serde(rename = "match")]
    pub matching: MatchKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawList {
    pub text: String,
    /// `hosts`, `adblock`, `domains`; None = auto-detect.
    pub format: Option<String>,
}

/// One plugin-provided list: structured entries plus raw texts to parse host-side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListData {
    pub entries: Vec<ListEntry>,
    pub raw: Vec<RawList>,
}

impl ListData {
    pub fn len_hint(&self) -> usize {
        self.entries.len() + self.raw.iter().map(|r| r.text.lines().count()).sum::<usize>()
    }
}

/// Receives plugin lists. Implemented by the blocking engine adapter.
pub trait ListSink: Send + Sync {
    /// Replace list `name` with `data`. Returns the number of effective entries.
    fn set_plugin_list(&self, name: &str, data: &ListData) -> usize;
}

/// Adapter onto the current `Blocker` (suffix sets): block+suffix entries and raw texts
/// (via `blocking::parse_list`) are applied; allow / exact / subdomains-only entries are not
/// representable yet and are skipped with a warning.
pub struct BlockerSink(pub crate::blocking::Blocker);

impl ListSink for BlockerSink {
    fn set_plugin_list(&self, name: &str, data: &ListData) -> usize {
        let mut set = std::collections::HashSet::new();
        let mut skipped = 0usize;
        for e in &data.entries {
            if e.kind == EntryKind::Block && e.matching == MatchKind::Suffix {
                set.insert(e.domain.clone());
            } else {
                skipped += 1;
            }
        }
        for r in &data.raw {
            set.extend(crate::blocking::parse_list(&r.text));
        }
        if skipped > 0 {
            tracing::warn!(list = name, skipped, "plugin list: allow/exact/subdomains-only entries are not supported by the blocking engine yet, skipped");
        }
        let n = set.len();
        self.0.set_list(name, set);
        n
    }
}

fn norm(d: &str) -> String {
    d.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase()
}

/// Convert and normalize a plugin result; empty / invalid domains are dropped.
pub fn from_wit(d: wit::ListData) -> ListData {
    let entries = d
        .entries
        .into_iter()
        .filter_map(|e| {
            let domain = norm(&e.domain);
            (!domain.is_empty() && !domain.contains(char::is_whitespace)).then_some(ListEntry {
                domain,
                kind: match e.kind {
                    wit::EntryKind::Block => EntryKind::Block,
                    wit::EntryKind::Allow => EntryKind::Allow,
                },
                matching: match e.match_ {
                    wit::MatchKind::Suffix => MatchKind::Suffix,
                    wit::MatchKind::Exact => MatchKind::Exact,
                    wit::MatchKind::SubdomainsOnly => MatchKind::SubdomainsOnly,
                },
            })
        })
        .collect();
    ListData { entries, raw: d.raw.into_iter().map(|r| RawList { text: r.text, format: r.format }).collect() }
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    fetched_at_unix: u64,
    /// Plugin config hash: a config change invalidates the cache.
    key: String,
    list: ListData,
}

pub struct ListCache {
    path: PathBuf,
    key: String,
    max_age_secs: Option<u64>,
}

impl ListCache {
    pub fn new(state_dir: &Path, plugin: &str, key: String, max_age_secs: Option<u64>) -> Self {
        Self { path: state_dir.join("plugins").join(plugin).join("blocklist.json"), key, max_age_secs }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn load(&self) -> Option<(ListData, u64)> {
        let c: CacheFile = serde_json::from_slice(&std::fs::read(&self.path).ok()?).ok()?;
        let age = crate::providers::now().saturating_sub(c.fetched_at_unix);
        (c.key == self.key && self.max_age_secs.is_none_or(|m| age <= m)).then_some((c.list, c.fetched_at_unix))
    }
    pub fn store(&self, list: &ListData) -> Result<()> {
        let dir = self.path.parent().expect("cache dir");
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_vec(&CacheFile { fetched_at_unix: crate::providers::now(), key: self.key.clone(), list: list.clone() })?;
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Provider-status key for a plugin list (`/health`, `plugin info`).
pub fn status_name(list: &str) -> String {
    format!("blocklist:{list}")
}

/// Timer loop: fetch, cache, publish; failures keep the last list.
pub(crate) async fn run(
    inst: Arc<super::runtime::Loaded>,
    sink: Arc<dyn ListSink>,
    cache: ListCache,
    statuses: crate::providers::ProviderStatuses,
) {
    let cfg = inst.cfg().clone();
    let list = cfg.blocklist_name();
    let sname = status_name(&list);
    let interval = Duration::from_secs(cfg.hooks.blocklist.as_ref().map(|b| b.interval_secs).unwrap_or(3600).max(1));
    let Some(h) = inst.v2() else { return };
    loop {
        let t0 = std::time::Instant::now();
        match h.fetch_blocklist().await.map(from_wit) {
            Ok(data) => {
                if let Err(e) = cache.store(&data) {
                    tracing::warn!(plugin = %cfg.name, "writing list cache {} failed: {e:#}", cache.path().display());
                }
                let n = sink.set_plugin_list(&list, &data);
                statuses.ok(&sname, n);
                crate::metrics::global().plugin_call(&cfg.name, super::hot::BLOCKLIST, "ok", t0.elapsed());
                tracing::info!(plugin = %cfg.name, list = %list, entries = n, "plugin blocklist updated");
            }
            Err(e) => {
                crate::metrics::global().plugin_call(&cfg.name, super::hot::BLOCKLIST, "error", t0.elapsed());
                tracing::warn!(plugin = %cfg.name, list = %list, "plugin blocklist fetch failed, keeping last list: {e:#}");
                statuses.failed(&sname, &e);
                crate::metrics::global().list_failed(&list);
            }
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(d: &str, kind: EntryKind, m: MatchKind) -> ListEntry {
        ListEntry { domain: d.into(), kind, matching: m }
    }

    #[test]
    fn blocker_sink_applies_supported_entries_and_raw_text() {
        let b = crate::blocking::Blocker::default();
        let data = ListData {
            entries: vec![
                e("ads.test", EntryKind::Block, MatchKind::Suffix),
                e("ok.test", EntryKind::Allow, MatchKind::Suffix),
                e("only.test", EntryKind::Block, MatchKind::Exact),
            ],
            raw: vec![RawList { text: "0.0.0.0 hosts.test\n||adb.test^\n".into(), format: None }],
        };
        assert_eq!(BlockerSink(b.clone()).set_plugin_list("pl", &data), 3);
        assert_eq!(b.list_status()[0].entries, 3);
    }

    #[test]
    fn cache_round_trip_key_and_age() {
        let d = std::env::temp_dir().join(format!("warren-blcache-{}", std::process::id()));
        let data = ListData { entries: vec![e("a.test", EntryKind::Block, MatchKind::Suffix)], raw: vec![] };
        ListCache::new(&d, "p", "k1".into(), None).store(&data).unwrap();
        assert_eq!(ListCache::new(&d, "p", "k1".into(), None).load().unwrap().0, data);
        assert!(ListCache::new(&d, "p", "k2".into(), None).load().is_none(), "config change invalidates");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn normalizes_domains() {
        assert_eq!(norm(" *.Ads.Test. "), "ads.test");
    }
}
