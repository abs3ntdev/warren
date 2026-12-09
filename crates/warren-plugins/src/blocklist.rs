//! `blocklist-source.fetch`: plugins supply a named blocklist on a timer.
//!
//! The plugin's result is normalized into [`ListData`] (structured [`ListEntry`]s plus raw list
//! texts for the host parser), cached at `state_dir/plugins/<name>/blocklist.json` (served at
//! startup before the first fetch, kept when a fetch fails) and handed to a [`ListSink`].
//! The sink is the only coupling to the blocking engine: [`BlockerSink`] compiles it into the
//! `Blocker` table with full allow / exact / subdomains-only semantics.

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
        self.entries.len()
            + self
                .raw
                .iter()
                .map(|r| r.text.lines().count())
                .sum::<usize>()
    }
}

/// Receives plugin lists. Implemented by the blocking engine adapter.
pub trait ListSink: Send + Sync {
    /// Replace list `name` with `data`. Returns the number of effective entries.
    fn set_plugin_list(&self, name: &str, data: &ListData) -> usize;
}

/// Adapter onto the compiled-set `Blocker`: structured entries keep their kind and match, and
/// raw texts go through `blocking::parse` with their declared (or detected) format.
pub struct BlockerSink(pub warren_blocking::Blocker);

/// Convert plugin list data into a parsed list (entries normalized, IDN -> punycode).
pub fn to_parsed(data: &ListData) -> warren_blocking::parse::Parsed {
    use warren_blocking::parse::{self, Entry, Format, Kind, Match, Parsed};
    let mut out = Parsed::default();
    for e in &data.entries {
        out.stats.lines += 1;
        match parse::normalize_name(&e.domain) {
            Some(domain) => {
                out.stats.entries += 1;
                out.entries.push(Entry {
                    domain,
                    kind: match e.kind {
                        EntryKind::Block => Kind::Block,
                        EntryKind::Allow => Kind::Allow,
                    },
                    matching: match e.matching {
                        MatchKind::Suffix => Match::Suffix,
                        MatchKind::Exact => Match::Exact,
                        MatchKind::SubdomainsOnly => Match::SubdomainsOnly,
                    },
                });
            }
            None => *out.stats.skipped.entry("invalid_name").or_default() += 1,
        }
    }
    for r in &data.raw {
        let f: Format = r
            .format
            .as_deref()
            .and_then(|f| serde_json::from_value(serde_json::Value::String(f.to_string())).ok())
            .unwrap_or_else(|| {
                if let Some(f) = &r.format {
                    tracing::warn!(format = %f, "plugin list: unknown raw format, auto-detecting");
                }
                Format::Auto
            });
        let p = parse::parse(&r.text, f);
        out.stats.lines += p.stats.lines;
        out.stats.entries += p.stats.entries;
        for (k, v) in p.stats.skipped {
            *out.stats.skipped.entry(k).or_default() += v;
        }
        out.stats.detected = p.stats.detected;
        out.entries.extend(p.entries);
        out.regexes.extend(p.regexes);
    }
    out
}

impl ListSink for BlockerSink {
    fn set_plugin_list(&self, name: &str, data: &ListData) -> usize {
        let b = self.0.clone();
        let parsed = to_parsed(data);
        // Rebuild off the async runtime when called from it.
        let name2 = name.to_string();
        let run = move || b.set_list(&name2, parsed);
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(run)
            }
            _ => run(),
        }
    }
}

fn norm(d: &str) -> String {
    d.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase()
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
    ListData {
        entries,
        raw: d
            .raw
            .into_iter()
            .map(|r| RawList {
                text: r.text,
                format: r.format,
            })
            .collect(),
    }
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
        Self {
            path: state_dir
                .join("plugins")
                .join(plugin)
                .join("blocklist.json"),
            key,
            max_age_secs,
        }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn load(&self) -> Option<(ListData, u64)> {
        let c: CacheFile = serde_json::from_slice(&std::fs::read(&self.path).ok()?).ok()?;
        let age = warren_dns_data::provider_state::now().saturating_sub(c.fetched_at_unix);
        (c.key == self.key && self.max_age_secs.is_none_or(|m| age <= m))
            .then_some((c.list, c.fetched_at_unix))
    }
    pub fn store(&self, list: &ListData) -> Result<()> {
        let dir = self.path.parent().expect("cache dir");
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_vec(&CacheFile {
            fetched_at_unix: warren_dns_data::provider_state::now(),
            key: self.key.clone(),
            list: list.clone(),
        })?;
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
    statuses: warren_dns_data::provider_state::ProviderStatuses,
) {
    let cfg = inst.cfg().clone();
    let list = cfg.blocklist_name();
    let sname = status_name(&list);
    let interval = Duration::from_secs(
        cfg.hooks
            .blocklist
            .as_ref()
            .map(|b| b.interval_secs)
            .unwrap_or(3600)
            .max(1),
    );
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
                warren_observability::metrics::global().plugin_call(
                    &cfg.name,
                    super::hot::BLOCKLIST,
                    "ok",
                    t0.elapsed(),
                );
                tracing::info!(plugin = %cfg.name, list = %list, entries = n, "plugin blocklist updated");
            }
            Err(e) => {
                warren_observability::metrics::global().plugin_call(
                    &cfg.name,
                    super::hot::BLOCKLIST,
                    "error",
                    t0.elapsed(),
                );
                tracing::warn!(plugin = %cfg.name, list = %list, "plugin blocklist fetch failed, keeping last list: {e:#}");
                statuses.failed(&sname, &e);
                warren_observability::metrics::global().list_failed(&list);
            }
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(d: &str, kind: EntryKind, m: MatchKind) -> ListEntry {
        ListEntry {
            domain: d.into(),
            kind,
            matching: m,
        }
    }

    #[test]
    fn blocker_sink_applies_all_entry_kinds_and_raw_text() {
        use warren_blocking::BlockDecision as D;
        let b = warren_blocking::Blocker::default();
        let g: warren_config::GroupConfig = serde_json::from_value(
            serde_json::json!({"name": "g", "clients": ["0.0.0.0/0"], "lists": ["pl"]}),
        )
        .unwrap();
        b.set_groups(&[g]);
        let data = ListData {
            entries: vec![
                e("ads.test", EntryKind::Block, MatchKind::Suffix),
                e("ok.ads.test", EntryKind::Allow, MatchKind::Suffix),
                e("only.test", EntryKind::Block, MatchKind::Exact),
                e("sub.test", EntryKind::Block, MatchKind::SubdomainsOnly),
            ],
            raw: vec![RawList {
                text: "0.0.0.0 hosts.test\n||adb.test^\n".into(),
                format: None,
            }],
        };
        assert_eq!(BlockerSink(b.clone()).set_plugin_list("pl", &data), 6);
        assert_eq!(b.list_status()[0].entries, 6);
        let d = |n: &str| b.check(Some("g"), n);
        assert!(matches!(d("x.ads.test"), D::Blocked { .. }));
        assert!(matches!(d("a.ok.ads.test"), D::Allowed { .. }));
        assert!(matches!(d("only.test"), D::Blocked { .. }));
        assert!(matches!(d("x.only.test"), D::Pass { .. }));
        assert!(matches!(d("sub.test"), D::Pass { .. }));
        assert!(matches!(d("a.sub.test"), D::Blocked { .. }));
        assert!(matches!(d("hosts.test"), D::Blocked { .. }));
        assert!(matches!(d("adb.test"), D::Blocked { .. }));
    }

    #[test]
    fn cache_round_trip_key_and_age() {
        let d = std::env::temp_dir().join(format!("warren-blcache-{}", std::process::id()));
        let data = ListData {
            entries: vec![e("a.test", EntryKind::Block, MatchKind::Suffix)],
            raw: vec![],
        };
        ListCache::new(&d, "p", "k1".into(), None)
            .store(&data)
            .unwrap();
        assert_eq!(
            ListCache::new(&d, "p", "k1".into(), None).load().unwrap().0,
            data
        );
        assert!(
            ListCache::new(&d, "p", "k2".into(), None).load().is_none(),
            "config change invalidates"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn normalizes_domains() {
        assert_eq!(norm(" *.Ads.Test. "), "ads.test");
    }
}
