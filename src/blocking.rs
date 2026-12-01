//! Per-client-group domain blocking.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{BlockingConfig, GroupConfig, ListConfig};
use crate::rewrite::{normalize, suffixes};

pub mod fetch;
pub mod parse;
pub mod set;

/// Parse a domain list. Supports plain domains, `*.domain` (hagezi wildcard),
/// `||domain^` (adblock), and hosts-file lines (`0.0.0.0 domain`). All entries
/// are suffix-matched.
pub fn parse_list(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in text.lines() {
        let line = line.split(['#', '!']).next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let token = match parts.next() {
            Some(second) if first.parse::<IpAddr>().is_ok() => second,
            _ => first,
        };
        let d = token.trim_start_matches("||").trim_end_matches('^').trim_start_matches("*.").trim_start_matches('.');
        if d.is_empty() || d.contains(['/', '*', '$', '@']) || matches!(d, "localhost" | "localhost.localdomain" | "local" | "broadcasthost") {
            continue;
        }
        out.insert(normalize(d));
    }
    out
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum BlockDecision {
    /// No group matched, or group disabled.
    NotApplicable,
    Allowed { group: String, rule: String },
    Blocked { group: String, rule: String, source: String },
    Pass { group: String },
}

struct Group {
    name: String,
    clients: Vec<IpNet>,
    enabled: bool,
    lists: Vec<String>,
    allow: HashSet<String>,
    block: HashSet<String>,
}

#[derive(Default)]
struct State {
    groups: Vec<Group>,
    lists: HashMap<String, Arc<HashSet<String>>>,
}

#[derive(Clone, Default)]
pub struct Blocker {
    state: Arc<RwLock<State>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListStatus {
    pub name: String,
    pub entries: usize,
}

impl Blocker {
    pub fn new(cfg: &BlockingConfig) -> Self {
        let b = Self::default();
        b.set_groups(&cfg.groups);
        b
    }

    pub fn set_groups(&self, groups: &[GroupConfig]) {
        let groups = groups
            .iter()
            .map(|g| Group {
                name: g.name.clone(),
                clients: g.clients.clone(),
                enabled: g.enabled,
                lists: g.lists.clone(),
                allow: g.allow.iter().map(|d| normalize(d)).collect(),
                block: g.block.iter().map(|d| normalize(d)).collect(),
            })
            .collect();
        self.state.write().unwrap().groups = groups;
    }

    pub fn set_list(&self, name: &str, entries: HashSet<String>) {
        self.state.write().unwrap().lists.insert(name.to_string(), Arc::new(entries));
    }

    /// Share already-loaded list contents from `other` (cheap: `Arc` clones).
    pub fn copy_lists_from(&self, other: &Blocker) {
        let lists = other.state.read().unwrap().lists.clone();
        self.state.write().unwrap().lists = lists;
    }

    pub fn list_status(&self) -> Vec<ListStatus> {
        let s = self.state.read().unwrap();
        let mut v: Vec<_> = s.lists.iter().map(|(n, l)| ListStatus { name: n.clone(), entries: l.len() }).collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// Group for a client: longest matching prefix wins.
    pub fn group_for(&self, client: IpAddr) -> Option<String> {
        let s = self.state.read().unwrap();
        s.groups
            .iter()
            .flat_map(|g| g.clients.iter().filter(|n| n.contains(&client)).map(move |n| (n.prefix_len(), &g.name)))
            .max_by_key(|(p, _)| *p)
            .map(|(_, n)| n.clone())
    }

    pub fn check(&self, group: Option<&str>, name: &str) -> BlockDecision {
        let s = self.state.read().unwrap();
        let Some(g) = group.and_then(|n| s.groups.iter().find(|g| g.name == n)) else {
            return BlockDecision::NotApplicable;
        };
        if !g.enabled {
            return BlockDecision::NotApplicable;
        }
        for suf in suffixes(name) {
            if g.allow.contains(suf) {
                return BlockDecision::Allowed { group: g.name.clone(), rule: suf.into() };
            }
        }
        for suf in suffixes(name) {
            if g.block.contains(suf) {
                return BlockDecision::Blocked { group: g.name.clone(), rule: suf.into(), source: "blocked".into() };
            }
            for l in &g.lists {
                if s.lists.get(l).is_some_and(|set| set.contains(suf)) {
                    return BlockDecision::Blocked { group: g.name.clone(), rule: suf.into(), source: format!("list:{l}") };
                }
            }
        }
        BlockDecision::Pass { group: g.name.clone() }
    }
}

fn cache_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("lists").join(format!("{name}.txt"))
}

/// Fetch one list. URLs are cached on disk so a failed refresh falls back to the last copy.
pub async fn fetch_list(name: &str, cfg: &ListConfig, state_dir: &Path) -> Result<HashSet<String>> {
    if let Some(p) = &cfg.path {
        let text = tokio::fs::read_to_string(p).await.with_context(|| format!("reading {}", p.display()))?;
        return Ok(parse_list(&text));
    }
    let url = cfg.url.as_deref().context("list without url/path")?;
    let cache = cache_path(state_dir, name);
    let fetched = async {
        let resp = reqwest::get(url).await?.error_for_status()?;
        anyhow::Ok(resp.text().await?)
    }
    .await;
    match fetched {
        Ok(text) => {
            crate::metrics::global().list_updated(name);
            crate::alerts::resolved(&format!("list:{name}"));
            if let Some(dir) = cache.parent() {
                let _ = tokio::fs::create_dir_all(dir).await;
            }
            let _ = tokio::fs::write(&cache, &text).await;
            Ok(parse_list(&text))
        }
        Err(e) => {
            tracing::warn!(list = name, "download failed ({e:#}), using cached copy");
            crate::metrics::global().list_failed(name);
            crate::plugins::bg::emit(crate::plugins::hot::ex::events::EventKind::ListUpdateFailed, name, format!("{url}: {e:#}"));
            crate::alerts::fire(format!("list:{name}"), "Blocklist update failed", format!("list {name} ({url}): {e:#}. Serving last cached copy if present."), crate::alerts::Priority::High);
            let text = tokio::fs::read_to_string(&cache).await.with_context(|| format!("list {name}: {e:#}"))?;
            Ok(parse_list(&text))
        }
    }
}

/// Load every list once, reporting failures per list.
pub async fn refresh_all(blocker: &Blocker, cfg: &BlockingConfig, state_dir: &Path) -> Vec<(String, Result<usize>)> {
    let mut out = Vec::new();
    for (name, l) in &cfg.lists {
        let r = fetch_list(name, l, state_dir).await.map(|set| {
            let n = set.len();
            blocker.set_list(name, set);
            n
        });
        if let Err(e) = &r {
            tracing::error!(list = %name, "list refresh failed: {e:#}");
        }
        out.push((name.clone(), r));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_formats() {
        let s = parse_list("# c\n*.ads.com\n||track.net^\n0.0.0.0 evil.org\nplain.io\nlocalhost\n");
        for d in ["ads.com", "track.net", "evil.org", "plain.io"] {
            assert!(s.contains(d), "{d}");
        }
        assert!(!s.contains("localhost"));
    }

    #[test]
    fn group_and_allow() {
        let cfg: BlockingConfig = crate::config::parse_jsonc(
            r#"{
              // trailing commas and comments are fine
              "groups": [
                {"name": "lan", "clients": ["192.168.0.0/24", "0.0.0.0/0"], "lists": ["l"], "allow": ["ok.ads.com"]},
                {"name": "iot", "clients": ["192.168.0.40/32"], "block": ["tv.com"],},
              ],
              "lists": {"l": {"path": "/dev/null"}},
            }"#,
            "test",
        )
        .unwrap();
        let b = Blocker::new(&cfg);
        b.set_list("l", parse_list("ads.com"));
        assert_eq!(b.group_for("192.168.0.40".parse().unwrap()).as_deref(), Some("iot"));
        assert_eq!(b.group_for("192.168.0.5".parse().unwrap()).as_deref(), Some("lan"));
        assert_eq!(b.group_for("8.8.8.8".parse().unwrap()).as_deref(), Some("lan"));
        assert!(matches!(b.check(Some("lan"), "x.ads.com"), BlockDecision::Blocked { .. }));
        assert!(matches!(b.check(Some("lan"), "ok.ads.com"), BlockDecision::Allowed { .. }));
        assert!(matches!(b.check(Some("iot"), "a.tv.com"), BlockDecision::Blocked { .. }));
        assert!(matches!(b.check(Some("iot"), "ads.com"), BlockDecision::Pass { .. }));
    }
}
