//! Off-hot-path analysis of the compiled table: per-list overlap and "which lists match X".
//!
//! Both walk the current [`Compiled`] snapshot; nothing here is called by the resolver.
//! Overlap is computed lazily (API request, inside `spawn_blocking`) and cached per table
//! generation, so repeated requests are free until the next rebuild.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;

use super::set::{self, SRC_BITS};
use super::{Blocker, SourceKind, parse};

/// Pairwise overlap of the lists in the current table (stored domains, after pruning).
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Overlap {
    /// Table generation the numbers belong to.
    pub generation: u64,
    /// Stored domains carrying at least one list bit.
    pub total: usize,
    pub lists: Vec<OverlapList>,
    /// `pairs[i][j]` = domains in both `lists[i]` and `lists[j]` (diagonal = `lists[i].entries`).
    pub pairs: Vec<Vec<usize>>,
    pub compute_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct OverlapList {
    pub name: String,
    pub entries: usize,
    /// Domains no other list has.
    pub unique: usize,
}

/// A list or group rule that matches a name.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RuleMatch {
    /// `list` or `group`.
    pub kind: &'static str,
    /// List name, or group (`group/schedule`) name.
    pub source: String,
    /// The stored entry that matched (the name itself or an ancestor).
    pub rule: String,
    /// `block` or `allow`.
    pub action: &'static str,
    /// `suffix`, `exact` or `subdomains`.
    pub matching: &'static str,
}

/// Last few results (generations are unique across blockers, so sandboxes never collide).
static CACHE: Mutex<Vec<Arc<Overlap>>> = Mutex::new(Vec::new());

fn source_bytes(mask: &[u64], n: usize) -> impl Iterator<Item = (usize, u64)> + '_ {
    (0..n).filter_map(move |i| {
        let b = (mask.get(i * SRC_BITS / 64)? >> (i * SRC_BITS % 64)) & 0xFF;
        (b != 0).then_some((i, b))
    })
}

impl Blocker {
    /// Overlap of the current table's lists (cached per generation). CPU-heavy on big tables:
    /// call from `spawn_blocking`.
    pub fn overlap(&self) -> Arc<Overlap> {
        let c = self.cur.load_full();
        if let Some(o) = CACHE
            .lock()
            .unwrap()
            .iter()
            .find(|o| o.generation == c.generation)
        {
            return o.clone();
        }
        let t0 = std::time::Instant::now();
        let lists: Vec<&str> = c
            .sources
            .iter()
            .take_while(|s| s.kind == SourceKind::List)
            .map(|s| s.name.as_str())
            .collect();
        let n = lists.len();
        let mut pairs = vec![vec![0usize; n]; n];
        let mut unique = vec![0usize; n];
        let mut total = 0;
        let mut hit: Vec<usize> = Vec::with_capacity(n);
        for (_, mask) in c.set.iter() {
            hit.clear();
            // block bits only: allow entries are exemptions, not coverage
            hit.extend(
                source_bytes(mask, n)
                    .filter(|(_, b)| b & 0x0F != 0)
                    .map(|(i, _)| i),
            );
            match hit.len() {
                0 => continue,
                1 => unique[hit[0]] += 1,
                _ => {}
            }
            total += 1;
            for (a, &i) in hit.iter().enumerate() {
                for &j in &hit[a..] {
                    pairs[i][j] += 1;
                    if i != j {
                        pairs[j][i] += 1;
                    }
                }
            }
        }
        let o = Arc::new(Overlap {
            generation: c.generation,
            total,
            lists: lists
                .iter()
                .enumerate()
                .map(|(i, l)| OverlapList {
                    name: l.to_string(),
                    entries: pairs[i][i],
                    unique: unique[i],
                })
                .collect(),
            pairs,
            compute_ms: t0.elapsed().as_secs_f64() * 1e3,
        });
        let mut cache = CACHE.lock().unwrap();
        cache.push(o.clone());
        if cache.len() > 4 {
            cache.remove(0);
        }
        o
    }

    /// Every list / group rule stored for `name` or one of its ancestors that applies to it,
    /// regardless of group (the explain trace shows which one decides for a client).
    pub fn matches(&self, name: &str) -> Vec<RuleMatch> {
        let c = self.cur.load_full();
        let Some(key) = parse::normalize_name(name) else {
            return Vec::new();
        };
        let n = c.sources.len();
        let mut out = Vec::new();
        set::for_each_suffix_seeded(key.as_bytes(), c.set.seed(), |start, h| {
            let rule = &key[start..];
            let Some(mask) = c.set.get_hashed(h, rule.as_bytes()) else {
                return;
            };
            for (i, b) in source_bytes(mask, n) {
                let src = &c.sources[i];
                for (bit, action, matching) in [
                    (0, "block", "suffix"),
                    (1, "block", "exact"),
                    (2, "block", "subdomains"),
                    (4, "allow", "suffix"),
                    (5, "allow", "exact"),
                    (6, "allow", "subdomains"),
                ] {
                    if b >> bit & 1 == 0 {
                        continue;
                    }
                    let applies = match matching {
                        "exact" => start == 0,
                        "subdomains" => start > 0,
                        _ => true,
                    };
                    if applies {
                        out.push(RuleMatch {
                            kind: if src.kind == SourceKind::List {
                                "list"
                            } else {
                                "group"
                            },
                            source: src.name.clone(),
                            rule: rule.to_string(),
                            action,
                            matching,
                        });
                    }
                }
            }
        });
        // deepest rule first, then source name
        out.sort_by(|a, b| {
            b.rule
                .len()
                .cmp(&a.rule.len())
                .then_with(|| a.source.cmp(&b.source))
        });
        out
    }
}

/// `matches` grouped by list name (for the catalog UI).
pub fn by_list(m: &[RuleMatch]) -> BTreeMap<String, Vec<&RuleMatch>> {
    let mut out: BTreeMap<String, Vec<&RuleMatch>> = BTreeMap::new();
    for r in m.iter().filter(|r| r.kind == "list") {
        out.entry(r.source.clone()).or_default().push(r);
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::blocking::Blocker;
    use crate::blocking::parse::{Format, parse};
    use crate::config::GroupConfig;

    fn blocker() -> Blocker {
        let b = Blocker::without_pruning();
        let g: GroupConfig = serde_json::from_value(serde_json::json!({"name": "lan", "clients": ["0.0.0.0/0"], "lists": ["a", "b", "c"], "block": ["own.test"]})).unwrap();
        b.set_groups(&[g]);
        b.set_list("a", parse("x.test\ny.test\nz.test\n", Format::Domains));
        b.set_list("b", parse("y.test\nz.test\nw.test\n", Format::Domains));
        b.set_list("c", parse("||z.test^\n@@||ok.y.test^\n", Format::Adblock));
        b
    }

    #[test]
    fn overlap_counts_pairs_and_unique() {
        let b = blocker();
        let o = b.overlap();
        let idx = |n: &str| o.lists.iter().position(|l| l.name == n).unwrap();
        let (a, bb, c) = (idx("a"), idx("b"), idx("c"));
        assert_eq!(o.lists[a].entries, 3);
        assert_eq!(o.lists[a].unique, 1, "x.test");
        assert_eq!(o.lists[bb].unique, 1, "w.test");
        assert_eq!(o.lists[c].entries, 1, "allow entry not counted");
        assert_eq!(o.lists[c].unique, 0);
        assert_eq!(o.pairs[a][bb], 2);
        assert_eq!(o.pairs[bb][a], 2);
        assert_eq!(o.pairs[a][c], 1);
        assert_eq!(o.total, 4, "x y z w");
        // cached until the next rebuild
        assert!(std::sync::Arc::ptr_eq(&o, &b.overlap()));
        b.set_list("c", parse("q.test\n", Format::Domains));
        let o2 = b.overlap();
        assert_ne!(o2.generation, o.generation);
        assert_eq!(o2.lists[idx("c")].unique, 1);
    }

    #[test]
    fn matches_lists_and_rules() {
        let b = blocker();
        let m = b.matches("Sub.Z.test.");
        let srcs: Vec<(&str, &str, &str)> = m
            .iter()
            .map(|r| (r.source.as_str(), r.rule.as_str(), r.action))
            .collect();
        assert!(
            srcs.contains(&("a", "z.test", "block"))
                && srcs.contains(&("b", "z.test", "block"))
                && srcs.contains(&("c", "z.test", "block")),
            "{srcs:?}"
        );
        let m = b.matches("ok.y.test");
        assert_eq!(m[0].action, "allow");
        assert_eq!(m[0].source, "c");
        assert!(
            b.matches("own.test")
                .iter()
                .any(|r| r.kind == "group" && r.source == "lan")
        );
        assert!(b.matches("nothing.example").is_empty());
        assert_eq!(super::by_list(&b.matches("z.test")).len(), 3);
    }
}
