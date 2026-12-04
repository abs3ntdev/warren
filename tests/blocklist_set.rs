//! Equivalence of the compiled-set `Blocker` with the original HashSet-per-list blocker, plus
//! pruning invariance.

use std::collections::{HashMap, HashSet};

use proptest::prelude::*;
use warren::blocking::parse::{Entry, Kind, Match, Parsed};
use warren::blocking::{BlockDecision, Blocker, ListUpdate};
use warren::config::GroupConfig;

/// The old blocker (src/blocking.rs at 3502997): suffix sets, group allow > group block / lists.
mod old {
    use std::collections::{HashMap, HashSet};

    pub fn normalize(name: &str) -> String {
        name.trim_end_matches('.').to_ascii_lowercase()
    }

    fn suffixes(name: &str) -> impl Iterator<Item = &str> {
        let mut next = Some(name);
        std::iter::from_fn(move || {
            let cur = next?;
            next = cur.split_once('.').map(|(_, r)| r);
            Some(cur)
        })
    }

    pub struct Group {
        pub name: String,
        pub lists: Vec<String>,
        pub allow: HashSet<String>,
        pub block: HashSet<String>,
    }

    /// Returns (allowed?, blocked?) like the old `check` (first match wins).
    pub fn check(g: &Group, lists: &HashMap<String, HashSet<String>>, name: &str) -> (bool, bool) {
        for suf in suffixes(name) {
            if g.allow.contains(suf) {
                return (true, false);
            }
        }
        for suf in suffixes(name) {
            if g.block.contains(suf) {
                return (false, true);
            }
            for l in &g.lists {
                if lists.get(l).is_some_and(|s| s.contains(suf)) {
                    return (false, true);
                }
            }
        }
        (false, false)
    }
}

const LABELS: &[&str] = &[
    "a",
    "b",
    "ads",
    "x",
    "tracker",
    "cdn",
    "com",
    "net",
    "io",
    "xn--bcher-kva",
    "bücher",
    "_dmarc",
];

fn label() -> impl Strategy<Value = String> {
    prop::sample::select(LABELS).prop_map(String::from)
}

/// Domain of 1..=3 labels (list/rule side, lowercase).
fn domain() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..=3).prop_map(|v| v.join("."))
}

/// Query name: up to 20 labels (crosses the 16-label inline path), random case, optional trailing dot.
fn qname() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(label(), 1..=20),
        any::<u64>(),
        any::<bool>(),
    )
        .prop_map(|(v, caps, dot)| {
            let mut s: String = v
                .join(".")
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if caps >> (i % 64) & 1 == 1 {
                        c.to_uppercase().next().unwrap()
                    } else {
                        c
                    }
                })
                .collect();
            if dot {
                s.push('.');
            }
            s
        })
}

fn group_cfg(name: &str, lists: &[String], allow: &[String], block: &[String]) -> GroupConfig {
    serde_json::from_value(serde_json::json!({"name": name, "clients": ["0.0.0.0/0"], "lists": lists, "allow": allow, "block": block})).unwrap()
}

fn suffix_list(domains: &[String]) -> Parsed {
    let mut p = Parsed::default();
    for d in domains {
        // Same normalization the parser applies (IDN -> punycode); entries the old parser kept as
        // UTF-8 are compared on their punycode form.
        if let Some(domain) = warren::blocking::parse::normalize_name(d) {
            p.entries.push(Entry {
                domain,
                kind: Kind::Block,
                matching: Match::Suffix,
            });
        }
    }
    p
}

/// Old engine sees the same normalized (punycode) names as the new one; queries are normalized
/// the same way the old engine did (ASCII lowercase, trailing dot) after IDN conversion.
fn ascii(d: &str) -> String {
    warren::blocking::parse::normalize_name(d)
        .map(String::from)
        .unwrap_or_else(|| old::normalize(d))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn matches_old_blocker(
        lists in prop::collection::vec(prop::collection::vec(domain(), 0..12), 1..4),
        groups in prop::collection::vec((prop::collection::vec(any::<bool>(), 4), prop::collection::vec(domain(), 0..3), prop::collection::vec(domain(), 0..3)), 1..3),
        names in prop::collection::vec(qname(), 1..24),
        prune in any::<bool>(),
    ) {
        let list_names: Vec<String> = (0..lists.len()).map(|i| format!("l{i}")).collect();
        let b = if prune { Blocker::default() } else { Blocker::without_pruning() };
        let cfgs: Vec<GroupConfig> = groups.iter().enumerate().map(|(i, (use_l, allow, block))| {
            let ls: Vec<String> = list_names.iter().zip(use_l).filter(|(_, u)| **u).map(|(n, _)| n.clone()).collect();
            group_cfg(&format!("g{i}"), &ls, allow, block)
        }).collect();
        b.set_groups(&cfgs);
        b.set_lists(lists.iter().zip(&list_names).map(|(d, n)| ListUpdate::from_parsed(n, suffix_list(d))).collect());

        let old_lists: HashMap<String, HashSet<String>> = lists.iter().zip(&list_names).map(|(d, n)| (n.clone(), d.iter().map(|x| ascii(x)).collect())).collect();
        for c in &cfgs {
            let og = old::Group {
                name: c.name.clone(),
                lists: c.lists.clone(),
                allow: c.allow.iter().map(|d| ascii(d)).collect(),
                block: c.block.iter().map(|d| ascii(d)).collect(),
            };
            for n in &names {
                let q = ascii(n);
                let (oa, ob) = old::check(&og, &old_lists, &q);
                let d = b.check(Some(&og.name), n);
                let (na, nb) = (matches!(d, BlockDecision::Allowed { .. }), matches!(d, BlockDecision::Blocked { .. }));
                prop_assert_eq!(nb, ob, "{} {} {:?}", og.name, n, d);
                prop_assert_eq!(na, oa, "{} {} {:?}", og.name, n, d);
                // Query normalization: new engine on raw name == on normalized ASCII name.
                prop_assert_eq!(&b.check(Some(&og.name), &q), &d);
            }
        }
    }

    /// Pruning never changes a decision, for any mix of kinds and match types.
    #[test]
    fn pruning_keeps_decisions(
        entries in prop::collection::vec((domain(), any::<bool>(), 0u8..3, 0usize..3), 0..40),
        allow in prop::collection::vec(domain(), 0..2),
        block in prop::collection::vec(domain(), 0..2),
        names in prop::collection::vec(qname(), 1..32),
    ) {
        let mut per: Vec<Parsed> = vec![Parsed::default(), Parsed::default(), Parsed::default()];
        for (d, allow, m, l) in &entries {
            if let Some(domain) = warren::blocking::parse::normalize_name(d) {
                per[*l].entries.push(Entry {
                    domain,
                    kind: if *allow { Kind::Allow } else { Kind::Block },
                    matching: [Match::Suffix, Match::Exact, Match::SubdomainsOnly][*m as usize],
                });
            }
        }
        let names_l = ["l0".to_string(), "l1".into(), "l2".into()];
        let cfg = [group_cfg("g", &names_l, &allow, &block), group_cfg("h", &names_l[..1], &[], &[])];
        let mk = |b: Blocker| {
            b.set_groups(&cfg);
            b.set_lists(per.iter().zip(&names_l).map(|(p, n)| ListUpdate::from_parsed(n, p.clone())).collect());
            b
        };
        let pruned = mk(Blocker::default());
        let full = mk(Blocker::without_pruning());
        for n in &names {
            for g in ["g", "h"] {
                let (a, b) = (pruned.check(Some(g), n), full.check(Some(g), n));
                let kind = |d: &BlockDecision| std::mem::discriminant(d);
                prop_assert_eq!(kind(&a), kind(&b), "{} {} {:?} {:?}", g, n, a, b);
            }
        }
    }
}

#[test]
fn pruning_drops_covered_children_and_names_every_list() {
    let p = |ds: &[&str]| suffix_list(&ds.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let b = Blocker::default();
    b.set_groups(&[group_cfg("g", &["a".into(), "b".into()], &[], &[])]);
    b.set_lists(vec![
        ListUpdate::from_parsed("a", p(&["ads.com", "x.ads.com", "y.z.ads.com"])),
        ListUpdate::from_parsed("b", p(&["ads.com", "only-b.net"])),
    ]);
    let s = b.stats();
    assert_eq!((s.unique, s.pruned, s.stored), (4, 2, 2));
    assert_eq!(
        s.lists
            .iter()
            .map(|l| (l.name.as_str(), l.entries, l.unique))
            .collect::<Vec<_>>(),
        [("a", 3, 2), ("b", 2, 1)]
    );
    match b.check(Some("g"), "q.y.z.ads.com") {
        BlockDecision::Blocked { rule, source, .. } => {
            assert_eq!(rule, "ads.com", "explain names the covering ancestor");
            assert_eq!(source, "list:a,list:b");
        }
        d => panic!("{d:?}"),
    }
}
