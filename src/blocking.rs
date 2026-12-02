//! Per-client-group domain blocking.
//!
//! All lists plus every group's `allow` / `block` rules are compiled into one immutable
//! [`set::CompiledSet`] per change (refresh, plugin update, group edit). Each domain carries a
//! mask with one byte per *source* (a list or a group's own rules): block / allow bits times
//! match kind (see [`set::bit`]). A lookup lowercases the name once, hashes its suffixes right to
//! left and probes each suffix once; the group's sources are selected by AND-ing masks.
//!
//! Precedence per group: group `allow` > list allow (`@@`, `rpz-passthru`...) > block (group
//! `block` or any list). `rule` is the deepest matching suffix of the winning class.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{BlockingConfig, GroupConfig, ListConfig};
use crate::rewrite::normalize;

pub mod fetch;
pub mod parse;
pub mod set;

use parse::{Entry, Kind, Match, Parsed};
use set::{ALLOW_BITS, APPLY_FULL, APPLY_PROPER, BLOCK_BITS, CompiledSet, MAX_NAME, SRC_BITS, SetBuilder, bit};

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum BlockDecision {
    /// No group matched, or group disabled.
    NotApplicable,
    Allowed { group: String, rule: String },
    Blocked { group: String, rule: String, source: String },
    Pass { group: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SourceKind {
    List,
    Group,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Source {
    kind: SourceKind,
    name: String,
}

struct Group {
    name: String,
    clients: Vec<IpNet>,
    enabled: bool,
    /// (source index, `list:<name>`) of the group's lists in config order (for `source`).
    lists: Vec<(usize, String)>,
    /// All bits of the group's list sources.
    list_mask: Box<[u64]>,
    /// Source index of the group's own allow/block rules.
    own: usize,
    /// Group references a list that has regexes.
    regex: bool,
    /// Any allow rule can apply (group `allow` or a list allow entry). Without one, the deepest
    /// block decides and the lookup stops at the first hit.
    any_allow: bool,
}

/// Per-list metadata kept across rebuilds (parse stats, regex patterns).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ListMeta {
    /// Entries + regexes the parser produced (before dedup).
    pub raw: u64,
    pub lines: u64,
    pub format: String,
    pub skipped: BTreeMap<String, u64>,
    #[serde(skip)]
    regexes: Vec<String>,
    #[serde(skip)]
    has_allow: bool,
}

/// Stats for one list in the current build.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ListStats {
    pub name: String,
    /// Raw entries + regexes parsed.
    pub raw: u64,
    /// Distinct domains carrying a bit of this list (before pruning).
    pub entries: usize,
    /// Domains only this list provides.
    pub unique: usize,
    pub regexes: usize,
    pub format: String,
    pub skipped: BTreeMap<String, u64>,
}

/// Stats for the current compiled table.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BuildStats {
    /// Sum of raw entries over lists.
    pub raw_total: u64,
    /// Distinct domains before pruning.
    pub unique: usize,
    /// Domains dropped because an ancestor covers them.
    pub pruned: usize,
    /// Domains stored.
    pub stored: usize,
    pub table_bytes: usize,
    pub arena_bytes: usize,
    pub mask_bytes: usize,
    pub masks: usize,
    pub build_ms: f64,
    pub lists: Vec<ListStats>,
}

struct Regexes {
    set: regex::RegexSet,
    /// Pattern index -> source index.
    source: Vec<usize>,
    patterns: Vec<String>,
}

/// (group name, normalized allow, normalized block).
type GroupRules = (String, Vec<String>, Vec<String>);

#[derive(Default)]
struct Compiled {
    groups: Vec<Group>,
    set: Arc<CompiledSet>,
    sources: Arc<Vec<Source>>,
    regex: Option<Arc<Regexes>>,
    stats: Arc<BuildStats>,
    /// Normalized group rules the table was built with: (name, allow, block).
    group_rules: Arc<Vec<GroupRules>>,
}

#[derive(Default)]
struct Inputs {
    meta: BTreeMap<String, ListMeta>,
    groups: Vec<GroupConfig>,
    prune: bool,
}

/// Domain blocker. Cheap to clone (shared state); lookups are lock-free.
#[derive(Clone)]
pub struct Blocker {
    cur: Arc<ArcSwap<Compiled>>,
    /// Serializes rebuilds; holds the inputs that are not stored in the table.
    inputs: Arc<Mutex<Inputs>>,
}

impl Default for Blocker {
    fn default() -> Self {
        Self { cur: Default::default(), inputs: Arc::new(Mutex::new(Inputs { prune: true, ..Default::default() })) }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ListStatus {
    pub name: String,
    pub entries: usize,
}

/// A list's new contents for [`Blocker::set_lists`].
pub struct ListUpdate {
    pub name: String,
    pub entries: Vec<Entry>,
    pub regexes: Vec<String>,
    pub meta: ListMeta,
}

impl ListUpdate {
    pub fn from_parsed(name: &str, p: Parsed) -> Self {
        let meta = ListMeta {
            raw: p.stats.entries,
            lines: p.stats.lines,
            format: serde_json::to_value(p.stats.detected).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
            skipped: p.stats.skipped.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            regexes: Vec::new(),
            has_allow: p.entries.iter().any(|e| e.kind == Kind::Allow),
        };
        Self { name: name.into(), entries: p.entries, regexes: p.regexes, meta }
    }
}

fn norm_rules(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in v {
        let n = normalize(d);
        if let Some(p) = parse::normalize_name(&n).filter(|p| **p != *n) {
            out.push(p.into());
        }
        out.push(n);
    }
    out
}

fn match_idx(m: Match) -> usize {
    match m {
        Match::Suffix => 0,
        Match::Exact => 1,
        Match::SubdomainsOnly => 2,
    }
}

impl Blocker {
    pub fn new(cfg: &BlockingConfig) -> Self {
        let b = Self::default();
        b.set_groups(&cfg.groups);
        b
    }

    /// Disable ancestor pruning (tests / comparisons).
    pub fn without_pruning() -> Self {
        let b = Self::default();
        b.inputs.lock().unwrap().prune = false;
        b
    }

    pub fn set_groups(&self, groups: &[GroupConfig]) {
        let mut inp = self.inputs.lock().unwrap();
        inp.groups = groups.to_vec();
        self.rebuild(&mut inp, Vec::new(), None);
    }

    /// Replace one list.
    pub fn set_list(&self, name: &str, parsed: Parsed) -> usize {
        self.set_lists(vec![ListUpdate::from_parsed(name, parsed)]);
        self.list_status().into_iter().find(|l| l.name == name).map(|l| l.entries).unwrap_or(0)
    }

    /// Replace several lists with a single rebuild.
    pub fn set_lists(&self, updates: Vec<ListUpdate>) {
        let mut inp = self.inputs.lock().unwrap();
        self.rebuild(&mut inp, updates, None);
    }

    /// Share already-loaded list contents from `other` (keeps this blocker's groups).
    pub fn copy_lists_from(&self, other: &Blocker) {
        let (meta, src) = {
            let o = other.inputs.lock().unwrap();
            (o.meta.clone(), other.cur.load_full())
        };
        let mut inp = self.inputs.lock().unwrap();
        inp.meta = meta;
        self.rebuild(&mut inp, Vec::new(), Some(src));
    }

    pub fn list_status(&self) -> Vec<ListStatus> {
        self.cur.load().stats.lists.iter().map(|l| ListStatus { name: l.name.clone(), entries: l.entries }).collect()
    }

    /// Stats of the current compiled table.
    pub fn stats(&self) -> Arc<BuildStats> {
        self.cur.load().stats.clone()
    }

    /// Group for a client: longest matching prefix wins.
    pub fn group_for(&self, client: IpAddr) -> Option<String> {
        let c = self.cur.load();
        c.groups
            .iter()
            .flat_map(|g| g.clients.iter().filter(|n| n.contains(&client)).map(move |n| (n.prefix_len(), &g.name)))
            .max_by_key(|(p, _)| *p)
            .map(|(_, n)| n.clone())
    }

    pub fn check(&self, group: Option<&str>, name: &str) -> BlockDecision {
        let c = self.cur.load();
        let Some(g) = group.and_then(|n| c.groups.iter().find(|g| g.name == n)) else {
            return BlockDecision::NotApplicable;
        };
        if !g.enabled {
            return BlockDecision::NotApplicable;
        }
        let mut buf = [0u8; MAX_NAME];
        let heap;
        let key: &[u8] = match set::lower_into(name, &mut buf) {
            Some(n) => &buf[..n],
            None => {
                heap = parse::normalize_name(name).map(String::from).unwrap_or_else(|| normalize(name));
                heap.as_bytes()
            }
        };
        c.decide(g, key)
    }

    /// Rebuild the compiled table. `base` = table to take list contents from (default: current).
    fn rebuild(&self, inp: &mut Inputs, updates: Vec<ListUpdate>, base: Option<Arc<Compiled>>) {
        let t0 = Instant::now();
        let base = base.unwrap_or_else(|| self.cur.load_full());
        for u in &updates {
            let mut m = u.meta.clone();
            m.regexes = u.regexes.clone();
            inp.meta.insert(u.name.clone(), m);
        }
        let group_rules: Vec<GroupRules> =
            inp.groups.iter().map(|g| (g.name.clone(), norm_rules(&g.allow), norm_rules(&g.block))).collect();

        // Source layout: lists (sorted) then groups.
        let mut sources: Vec<Source> = inp.meta.keys().map(|n| Source { kind: SourceKind::List, name: n.clone() }).collect();
        let nlists = sources.len();
        sources.extend(inp.groups.iter().map(|g| Source { kind: SourceKind::Group, name: g.name.clone() }));
        let sources = Arc::new(sources);

        let table_same = updates.is_empty() && *base.sources == *sources && *base.group_rules == group_rules;
        let (set, stats) = if table_same {
            (base.set.clone(), base.stats.clone())
        } else {
            let replaced: Vec<&str> = updates.iter().map(|u| u.name.as_str()).collect();
            let (set, mut stats) = build_table(&base, &sources, &replaced, &updates, &group_rules, nlists, inp.prune);
            stats.raw_total = inp.meta.values().map(|m| m.raw).sum();
            for l in &mut stats.lists {
                if let Some(m) = inp.meta.get(&l.name) {
                    l.raw = m.raw;
                    l.regexes = m.regexes.len();
                    l.format = m.format.clone();
                    l.skipped = m.skipped.clone();
                }
            }
            stats.build_ms = t0.elapsed().as_secs_f64() * 1e3;
            tracing::info!(
                raw = stats.raw_total, unique = stats.unique, pruned = stats.pruned, stored = stats.stored,
                table_bytes = stats.table_bytes, arena_bytes = stats.arena_bytes, mask_bytes = stats.mask_bytes,
                build_ms = format!("{:.1}", stats.build_ms), "blocklist table compiled"
            );
            (Arc::new(set), Arc::new(stats))
        };

        // Regexes: one set over every list's patterns.
        let regex = if table_same {
            base.regex.clone()
        } else {
            let mut patterns = Vec::new();
            let mut source = Vec::new();
            for (i, m) in inp.meta.values().enumerate() {
                for p in &m.regexes {
                    patterns.push(p.clone());
                    source.push(i);
                }
            }
            if patterns.is_empty() {
                None
            } else {
                match regex::RegexSet::new(&patterns) {
                    Ok(set) => Some(Arc::new(Regexes { set, source, patterns })),
                    Err(e) => {
                        tracing::error!("blocklist regexes failed to compile: {e}");
                        None
                    }
                }
            }
        };

        let words = set.words().max((sources.len() * SRC_BITS).div_ceil(64).max(1));
        let list_idx: HashMap<&str, usize> = inp.meta.keys().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
        let groups = inp
            .groups
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                let mut list_mask = vec![0u64; words];
                let mut has_regex = false;
                let mut any_allow = !g.allow.is_empty();
                for l in &g.lists {
                    if let Some(&i) = list_idx.get(l.as_str()) {
                        any_allow |= inp.meta.get(l).is_some_and(|m| m.has_allow);
                        list_mask[i * SRC_BITS / 64] |= 0xFFu64 << (i * SRC_BITS % 64);
                        has_regex |= regex.as_ref().is_some_and(|r| r.source.contains(&i));
                    }
                }
                Group {
                    name: g.name.clone(),
                    clients: g.clients.clone(),
                    enabled: g.enabled,
                    lists: g.lists.iter().filter_map(|l| list_idx.get(l.as_str()).map(|&i| (i, format!("list:{l}")))).collect(),
                    list_mask: list_mask.into(),
                    own: nlists + gi,
                    regex: has_regex,
                    any_allow,
                }
            })
            .collect();
        self.cur.store(Arc::new(Compiled { groups, set, sources, regex, stats, group_rules: Arc::new(group_rules) }));
    }
}

/// Merge `base`'s table (minus replaced lists and old group rules) with new list entries and
/// group rules into a fresh table.
fn build_table(
    base: &Compiled,
    sources: &[Source],
    replaced: &[&str],
    updates: &[ListUpdate],
    group_rules: &[(String, Vec<String>, Vec<String>)],
    nlists: usize,
    prune: bool,
) -> (CompiledSet, BuildStats) {
    let new_idx: HashMap<(SourceKind, &str), usize> = sources.iter().enumerate().map(|(i, s)| ((s.kind, s.name.as_str()), i)).collect();
    // Old source -> new source (lists kept unless replaced; group rules are always re-added).
    let remap: Vec<Option<usize>> = base
        .sources
        .iter()
        .map(|s| match s.kind {
            SourceKind::List if !replaced.contains(&s.name.as_str()) => new_idx.get(&(s.kind, s.name.as_str())).copied(),
            _ => None,
        })
        .collect();
    let mut b = SetBuilder::new(sources.len() * SRC_BITS);
    b.reserve(base.set.len() + updates.iter().map(|u| u.entries.len()).sum::<usize>());
    let mut tmp = vec![0u64; b.words()];
    if remap.iter().any(Option::is_some) {
        let identity = remap.iter().enumerate().all(|(i, r)| r.is_none_or(|r| r == i));
        let keep_mask: Vec<u64> = {
            let mut m = vec![0u64; base.set.words()];
            for (i, r) in remap.iter().enumerate() {
                if r.is_some() {
                    m[i * SRC_BITS / 64] |= 0xFFu64 << (i * SRC_BITS % 64);
                }
            }
            m
        };
        for (d, mask) in base.set.iter() {
            tmp.iter_mut().for_each(|w| *w = 0);
            if identity {
                for ((t, m), k) in tmp.iter_mut().zip(mask).zip(&keep_mask) {
                    *t = m & k;
                }
            } else {
                for (i, r) in remap.iter().enumerate() {
                    if let Some(r) = r {
                        let byte = (mask[i * SRC_BITS / 64] >> (i * SRC_BITS % 64)) & 0xFF;
                        tmp[r * SRC_BITS / 64] |= byte << (r * SRC_BITS % 64);
                    }
                }
            }
            b.add_mask(d, &tmp);
        }
    }
    for u in updates {
        let Some(&src) = new_idx.get(&(SourceKind::List, u.name.as_str())) else { continue };
        for e in &u.entries {
            b.add(&e.domain, bit(src, e.kind == Kind::Allow, match_idx(e.matching)));
        }
    }
    for (gi, (_, allow, block)) in group_rules.iter().enumerate() {
        for d in allow {
            b.add(d, bit(nlists + gi, true, 0));
        }
        for d in block {
            b.add(d, bit(nlists + gi, false, 0));
        }
    }

    // Per-list entries / unique contribution (before pruning).
    let mut per = vec![(0usize, 0usize); nlists];
    for row in b.rows() {
        let mut only: Option<usize> = None;
        let mut n = 0;
        for (wi, &w) in row.iter().enumerate() {
            let mut w = w;
            while w != 0 {
                let s = (wi * 64 + w.trailing_zeros() as usize) / SRC_BITS;
                w &= !(0xFFu64 << (s * SRC_BITS % 64));
                if s < nlists {
                    per[s].0 += 1;
                    n += 1;
                    only = Some(s);
                }
            }
        }
        if n == 1 {
            per[only.unwrap()].1 += 1;
        }
    }
    let unique = b.len();
    let (set, out) = b.finish(prune);
    let by = set.bytes();
    let stats = BuildStats {
        unique,
        pruned: out.pruned,
        stored: set.len(),
        table_bytes: by.table,
        arena_bytes: by.arena,
        mask_bytes: by.masks,
        masks: set.mask_count(),
        lists: sources[..nlists]
            .iter()
            .zip(per)
            .map(|(s, (entries, unique))| ListStats { name: s.name.clone(), entries, unique, ..Default::default() })
            .collect(),
        ..Default::default()
    };
    (set, stats)
}

impl Compiled {
    #[inline]
    fn decide(&self, g: &Group, key: &[u8]) -> BlockDecision {
        let own_w = g.own * SRC_BITS / 64;
        let own_sh = g.own * SRC_BITS % 64;
        let gallow_bit = 1u64 << (own_sh + 4);
        let gblock_bit = 1u64 << own_sh;
        // Deepest (last probed) suffix start per class; usize::MAX = none.
        let (mut gallow, mut lallow, mut block) = (usize::MAX, usize::MAX, usize::MAX);
        let mut block_mask: &[u64] = &[];
        if !self.set.is_empty() {
            // Suffix hashes come shallowest first; probe deepest first. Names deeper than
            // INLINE labels (rare) keep only their shallowest INLINE suffixes inline and probe the
            // rest without early exit.
            const INLINE: usize = 16;
            let mut hs = [0u64; INLINE];
            let mut st = [0u8; INLINE];
            let mut n = 0;
            let mut overflow = false;
            set::for_each_suffix(key, |start, h| {
                if n < INLINE {
                    hs[n] = h;
                    st[n] = start as u8;
                    n += 1;
                } else {
                    overflow = true;
                }
            });
            if overflow {
                // Deep names: one full pass, deepest match per class wins (same result).
                let mut v: Vec<(usize, u64)> = Vec::with_capacity(64);
                set::for_each_suffix(key, |start, h| v.push((start, h)));
                n = 0;
                for &(start, h) in v.iter().rev() {
                    let Some(mask) = self.set.get_hashed(h, &key[start..]) else { continue };
                    let apply = if start == 0 { APPLY_FULL } else { APPLY_PROPER };
                    let mut hit_block = false;
                    for (wi, (&m, &lm)) in mask.iter().zip(g.list_mask.iter()).enumerate() {
                        let m = m & apply;
                        let l = m & lm;
                        if l & ALLOW_BITS != 0 && lallow == usize::MAX {
                            lallow = start;
                        }
                        let mut b = l & BLOCK_BITS != 0;
                        if wi == own_w {
                            if m & gallow_bit != 0 && gallow == usize::MAX {
                                gallow = start;
                            }
                            b |= m & gblock_bit != 0;
                        }
                        hit_block |= b;
                    }
                    if hit_block && block == usize::MAX {
                        block = start;
                        block_mask = mask;
                    }
                }
            }
            for (&start, &h) in st[..n].iter().zip(&hs[..n]).rev() {
                let start = start as usize;
                let Some(mask) = self.set.get_hashed(h, &key[start..]) else { continue };
                let apply = if start == 0 { APPLY_FULL } else { APPLY_PROPER };
                let mut hit_block = false;
                for (wi, (&m, &lm)) in mask.iter().zip(g.list_mask.iter()).enumerate() {
                    let m = m & apply;
                    let l = m & lm;
                    if l & ALLOW_BITS != 0 && lallow == usize::MAX {
                        lallow = start;
                    }
                    let mut b = l & BLOCK_BITS != 0;
                    if wi == own_w {
                        if m & gallow_bit != 0 && gallow == usize::MAX {
                            gallow = start;
                        }
                        b |= m & gblock_bit != 0;
                    }
                    hit_block |= b;
                }
                if hit_block && block == usize::MAX {
                    block = start;
                    block_mask = mask;
                    if !g.any_allow {
                        break;
                    }
                }
            }
        }
        let rule = |s: usize| String::from_utf8_lossy(&key[s..]).into_owned();
        if gallow != usize::MAX {
            return BlockDecision::Allowed { group: g.name.clone(), rule: rule(gallow) };
        }
        if lallow != usize::MAX {
            return BlockDecision::Allowed { group: g.name.clone(), rule: rule(lallow) };
        }
        if block != usize::MAX {
            return BlockDecision::Blocked { group: g.name.clone(), rule: rule(block), source: Self::source_of(g, block_mask, block == 0) };
        }
        if g.regex
            && let Some(r) = &self.regex
            && let Ok(name) = std::str::from_utf8(key)
        {
            let hits: Vec<usize> = r.set.matches(name).into_iter().filter(|&i| g.list_mask[r.source[i] * SRC_BITS / 64] >> (r.source[i] * SRC_BITS % 64) & 0xFF != 0).collect();
            if let Some(&i) = hits.first() {
                let mut names: Vec<&str> = hits.iter().map(|&i| self.sources[r.source[i]].name.as_str()).collect();
                names.dedup();
                return BlockDecision::Blocked {
                    group: g.name.clone(),
                    rule: format!("regex:{}", r.patterns[i]),
                    source: names.iter().map(|n| format!("list:{n}")).collect::<Vec<_>>().join(","),
                };
            }
        }
        BlockDecision::Pass { group: g.name.clone() }
    }

    /// `blocked` for the group's own rule, else every group list blocking at this suffix.
    fn source_of(g: &Group, mask: &[u64], full: bool) -> String {
        let apply = if full { APPLY_FULL } else { APPLY_PROPER };
        let byte = |s: usize| (mask[s * SRC_BITS / 64] & apply) >> (s * SRC_BITS % 64) & 0x0F;
        if byte(g.own) != 0 {
            return "blocked".into();
        }
        let mut out = String::new();
        for (i, l) in &g.lists {
            if byte(*i) != 0 {
                if !out.is_empty() {
                    out.push(',');
                }
                out.push_str(l);
            }
        }
        out
    }
}

fn cache_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("lists").join(format!("{name}.txt"))
}

fn parse_bytes(cfg: &ListConfig, bytes: &[u8]) -> Result<Parsed> {
    let text = fetch::decode(bytes, cfg.max_bytes.try_into().unwrap_or(usize::MAX))?;
    Ok(parse::parse(&text, cfg.format.into()))
}

/// Fetch and parse one list. URLs are cached on disk (raw body) so a failed refresh falls back
/// to the last copy.
pub async fn fetch_list(name: &str, cfg: &ListConfig, state_dir: &Path) -> Result<Parsed> {
    if let Some(p) = &cfg.path {
        let bytes = tokio::fs::read(p).await.with_context(|| format!("reading {}", p.display()))?;
        return parse_bytes(cfg, &bytes).with_context(|| format!("list {name}"));
    }
    let url = cfg.url.as_deref().context("list without url/path")?;
    let cache = cache_path(state_dir, name);
    let fetched = async {
        let resp = reqwest::get(url).await?.error_for_status()?;
        let bytes = resp.bytes().await?;
        let parsed = parse_bytes(cfg, &bytes)?;
        anyhow::Ok((bytes, parsed))
    }
    .await;
    match fetched {
        Ok((bytes, parsed)) => {
            crate::metrics::global().list_updated(name);
            crate::alerts::resolved(&format!("list:{name}"));
            if let Some(dir) = cache.parent() {
                let _ = tokio::fs::create_dir_all(dir).await;
            }
            let _ = tokio::fs::write(&cache, &bytes).await;
            Ok(parsed)
        }
        Err(e) => {
            tracing::warn!(list = name, "download failed ({e:#}), using cached copy");
            crate::metrics::global().list_failed(name);
            crate::plugins::bg::emit(crate::plugins::hot::ex::events::EventKind::ListUpdateFailed, name, format!("{url}: {e:#}"));
            crate::alerts::fire(format!("list:{name}"), "Blocklist update failed", format!("list {name} ({url}): {e:#}. Serving last cached copy if present."), crate::alerts::Priority::High);
            let bytes = tokio::fs::read(&cache).await.with_context(|| format!("list {name}: {e:#}"))?;
            parse_bytes(cfg, &bytes).with_context(|| format!("list {name} (cached copy)"))
        }
    }
}

/// Load every list, then compile them in one rebuild off the async runtime.
pub async fn refresh_all(blocker: &Blocker, cfg: &BlockingConfig, state_dir: &Path) -> Vec<(String, Result<usize>)> {
    let mut out = Vec::new();
    let mut updates = Vec::new();
    for (name, l) in &cfg.lists {
        match fetch_list(name, l, state_dir).await {
            Ok(p) => {
                let n = p.entries.len() + p.regexes.len();
                updates.push(ListUpdate::from_parsed(name, p));
                out.push((name.clone(), Ok(n)));
            }
            Err(e) => {
                tracing::error!(list = %name, "list refresh failed: {e:#}");
                out.push((name.clone(), Err(e)));
            }
        }
    }
    if !updates.is_empty() {
        let b = blocker.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || b.set_lists(updates)).await {
            tracing::error!("blocklist build panicked: {e}");
        }
    }
    // Report distinct domains per list after the build.
    let st = blocker.list_status();
    for (n, r) in &mut out {
        if let (Ok(c), Some(s)) = (r.as_mut(), st.iter().find(|s| &s.name == n)) {
            *c = s.entries;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(b: &Blocker, name: &str, text: &str, f: parse::Format) {
        b.set_list(name, parse::parse(text, f));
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
        lists(&b, "l", "ads.com", parse::Format::Domains);
        assert_eq!(b.group_for("192.168.0.40".parse().unwrap()).as_deref(), Some("iot"));
        assert_eq!(b.group_for("192.168.0.5".parse().unwrap()).as_deref(), Some("lan"));
        assert_eq!(b.group_for("8.8.8.8".parse().unwrap()).as_deref(), Some("lan"));
        assert_eq!(
            b.check(Some("lan"), "X.Ads.com."),
            BlockDecision::Blocked { group: "lan".into(), rule: "ads.com".into(), source: "list:l".into() }
        );
        assert!(matches!(b.check(Some("lan"), "ok.ads.com"), BlockDecision::Allowed { .. }));
        assert!(matches!(b.check(Some("iot"), "a.tv.com"), BlockDecision::Blocked { ref source, .. } if source == "blocked"));
        assert!(matches!(b.check(Some("iot"), "ads.com"), BlockDecision::Pass { .. }));
        assert_eq!(b.check(Some("nope"), "ads.com"), BlockDecision::NotApplicable);
    }

    fn groups(b: &Blocker, lists: &[&str]) {
        let g: GroupConfig = serde_json::from_value(serde_json::json!({"name": "g", "clients": ["0.0.0.0/0"], "lists": lists})).unwrap();
        b.set_groups(&[g]);
    }

    #[test]
    fn match_kinds_allow_and_sources() {
        let b = Blocker::default();
        groups(&b, &["a", "w", "r"]);
        lists(&b, "a", "||ads.test^\n@@||ok.ads.test^\n", parse::Format::Adblock);
        lists(&b, "w", "exact.test\n*.sub.test\nads.test\n", parse::Format::Wildcard);
        lists(&b, "r", "^re[0-9]+\\.test$\n", parse::Format::Regex);
        let d = |n: &str| b.check(Some("g"), n);
        assert!(matches!(d("exact.test"), BlockDecision::Blocked { .. }));
        assert!(matches!(d("x.exact.test"), BlockDecision::Pass { .. }));
        assert!(matches!(d("sub.test"), BlockDecision::Pass { .. }));
        assert!(matches!(d("a.sub.test"), BlockDecision::Blocked { ref rule, .. } if rule == "sub.test"));
        assert!(matches!(d("ok.ads.test"), BlockDecision::Allowed { .. }));
        assert_eq!(d("ads.test"), BlockDecision::Blocked { group: "g".into(), rule: "ads.test".into(), source: "list:a,list:w".into() });
        assert!(matches!(d("x.ads.test"), BlockDecision::Blocked { ref source, .. } if source == "list:a"));
        assert!(matches!(d("re12.test"), BlockDecision::Blocked { ref source, .. } if source == "list:r"));
        assert!(matches!(d("re.test"), BlockDecision::Pass { .. }));
        let s = b.stats();
        assert_eq!(s.lists.len(), 3);
        assert_eq!(s.lists.iter().find(|l| l.name == "r").unwrap().regexes, 1);
        assert_eq!(s.lists.iter().find(|l| l.name == "a").unwrap().unique, 1, "ok.ads.test only in a");
        // Replacing a list keeps the others; copying keeps contents.
        lists(&b, "a", "", parse::Format::Adblock);
        assert!(matches!(d("x.ads.test"), BlockDecision::Pass { .. }));
        assert!(matches!(d("ads.test"), BlockDecision::Blocked { ref source, .. } if source == "list:w"));
        let c = Blocker::default();
        groups(&c, &["w"]);
        c.copy_lists_from(&b);
        assert!(matches!(c.check(Some("g"), "exact.test"), BlockDecision::Blocked { .. }));
    }
}
