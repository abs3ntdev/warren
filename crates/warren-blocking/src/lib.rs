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

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::{ArcSwap, Guard};
use ipnet::IpNet;
use serde::Serialize;

use warren_config::{
    BlockingConfig, GroupConfig, GroupDefaultAction, ListConfig, SafeSearchConfig,
    SafeSearchYoutube,
};
use warren_dns_data::rewrite::normalize;

pub use warren_config::catalog;
pub use warren_dns_data::adaptive;
pub mod fetch;
pub mod impact;
pub mod overlap;
pub mod parse;
pub use warren_config::schedule;
pub use warren_config::services;
pub mod set;

use parse::{Entry, Kind, Match, Parsed};
use set::{
    ALLOW_BITS, APPLY_FULL, APPLY_PROPER, BLOCK_BITS, CompiledSet, MAX_NAME, SRC_BITS, SetBuilder,
    bit,
};

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum BlockDecision {
    /// No group matched, or group disabled.
    NotApplicable,
    Allowed {
        group: String,
        rule: String,
    },
    Blocked {
        group: String,
        rule: String,
        source: String,
    },
    Pass {
        group: String,
    },
}

/// Consolidated result of Stage 5b blocking in a single snapshot load + group resolution.
pub struct Stage5Result {
    pub active_schedules: Vec<String>,
    pub outcome: Stage5Outcome,
}

pub enum Stage5Outcome {
    NotApplicable,
    BlockQtype,
    Blocked {
        rule: String,
        source: Cow<'static, str>,
    },
    Allowed {
        rule: Option<String>,
        safesearch: Option<&'static str>,
    },
    Pass {
        audit: Option<(String, String)>,
        safesearch: Option<&'static str>,
    },
}

enum RawDecision {
    Allowed {
        rule: Option<String>,
    },
    Blocked {
        rule: String,
        source: Cow<'static, str>,
    },
    Pass,
}

/// Zero-`String`-clone group resolution result holding a shared `Arc<str>` group name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLookup {
    pub generation: u64,
    pub index: usize,
    pub name: Arc<str>,
}

impl GroupLookup {
    #[inline]
    pub fn name_str(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn name_arc(&self) -> Arc<str> {
        Arc::clone(&self.name)
    }
}

/// Borrowed lock-free snapshot of a [`Blocker`] (`arc_swap::Guard`).
///
/// Allows a query to resolve its group, evaluate Stage 5b blocking, and inspect cached
/// answers against a single `ArcSwap::load()` without cloning group name `String`s.
pub struct BlockerGuard<'a> {
    blocker: &'a Blocker,
    compiled: Guard<Arc<Compiled>>,
}

/// Why an upstream answer was blocked after resolution (CNAME uncloaking / answer IPs).
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum AnswerBlock {
    /// CNAME hop `hop` (1 = first target) matched a block rule.
    Cname {
        group: String,
        hop: usize,
        target: String,
        rule: String,
        source: String,
    },
    /// An A/AAAA address fell inside a blocked network.
    Ip {
        group: String,
        ip: IpAddr,
        net: String,
    },
}

/// Global rebuild counter: a cached [`warren_dns_data::cache::AnswerInfo`] verdict is only trusted while
/// the blocker that computed it is unchanged (unique across blockers, so sandboxes never match).
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Sorted, merged address ranges (separate IPv4 and IPv6 tables) for answer-IP blocking.
#[derive(Debug, Default)]
struct IpRanges {
    /// Inclusive IPv4 `(start, end, original net)` sorted by start, non-overlapping.
    v4: Vec<(u32, u32, IpNet)>,
    /// Inclusive IPv6 `(start, end, original net)` sorted by start, non-overlapping.
    v6: Vec<(u128, u128, IpNet)>,
}

fn merge_ranges<T: Ord + Copy>(mut v: Vec<(T, T, IpNet)>) -> Vec<(T, T, IpNet)> {
    v.sort_by_key(|x| (x.0, std::cmp::Reverse(x.1)));
    let mut r: Vec<(T, T, IpNet)> = Vec::with_capacity(v.len());
    for x in v {
        match r.last_mut() {
            // CIDRs nest or are disjoint: a contained net adds nothing.
            Some(l) if x.0 <= l.1 => l.1 = l.1.max(x.1),
            _ => r.push(x),
        }
    }
    r
}

fn find_range<T: Ord + Copy>(ranges: &[(T, T, IpNet)], x: T) -> Option<IpNet> {
    let i = ranges.partition_point(|e| e.0 <= x);
    (i > 0 && ranges[i - 1].1 >= x).then(|| ranges[i - 1].2)
}

impl IpRanges {
    fn new(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in nets {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()), net)),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()), net)),
            }
        }
        Self {
            v4: merge_ranges(v4),
            v6: merge_ranges(v6),
        }
    }
    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    fn find(&self, ip: IpAddr) -> Option<IpNet> {
        match ip {
            IpAddr::V4(v4) => find_range(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => find_range(&self.v6, u128::from(v6)).or_else(|| {
                v6.to_ipv4_mapped()
                    .and_then(|v4| find_range(&self.v4, u32::from(v4)))
            }),
        }
    }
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
    name: Arc<str>,
    /// Non-host CIDRs (`prefix_len < max_prefix_len`); `/32` and `/128` live in `Compiled::host_groups`.
    cidrs: Vec<IpNet>,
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
    /// Check CNAME targets of upstream answers.
    cname: bool,
    /// Blocked answer networks (`block_ips` + the group's `ips` lists).
    ips: IpRanges,
    /// Schedules (index = bit in the active mask). Each is a group view over the schedule's
    /// own rules and lists, consulted only while active and only if the base rules pass.
    schedules: Vec<Sched>,
    /// SafeSearch & YouTube Restricted Mode settings for this group.
    safesearch: SafeSearchConfig,
    /// Query types answered with clean empty NODATA for this group.
    block_qtypes: Vec<hickory_proto::rr::RecordType>,
    /// Zero-trust default-deny mode: unmatched names are blocked with `default_deny:<group>`.
    default_deny: bool,
    /// Shadow/audit-mode lists: (source index, raw list name).
    audit_lists: Vec<(usize, String)>,
    /// Bitmask covering `audit_lists` sources (empty when unused).
    audit_mask: Box<[u64]>,
    /// Whether any `audit_lists` source contains regexes.
    audit_regex: bool,
}

struct Sched {
    name: String,
    window: schedule::Window,
    block_all: bool,
    /// `name` = group name, `own` = the schedule's rule source, lists = schedule lists.
    view: Group,
}

/// Active schedules per group, recomputed at minute boundaries (and on every rebuild).
#[derive(Default)]
struct ActiveSet {
    /// [`Compiled::generation`] the masks refer to.
    generation: u64,
    /// Fresh [`GENERATION`] value per change: keys cached answer verdicts.
    epoch: u64,
    /// Per group: bit `i` = schedule `i` active.
    by_group: Box<[u64]>,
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
    #[serde(skip)]
    ips: Vec<IpNet>,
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
    /// Networks (`ips` format lists).
    pub ips: usize,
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

/// (source name, normalized allow, normalized block): groups, then schedules (`group/schedule`).
type GroupRules = (String, Vec<String>, Vec<String>);

#[derive(Default)]
struct Compiled {
    groups: Vec<Group>,
    /// O(1) lookup for `/32` and `/128` host routes (including dynamic members).
    host_groups: HashMap<IpAddr, usize>,
    /// O(1) lookup for client IDs (`groups[].client_ids`, lowercased).
    client_id_groups: HashMap<String, usize>,
    set: Arc<CompiledSet>,
    sources: Arc<Vec<Source>>,
    regex: Option<Arc<Regexes>>,
    stats: Arc<BuildStats>,
    /// Normalized group rules the table was built with: (name, allow, block).
    group_rules: Arc<Vec<GroupRules>>,
    /// Active schedule bitmask snapshot computed at rebuild time (prevents any fail-open
    /// window between swapping `cur` and updating `active`).
    initial_active: Box<[u64]>,
    /// Unique per rebuild (see [`GENERATION`]).
    generation: u64,
}

pub use warren_config::ENCRYPTED_DNS_LIST;
/// Curated DoH / DoT / DoQ provider hostnames (one per line, `#` comments).
pub const ENCRYPTED_DNS: &str = include_str!("encrypted_dns.txt");
/// Firefox's DoH canary: NXDOMAIN here disables Firefox's default DoH.
pub const FIREFOX_CANARY: &str = "use-application-dns.net";
/// Apple iCloud Private Relay canary domains: NXDOMAIN disables Private Relay on this network.
pub const ICLOUD_PRIVATE_RELAY_DOMAINS: [&str; 2] = ["mask.icloud.com", "mask-h2.icloud.com"];

/// Return the SafeSearch / YouTube Restricted Mode CNAME target for `name` (normalized,
/// lowercase, no trailing dot) under `cfg`, if applicable.
pub fn safesearch_cname(cfg: &SafeSearchConfig, name: &str) -> Option<&'static str> {
    if !cfg.enabled {
        return None;
    }
    if cfg.google {
        let rest = name.strip_prefix("www.").unwrap_or(name);
        if let Some(tld) = rest.strip_prefix("google.")
            && matches!(
                tld,
                "com"
                    | "co.uk"
                    | "ca"
                    | "de"
                    | "fr"
                    | "es"
                    | "it"
                    | "nl"
                    | "com.au"
                    | "co.jp"
                    | "com.br"
                    | "co.in"
                    | "com.mx"
                    | "pl"
                    | "se"
                    | "ch"
                    | "be"
                    | "at"
                    | "ie"
                    | "co.nz"
                    | "com.sg"
                    | "co.za"
                    | "dk"
                    | "no"
                    | "fi"
                    | "pt"
                    | "cz"
                    | "gr"
                    | "hu"
                    | "ro"
                    | "sk"
                    | "bg"
                    | "hr"
                    | "lt"
                    | "lv"
                    | "ee"
                    | "si"
                    | "com.ar"
                    | "cl"
                    | "com.co"
                    | "com.pe"
                    | "com.tw"
                    | "com.hk"
                    | "co.kr"
                    | "com.ph"
                    | "com.th"
                    | "com.vn"
                    | "co.id"
                    | "com.my"
                    | "com.tr"
                    | "com.sa"
                    | "ae"
                    | "co.il"
                    | "ru"
                    | "com.ua"
                    | "com.eg"
                    | "com.ng"
                    | "co.ke"
                    | "com.pk"
            )
        {
            return Some("forcesafesearch.google.com");
        }
    }
    if cfg.bing && matches!(name, "bing.com" | "www.bing.com") {
        return Some("strict.bing.com");
    }
    if cfg.duckduckgo
        && matches!(
            name,
            "duckduckgo.com" | "www.duckduckgo.com" | "start.duckduckgo.com"
        )
    {
        return Some("safe.duckduckgo.com");
    }
    if cfg.youtube != SafeSearchYoutube::Off
        && matches!(
            name,
            "www.youtube.com"
                | "m.youtube.com"
                | "youtubei.googleapis.com"
                | "youtube.googleapis.com"
                | "www.youtube-nocookie.com"
        )
    {
        return Some(match cfg.youtube {
            SafeSearchYoutube::Moderate => "restrictmoderate.youtube.com",
            SafeSearchYoutube::Strict => "restrict.youtube.com",
            SafeSearchYoutube::Off => unreachable!(),
        });
    }
    None
}

/// Encrypted DNS provider hostnames from the built-in list.
pub fn encrypted_dns_domains() -> impl Iterator<Item = &'static str> {
    ENCRYPTED_DNS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// Groups with the built-in sources folded into ordinary `lists` / `block` entries.
pub fn expand_builtins(cfg: &BlockingConfig) -> Vec<GroupConfig> {
    let mut gs = cfg.groups.clone();
    for g in &mut gs {
        if g.block_encrypted_dns && !g.lists.iter().any(|l| l == ENCRYPTED_DNS_LIST) {
            g.lists.push(ENCRYPTED_DNS_LIST.into());
        }
        if cfg.firefox_canary && !g.block.iter().any(|d| d == FIREFOX_CANARY) {
            g.block.push(FIREFOX_CANARY.into());
        }
        if cfg.icloud_private_relay {
            for d in ICLOUD_PRIVATE_RELAY_DOMAINS {
                if !g.block.iter().any(|x| x == d) {
                    g.block.push(d.into());
                }
            }
        }
    }
    gs
}

/// The built-in list, when a group references it and it is not loaded yet.
fn builtin_updates(inp: &Inputs) -> Vec<ListUpdate> {
    let need = inp.groups.iter().any(|g| {
        g.lists
            .iter()
            .chain(&g.audit_lists)
            .any(|l| l == ENCRYPTED_DNS_LIST)
    });
    if need && !inp.meta.contains_key(ENCRYPTED_DNS_LIST) {
        vec![ListUpdate::from_parsed(
            ENCRYPTED_DNS_LIST,
            parse::parse(ENCRYPTED_DNS, parse::Format::Domains),
        )]
    } else {
        Vec::new()
    }
}

#[derive(Default)]
struct Inputs {
    meta: BTreeMap<String, ListMeta>,
    groups: Vec<GroupConfig>,
    prune: bool,
    /// Dynamic membership per provider (plugin name): IP -> (group, source). Compiled into the
    /// groups' `clients` as host routes, so `group_for` is unchanged (and costs nothing extra
    /// when empty). Config `/32` (`/128`) entries win over dynamic ones.
    /// Boxed and lazily created: keeps `Inputs` at its base size (no heap layout change, see
    /// the cachegrind notes in AGENTS.md) and costs nothing without dynamic membership.
    #[allow(
        clippy::box_collection,
        reason = "one pointer in Inputs; a bare BTreeMap shifted heap layout (+370 instr/lookup in libc malloc under cachegrind)"
    )]
    dynamic: Option<Box<BTreeMap<String, BTreeMap<IpAddr, DynamicMember>>>>,
}

/// A client placed in a group by a provider (a `hooks.rules.groups` plugin, e.g. from a router's
/// network / VLAN membership).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct DynamicMember {
    pub group: String,
    /// Where the membership comes from: the plugin-defined `source` (default `plugin:<name>`).
    pub source: String,
}

/// Effective dynamic members: config exact entries and unknown groups removed, first provider
/// (sorted by name) wins an IP.
fn effective_dynamic(inp: &Inputs) -> BTreeMap<IpAddr, DynamicMember> {
    let mut out = BTreeMap::new();
    let Some(dynamic) = inp.dynamic.as_deref().filter(|d| !d.is_empty()) else {
        return out;
    };
    let exact: std::collections::HashSet<IpAddr> = inp
        .groups
        .iter()
        .flat_map(|g| g.clients.iter())
        .filter(|n| n.prefix_len() == n.max_prefix_len())
        .map(|n| n.addr())
        .collect();
    for m in dynamic.values() {
        for (ip, d) in m {
            if !exact.contains(ip) && inp.groups.iter().any(|g| g.name == d.group) {
                out.entry(*ip).or_insert_with(|| d.clone());
            }
        }
    }
    out
}

/// Domain blocker. Cheap to clone (shared state); lookups are lock-free.
#[derive(Clone)]
pub struct Blocker {
    cur: Arc<ArcSwap<Compiled>>,
    active: Arc<ArcSwap<ActiveSet>>,
    /// Serializes rebuilds; holds the inputs that are not stored in the table.
    inputs: Arc<Mutex<Inputs>>,
    /// Monotonically incremented on every [`Self::configure`] call to fence stale list refreshes.
    config_gen: Arc<AtomicU64>,
}

impl Default for Blocker {
    fn default() -> Self {
        Self {
            cur: Default::default(),
            active: Default::default(),
            inputs: Arc::new(Mutex::new(Inputs {
                prune: true,
                ..Default::default()
            })),
            config_gen: Arc::new(AtomicU64::new(0)),
        }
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
            format: serde_json::to_value(p.stats.detected)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default(),
            skipped: p
                .stats
                .skipped
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
            regexes: Vec::new(),
            has_allow: p.entries.iter().any(|e| e.kind == Kind::Allow),
            ips: p.ips,
        };
        Self {
            name: name.into(),
            entries: p.entries,
            regexes: p.regexes,
            meta,
        }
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

/// True when `name` is already canonical lowercase ASCII with no trailing dot and within
/// `MAX_NAME`, so `name.as_bytes()` can be hashed directly without copying into a scratch buffer.
#[inline(always)]
fn is_canonical_ascii(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() > MAX_NAME || b.last() == Some(&b'.') {
        return false;
    }
    !b.iter().any(|&c| c >= 0x80 || c.is_ascii_uppercase())
}

/// Normalize `name` into a domain lookup slice without allocating or copying on the canonical
/// lowercase-ASCII fast path.
#[inline]
fn with_normalized_key<R>(name: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    if is_canonical_ascii(name) {
        return f(name.as_bytes());
    }
    with_normalized_key_slow(name, f)
}

#[cold]
#[inline(never)]
fn with_normalized_key_slow<R>(name: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    let mut buf = [0u8; MAX_NAME];
    let heap;
    let key: &[u8] = match set::lower_into(name, &mut buf) {
        Some(n) => &buf[..n],
        None => {
            heap = parse::normalize_name(name)
                .map(String::from)
                .unwrap_or_else(|| normalize(name));
            heap.as_bytes()
        }
    };
    f(key)
}

impl BlockerGuard<'_> {
    /// Compiled table generation of this snapshot.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.compiled.generation
    }

    /// Group index matching `client_id` (if configured), else longest-prefix IP/CIDR match.
    #[inline]
    pub fn lookup_group_idx(&self, client: IpAddr, client_id: Option<&str>) -> Option<usize> {
        self.compiled.lookup_group_idx(client, client_id)
    }

    /// Borrowed group name for a previously resolved group index.
    #[inline]
    pub fn group_name(&self, gi: usize) -> Option<&str> {
        self.compiled.groups.get(gi).map(|g| g.name.as_ref())
    }

    /// Shared `Arc<str>` group name for a previously resolved group index (zero `String::clone`).
    #[inline]
    pub fn group_name_arc(&self, gi: usize) -> Option<Arc<str>> {
        self.compiled.groups.get(gi).map(|g| Arc::clone(&g.name))
    }

    /// Resolve `(group_index, &group_name)` against this snapshot (zero allocations).
    #[inline]
    pub fn lookup_group(&self, client: IpAddr, client_id: Option<&str>) -> Option<(usize, &str)> {
        let gi = self.lookup_group_idx(client, client_id)?;
        Some((gi, self.compiled.groups[gi].name.as_ref()))
    }

    /// Resolve [`GroupLookup`] (`Arc<str>` name) against this snapshot (zero `String::clone`).
    #[inline]
    pub fn lookup_group_arc(&self, client: IpAddr, client_id: Option<&str>) -> Option<GroupLookup> {
        let gi = self.lookup_group_idx(client, client_id)?;
        Some(GroupLookup {
            generation: self.compiled.generation,
            index: gi,
            name: Arc::clone(&self.compiled.groups[gi].name),
        })
    }

    /// Evaluate Stage 5b blocking using a group index already resolved from this snapshot.
    #[inline]
    pub fn evaluate_stage5_idx(
        &self,
        gi: usize,
        name: &str,
        qtype: hickory_proto::rr::RecordType,
        want_trace: bool,
    ) -> Stage5Result {
        let Some(g) = self.compiled.groups.get(gi) else {
            return Stage5Result {
                active_schedules: Vec::new(),
                outcome: Stage5Outcome::NotApplicable,
            };
        };
        self.blocker
            .evaluate_stage5_group(&self.compiled, gi, g, name, qtype, want_trace)
    }

    /// Evaluate Stage 5b blocking against this snapshot without an additional `ArcSwap::load`.
    pub fn evaluate_stage5(
        &self,
        group_hint: Option<(u64, usize)>,
        group_name: Option<&str>,
        name: &str,
        qtype: hickory_proto::rr::RecordType,
        want_trace: bool,
    ) -> Stage5Result {
        let Some(g_name) = group_name else {
            return Stage5Result {
                active_schedules: Vec::new(),
                outcome: Stage5Outcome::NotApplicable,
            };
        };
        let Some((gi, g)) = (match group_hint {
            Some((generation, idx)) => self.compiled.resolve_group(generation, idx, g_name),
            None => self
                .compiled
                .groups
                .iter()
                .enumerate()
                .find(|(_, g)| &*g.name == g_name),
        }) else {
            return Stage5Result {
                active_schedules: Vec::new(),
                outcome: Stage5Outcome::NotApplicable,
            };
        };
        self.blocker
            .evaluate_stage5_group(&self.compiled, gi, g, name, qtype, want_trace)
    }

    /// Check CNAME-chain / answer-IP blocking using a group index from this snapshot.
    #[inline]
    pub fn check_answer_idx(
        &self,
        gi: usize,
        info: &warren_dns_data::cache::AnswerInfo,
        verdict: Option<(u64, u64)>,
    ) -> Option<AnswerBlock> {
        if info.is_empty() {
            return None;
        }
        let g = self.compiled.groups.get(gi)?;
        self.blocker
            .check_answer_group(&self.compiled, gi, g, info, verdict)
    }

    /// Check CNAME-chain / answer-IP blocking against this snapshot without reloading `cur`.
    #[inline]
    pub fn check_answer_indexed(
        &self,
        generation: u64,
        gi: usize,
        group: &str,
        info: &warren_dns_data::cache::AnswerInfo,
        verdict: Option<(u64, u64)>,
    ) -> Option<AnswerBlock> {
        if info.is_empty() {
            return None;
        }
        let (i, g) = self.compiled.resolve_group(generation, gi, group)?;
        self.blocker
            .check_answer_group(&self.compiled, i, g, info, verdict)
    }
}

impl Blocker {
    /// Acquire a single lock-free snapshot guard to reuse across group lookup, Stage 5b
    /// evaluation, and cached answer checking on one query.
    #[inline]
    pub fn snapshot(&self) -> BlockerGuard<'_> {
        BlockerGuard {
            blocker: self,
            compiled: self.cur.load(),
        }
    }

    pub fn new(cfg: &BlockingConfig) -> Self {
        let b = Self::default();
        b.configure(cfg);
        b
    }

    /// Apply `blocking` config groups plus the built-in sources: `block_encrypted_dns` adds the
    /// list [`ENCRYPTED_DNS_LIST`] to the group, `firefox_canary` adds [`FIREFOX_CANARY`] to
    /// every group's `block`. Both go through the normal compiled table, so lookups pay nothing.
    pub fn configure(&self, cfg: &BlockingConfig) {
        let mut inp = self.inputs.lock().unwrap();
        self.config_gen.fetch_add(1, Ordering::AcqRel);
        inp.groups = expand_builtins(cfg);
        let updates = builtin_updates(&inp);
        self.rebuild(&mut inp, updates, None);
    }

    /// Current configuration generation, incremented on every [`Self::configure`].
    pub fn config_gen(&self) -> u64 {
        self.config_gen.load(Ordering::Acquire)
    }

    /// Disable ancestor pruning (tests / comparisons).
    pub fn without_pruning() -> Self {
        let b = Self::default();
        b.inputs.lock().unwrap().prune = false;
        b
    }

    /// Replace `provider`'s dynamic group membership (empty map withdraws it). Rebuilds only
    /// when the effective membership changes; the compiled domain table is reused.
    pub fn set_dynamic(&self, provider: &str, members: BTreeMap<IpAddr, DynamicMember>) {
        let mut inp = self.inputs.lock().unwrap();
        let before = effective_dynamic(&inp);
        if members.is_empty() {
            if let Some(d) = inp.dynamic.as_mut() {
                d.remove(provider);
            }
        } else {
            inp.dynamic
                .get_or_insert_default()
                .insert(provider.to_string(), members);
        }
        if effective_dynamic(&inp) != before {
            self.rebuild(&mut inp, Vec::new(), None);
        }
    }

    /// Effective dynamic members (what the compiled groups use), by IP.
    pub fn dynamic_members(&self) -> BTreeMap<IpAddr, DynamicMember> {
        effective_dynamic(&self.inputs.lock().unwrap())
    }

    pub fn set_groups(&self, groups: &[GroupConfig]) {
        let mut inp = self.inputs.lock().unwrap();
        inp.groups = groups.to_vec();
        self.rebuild(&mut inp, Vec::new(), None);
    }

    /// Replace one list.
    pub fn set_list(&self, name: &str, parsed: Parsed) -> usize {
        self.set_lists(vec![ListUpdate::from_parsed(name, parsed)]);
        self.list_status()
            .into_iter()
            .find(|l| l.name == name)
            .map(|l| l.entries)
            .unwrap_or(0)
    }

    /// Replace several lists with a single rebuild.
    pub fn set_lists(&self, updates: Vec<ListUpdate>) {
        let mut inp = self.inputs.lock().unwrap();
        self.rebuild(&mut inp, updates, None);
    }

    /// Replace several lists with a single rebuild only if [`Self::config_gen`] still
    /// matches `expected_gen`. Returns `false` and skips publication when a newer
    /// [`Self::configure`] call has intervened.
    pub fn set_lists_if_gen(&self, expected_gen: u64, updates: Vec<ListUpdate>) -> bool {
        if self.config_gen.load(Ordering::Acquire) != expected_gen {
            return false;
        }
        let mut inp = self.inputs.lock().unwrap();
        if self.config_gen.load(Ordering::Acquire) != expected_gen {
            return false;
        }
        self.rebuild(&mut inp, updates, None);
        true
    }

    /// Share already-loaded list contents from `other` (keeps this blocker's groups).
    pub fn copy_lists_from(&self, other: &Blocker) {
        let (meta, src) = {
            let o = other.inputs.lock().unwrap();
            (o.meta.clone(), other.cur.load_full())
        };
        let mut inp = self.inputs.lock().unwrap();
        inp.meta = meta;
        let updates = builtin_updates(&inp);
        self.rebuild(&mut inp, updates, Some(src));
    }

    pub fn list_status(&self) -> Vec<ListStatus> {
        self.cur
            .load()
            .stats
            .lists
            .iter()
            .map(|l| ListStatus {
                name: l.name.clone(),
                entries: l.entries,
            })
            .collect()
    }

    /// Generation of the current compiled table (changes on every rebuild).
    pub fn generation(&self) -> u64 {
        self.cur.load().generation
    }

    /// Stats of the current compiled table.
    pub fn stats(&self) -> Arc<BuildStats> {
        self.cur.load().stats.clone()
    }

    /// Index of the group matching `client` (longest matching prefix wins; `/32`/`/128` O(1)).
    pub fn group_idx(&self, client: IpAddr) -> Option<usize> {
        self.cur.load().group_idx(client)
    }

    /// Group for a client: longest matching prefix wins.
    pub fn group_for(&self, client: IpAddr) -> Option<String> {
        let c = self.cur.load();
        c.group_idx(client).map(|gi| c.groups[gi].name.to_string())
    }

    /// Zero-`String`-clone group lookup returning `(generation, index, Arc<str>)`.
    #[inline]
    pub fn lookup_group_arc(&self, client: IpAddr, client_id: Option<&str>) -> Option<GroupLookup> {
        self.snapshot().lookup_group_arc(client, client_id)
    }

    /// Group `(generation, index, name)` matching `client_id` (if provided and configured on a
    /// group), falling back to longest-prefix IP/CIDR match for `client`.
    pub fn lookup_group_with_client_id(
        &self,
        client: IpAddr,
        client_id: Option<&str>,
    ) -> Option<(u64, usize, String)> {
        let c = self.cur.load();
        c.lookup_group_idx(client, client_id)
            .map(|gi| (c.generation, gi, c.groups[gi].name.to_string()))
    }

    /// Group for a client with optional client ID (client ID takes priority over IP/CIDR).
    pub fn group_for_client_id(&self, client: IpAddr, client_id: Option<&str>) -> Option<String> {
        let c = self.cur.load();
        c.lookup_group_idx(client, client_id)
            .map(|gi| c.groups[gi].name.to_string())
    }

    /// Evaluate Stage 5b blocking in a single snapshot load and group resolution:
    /// `block_qtypes`, active schedules (when `want_trace`), domain/schedule/default-deny
    /// decision, shadow `audit_lists` (on pass), and SafeSearch CNAME (on allow/pass).
    pub fn evaluate_stage5(
        &self,
        group_hint: Option<(u64, usize)>,
        group_name: Option<&str>,
        name: &str,
        qtype: hickory_proto::rr::RecordType,
        want_trace: bool,
    ) -> Stage5Result {
        self.snapshot()
            .evaluate_stage5(group_hint, group_name, name, qtype, want_trace)
    }

    fn evaluate_stage5_group(
        &self,
        c: &Compiled,
        gi: usize,
        g: &Group,
        name: &str,
        qtype: hickory_proto::rr::RecordType,
        want_trace: bool,
    ) -> Stage5Result {
        if g.enabled && !g.block_qtypes.is_empty() && g.block_qtypes.contains(&qtype) {
            return Stage5Result {
                active_schedules: Vec::new(),
                outcome: Stage5Outcome::BlockQtype,
            };
        }
        let active_schedules = if want_trace && !g.schedules.is_empty() {
            self.active_schedules_group(c, gi, g)
        } else {
            Vec::new()
        };
        if !g.enabled {
            return Stage5Result {
                active_schedules,
                outcome: Stage5Outcome::NotApplicable,
            };
        }
        let raw = with_normalized_key(name, |key| {
            if g.schedules.is_empty() {
                c.decide_raw(g, key, want_trace)
            } else {
                c.decide_all_raw(g, key, self.active_mask(c, gi), want_trace)
            }
        });
        let outcome = match raw {
            RawDecision::Blocked { rule, source } => Stage5Outcome::Blocked { rule, source },
            RawDecision::Allowed { rule } => Stage5Outcome::Allowed {
                rule,
                safesearch: if g.safesearch.enabled {
                    safesearch_cname(&g.safesearch, name)
                } else {
                    None
                },
            },
            RawDecision::Pass if g.default_deny => Stage5Outcome::Blocked {
                rule: format!("default_deny:{}", g.name),
                source: Cow::Borrowed("default_deny"),
            },
            RawDecision::Pass => Stage5Outcome::Pass {
                audit: if !g.audit_mask.is_empty() || g.audit_regex {
                    c.check_audit_cold(g, name)
                } else {
                    None
                },
                safesearch: if g.safesearch.enabled {
                    safesearch_cname(&g.safesearch, name)
                } else {
                    None
                },
            },
        };
        Stage5Result {
            active_schedules,
            outcome,
        }
    }

    /// Check `group`'s shadow/audit-mode lists (`audit_lists`). Returns `(rule, list_name)` on hit.
    pub fn check_audit(&self, group: Option<&str>, name: &str) -> Option<(String, String)> {
        let c = self.cur.load();
        let (_, g) =
            group.and_then(|n| c.groups.iter().enumerate().find(|(_, g)| &*g.name == n))?;
        c.check_audit_group(g, name)
    }

    pub fn check(&self, group: Option<&str>, name: &str) -> BlockDecision {
        let c = self.cur.load();
        let Some((gi, g)) =
            group.and_then(|n| c.groups.iter().enumerate().find(|(_, g)| &*g.name == n))
        else {
            return BlockDecision::NotApplicable;
        };
        self.check_group(&c, gi, g, name)
    }

    fn check_group(&self, c: &Compiled, gi: usize, g: &Group, name: &str) -> BlockDecision {
        if !g.enabled {
            return BlockDecision::NotApplicable;
        }
        let d = with_normalized_key(name, |key| {
            if g.schedules.is_empty() {
                // Hot path identical to the pre-schedule lookup.
                c.decide_raw(g, key, true)
            } else {
                c.decide_all_raw(g, key, self.active_mask(c, gi), true)
            }
        });
        match d {
            RawDecision::Allowed { rule } => BlockDecision::Allowed {
                group: g.name.to_string(),
                rule: rule.unwrap_or_default(),
            },
            RawDecision::Blocked { rule, source } => BlockDecision::Blocked {
                group: g.name.to_string(),
                rule,
                source: source.into_owned(),
            },
            RawDecision::Pass if g.default_deny => BlockDecision::Blocked {
                group: g.name.to_string(),
                rule: format!("default_deny:{}", g.name),
                source: "default_deny".into(),
            },
            RawDecision::Pass => BlockDecision::Pass {
                group: g.name.to_string(),
            },
        }
    }

    fn active_mask(&self, c: &Compiled, gi: usize) -> u64 {
        let a = self.active.load();
        if a.generation == c.generation {
            a.by_group.get(gi).copied().unwrap_or(0)
        } else {
            c.initial_active.get(gi).copied().unwrap_or(0)
        }
    }

    /// Names of `group`'s schedules active now (as of the last minute tick).
    pub fn active_schedules(&self, group: &str) -> Vec<String> {
        let c = self.cur.load();
        let Some((gi, g)) = c.groups.iter().enumerate().find(|(_, g)| &*g.name == group) else {
            return vec![];
        };
        self.active_schedules_group(&c, gi, g)
    }

    fn active_schedules_group(&self, c: &Compiled, gi: usize, g: &Group) -> Vec<String> {
        let m = if g.schedules.is_empty() {
            0
        } else {
            self.active_mask(c, gi)
        };
        g.schedules
            .iter()
            .enumerate()
            .filter(|(i, _)| m >> i & 1 != 0)
            .map(|(_, s)| s.name.clone())
            .collect()
    }

    /// Recompute which schedules are active at `t`. Cheap; a no-op swap is skipped.
    pub fn refresh_schedules_at(&self, t: jiff::Timestamp) {
        let c = self.cur.load_full();
        let by_group = compute_active(&c.groups, t);
        let cur = self.active.load();
        if cur.generation > c.generation
            || (cur.generation == c.generation && cur.by_group == by_group)
        {
            return;
        }
        let next_epoch = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let next = Arc::new(ActiveSet {
            generation: c.generation,
            epoch: next_epoch,
            by_group,
        });
        self.active.rcu(|cur| {
            if cur.generation > c.generation
                || (cur.generation == c.generation && cur.by_group == next.by_group)
            {
                Arc::clone(cur)
            } else {
                Arc::clone(&next)
            }
        });
    }

    pub fn refresh_schedules(&self) {
        self.refresh_schedules_at(jiff::Timestamp::now());
    }

    /// Re-evaluate schedules just after every minute boundary until `self` is dropped elsewhere
    /// (the task holds a weak handle). Requires a Tokio runtime.
    pub fn spawn_schedule_ticker(&self) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let cur = Arc::downgrade(&self.cur);
        let active = Arc::downgrade(&self.active);
        let inputs = Arc::downgrade(&self.inputs);
        let config_gen = Arc::downgrade(&self.config_gen);
        rt.spawn(async move {
            loop {
                let ms = jiff::Timestamp::now().as_millisecond().rem_euclid(60_000) as u64;
                tokio::time::sleep(std::time::Duration::from_millis(60_000 - ms + 5)).await;
                let (Some(cur), Some(active), Some(inputs), Some(config_gen)) = (
                    cur.upgrade(),
                    active.upgrade(),
                    inputs.upgrade(),
                    config_gen.upgrade(),
                ) else {
                    return;
                };
                Blocker {
                    cur,
                    active,
                    inputs,
                    config_gen,
                }
                .refresh_schedules();
            }
        });
    }

    /// Per-group verdict for a cached answer: (generation, bit `i` set = group `i` blocks it or
    /// has index >= 64). Computed once at cache insert so hits only test one bit.
    pub fn answer_verdict(&self, info: &warren_dns_data::cache::AnswerInfo) -> (u64, u64) {
        let c = self.cur.load();
        let a = self.active.load();
        let fresh = a.generation == c.generation;
        let epoch = if fresh { a.epoch } else { c.generation };
        let mut mask = 0u64;
        for (i, g) in c.groups.iter().enumerate() {
            if i >= 64 {
                mask |= !0u64 << 63;
                break;
            }
            let act = if fresh {
                a.by_group.get(i).copied().unwrap_or(0)
            } else {
                c.initial_active.get(i).copied().unwrap_or(0)
            };
            if c.check_answer(g, info, act).is_some() {
                mask |= 1 << i;
            }
        }
        (epoch, mask)
    }

    /// CNAME-chain / answer-IP decision for `group`. `verdict` is the insert-time
    /// [`answer_verdict`](Self::answer_verdict); when still current, unblocked answers cost one bit test.
    pub fn check_answer(
        &self,
        group: Option<&str>,
        info: &warren_dns_data::cache::AnswerInfo,
        verdict: Option<(u64, u64)>,
    ) -> Option<AnswerBlock> {
        if info.is_empty() {
            return None;
        }
        let c = self.cur.load();
        let (i, g) =
            group.and_then(|n| c.groups.iter().enumerate().find(|(_, g)| &*g.name == n))?;
        self.check_answer_group(&c, i, g, info, verdict)
    }

    pub fn check_answer_indexed(
        &self,
        generation: u64,
        gi: usize,
        group: &str,
        info: &warren_dns_data::cache::AnswerInfo,
        verdict: Option<(u64, u64)>,
    ) -> Option<AnswerBlock> {
        self.snapshot()
            .check_answer_indexed(generation, gi, group, info, verdict)
    }

    fn check_answer_group(
        &self,
        c: &Compiled,
        i: usize,
        g: &Group,
        info: &warren_dns_data::cache::AnswerInfo,
        verdict: Option<(u64, u64)>,
    ) -> Option<AnswerBlock> {
        if !g.enabled {
            return None;
        }
        let need_cname = g.cname && !info.targets.is_empty();
        let need_ips = !g.ips.is_empty() && !info.ips.is_empty();
        if !need_cname && !need_ips {
            return None;
        }
        let a = self.active.load();
        let fresh = a.generation == c.generation;
        let epoch = if fresh { a.epoch } else { c.generation };
        if let Some((e, mask)) = verdict
            && e == epoch
            && i < 64
            && mask & (1 << i) == 0
        {
            return None;
        }
        let act = if fresh {
            a.by_group.get(i).copied().unwrap_or(0)
        } else {
            c.initial_active.get(i).copied().unwrap_or(0)
        };
        c.check_answer(g, info, act)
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
        let block_rules = |block: &[String], svc: &[String]| {
            let mut v = block.to_vec();
            v.extend(services::expand(svc));
            norm_rules(&v)
        };
        let mut group_rules: Vec<GroupRules> = inp
            .groups
            .iter()
            .map(|g| {
                (
                    g.name.clone(),
                    norm_rules(&g.allow),
                    block_rules(&g.block, &g.services),
                )
            })
            .collect();
        group_rules.extend(inp.groups.iter().flat_map(|g| {
            g.schedules.iter().map(|s| {
                (
                    format!("{}/{}", g.name, s.name),
                    Vec::new(),
                    block_rules(&s.block, &s.services),
                )
            })
        }));

        // Source layout: lists (sorted), groups, then schedules (group order).
        let mut sources: Vec<Source> = inp
            .meta
            .keys()
            .map(|n| Source {
                kind: SourceKind::List,
                name: n.clone(),
            })
            .collect();
        let nlists = sources.len();
        sources.extend(group_rules.iter().map(|(n, ..)| Source {
            kind: SourceKind::Group,
            name: n.clone(),
        }));
        let sources = Arc::new(sources);

        let table_same =
            updates.is_empty() && *base.sources == *sources && *base.group_rules == group_rules;
        let (set, stats) = if table_same {
            (base.set.clone(), base.stats.clone())
        } else {
            let replaced: Vec<&str> = updates.iter().map(|u| u.name.as_str()).collect();
            let (set, mut stats) = build_table(
                &base,
                &sources,
                &replaced,
                &updates,
                &group_rules,
                nlists,
                inp.prune,
            );
            stats.raw_total = inp.meta.values().map(|m| m.raw).sum();
            for l in &mut stats.lists {
                if let Some(m) = inp.meta.get(&l.name) {
                    l.raw = m.raw;
                    l.regexes = m.regexes.len();
                    l.ips = m.ips.len();
                    l.format = m.format.clone();
                    l.skipped = m.skipped.clone();
                }
            }
            stats.build_ms = t0.elapsed().as_secs_f64() * 1e3;
            tracing::info!(
                raw = stats.raw_total,
                unique = stats.unique,
                pruned = stats.pruned,
                stored = stats.stored,
                table_bytes = stats.table_bytes,
                arena_bytes = stats.arena_bytes,
                mask_bytes = stats.mask_bytes,
                build_ms = format!("{:.1}", stats.build_ms),
                "blocklist table compiled"
            );
            (Arc::new(set), Arc::new(stats))
        };

        // Regexes: one set over every list's patterns, falling back per-pattern if needed.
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
            compile_regexes(patterns, source, &sources)
        };

        let words = set
            .words()
            .max((sources.len() * SRC_BITS).div_ceil(64).max(1));
        let list_idx: HashMap<&str, usize> = inp
            .meta
            .keys()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i))
            .collect();
        let view = |name: &str,
                    lists: &[String],
                    own: usize,
                    allow: bool,
                    cidrs: Vec<IpNet>,
                    enabled: bool| {
            let mut list_mask = vec![0u64; words];
            let mut has_regex = false;
            let mut any_allow = allow;
            for l in lists {
                if let Some(&i) = list_idx.get(l.as_str()) {
                    any_allow |= inp.meta.get(l).is_some_and(|m| m.has_allow);
                    list_mask[i * SRC_BITS / 64] |= 0xFFu64 << (i * SRC_BITS % 64);
                    has_regex |= regex.as_ref().is_some_and(|r| r.source.contains(&i));
                }
            }
            Group {
                name: name.into(),
                cidrs,
                enabled,
                lists: lists
                    .iter()
                    .filter_map(|l| list_idx.get(l.as_str()).map(|&i| (i, format!("list:{l}"))))
                    .collect(),
                list_mask: list_mask.into(),
                own,
                regex: has_regex,
                any_allow,
                cname: false,
                ips: IpRanges::default(),
                schedules: Vec::new(),
                safesearch: SafeSearchConfig::default(),
                block_qtypes: Vec::new(),
                default_deny: false,
                audit_lists: Vec::new(),
                audit_mask: Box::new([]),
                audit_regex: false,
            }
        };
        let mut sched_src = nlists + inp.groups.len();
        let dynamic = effective_dynamic(inp);
        let mut host_groups: HashMap<IpAddr, usize> = HashMap::new();
        let mut client_id_groups: HashMap<String, usize> = HashMap::new();
        let groups: Vec<Group> = inp
            .groups
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                let mut cidrs = Vec::new();
                for &net in &g.clients {
                    if net.prefix_len() == net.max_prefix_len() {
                        host_groups.insert(net.addr(), gi);
                    } else {
                        cidrs.push(net);
                    }
                }
                for (&ip, d) in &dynamic {
                    if d.group == g.name {
                        host_groups.insert(ip, gi);
                    }
                }
                for cid in &g.client_ids {
                    client_id_groups
                        .entry(cid.to_ascii_lowercase())
                        .or_insert(gi);
                }
                let mut out = view(&g.name, &g.lists, nlists + gi, !g.allow.is_empty(), cidrs, g.enabled);
                out.cname = g.cname_inspection;
                out.ips = IpRanges::new(g.block_ips.iter().copied().chain(g.lists.iter().filter_map(|l| inp.meta.get(l)).flat_map(|m| m.ips.iter().copied())));
                out.safesearch = g.safesearch.clone();
                out.block_qtypes = g
                    .block_qtypes
                    .iter()
                    .filter_map(|qt| {
                        qt.to_ascii_uppercase()
                            .parse::<hickory_proto::rr::RecordType>()
                            .ok()
                    })
                    .collect();
                out.default_deny = g.default_action == GroupDefaultAction::Block;
                if !g.audit_lists.is_empty() {
                    let mut audit_mask = vec![0u64; words];
                    let mut audit_regex = false;
                    for l in &g.audit_lists {
                        if let Some(&i) = list_idx.get(l.as_str()) {
                            audit_mask[i * SRC_BITS / 64] |= 0xFFu64 << (i * SRC_BITS % 64);
                            audit_regex |= regex.as_ref().is_some_and(|r| r.source.contains(&i));
                            out.audit_lists.push((i, l.clone()));
                        }
                    }
                    if !out.audit_lists.is_empty() {
                        out.audit_mask = audit_mask.into();
                        out.audit_regex = audit_regex;
                    }
                }
                for s in &g.schedules {
                    let own = sched_src;
                    sched_src += 1;
                    let window = match schedule::Window::new(s) {
                        Ok(w) => w,
                        Err(e) => {
                            tracing::error!(group = %g.name, schedule = %s.name, "schedule ignored: {e:#}");
                            continue;
                        }
                    };
                    out.schedules.push(Sched { name: s.name.clone(), window, block_all: s.block_all, view: view(&g.name, &s.lists, own, false, Vec::new(), true) });
                }
                out
            })
            .collect();
        let generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let has_sched = groups.iter().any(|g| !g.schedules.is_empty());
        let initial_active = if has_sched {
            compute_active(&groups, jiff::Timestamp::now())
        } else {
            Box::new([])
        };
        self.cur.store(Arc::new(Compiled {
            groups,
            host_groups,
            client_id_groups,
            set,
            sources,
            regex,
            stats,
            group_rules: Arc::new(group_rules),
            initial_active: initial_active.clone(),
            generation,
        }));
        if has_sched {
            self.active.store(Arc::new(ActiveSet {
                generation,
                epoch: generation,
                by_group: initial_active,
            }));
        }
    }
}

fn compute_active(groups: &[Group], t: jiff::Timestamp) -> Box<[u64]> {
    groups
        .iter()
        .map(|g| {
            g.schedules
                .iter()
                .take(64)
                .enumerate()
                .filter(|(_, s)| s.window.active_at(t))
                .fold(0u64, |m, (i, _)| m | 1 << i)
        })
        .collect()
}

/// Maximum compiled NFA/DFA size for the combined blocklist regex set (10 MiB).
const REGEX_SET_SIZE_LIMIT: usize = 10 * 1024 * 1024;

fn build_regex_set(
    patterns: &[String],
    size_limit: usize,
) -> std::result::Result<regex::RegexSet, regex::Error> {
    regex::RegexSetBuilder::new(patterns)
        .size_limit(size_limit)
        .build()
}

fn compile_regexes(
    patterns: Vec<String>,
    source: Vec<usize>,
    sources: &[Source],
) -> Option<Arc<Regexes>> {
    compile_regexes_with_limit(patterns, source, sources, REGEX_SET_SIZE_LIMIT)
}

fn compile_regexes_with_limit(
    patterns: Vec<String>,
    source: Vec<usize>,
    sources: &[Source],
    size_limit: usize,
) -> Option<Arc<Regexes>> {
    if patterns.is_empty() {
        return None;
    }
    if let Ok(set) = build_regex_set(&patterns, size_limit) {
        return Some(Arc::new(Regexes {
            set,
            source,
            patterns,
        }));
    }
    tracing::warn!("combined blocklist regex compilation failed; validating patterns individually");
    let mut valid_patterns = Vec::with_capacity(patterns.len());
    let mut valid_source = Vec::with_capacity(source.len());
    for (p, s) in patterns.into_iter().zip(source) {
        match regex::RegexBuilder::new(&p).size_limit(size_limit).build() {
            Ok(_) => {
                valid_patterns.push(p);
                valid_source.push(s);
            }
            Err(e) => {
                let list = sources.get(s).map(|x| x.name.as_str()).unwrap_or("?");
                tracing::warn!(list, pattern = %p, "skipping invalid blocklist regex: {e}");
            }
        }
    }
    if valid_patterns.is_empty() {
        return None;
    }
    if let Ok(set) = build_regex_set(&valid_patterns, size_limit) {
        return Some(Arc::new(Regexes {
            set,
            source: valid_source,
            patterns: valid_patterns,
        }));
    }
    // Combined set still failed (compiled size limit): binary-search (O(log N) compiles) for the
    // largest prefix that fits within `size_limit`.
    let mut lo = 1usize;
    let mut hi = valid_patterns.len() - 1;
    let mut best_set: Option<regex::RegexSet> = None;
    let mut best_len = 0usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        match build_regex_set(&valid_patterns[..mid], size_limit) {
            Ok(set) => {
                best_set = Some(set);
                best_len = mid;
                lo = mid + 1;
            }
            Err(_) => {
                hi = mid - 1;
            }
        }
    }
    let skipped = valid_patterns.len() - best_len;
    tracing::warn!(
        kept = best_len,
        skipped,
        size_limit,
        "combined blocklist regex set exceeded size limit; truncated to largest fitting prefix"
    );
    let set = best_set?;
    valid_patterns.truncate(best_len);
    valid_source.truncate(best_len);
    Some(Arc::new(Regexes {
        set,
        source: valid_source,
        patterns: valid_patterns,
    }))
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
    let new_idx: HashMap<(SourceKind, &str), usize> = sources
        .iter()
        .enumerate()
        .map(|(i, s)| ((s.kind, s.name.as_str()), i))
        .collect();
    // Old source -> new source (lists kept unless replaced; group rules are always re-added).
    let remap: Vec<Option<usize>> = base
        .sources
        .iter()
        .map(|s| match s.kind {
            SourceKind::List if !replaced.contains(&s.name.as_str()) => {
                new_idx.get(&(s.kind, s.name.as_str())).copied()
            }
            _ => None,
        })
        .collect();
    let mut b = SetBuilder::new(sources.len() * SRC_BITS);
    b.reserve(base.set.len() + updates.iter().map(|u| u.entries.len()).sum::<usize>());
    let mut tmp = vec![0u64; b.words()];
    if remap.iter().any(Option::is_some) {
        let identity = remap
            .iter()
            .enumerate()
            .all(|(i, r)| r.is_none_or(|r| r == i));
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
        let Some(&src) = new_idx.get(&(SourceKind::List, u.name.as_str())) else {
            continue;
        };
        for e in &u.entries {
            b.add(
                &e.domain,
                bit(src, e.kind == Kind::Allow, match_idx(e.matching)),
            );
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
            .map(|(s, (entries, unique))| ListStats {
                name: s.name.clone(),
                entries,
                unique,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    (set, stats)
}

impl Compiled {
    #[inline]
    fn group_idx(&self, client: IpAddr) -> Option<usize> {
        if let Some(&gi) = self.host_groups.get(&client) {
            return Some(gi);
        }
        self.groups
            .iter()
            .enumerate()
            .flat_map(|(gi, g)| {
                g.cidrs
                    .iter()
                    .filter(move |n| n.contains(&client))
                    .map(move |n| (n.prefix_len(), gi))
            })
            .max_by_key(|(p, _)| *p)
            .map(|(_, gi)| gi)
    }

    #[inline]
    fn lookup_client_id(&self, cid: &str) -> Option<usize> {
        if self.client_id_groups.is_empty() {
            return None;
        }
        if !cid.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.client_id_groups.get(cid).copied();
        }
        let bytes = cid.as_bytes();
        if bytes.len() <= 64 {
            let mut buf = [0u8; 64];
            for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            // ASCII lowercasing preserves UTF-8 validity.
            let lowered = std::str::from_utf8(&buf[..bytes.len()]).expect("valid utf-8");
            self.client_id_groups.get(lowered).copied()
        } else {
            self.client_id_groups
                .get(&cid.to_ascii_lowercase())
                .copied()
        }
    }

    #[inline]
    fn lookup_group_idx(&self, client: IpAddr, client_id: Option<&str>) -> Option<usize> {
        if let Some(cid) = client_id
            && let Some(gi) = self.lookup_client_id(cid)
        {
            return Some(gi);
        }
        self.group_idx(client)
    }

    #[inline]
    fn resolve_group(&self, generation: u64, gi: usize, name: &str) -> Option<(usize, &Group)> {
        if self.generation == generation
            && let Some(g) = self.groups.get(gi)
        {
            return Some((gi, g));
        }
        self.groups
            .iter()
            .enumerate()
            .find(|(_, g)| &*g.name == name)
    }

    /// Base decision, then active schedules (bit `i` of `active`) if the base rules pass.
    /// The group's allow rules (and list allows) beat schedules, including `block_all`.
    #[inline(never)]
    fn decide_all_raw(
        &self,
        g: &Group,
        key: &[u8],
        active: u64,
        want_allow_rule: bool,
    ) -> RawDecision {
        let d = self.decide_raw(g, key, want_allow_rule);
        if active == 0 || !matches!(d, RawDecision::Pass) {
            return d;
        }
        for (i, s) in g.schedules.iter().enumerate() {
            if active >> i & 1 == 0 {
                continue;
            }
            match self.decide_raw(&s.view, key, false) {
                RawDecision::Blocked { rule, source } => {
                    return RawDecision::Blocked {
                        rule,
                        source: Cow::Owned(format!(
                            "schedule:{} {}",
                            s.name,
                            if source == "blocked" {
                                "block"
                            } else {
                                &source
                            }
                        )),
                    };
                }
                RawDecision::Allowed { .. } => continue,
                _ if s.block_all => {
                    return RawDecision::Blocked {
                        rule: "*".into(),
                        source: Cow::Owned(format!("schedule:{} block_all", s.name)),
                    };
                }
                _ => {}
            }
        }
        d
    }

    fn check_answer(
        &self,
        g: &Group,
        info: &warren_dns_data::cache::AnswerInfo,
        active: u64,
    ) -> Option<AnswerBlock> {
        if !g.enabled {
            return None;
        }
        if g.cname {
            for (hop, t) in info.targets.iter().enumerate() {
                // `block_all` covers query names only: an allowed name's CDN targets stay reachable.
                if let RawDecision::Blocked { rule, source } =
                    with_normalized_key(t, |key| self.decide_all_raw(g, key, active, false))
                    && !source.ends_with(" block_all")
                {
                    return Some(AnswerBlock::Cname {
                        group: g.name.to_string(),
                        hop: hop + 1,
                        target: t.to_string(),
                        rule,
                        source: source.into_owned(),
                    });
                }
            }
        }
        if !g.ips.is_empty() {
            for &ip in info.ips.iter() {
                if let Some(net) = g.ips.find(ip) {
                    return Some(AnswerBlock::Ip {
                        group: g.name.to_string(),
                        ip,
                        net: net.to_string(),
                    });
                }
            }
        }
        None
    }

    #[inline]
    fn decide_raw(&self, g: &Group, key: &[u8], want_allow_rule: bool) -> RawDecision {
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
            let mut st = [0u16; INLINE];
            let mut n = 0;
            let mut overflow = false;
            let seed = self.set.seed();
            set::for_each_suffix_seeded(key, seed, |start, h| {
                if n < INLINE && start <= u16::MAX as usize {
                    hs[n] = h;
                    st[n] = start as u16;
                    n += 1;
                } else {
                    overflow = true;
                }
            });
            if overflow {
                // Deep names: one full pass, deepest match per class wins (same result).
                let mut v: Vec<(usize, u64)> = Vec::with_capacity(64);
                set::for_each_suffix_seeded(key, seed, |start, h| v.push((start, h)));
                n = 0;
                for &(start, h) in v.iter().rev() {
                    let Some(mask) = self.set.get_hashed(h, &key[start..]) else {
                        continue;
                    };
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
                let Some(mask) = self.set.get_hashed(h, &key[start..]) else {
                    continue;
                };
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
            return RawDecision::Allowed {
                rule: want_allow_rule.then(|| rule(gallow)),
            };
        }
        if lallow != usize::MAX {
            return RawDecision::Allowed {
                rule: want_allow_rule.then(|| rule(lallow)),
            };
        }
        if block != usize::MAX {
            return RawDecision::Blocked {
                rule: rule(block),
                source: Self::source_of(g, block_mask, block == 0),
            };
        }
        if g.regex
            && let Some(r) = &self.regex
            && let Ok(name) = std::str::from_utf8(key)
        {
            let hits: Vec<usize> = r
                .set
                .matches(name)
                .into_iter()
                .filter(|&i| {
                    g.list_mask[r.source[i] * SRC_BITS / 64] >> (r.source[i] * SRC_BITS % 64) & 0xFF
                        != 0
                })
                .collect();
            if let Some(&i) = hits.first() {
                let mut names: Vec<&str> = hits
                    .iter()
                    .map(|&i| self.sources[r.source[i]].name.as_str())
                    .collect();
                names.dedup();
                return RawDecision::Blocked {
                    rule: format!("regex:{}", r.patterns[i]),
                    source: Cow::Owned(
                        names
                            .iter()
                            .map(|n| format!("list:{n}"))
                            .collect::<Vec<_>>()
                            .join(","),
                    ),
                };
            }
        }
        RawDecision::Pass
    }

    /// `blocked` for the group's own rule, else every group list blocking at this suffix.
    fn source_of(g: &Group, mask: &[u64], full: bool) -> Cow<'static, str> {
        let apply = if full { APPLY_FULL } else { APPLY_PROPER };
        let byte = |s: usize| (mask[s * SRC_BITS / 64] & apply) >> (s * SRC_BITS % 64) & 0x0F;
        if byte(g.own) != 0 {
            return Cow::Borrowed("blocked");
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
        Cow::Owned(out)
    }

    /// Evaluate a group's shadow/audit-mode lists (`audit_lists`). Returns `(rule, list_name)`.
    #[inline]
    fn check_audit_group(&self, g: &Group, name: &str) -> Option<(String, String)> {
        if !g.enabled || (g.audit_mask.is_empty() && !g.audit_regex) {
            return None;
        }
        self.check_audit_cold(g, name)
    }

    #[cold]
    #[inline(never)]
    fn check_audit_cold(&self, g: &Group, name: &str) -> Option<(String, String)> {
        with_normalized_key(name, |key| {
            if !self.set.is_empty() && !g.audit_mask.is_empty() {
                let mut v: Vec<(usize, u64)> = Vec::with_capacity(16);
                set::for_each_suffix_seeded(key, self.set.seed(), |start, h| v.push((start, h)));
                let mut lallow = usize::MAX;
                let mut block = usize::MAX;
                let mut block_mask: &[u64] = &[];
                for &(start, h) in v.iter().rev() {
                    let Some(mask) = self.set.get_hashed(h, &key[start..]) else {
                        continue;
                    };
                    let apply = if start == 0 { APPLY_FULL } else { APPLY_PROPER };
                    let mut hit_block = false;
                    for (&m, &am) in mask.iter().zip(g.audit_mask.iter()) {
                        let l = m & apply & am;
                        if l & ALLOW_BITS != 0 && lallow == usize::MAX {
                            lallow = start;
                        }
                        hit_block |= l & BLOCK_BITS != 0;
                    }
                    if hit_block && block == usize::MAX {
                        block = start;
                        block_mask = mask;
                    }
                }
                if lallow != usize::MAX {
                    return None;
                }
                if block != usize::MAX {
                    let apply = if block == 0 { APPLY_FULL } else { APPLY_PROPER };
                    for (src_idx, list_name) in &g.audit_lists {
                        let byte = (block_mask[*src_idx * SRC_BITS / 64] & apply)
                            >> (*src_idx * SRC_BITS % 64)
                            & 0x0F;
                        if byte != 0 {
                            let rule = String::from_utf8_lossy(&key[block..]).into_owned();
                            return Some((rule, list_name.clone()));
                        }
                    }
                }
            }
            if g.audit_regex
                && let Some(r) = &self.regex
                && let Ok(name_str) = std::str::from_utf8(key)
            {
                for i in r.set.matches(name_str) {
                    let src = r.source[i];
                    if let Some((_, list_name)) = g.audit_lists.iter().find(|(s, _)| *s == src) {
                        return Some((format!("regex:{}", r.patterns[i]), list_name.clone()));
                    }
                }
            }
            None
        })
    }
}

fn cache_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("lists").join(format!("{name}.txt"))
}

pub fn parse_bytes(cfg: &ListConfig, bytes: &[u8]) -> Result<Parsed> {
    let text = fetch::decode(bytes, cfg.max_bytes.try_into().unwrap_or(usize::MAX))?;
    Ok(parse::parse(&text, cfg.format.into()))
}

async fn parse_bytes_blocking(cfg: ListConfig, bytes: Vec<u8>) -> Result<Parsed> {
    tokio::task::spawn_blocking(move || parse_bytes(&cfg, &bytes))
        .await
        .context("blocklist parse task panicked")?
}

fn list_http_client() -> &'static reqwest::Client {
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .build()
            .expect("blocklist HTTP client")
    });
    &CLIENT
}

/// Fetch and parse one list. URLs are cached on disk (raw body) so a failed refresh falls back
/// to the last copy. Decompression and line parsing run on Tokio's blocking thread pool.
pub async fn fetch_list(name: &str, cfg: &ListConfig, state_dir: &Path) -> Result<Parsed> {
    if let Some(p) = &cfg.path {
        let bytes = tokio::fs::read(p)
            .await
            .with_context(|| format!("reading {}", p.display()))?;
        return parse_bytes_blocking(cfg.clone(), bytes)
            .await
            .with_context(|| format!("list {name}"));
    }
    let url = cfg.url.as_deref().context("list without url/path")?;
    let cache = cache_path(state_dir, name);
    let max_bytes = usize::try_from(cfg.max_bytes).unwrap_or(usize::MAX);
    let fetched = async {
        let mut resp = list_http_client()
            .get(url)
            .send()
            .await?
            .error_for_status()?;
        if let Some(cl) = resp.content_length()
            && cl > cfg.max_bytes
        {
            anyhow::bail!(
                "list body is {cl} bytes, exceeds limit of {}",
                cfg.max_bytes
            );
        }
        let mut bytes = Vec::with_capacity(
            resp.content_length()
                .map(|c| (c as usize).min(max_bytes).min(1024 * 1024))
                .unwrap_or(0),
        );
        while let Some(chunk) = resp.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                anyhow::bail!("list download exceeds limit of {max_bytes} bytes");
            }
            bytes.extend_from_slice(&chunk);
        }
        let cfg_clone = cfg.clone();
        let (bytes, parsed) = tokio::task::spawn_blocking(move || {
            let parsed = parse_bytes(&cfg_clone, &bytes)?;
            anyhow::Ok((bytes, parsed))
        })
        .await
        .context("blocklist parse task panicked")??;
        anyhow::Ok((bytes, parsed))
    }
    .await;
    match fetched {
        Ok((bytes, parsed)) => {
            warren_observability::metrics::global().list_updated(name);
            warren_observability::alerts::resolved(&format!("list:{name}"));
            if let Some(dir) = cache.parent() {
                let _ = tokio::fs::create_dir_all(dir).await;
            }
            let _ = tokio::fs::write(&cache, &bytes).await;
            Ok(parsed)
        }
        Err(e) => {
            tracing::warn!(list = name, "download failed ({e:#}), using cached copy");
            warren_observability::metrics::global().list_failed(name);
            warren_observability::events::emit(
                warren_observability::events::EventKind::ListUpdateFailed,
                name,
                format!("{url}: {e:#}"),
            );
            warren_observability::alerts::fire(
                format!("list:{name}"),
                "Blocklist update failed",
                format!("list {name} ({url}): {e:#}. Serving last cached copy if present."),
                warren_observability::alerts::Priority::High,
            );
            let bytes = tokio::fs::read(&cache)
                .await
                .with_context(|| format!("list {name}: {e:#}"))?;
            parse_bytes_blocking(cfg.clone(), bytes)
                .await
                .with_context(|| format!("list {name} (cached copy)"))
        }
    }
}

/// Load every list with bounded concurrency, then compile them in one deterministic rebuild
/// off the async runtime (skipping publication if `blocker.configure` ran concurrently).
pub async fn refresh_all(
    blocker: &Blocker,
    cfg: &BlockingConfig,
    state_dir: &Path,
) -> Vec<(String, Result<usize>)> {
    use futures::StreamExt;

    const MAX_CONCURRENT_LIST_FETCHES: usize = 4;

    let expected_gen = blocker.config_gen();
    let items: Vec<(String, ListConfig)> = cfg
        .lists
        .iter()
        .map(|(name, l)| (name.clone(), l.clone()))
        .collect();
    let state_dir = state_dir.to_path_buf();
    let mut fetched: Vec<(String, Result<Parsed>)> = futures::stream::iter(items)
        .map(move |(name, l)| {
            let state_dir = state_dir.clone();
            async move {
                let res = fetch_list(&name, &l, &state_dir).await;
                (name, res)
            }
        })
        .buffer_unordered(MAX_CONCURRENT_LIST_FETCHES)
        .collect()
        .await;
    fetched.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(fetched.len());
    let mut updates = Vec::new();
    for (name, res) in fetched {
        match res {
            Ok(p) => {
                let n = p.entries.len() + p.regexes.len();
                updates.push(ListUpdate::from_parsed(&name, p));
                out.push((name, Ok(n)));
            }
            Err(e) => {
                tracing::error!(list = %name, "list refresh failed: {e:#}");
                out.push((name, Err(e)));
            }
        }
    }
    if !updates.is_empty() {
        let b = blocker.clone();
        match tokio::task::spawn_blocking(move || b.set_lists_if_gen(expected_gen, updates)).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(
                    expected_gen,
                    current_gen = blocker.config_gen(),
                    "discarding stale blocklist refresh after config reload"
                );
                return out;
            }
            Err(e) => {
                tracing::error!("blocklist build panicked: {e}");
            }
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
    #[test]
    fn dynamic_membership_exact_config_wins_and_unknown_groups_ignored() {
        use std::collections::BTreeMap;
        let g = |name: &str, clients: &[&str]| {
            let mut g = GroupConfig::new(name);
            g.clients = clients.iter().map(|c| c.parse().unwrap()).collect();
            g
        };
        let b = Blocker::default();
        b.set_groups(&[
            g("lan", &["10.0.0.0/24"]),
            g("iot", &[]),
            g("kids", &["10.0.0.9/32"]),
        ]);
        let gen0 = b.generation();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let m = |grp: &str| DynamicMember {
            group: grp.into(),
            source: "unifi:IoT".into(),
        };
        let mut members = BTreeMap::new();
        members.insert(ip("10.0.0.5"), m("iot"));
        members.insert(ip("10.0.0.9"), m("iot"));
        members.insert(ip("10.0.0.6"), m("nope"));
        b.set_dynamic("devices", members.clone());
        assert_eq!(b.group_for(ip("10.0.0.5")).as_deref(), Some("iot"));
        assert_eq!(
            b.group_for(ip("10.0.0.9")).as_deref(),
            Some("kids"),
            "exact config entry wins"
        );
        assert_eq!(
            b.group_for(ip("10.0.0.6")).as_deref(),
            Some("lan"),
            "unknown group ignored"
        );
        assert_eq!(
            b.dynamic_members().keys().copied().collect::<Vec<_>>(),
            vec![ip("10.0.0.5")]
        );
        let gen1 = b.generation();
        assert_ne!(gen0, gen1);
        b.set_dynamic("devices", members);
        assert_eq!(b.generation(), gen1, "unchanged membership: no rebuild");
        b.set_dynamic("devices", BTreeMap::new());
        assert_eq!(b.group_for(ip("10.0.0.5")).as_deref(), Some("lan"));
        assert!(b.dynamic_members().is_empty());
    }

    use super::*;

    fn lists(b: &Blocker, name: &str, text: &str, f: parse::Format) {
        b.set_list(name, parse::parse(text, f));
    }

    #[test]
    fn group_and_allow() {
        let cfg: BlockingConfig = warren_config::parse_jsonc(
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
        assert_eq!(
            b.group_for("192.168.0.40".parse().unwrap()).as_deref(),
            Some("iot")
        );
        assert_eq!(
            b.group_for("192.168.0.5".parse().unwrap()).as_deref(),
            Some("lan")
        );
        assert_eq!(
            b.group_for("8.8.8.8".parse().unwrap()).as_deref(),
            Some("lan")
        );
        assert_eq!(
            b.check(Some("lan"), "X.Ads.com."),
            BlockDecision::Blocked {
                group: "lan".into(),
                rule: "ads.com".into(),
                source: "list:l".into()
            }
        );
        assert!(matches!(
            b.check(Some("lan"), "ok.ads.com"),
            BlockDecision::Allowed { .. }
        ));
        assert!(
            matches!(b.check(Some("iot"), "a.tv.com"), BlockDecision::Blocked { ref source, .. } if source == "blocked")
        );
        assert!(matches!(
            b.check(Some("iot"), "ads.com"),
            BlockDecision::Pass { .. }
        ));
        assert_eq!(
            b.check(Some("nope"), "ads.com"),
            BlockDecision::NotApplicable
        );
    }

    fn groups(b: &Blocker, lists: &[&str]) {
        let g: GroupConfig = serde_json::from_value(
            serde_json::json!({"name": "g", "clients": ["0.0.0.0/0"], "lists": lists}),
        )
        .unwrap();
        b.set_groups(&[g]);
    }

    #[test]
    fn match_kinds_allow_and_sources() {
        let b = Blocker::default();
        groups(&b, &["a", "w", "r"]);
        lists(
            &b,
            "a",
            "||ads.test^\n@@||ok.ads.test^\n",
            parse::Format::Adblock,
        );
        lists(
            &b,
            "w",
            "exact.test\n*.sub.test\nads.test\n",
            parse::Format::Wildcard,
        );
        lists(&b, "r", "^re[0-9]+\\.test$\n", parse::Format::Regex);
        let d = |n: &str| b.check(Some("g"), n);
        assert!(matches!(d("exact.test"), BlockDecision::Blocked { .. }));
        assert!(matches!(d("x.exact.test"), BlockDecision::Pass { .. }));
        assert!(matches!(d("sub.test"), BlockDecision::Pass { .. }));
        assert!(
            matches!(d("a.sub.test"), BlockDecision::Blocked { ref rule, .. } if rule == "sub.test")
        );
        assert!(matches!(d("ok.ads.test"), BlockDecision::Allowed { .. }));
        assert_eq!(
            d("ads.test"),
            BlockDecision::Blocked {
                group: "g".into(),
                rule: "ads.test".into(),
                source: "list:a,list:w".into()
            }
        );
        assert!(
            matches!(d("x.ads.test"), BlockDecision::Blocked { ref source, .. } if source == "list:a")
        );
        assert!(
            matches!(d("re12.test"), BlockDecision::Blocked { ref source, .. } if source == "list:r")
        );
        assert!(matches!(d("re.test"), BlockDecision::Pass { .. }));
        let s = b.stats();
        assert_eq!(s.lists.len(), 3);
        assert_eq!(s.lists.iter().find(|l| l.name == "r").unwrap().regexes, 1);
        assert_eq!(
            s.lists.iter().find(|l| l.name == "a").unwrap().unique,
            1,
            "ok.ads.test only in a"
        );
        // Replacing a list keeps the others; copying keeps contents.
        lists(&b, "a", "", parse::Format::Adblock);
        assert!(matches!(d("x.ads.test"), BlockDecision::Pass { .. }));
        assert!(
            matches!(d("ads.test"), BlockDecision::Blocked { ref source, .. } if source == "list:w")
        );
        let c = Blocker::default();
        groups(&c, &["w"]);
        c.copy_lists_from(&b);
        assert!(matches!(
            c.check(Some("g"), "exact.test"),
            BlockDecision::Blocked { .. }
        ));
    }

    fn info(targets: &[&str], ips: &[&str]) -> warren_dns_data::cache::AnswerInfo {
        warren_dns_data::cache::AnswerInfo {
            targets: targets.iter().map(|t| Box::<str>::from(*t)).collect(),
            ips: ips.iter().map(|i| i.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn cname_chain_and_ips() {
        let cfg: BlockingConfig = warren_config::parse_jsonc(
            r#"{
              "groups": [
                {"name": "a", "clients": ["10.0.0.0/8"], "lists": ["l", "bad-ips"], "allow": ["ok.tracker.test"], "block_ips": ["2001:db8::/32"]},
                {"name": "off", "clients": ["10.0.0.1/32"], "lists": ["l"], "cname_inspection": false},
              ],
              "lists": {"l": {"path": "/dev/null"}, "bad-ips": {"path": "/dev/null", "format": "ips"}},
            }"#,
            "test",
        )
        .unwrap();
        let b = Blocker::new(&cfg);
        lists(&b, "l", "tracker.test", parse::Format::Domains);
        lists(
            &b,
            "bad-ips",
            "# c\n203.0.113.0/24\n198.51.100.7\nnope\n",
            parse::Format::Ips,
        );
        let i = info(&["cdn.example", "x.tracker.test"], &["1.2.3.4"]);
        assert_eq!(
            b.check_answer(Some("a"), &i, None),
            Some(AnswerBlock::Cname {
                group: "a".into(),
                hop: 2,
                target: "x.tracker.test".into(),
                rule: "tracker.test".into(),
                source: "list:l".into()
            })
        );
        assert_eq!(b.check_answer(Some("off"), &i, None), None);
        assert_eq!(b.check_answer(None, &i, None), None);
        // Allow list wins for a hop too.
        assert_eq!(
            b.check_answer(Some("a"), &info(&["ok.tracker.test"], &[]), None),
            None
        );
        // IPs: list (v4 CIDR + host) and group block_ips (v6).
        assert!(
            matches!(b.check_answer(Some("a"), &info(&[], &["203.0.113.9"]), None), Some(AnswerBlock::Ip { ref net, .. }) if net == "203.0.113.0/24")
        );
        assert!(matches!(
            b.check_answer(Some("a"), &info(&[], &["198.51.100.7"]), None),
            Some(AnswerBlock::Ip { .. })
        ));
        assert_eq!(
            b.check_answer(Some("a"), &info(&[], &["198.51.100.8"]), None),
            None
        );
        assert!(matches!(
            b.check_answer(Some("a"), &info(&[], &["2001:db8::1"]), None),
            Some(AnswerBlock::Ip { .. })
        ));
        assert_eq!(
            b.stats()
                .lists
                .iter()
                .find(|l| l.name == "bad-ips")
                .unwrap()
                .ips,
            2
        );

        // Verdict: bit 0 (a) set, bit 1 (off) clear; a current verdict short-circuits.
        let v = b.answer_verdict(&i);
        assert_eq!(v.1, 0b01);
        assert_eq!(b.check_answer(Some("off"), &i, Some(v)), None);
        // A stale verdict (after a rebuild) is ignored and recomputed.
        let stale = (v.0, 0);
        lists(&b, "l", "tracker.test\ncdn.example", parse::Format::Domains);
        assert!(matches!(
            b.check_answer(Some("a"), &i, Some(stale)),
            Some(AnswerBlock::Cname { hop: 1, .. })
        ));
    }

    #[test]
    fn ip_ranges_merge() {
        let r = IpRanges::new(
            ["10.0.0.0/8", "10.1.0.0/16", "11.0.0.0/8", "::/0"]
                .iter()
                .map(|s| s.parse().unwrap()),
        );
        assert_eq!(r.v4.len(), 2);
        assert_eq!(r.v6.len(), 1);
        assert!(r.find("2001:db8::1".parse().unwrap()).is_some());
        assert!(r.find("10.5.0.1".parse().unwrap()).is_some());
        assert!(r.find("1.2.3.4".parse().unwrap()).is_none());

        let v6_only = IpRanges::new(["::/0".parse().unwrap()]);
        assert!(
            v6_only.find("1.2.3.4".parse().unwrap()).is_none(),
            "::/0 must not block IPv4 A records"
        );
        assert!(v6_only.find("2606:4700::1111".parse().unwrap()).is_some());

        let v4_only = IpRanges::new(["0.0.0.0/0".parse().unwrap()]);
        assert!(v4_only.find("1.2.3.4".parse().unwrap()).is_some());
        assert!(v4_only.find("2606:4700::1111".parse().unwrap()).is_none());

        let r = IpRanges::new(
            ["10.0.0.0/8", "10.1.0.0/16", "192.168.1.0/24"]
                .iter()
                .map(|s| s.parse().unwrap()),
        );
        assert_eq!(r.v4.len(), 2);
        assert!(r.find("10.255.255.255".parse().unwrap()).is_some());
        assert!(r.find("11.0.0.0".parse().unwrap()).is_none());
        assert!(r.find("192.168.1.0".parse().unwrap()).is_some());
        assert!(r.find("192.168.2.0".parse().unwrap()).is_none());
    }

    #[test]
    fn regex_compilation_skips_invalid_patterns_per_list() {
        let b = Blocker::default();
        groups(&b, &["bad", "good"]);
        // Inject an invalid regex directly into ListUpdate to simulate an oversized/invalid pattern.
        b.set_lists(vec![
            ListUpdate {
                name: "bad".into(),
                entries: vec![],
                regexes: vec!["[unclosed".into()],
                meta: ListMeta::default(),
            },
            ListUpdate {
                name: "good".into(),
                entries: vec![],
                regexes: vec!["^track[0-9]+\\.test$".into()],
                meta: ListMeta::default(),
            },
        ]);
        assert!(matches!(
            b.check(Some("g"), "track42.test"),
            BlockDecision::Blocked { ref source, .. } if source == "list:good"
        ));
        assert!(matches!(
            b.check(Some("g"), "clean.test"),
            BlockDecision::Pass { .. }
        ));
    }

    #[test]
    fn builtin_encrypted_dns_and_firefox_canary() {
        let cfg: BlockingConfig = warren_config::parse_jsonc(
            r#"{ "groups": [
                {"name": "kids", "clients": ["10.0.0.0/8"], "block_encrypted_dns": true},
                {"name": "adults", "clients": ["10.0.0.1/32"]},
            ] }"#,
            "test",
        )
        .unwrap();
        assert!(cfg.firefox_canary, "canary is default-on");
        let b = Blocker::new(&cfg);
        let src = |g: &str, n: &str| match b.check(Some(g), n) {
            BlockDecision::Blocked { source, .. } => Some(source),
            _ => None,
        };
        assert_eq!(
            src("kids", "dns.google").as_deref(),
            Some(format!("list:{ENCRYPTED_DNS_LIST}").as_str())
        );
        assert!(
            src("kids", "mozilla.cloudflare-dns.com").is_some()
                && src("kids", "firefox.dns.nextdns.io").is_some()
        );
        assert!(src("kids", "google.com").is_none() && src("kids", "cloudflare.com").is_none());
        assert!(src("adults", "dns.google").is_none(), "toggle is per group");
        assert!(src("adults", FIREFOX_CANARY).is_some() && src("kids", FIREFOX_CANARY).is_some());
        assert!(
            b.list_status()
                .iter()
                .any(|l| l.name == ENCRYPTED_DNS_LIST && l.entries > 40)
        );
        // Off: neither source, and the built-in list is not loaded at all.
        let mut off = cfg.clone();
        off.firefox_canary = false;
        off.groups[0].block_encrypted_dns = false;
        b.configure(&off);
        assert!(src("adults", FIREFOX_CANARY).is_none() && src("kids", "dns.google").is_none());
        let plain = Blocker::new(&off);
        assert!(plain.list_status().is_empty());
        // Validation accepts the built-in name in `lists`, every entry is a valid name.
        for d in encrypted_dns_domains() {
            assert!(parse::normalize_name(d).is_some_and(|n| *n == *d), "{d}");
        }
    }

    #[test]
    fn services_and_schedules() {
        let cfg: BlockingConfig = warren_config::parse_jsonc(
            r#"{
              "groups": [{
                "name": "kids", "clients": ["10.0.0.0/8"], "lists": ["base"], "services": ["tiktok"],
                "allow": ["edu.youtube.com"],
                "schedules": [
                  {"name": "homework", "start": "15:00", "end": "18:00", "tz": "UTC", "services": ["youtube"], "lists": ["games"], "block": ["chess.example"]},
                  {"name": "bedtime", "start": "22:00", "end": "07:00", "tz": "UTC", "block_all": true},
                ],
              }, {"name": "adults", "clients": ["10.0.0.1/32"]}],
              "lists": {"base": {"path": "/dev/null"}, "games": {"path": "/dev/null"}},
            }"#,
            "test",
        )
        .unwrap();
        let b = Blocker::new(&cfg);
        lists(&b, "base", "ads.example", parse::Format::Domains);
        lists(&b, "games", "roblox.com", parse::Format::Domains);
        let at = |s: &str| {
            jiff::tz::TimeZone::UTC
                .to_timestamp(s.parse::<jiff::civil::DateTime>().unwrap())
                .unwrap()
        };
        let blocked = |n: &str| matches!(b.check(Some("kids"), n), BlockDecision::Blocked { .. });
        // Always: service bundle + list.
        b.refresh_schedules_at(at("2026-12-02T12:00"));
        assert!(b.active_schedules("kids").is_empty());
        assert!(blocked("www.tiktok.com") && blocked("ads.example"));
        assert!(!blocked("www.youtube.com") && !blocked("roblox.com") && !blocked("chess.example"));
        assert!(matches!(
            b.check(Some("adults"), "tiktok.com"),
            BlockDecision::Pass { .. }
        ));
        // Homework window: schedule services, lists and domains.
        b.refresh_schedules_at(at("2026-12-02T16:00"));
        assert_eq!(b.active_schedules("kids"), vec!["homework"]);
        assert!(
            matches!(b.check(Some("kids"), "m.youtube.com"), BlockDecision::Blocked { ref source, .. } if source == "schedule:homework block")
        );
        assert!(
            matches!(b.check(Some("kids"), "www.roblox.com"), BlockDecision::Blocked { ref source, .. } if source == "schedule:homework list:games")
        );
        assert!(blocked("chess.example"));
        assert!(matches!(
            b.check(Some("kids"), "edu.youtube.com"),
            BlockDecision::Allowed { .. }
        ));
        assert!(!blocked("wikipedia.org"));
        // Bedtime: everything except group allows.
        b.refresh_schedules_at(at("2026-12-03T02:00"));
        assert_eq!(b.active_schedules("kids"), vec!["bedtime"]);
        assert!(
            matches!(b.check(Some("kids"), "wikipedia.org"), BlockDecision::Blocked { ref rule, .. } if rule == "*")
        );
        assert!(matches!(
            b.check(Some("kids"), "edu.youtube.com"),
            BlockDecision::Allowed { .. }
        ));
        // block_all does not apply to CNAME hops (the query name itself was already judged).
        assert_eq!(
            b.check_answer(Some("kids"), &info(&["cdn.example"], &[]), None),
            None
        );
        // A cached verdict from before the window opened is not trusted.
        b.refresh_schedules_at(at("2026-12-02T12:00"));
        let i = info(&["r.roblox.com"], &[]);
        let v = b.answer_verdict(&i);
        assert_eq!(v.1, 0);
        b.refresh_schedules_at(at("2026-12-02T16:00"));
        assert!(matches!(
            b.check_answer(Some("kids"), &i, Some(v)),
            Some(AnswerBlock::Cname { .. })
        ));
        // A rebuild re-evaluates schedules against the new table (at the real clock).
        lists(
            &b,
            "base",
            "ads.example\nmore.example",
            parse::Format::Domains,
        );
        let a = b.active.load();
        assert_eq!(a.generation, b.cur.load().generation);
    }

    #[test]
    fn safesearch_client_id_default_deny_and_audit_lists() {
        let mut ss = SafeSearchConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            safesearch_cname(&ss, "www.google.com"),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(safesearch_cname(&ss, "mail.google.com"), None);
        assert_eq!(
            safesearch_cname(&ss, "www.bing.com"),
            Some("strict.bing.com")
        );
        assert_eq!(
            safesearch_cname(&ss, "duckduckgo.com"),
            Some("safe.duckduckgo.com")
        );
        assert_eq!(
            safesearch_cname(&ss, "www.youtube.com"),
            Some("restrictmoderate.youtube.com")
        );
        ss.youtube = SafeSearchYoutube::Strict;
        assert_eq!(
            safesearch_cname(&ss, "www.youtube.com"),
            Some("restrict.youtube.com")
        );
        ss.youtube = SafeSearchYoutube::Off;
        assert_eq!(safesearch_cname(&ss, "www.youtube.com"), None);

        let mut g1 = GroupConfig::new("lan");
        g1.clients = vec!["192.168.0.0/16".parse().unwrap()];
        g1.audit_lists = vec!["shadow".into()];
        let mut g2 = GroupConfig::new("strict");
        g2.client_ids = vec!["kids-ipad".into()];
        g2.default_action = GroupDefaultAction::Block;
        g2.allow = vec!["allowed.test".into()];

        let b = Blocker::default();
        b.set_groups(&[g1, g2]);
        lists(&b, "shadow", "ads.example\n", parse::Format::Domains);

        // ClientID takes priority over IP CIDR.
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(b.group_for_client_id(ip, None).as_deref(), Some("lan"));
        assert_eq!(
            b.group_for_client_id(ip, Some("KIDS-IPAD")).as_deref(),
            Some("strict")
        );

        // Default deny blocks unknown, allows allowlist.
        assert!(matches!(
            b.check(Some("strict"), "allowed.test"),
            BlockDecision::Allowed { .. }
        ));
        assert!(matches!(
            b.check(Some("strict"), "other.test"),
            BlockDecision::Blocked { ref rule, ref source, .. }
                if rule == "default_deny:strict" && source == "default_deny"
        ));

        // Audit list does not block in check(), reports hit in check_audit().
        assert!(matches!(
            b.check(Some("lan"), "sub.ads.example"),
            BlockDecision::Pass { .. }
        ));
        assert_eq!(
            b.check_audit(Some("lan"), "sub.ads.example"),
            Some(("ads.example".into(), "shadow".into()))
        );
    }

    #[test]
    fn guard_client_id_stack_lowercase_canonical_fast_path_and_cow_sources() {
        let long_cid_lower = format!("{}-device", "x".repeat(70));
        let long_cid_upper = long_cid_lower.to_ascii_uppercase();

        let mut g1 = GroupConfig::new("lan");
        g1.clients = vec!["192.168.0.0/16".parse().unwrap()];
        g1.block = vec!["own.example".into()];
        g1.lists = vec!["ads".into()];

        let mut g2 = GroupConfig::new("strict");
        g2.client_ids = vec!["kids-ipad".into(), long_cid_lower.clone()];
        g2.default_action = GroupDefaultAction::Block;
        g2.allow = vec!["ok.example".into()];

        let b = Blocker::default();
        b.set_groups(&[g1, g2]);
        lists(&b, "ads", "tracker.example\n", parse::Format::Domains);

        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        let snap = b.snapshot();

        // Single-guard lookup: lowercase fast path, <=64 stack lowercase, >64 heap fallback, and CIDR fallback.
        assert_eq!(
            snap.lookup_group(ip, Some("kids-ipad")),
            Some((1, "strict"))
        );
        assert_eq!(
            snap.lookup_group(ip, Some("KIDS-IPAD")),
            Some((1, "strict"))
        );
        assert_eq!(
            snap.lookup_group(ip, Some(&long_cid_upper)),
            Some((1, "strict"))
        );
        assert_eq!(snap.lookup_group(ip, None), Some((0, "lan")));

        let arc_lookup = snap.lookup_group_arc(ip, Some("KIDS-IPAD")).unwrap();
        assert_eq!(arc_lookup.name_str(), "strict");
        assert_eq!(arc_lookup.index, 1);
        assert_eq!(arc_lookup.generation, snap.generation());
        assert_eq!(b.lookup_group_arc(ip, Some("kids-ipad")), Some(arc_lookup));

        // Canonical ASCII fast path vs non-canonical (uppercase + trailing dot).
        assert!(is_canonical_ascii("own.example"));
        assert!(!is_canonical_ascii("Own.Example"));
        assert!(!is_canonical_ascii("own.example."));
        assert!(!is_canonical_ascii("café.example"));

        let r1 =
            snap.evaluate_stage5_idx(0, "own.example", hickory_proto::rr::RecordType::A, false);
        assert!(matches!(
            r1.outcome,
            Stage5Outcome::Blocked {
                ref rule,
                source: Cow::Borrowed("blocked")
            } if rule == "own.example"
        ));

        let r2 =
            snap.evaluate_stage5_idx(0, "OWN.EXAMPLE.", hickory_proto::rr::RecordType::A, false);
        assert!(matches!(
            r2.outcome,
            Stage5Outcome::Blocked {
                ref rule,
                source: Cow::Borrowed("blocked")
            } if rule == "own.example"
        ));

        // Default-deny uses Cow::Borrowed("default_deny").
        let r3 = snap.evaluate_stage5_idx(
            1,
            "unknown.example",
            hickory_proto::rr::RecordType::A,
            false,
        );
        assert!(matches!(
            r3.outcome,
            Stage5Outcome::Blocked {
                ref rule,
                source: Cow::Borrowed("default_deny")
            } if rule == "default_deny:strict"
        ));

        // Answer check via the same snapshot guard.
        let ans_info = info(&["sub.tracker.example"], &[]);
        assert!(matches!(
            snap.check_answer_idx(0, &ans_info, None),
            Some(AnswerBlock::Cname { ref group, ref rule, .. })
                if group == "lan" && rule == "tracker.example"
        ));
    }

    #[test]
    fn config_gen_fences_stale_list_publication() {
        let cfg1: BlockingConfig = warren_config::parse_jsonc(
            r#"{
              "groups": [{"name": "lan", "clients": ["0.0.0.0/0"], "lists": ["l1"]}]
            }"#,
            "test",
        )
        .unwrap();
        let b = Blocker::new(&cfg1);
        let gen1 = b.config_gen();
        assert_eq!(gen1, 1);

        // Matching generation publishes cleanly.
        assert!(b.set_lists_if_gen(
            gen1,
            vec![ListUpdate::from_parsed(
                "l1",
                parse::parse("ads.example\n", parse::Format::Domains),
            )]
        ));
        assert!(matches!(
            b.check(Some("lan"), "ads.example"),
            BlockDecision::Blocked { .. }
        ));

        // Reconfigure increments config_gen.
        let cfg2: BlockingConfig = warren_config::parse_jsonc(
            r#"{
              "groups": [{"name": "lan", "clients": ["0.0.0.0/0"], "lists": ["l1"]}]
            }"#,
            "test",
        )
        .unwrap();
        b.configure(&cfg2);
        let gen2 = b.config_gen();
        assert_eq!(gen2, gen1 + 1);

        // Stale generation is rejected without mutating the table.
        assert!(!b.set_lists_if_gen(
            gen1,
            vec![ListUpdate::from_parsed(
                "l1",
                parse::parse("stale.example\n", parse::Format::Domains),
            )]
        ));
        assert!(matches!(
            b.check(Some("lan"), "stale.example"),
            BlockDecision::Pass { .. }
        ));
        assert!(matches!(
            b.check(Some("lan"), "ads.example"),
            BlockDecision::Blocked { .. }
        ));
    }

    #[tokio::test]
    async fn refresh_all_fetches_bounded_concurrently_and_preserves_order() {
        let dir =
            std::env::temp_dir().join(format!("warren-blocking-refresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut list_entries = Vec::new();
        for idx in 0..6 {
            let name = format!("list-{idx}");
            let path = dir.join(format!("{name}.txt"));
            std::fs::write(&path, format!("d{idx}a.example\nd{idx}b.example\n")).unwrap();
            list_entries.push((name, path));
        }
        let mut cfg = BlockingConfig::default();
        let mut group = GroupConfig::new("lan");
        group.clients = vec!["0.0.0.0/0".parse().unwrap()];
        for (name, path) in &list_entries {
            group.lists.push(name.clone());
            cfg.lists.insert(
                name.clone(),
                ListConfig {
                    url: None,
                    path: Some(path.clone()),
                    format: warren_config::ListFormat::Domains,
                    max_bytes: 1024 * 1024,
                },
            );
        }
        cfg.groups.push(group);

        let b = Blocker::new(&cfg);
        let res = refresh_all(&b, &cfg, &dir).await;
        let names: Vec<&str> = res.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["list-0", "list-1", "list-2", "list-3", "list-4", "list-5"]
        );
        for (name, count) in res {
            assert_eq!(count.unwrap(), 2, "list {name} should have 2 domains");
        }
        for idx in 0..6 {
            assert!(matches!(
                b.check(Some("lan"), &format!("d{idx}a.example")),
                BlockDecision::Blocked { .. }
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compile_regexes_binary_searches_largest_fitting_prefix() {
        let sources = vec![Source {
            name: "test-list".into(),
            kind: SourceKind::List,
        }];
        // Each pattern compiles cleanly individually, and together they exceed a tight limit.
        let patterns: Vec<String> = (0..64)
            .map(|i| format!(r"^ad{i}-[a-z0-9]{{2,6}}\.tracker{i}\.example$"))
            .collect();
        let source = vec![0usize; patterns.len()];

        // Pick a tight limit where the first pattern fits, the full set fails, and an exact
        // maximal prefix exists.
        let tight_limit = 64 * 1024;
        assert!(build_regex_set(&patterns[..1], tight_limit).is_ok());
        assert!(build_regex_set(&patterns, tight_limit).is_err());

        let compiled = compile_regexes_with_limit(patterns.clone(), source, &sources, tight_limit)
            .expect("non-empty prefix must compile");
        let kept = compiled.patterns.len();
        assert!(kept > 0 && kept < patterns.len(), "kept={kept}");
        assert_eq!(compiled.patterns, patterns[..kept]);
        assert_eq!(compiled.source.len(), kept);

        // Verify maximality: kept fits and kept + 1 does not.
        assert!(build_regex_set(&patterns[..kept], tight_limit).is_ok());
        assert!(build_regex_set(&patterns[..=kept], tight_limit).is_err());

        // Verify matching works for a kept pattern and not for a dropped one.
        assert!(compiled.set.is_match("ad0-ab1.tracker0.example"));
        assert!(
            !compiled
                .set
                .is_match(&format!("ad{kept}-ab1.tracker{kept}.example"))
        );
    }
}
