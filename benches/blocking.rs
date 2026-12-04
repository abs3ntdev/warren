//! Blocklist lookup + memory benchmark.
//!
//! Implementations: the pre-compiled-set `Blocker` (HashSet per list, copied verbatim below as a
//! baseline), Blocky-style length buckets, an `fst::Set`, and the current `warren::blocking::Blocker`.
//! Data sets: the real lists in `$WARREN_BENCH_LISTS` (default `target/bench-lists`, every `*.txt`)
//! and a synthetic 1M-domain set split over 4 lists.
//!
//! `cargo bench --bench blocking` prints heap bytes (counting allocator) and build times, then runs
//! criterion for hit-exact / hit-parent / miss-shallow / miss-deep.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::hint::black_box;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use warren::blocking::parse::{Format, parse};
use warren::blocking::{BlockDecision, Blocker};
use warren::config::GroupConfig;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn live() -> isize {
    LIVE.load(Ordering::Relaxed)
}

/// Heap bytes retained by the value `f` builds (transient garbage excluded).
fn measure<T>(f: impl FnOnce() -> T) -> (T, isize, f64) {
    let before = live();
    let t = Instant::now();
    let v = f();
    let ms = t.elapsed().as_secs_f64() * 1e3;
    (v, live() - before, ms)
}

// ---------------------------------------------------------------------------------------------
// Baseline: the old Blocker (src/blocking.rs at 3502997), lookup path copied verbatim.
mod old {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::{Arc, RwLock};

    pub fn normalize(name: &str) -> String {
        name.trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
        let mut next = Some(name);
        std::iter::from_fn(move || {
            let cur = next?;
            next = cur.split_once('.').map(|(_, r)| r);
            Some(cur)
        })
    }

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
            let d = token
                .trim_start_matches("||")
                .trim_end_matches('^')
                .trim_start_matches("*.")
                .trim_start_matches('.');
            if d.is_empty()
                || d.contains(['/', '*', '$', '@'])
                || matches!(
                    d,
                    "localhost" | "localhost.localdomain" | "local" | "broadcasthost"
                )
            {
                continue;
            }
            out.insert(normalize(d));
        }
        out
    }

    #[derive(Debug, Clone, PartialEq)]
    pub enum BlockDecision {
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

    pub struct Group {
        pub name: String,
        pub enabled: bool,
        pub lists: Vec<String>,
        pub allow: HashSet<String>,
        pub block: HashSet<String>,
    }

    #[derive(Default)]
    pub struct State {
        pub groups: Vec<Group>,
        pub lists: HashMap<String, Arc<HashSet<String>>>,
    }

    #[derive(Clone, Default)]
    pub struct Blocker {
        pub state: Arc<RwLock<State>>,
    }

    impl Blocker {
        pub fn set_list(&self, name: &str, entries: HashSet<String>) {
            self.state
                .write()
                .unwrap()
                .lists
                .insert(name.to_string(), Arc::new(entries));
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
                    return BlockDecision::Allowed {
                        group: g.name.clone(),
                        rule: suf.into(),
                    };
                }
            }
            for suf in suffixes(name) {
                if g.block.contains(suf) {
                    return BlockDecision::Blocked {
                        group: g.name.clone(),
                        rule: suf.into(),
                        source: "blocked".into(),
                    };
                }
                for l in &g.lists {
                    if s.lists.get(l).is_some_and(|set| set.contains(suf)) {
                        return BlockDecision::Blocked {
                            group: g.name.clone(),
                            rule: suf.into(),
                            source: format!("list:{l}"),
                        };
                    }
                }
            }
            BlockDecision::Pass {
                group: g.name.clone(),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
/// Blocky-style string cache: domains grouped by length, each bucket one sorted concatenated
/// string, binary searched.
struct Buckets {
    by_len: Vec<Vec<u8>>,
}

impl Buckets {
    fn new<'a>(it: impl Iterator<Item = &'a str>) -> Self {
        let mut tmp: Vec<Vec<&str>> = vec![Vec::new(); 256];
        for d in it {
            if d.len() < 256 {
                tmp[d.len()].push(d);
            }
        }
        let by_len = tmp
            .into_iter()
            .map(|mut v| {
                v.sort_unstable();
                v.dedup();
                v.concat().into_bytes()
            })
            .collect();
        Self { by_len }
    }
    fn contains(&self, d: &str) -> bool {
        let l = d.len();
        let Some(b) = self.by_len.get(l) else {
            return false;
        };
        if l == 0 || b.is_empty() {
            return false;
        }
        let n = b.len() / l;
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match b[mid * l..(mid + 1) * l].cmp(d.as_bytes()) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }
    fn blocked(&self, name: &str) -> bool {
        let n = old::normalize(name);
        old::suffixes(&n).any(|s| self.contains(s))
    }
}

struct Fst(fst::Set<Vec<u8>>);

impl Fst {
    fn new<'a>(it: impl Iterator<Item = &'a str>) -> Self {
        let mut v: Vec<&str> = it.collect();
        v.sort_unstable();
        v.dedup();
        Self(fst::Set::from_iter(v).unwrap())
    }
    fn blocked(&self, name: &str) -> bool {
        let n = old::normalize(name);
        old::suffixes(&n).any(|s| self.0.contains(s))
    }
}

// ---------------------------------------------------------------------------------------------

struct DataSet {
    name: &'static str,
    /// (list name, text, format)
    lists: Vec<(String, String, Format)>,
}

fn real_lists() -> Option<DataSet> {
    let dir = std::env::var("WARREN_BENCH_LISTS")
        .unwrap_or_else(|_| format!("{}/target/bench-lists", env!("CARGO_MANIFEST_DIR")));
    let mut lists: Vec<_> = std::fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "txt"))
        .map(|e| {
            let n = e.path().file_stem().unwrap().to_string_lossy().into_owned();
            // Plain-domain lists: suffix semantics in both engines.
            (
                n,
                std::fs::read_to_string(e.path()).unwrap(),
                Format::Domains,
            )
        })
        .collect();
    lists.sort_by(|a, b| a.0.cmp(&b.0));
    (!lists.is_empty()).then_some(DataSet {
        name: "real",
        lists,
    })
}

fn synthetic() -> DataSet {
    let mut s: u64 = 0x1234_5678;
    let mut rnd = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let tlds = ["com", "net", "org", "io", "xyz", "info", "co.uk", "de"];
    let mut lists = vec![String::new(); 4];
    for i in 0..1_000_000 {
        let r = rnd();
        let labels = 1 + (r % 3) as usize;
        let mut d = String::new();
        for l in 0..labels {
            let r = rnd();
            let len = 3 + (r % 12) as usize;
            for k in 0..len {
                d.push((b'a' + ((r >> (k * 4)) % 26) as u8) as char);
            }
            if l + 1 < labels {
                d.push('.');
            }
        }
        d.push('.');
        d.push_str(tlds[(r >> 40) as usize % tlds.len()]);
        lists[i % 4].push_str(&d);
        lists[i % 4].push('\n');
    }
    DataSet {
        name: "synthetic-1m",
        lists: lists
            .into_iter()
            .enumerate()
            .map(|(i, t)| (format!("syn{i}"), t, Format::Domains))
            .collect(),
    }
}

struct Engines {
    old: old::Blocker,
    new: Blocker,
    buckets: Buckets,
    fst: Fst,
    /// (case, names)
    cases: Vec<(&'static str, Vec<String>)>,
}

fn group(lists: &[String]) -> GroupConfig {
    serde_json::from_value(
        serde_json::json!({"name": "g", "clients": ["0.0.0.0/0"], "lists": lists}),
    )
    .unwrap()
}

fn build(ds: &DataSet, report: &mut Vec<String>) -> Engines {
    let names: Vec<String> = ds.lists.iter().map(|l| l.0.clone()).collect();
    let raw: usize = ds.lists.iter().map(|l| l.1.lines().count()).sum();

    let (old, old_bytes, old_ms) = measure(|| {
        let b = old::Blocker::default();
        b.state.write().unwrap().groups.push(old::Group {
            name: "g".into(),
            enabled: true,
            lists: names.clone(),
            allow: HashSet::new(),
            block: HashSet::new(),
        });
        for (n, t, _) in &ds.lists {
            b.set_list(n, old::parse_list(t));
        }
        b
    });
    let (new, new_bytes, new_ms) = measure(|| {
        let parsed: Vec<_> = ds
            .lists
            .iter()
            .map(|(n, t, f)| (n.clone(), parse(t, *f)))
            .collect();
        let b = Blocker::default();
        b.set_groups(&[group(&names)]);
        b.set_lists(
            parsed
                .into_iter()
                .map(|(n, p)| warren::blocking::ListUpdate::from_parsed(&n, p))
                .collect(),
        );
        b
    });
    let all: Vec<String> = {
        let s = old.state.read().unwrap();
        let mut v: Vec<String> = s.lists.values().flat_map(|l| l.iter().cloned()).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let (buckets, bk_bytes, bk_ms) = measure(|| Buckets::new(all.iter().map(String::as_str)));
    let (fst, fst_bytes, fst_ms) = measure(|| Fst::new(all.iter().map(String::as_str)));
    let st = new.stats();
    report.push(format!(
        "| {} | {raw} | {} | {} | old HashSet/list {:.1} MiB ({old_ms:.0} ms) | new {:.1} MiB ({new_ms:.0} ms): table {:.1} MiB, arena {:.1} MiB, masks {} B ({} masks), pruned {} | buckets {:.1} MiB ({bk_ms:.0} ms) | fst {:.1} MiB ({fst_ms:.0} ms) |",
        ds.name,
        st.unique,
        st.stored,
        old_bytes as f64 / 1048576.0,
        new_bytes as f64 / 1048576.0,
        st.table_bytes as f64 / 1048576.0,
        st.arena_bytes as f64 / 1048576.0,
        st.mask_bytes,
        st.masks,
        st.pruned,
        bk_bytes as f64 / 1048576.0,
        fst_bytes as f64 / 1048576.0,
    ));

    // Pick names: hit exact = stored list domains, parent = 2 labels under a listed domain.
    let mut exact = Vec::new();
    let mut parent = Vec::new();
    let step = (all.len() / 64).max(1);
    for d in all.iter().step_by(step).take(64) {
        exact.push(d.clone());
        parent.push(format!("cdn7.img.{d}"));
    }
    let miss_shallow: Vec<String> = (0..64).map(|i| format!("nothere-{i}.example")).collect();
    let miss_deep: Vec<String> = (0..64)
        .map(|i| format!("a{i}.b.c.d.e.f.not-listed-{i}.example.com"))
        .collect();
    let cases = vec![
        ("hit_exact", exact),
        ("hit_parent", parent),
        ("miss_shallow", miss_shallow),
        ("miss_deep", miss_deep),
    ];
    // Engines must agree on every bench name.
    for (case, ns) in &cases {
        for n in ns {
            let o = !matches!(old.check(Some("g"), n), old::BlockDecision::Pass { .. });
            let w = matches!(new.check(Some("g"), n), BlockDecision::Blocked { .. });
            assert_eq!(o, w, "{case} {n}");
            assert_eq!(o, buckets.blocked(n), "{case} {n}");
            assert_eq!(o, fst.blocked(n), "{case} {n}");
            assert_eq!(o, case.starts_with("hit"), "{case} {n}");
        }
    }
    Engines {
        old,
        new,
        buckets,
        fst,
        cases,
    }
}

fn bench(c: &mut Criterion) {
    let mut report = vec![
        "| data | raw lines | unique | stored | old | new | buckets | fst |".to_string(),
        "|---|---|---|---|---|---|---|---|".to_string(),
    ];
    let mut sets = Vec::new();
    if let Some(r) = real_lists() {
        sets.push(r);
    } else {
        eprintln!("no real lists (set WARREN_BENCH_LISTS); synthetic only");
    }
    sets.push(synthetic());
    let mut engines = Vec::new();
    for ds in &sets {
        engines.push((ds.name, build(ds, &mut report)));
    }
    eprintln!("\n{}\n", report.join("\n"));
    let _ = std::fs::write(
        format!(
            "{}/target/blocking-bench-memory.md",
            env!("CARGO_MANIFEST_DIR")
        ),
        report.join("\n") + "\n",
    );

    for (ds, e) in &engines {
        for (case, names) in &e.cases {
            let mut g = c.benchmark_group(format!("{ds}/{case}"));
            let mut i = 0usize;
            let mut next = || {
                i = (i + 1) & 63;
                names[i].as_str()
            };
            g.bench_function("old_hashset", |b| {
                b.iter(|| black_box(e.old.check(Some("g"), black_box(next()))))
            });
            let mut i = 0usize;
            let mut next = || {
                i = (i + 1) & 63;
                names[i].as_str()
            };
            g.bench_function("new_compiled", |b| {
                b.iter(|| black_box(e.new.check(Some("g"), black_box(next()))))
            });
            let mut i = 0usize;
            let mut next = || {
                i = (i + 1) & 63;
                names[i].as_str()
            };
            g.bench_function("blocky_buckets", |b| {
                b.iter(|| black_box(e.buckets.blocked(black_box(next()))))
            });
            let mut i = 0usize;
            let mut next = || {
                i = (i + 1) & 63;
                names[i].as_str()
            };
            g.bench_function("fst", |b| {
                b.iter(|| black_box(e.fst.blocked(black_box(next()))))
            });
            g.finish();
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(30).warm_up_time(std::time::Duration::from_millis(500)).measurement_time(std::time::Duration::from_secs(2));
    targets = bench
}
criterion_main!(benches);
