//! DNS response cache benchmarks (quick_cache backend, pre-decoded entries).
//!
//! `cargo bench --bench cache` prints heap bytes per 100k entries and zipf hit ratios, then runs
//! criterion groups for hit path (1 thread, 16 threads) and miss+insert.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use warren::cache::Cache;
use warren::config::CacheConfig;

struct Counting;
static HEAP: AtomicIsize = AtomicIsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        HEAP.fetch_add(l.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        HEAP.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        HEAP.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

fn msg(i: usize) -> Message {
    let mut m = Message::response(1, OpCode::Query);
    let n = Name::from_ascii(format!("host{i}.example.com.")).unwrap();
    m.add_query(Query::query(n.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        n,
        3600,
        RData::A(A([10, 0, (i >> 8) as u8, i as u8].into())),
    ));
    m
}
fn key(i: usize) -> String {
    format!("host{i}.example.com.|A")
}
fn cfg(cap: u64) -> CacheConfig {
    CacheConfig {
        max_entries: cap,
        min_ttl: 0,
        ..Default::default()
    }
}

/// xorshift64* + precomputed zipf CDF (binary search).
struct Zipf {
    cdf: Vec<f64>,
    s: u64,
}
impl Zipf {
    fn new(n: usize, exp: f64, seed: u64) -> Self {
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0.0;
        for k in 1..=n {
            acc += 1.0 / (k as f64).powf(exp);
            cdf.push(acc);
        }
        cdf.iter_mut().for_each(|c| *c /= acc);
        Self { cdf, s: seed | 1 }
    }
    fn next(&mut self) -> usize {
        self.s ^= self.s >> 12;
        self.s ^= self.s << 25;
        self.s ^= self.s >> 27;
        let u = (self.s.wrapping_mul(0x2545F4914F6CDD1D) >> 11) as f64 / (1u64 << 53) as f64;
        self.cdf.partition_point(|&c| c < u).min(self.cdf.len() - 1)
    }
}

fn memory(name: &str) {
    let msgs: Vec<_> = (0..100_000).map(msg).collect();
    let keys: Vec<_> = (0..100_000).map(key).collect();
    let before = HEAP.load(Ordering::Relaxed);
    let c = Cache::new(&cfg(200_000));
    for (k, m) in keys.into_iter().zip(&msgs) {
        c.insert(k, m);
    }
    let n = c.stats().entries;
    let bytes = HEAP.load(Ordering::Relaxed) - before;
    println!(
        "memory {name:9}: {n} entries, {:.1} MiB, {} B/entry",
        bytes as f64 / 1048576.0,
        bytes / n.max(1) as isize
    );
    drop(c);
}

/// Workload: zipf(s) over `universe` names, cache capacity `cap`; misses insert (like the resolver).
fn hit_ratio(name: &str, universe: usize, cap: u64, exp: f64) {
    let msgs: Vec<_> = (0..universe).map(msg).collect();
    let keys: Vec<_> = (0..universe).map(key).collect();
    let c = Cache::new(&cfg(cap));
    let mut z = Zipf::new(universe, exp, 42);
    // warm-up then measure
    let (mut hit, total) = (0u64, 2_000_000u64);
    for phase in 0..2 {
        for _ in 0..total {
            let i = z.next();
            if c.get(&keys[i]).is_some() {
                hit += phase;
            } else {
                c.insert(keys[i].clone(), &msgs[i]);
            }
        }
    }
    println!(
        "hit-ratio {name:9}: zipf s={exp} universe={universe} cap={cap}: {:.2}%",
        hit as f64 * 100.0 / total as f64
    );
}

fn reports() {
    memory("quick");
    for exp in [0.8, 1.0] {
        hit_ratio("quick", 1_000_000, 10_000, exp);
    }
}

const N: usize = 10_000;

fn filled() -> Arc<Cache> {
    let c = Arc::new(Cache::new(&cfg(100_000)));
    for i in 0..N {
        c.insert(key(i), &msg(i));
    }
    c
}

fn hit_single(cr: &mut Criterion) {
    let c = filled();
    let keys: Vec<_> = (0..N).map(key).collect();
    let mut i = 0;
    // Server path: lookup + wire answer with ID/RD/TTL patched (what handle_bytes returns).
    cr.bench_function("hit_1t/wire", |b| {
        b.iter(|| {
            i = (i + 7919) % N;
            black_box(c.get(&keys[i]).map(|h| h.to_wire(7, true)))
        })
    });
    // Previous server path (baseline): owned Message, then encode.
    cr.bench_function("hit_1t/message_encode", |b| {
        b.iter(|| {
            i = (i + 7919) % N;
            black_box(c.get(&keys[i]).map(|h| h.message().to_vec().unwrap()))
        })
    });
    // Message path (plugins, explain, snapshot): lookup + owned Message with clamped TTLs.
    cr.bench_function("hit_1t/message", |b| {
        b.iter(|| {
            i = (i + 7919) % N;
            black_box(c.get(&keys[i]).map(|h| h.message()))
        })
    });
}

fn contended(c: &Arc<Cache>, threads: usize, iters: u64, mode: u8) -> Duration {
    let per = iters / threads as u64 + 1;
    let bar = Arc::new(Barrier::new(threads + 1));
    let hs: Vec<_> = (0..threads)
        .map(|t| {
            let (c, bar) = (c.clone(), bar.clone());
            std::thread::spawn(move || {
                let keys: Vec<_> = (0..N).map(key).collect();
                let mut z = Zipf::new(N, 1.0, t as u64 + 1);
                let idx: Vec<_> = (0..4096).map(|_| z.next()).collect();
                bar.wait();
                for j in 0..per as usize {
                    let h = c.get(&keys[idx[j & 4095]]);
                    match mode {
                        0 => drop(black_box(h.map(|h| h.to_wire(7, true)))),
                        1 => drop(black_box(h.map(|h| h.message().to_vec().unwrap()))),
                        _ => drop(black_box(h.map(|h| h.message()))),
                    }
                }
            })
        })
        .collect();
    bar.wait();
    let t = Instant::now();
    hs.into_iter().for_each(|h| h.join().unwrap());
    t.elapsed()
}

fn hit_16t(cr: &mut Criterion) {
    let c = filled();
    let mut g = cr.benchmark_group("hit_16t");
    g.sample_size(20);
    g.bench_function("wire", |b| b.iter_custom(|it| contended(&c, 16, it, 0)));
    g.bench_function("message_encode", |b| {
        b.iter_custom(|it| contended(&c, 16, it, 1))
    });
    g.bench_function("message", |b| b.iter_custom(|it| contended(&c, 16, it, 2)));
    g.finish();
}

fn miss_insert(cr: &mut Criterion) {
    let msgs: Vec<_> = (0..N).map(msg).collect();
    // capacity below key space so inserts also exercise eviction
    let c = Cache::new(&cfg(5_000));
    let mut i = 0usize;
    cr.bench_function("miss_insert", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            let k = format!("miss{i}.example.com.|A");
            black_box(c.get(&k));
            c.insert(k, &msgs[i % N]);
        })
    });
}

fn all(c: &mut Criterion) {
    reports();
    hit_single(c);
    hit_16t(c);
    miss_insert(c);
}

criterion_group!(benches, all);
criterion_main!(benches);
