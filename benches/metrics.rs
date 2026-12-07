//! `Metrics::query()` under multi-thread contention.
//!
//! `cargo bench --bench metrics` runs criterion over 1, 4, 12 and 24 threads; each iteration has
//! every thread record `PER_THREAD` queries into one shared `Metrics` (the real hot path).

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use warren::metrics::Metrics;
use warren::pipeline::{Stage, Trace, TraceStep};

const PER_THREAD: u64 = 10_000;

fn traces() -> Vec<Trace> {
    let mk = |stage: Stage, decision: &str, group: Option<&str>, qtype: &str| Trace {
        name: "example.com".into(),
        qtype: qtype.into(),
        client: IpAddr::V4(Ipv4Addr::LOCALHOST),
        group: group.map(String::from),
        steps: vec![TraceStep {
            stage,
            decision: decision.into(),
            rule: None,
            detail: None,
        }],
        decided_by: Some(stage),
        tags: 0,
    };
    vec![
        mk(Stage::Cache, "hit", Some("lan"), "A"),
        mk(Stage::Blocking, "block", Some("kids"), "AAAA"),
        mk(Stage::Upstream, "answer", None, "A"),
        mk(Stage::Rewrite, "answer", Some("lan"), "HTTPS"),
    ]
}

fn run(m: &Metrics, threads: usize, ts: &[Trace]) -> Duration {
    let barrier = Barrier::new(threads);
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let barrier = &barrier;
            s.spawn(move || {
                barrier.wait();
                for i in 0..PER_THREAD {
                    let tr = &ts[(i as usize + t) % ts.len()];
                    m.query(black_box(tr), Duration::from_micros(i % 3000));
                }
            });
        }
    });
    start.elapsed()
}

fn bench(c: &mut Criterion) {
    let ts = traces();
    let mut g = c.benchmark_group("metrics_query");
    for threads in [1usize, 4, 12, 24] {
        g.throughput(Throughput::Elements(PER_THREAD * threads as u64));
        g.bench_function(format!("threads_{threads}"), |b| {
            let m = Metrics::default();
            b.iter_custom(|iters| (0..iters).map(|_| run(&m, threads, &ts)).sum());
        });
    }
    g.finish();
}

criterion_group! { name = benches; config = Criterion::default().sample_size(20); targets = bench }
criterion_main!(benches);
