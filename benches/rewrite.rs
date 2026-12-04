//! Rewrite lookup hot path: `cargo bench --bench rewrite`.
//!
//! Tower-like store: `*.asdf.cafe` plus docker/pangolin exact rules for many services (most of
//! them redundant under the wildcard), a few distinct answers and an upstream hole.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use warren::rewrite::{RewriteRule, RewriteStore, RewriteTarget, ViewCtx, ViewSpec};

fn rule(p: &str, ip: Option<&str>) -> RewriteRule {
    RewriteRule {
        pattern: p.into(),
        target: match ip {
            Some(ip) => RewriteTarget::Answer {
                ips: vec![ip.parse().unwrap()],
                ttl: 300,
            },
            None => RewriteTarget::Upstream,
        },
        view: ViewSpec::default(),
    }
}

fn store() -> RewriteStore {
    let s = RewriteStore::default();
    s.sink("static").publish(vec![
        rule("*.asdf.cafe", Some("192.168.0.229")),
        rule("pangolin.asdf.cafe", None),
        rule("*.lan", Some("192.168.0.1")),
    ]);
    s.sink("pangolin").publish(
        (0..200)
            .map(|i| rule(&format!("svc{i}.asdf.cafe"), Some("192.168.0.229")))
            .collect(),
    );
    s.sink("docker").publish(
        (0..200)
            .map(|i| {
                rule(
                    &format!("ctr{i}.asdf.cafe"),
                    Some(if i % 10 == 0 {
                        "192.168.0.50"
                    } else {
                        "192.168.0.229"
                    }),
                )
            })
            .collect(),
    );
    s
}

fn bench(c: &mut Criterion) {
    let s = store();
    let names = [
        "svc17.asdf.cafe",
        "ctr10.asdf.cafe",
        "ctr11.asdf.cafe",
        "unknown.asdf.cafe",
        "a.b.c.asdf.cafe",
        "pangolin.asdf.cafe",
        "host.lan",
        "www.example.com",
    ];
    let mut g = c.benchmark_group("rewrite");
    g.bench_function("lookup_mix", |b| {
        b.iter(|| {
            for n in names {
                black_box(s.lookup(black_box(n)));
            }
        })
    });
    let view = Some(ViewCtx {
        name: "lan",
        providers: None,
    });
    g.bench_function("lookup_view_mix", |b| {
        b.iter(|| {
            for n in names {
                black_box(s.lookup_view(black_box(n), view));
            }
        })
    });
    g.bench_function("lookup_covered_exact", |b| {
        b.iter(|| black_box(s.lookup(black_box("svc17.asdf.cafe"))))
    });
    g.bench_function("lookup_miss", |b| {
        b.iter(|| black_box(s.lookup(black_box("www.example.com"))))
    });
    for n in names {
        g.bench_function(format!("per_name/{n}"), |b| {
            b.iter(|| black_box(s.lookup_view(black_box(n), view)))
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
