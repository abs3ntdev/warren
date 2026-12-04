//! End-to-end `Resolver::handle` latency for answers that never leave the process
//! (static rewrite hit, blocklist hit). Covers the per-query temp-rule / pause check.
//!
//! `cargo bench --bench pipeline`

use std::hint::black_box;
use std::net::IpAddr;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use warren::config::Config;
use warren::pipeline::Resolver;

fn query(name: &str) -> Message {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m
}

fn bench(c: &mut Criterion) {
    let cfg = Config::from_jsonc(
        r#"{
          "upstream": { "servers": ["udp://127.0.0.1:9"] },
          "cache": { "enabled": false },
          "rewrites": [ { "name": "nas.lan", "answer": "10.0.0.5" } ],
          "blocking": { "groups": [ { "name": "lan", "clients": ["0.0.0.0/0"], "block": ["ads.example"] } ] }
        }"#,
        "bench",
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(async { Resolver::new(&cfg).unwrap() });
    let client: IpAddr = "192.168.0.5".parse().unwrap();
    let mut g = c.benchmark_group("pipeline");
    for (label, name) in [("rewrite_hit", "nas.lan."), ("blocked", "x.ads.example.")] {
        let q = query(name);
        g.bench_function(label, |b| {
            b.iter(|| rt.block_on(async { black_box(r.handle(client, &q).await) }))
        });
    }
    g.finish();
}

criterion_group! { name = benches; config = Criterion::default().sample_size(50); targets = bench }
criterion_main!(benches);
