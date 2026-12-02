//! End-to-end lookup cost: `Resolver::handle_bytes` (parse, pipeline, metrics, encode) for a
//! rewrite answer and a cache hit, the per-query server path every listener uses.
//!
//! `cargo bench --bench lookup`. Used to prove features on the query path (rate limiting)
//! cost nothing measurable when disabled and stay cheap when enabled.

use std::hint::black_box;
use std::net::IpAddr;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use warren::config::Config;
use warren::pipeline::Resolver;

fn cfg(extra: &str) -> Config {
    let dir = std::env::temp_dir().join(format!("warren-bench-lookup-{}", std::process::id()));
    let text = format!(
        r#"{{
          "server": {{ "listen": [], "http_listen": null, "state_dir": "{d}", "control_socket": "{d}/c.sock" }},
          "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 50 }},
          "cache": {{ "persist": false }},
          "blocking": {{ "enabled": false }},
          "rewrites": [ {{ "name": "app.home.test", "answer": "192.168.0.10" }} ],
          {extra}
        }}"#,
        d = dir.display()
    );
    warren::config::parse_jsonc(&text, "bench").unwrap()
}

fn req(name: &str) -> Vec<u8> {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m.to_vec().unwrap()
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    // `ratelimit` may not exist on older trees; the bench stays valid on both (unknown key -> skip).
    let variants: Vec<(&str, String)> = vec![
        // Same config as the base tree's default (no limiter there); on this tree it is `rl_off`.
        ("default", r#""ratelimit": { "enabled": false }"#.into()),
        ("rl_on", r#""ratelimit": { "enabled": true, "qps": 1000000000, "burst": 1000000000, "exempt": [] }"#.into()),
    ];
    let client: IpAddr = "192.168.0.50".parse().unwrap();
    let q = req("app.home.test.");
    for (label, extra) in variants {
        let cfg = match std::panic::catch_unwind(|| cfg(&extra)) {
            Ok(c) => Ok(c),
            // Base tree without `ratelimit`: plain default config.
            Err(_) if label == "default" => std::panic::catch_unwind(|| cfg(r#""$schema": "x""#)),
            Err(e) => Err(e),
        };
        let Ok(cfg) = cfg else {
            eprintln!("skipping {label}: config key unsupported on this tree");
            continue;
        };
        let r = Resolver::new(&cfg).unwrap();
        c.bench_function(&format!("lookup/rewrite/{label}"), |b| {
            b.iter(|| black_box(rt.block_on(r.handle_bytes(client, black_box(&q)))))
        });
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
