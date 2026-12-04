//! End-to-end lookup cost: `Resolver::handle_bytes` (parse, pipeline, metrics, encode) for a
//! rewrite answer, the per-query server path every listener uses.
//!
//! `cargo bench --bench lookup` runs criterion (wall clock). For noise-free comparisons use
//! instruction counts: `WARREN_LOOKUP_ITERS=N <bench binary> <variant>` runs N lookups without
//! criterion, so `valgrind --tool=cachegrind` at two N gives instructions per lookup:
//! `(Ir(N2) - Ir(N1)) / (N2 - N1)`.
//!
//! Variants (`ratelimit` keys are skipped on trees without the limiter):
//! - `default`: shipped config, LAN client 192.168.0.50.
//! - `rl_off_public`: limiter disabled, public client 203.0.113.50 (base: plain default).
//! - `rl_on_public`: limiter forced on with a huge budget, public client (enabled hot path).
//! - `blocking_group`: blocking on, LAN client in a group, blocked name (built-in `firefox_canary` rule in the table).
//! - `blocking_group_nocanary`: same with `firefox_canary: false` (table contents identical to base trees).

use std::hint::black_box;
use std::net::IpAddr;

use criterion::{Criterion, criterion_group};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use warren::config::Config;
use warren::pipeline::Resolver;

fn cfg(extra: &str) -> Option<Config> {
    let dir = std::env::temp_dir().join(format!("warren-bench-lookup-{}", std::process::id()));
    let text = format!(
        r#"{{
          "server": {{ "listen": [], "http_listen": null, "state_dir": "{d}", "control_socket": "{d}/c.sock" }},
          "acl": {{ "allow": ["0.0.0.0/0", "::/0"] }},
          "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 50 }},
          "cache": {{ "persist": false }},
          {blocking}
          "rewrites": [ {{ "name": "app.home.test", "answer": "192.168.0.10" }} ],
          {extra}
          "$schema": "x"
        }}"#,
        d = dir.display(),
        blocking = if extra.contains("\"blocking\"") {
            ""
        } else {
            r#""blocking": { "enabled": false },"#
        },
    );
    warren::config::parse_jsonc(&text, "bench").ok()
}

fn variants() -> Vec<(&'static str, &'static str, IpAddr)> {
    vec![
        ("default", "", "192.168.0.50".parse().unwrap()),
        (
            "rl_off_public",
            r#""ratelimit": { "enabled": false },"#,
            "203.0.113.50".parse().unwrap(),
        ),
        (
            "rl_on_public",
            r#""ratelimit": { "enabled": true, "qps": 1000000, "burst": 1000000 },"#,
            "203.0.113.50".parse().unwrap(),
        ),
        // Blocking on with a LAN group (the canary rule lives in the group table on trees that have it).
        (
            "blocking_group",
            r#""blocking": { "groups": [{ "name": "lan", "clients": ["192.168.0.0/16"], "block": ["ads.example"] }] },"#,
            "192.168.0.50".parse().unwrap(),
        ),
        // Same table contents as a base tree: canary rule off (isolates code cost from table size).
        (
            "blocking_group_nocanary",
            r#""blocking": { "firefox_canary": false, "groups": [{ "name": "lan", "clients": ["192.168.0.0/16"], "block": ["ads.example"] }] },"#,
            "192.168.0.50".parse().unwrap(),
        ),
    ]
}

/// What a UDP listener runs per datagram: `handle_bytes_limited` only when the limiter is on
/// (decided at spawn), else `handle_bytes`, identical to base trees.
async fn entry(r: &Resolver, client: IpAddr, q: &[u8]) -> Option<Vec<u8>> {
    if r.ratelimit().enabled() {
        r.handle_bytes_limited(client, q, false).await
    } else {
        r.handle_bytes(client, q).await
    }
}

fn limited(r: &Resolver) -> bool {
    r.ratelimit().enabled()
}

fn req(name: &str) -> Vec<u8> {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m.to_vec().unwrap()
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let q = req("app.home.test.");
    for (label, extra, client) in variants() {
        let Some(cfg) = cfg(extra) else {
            eprintln!("skipping {label}: config key unsupported on this tree");
            continue;
        };
        let r = Resolver::new(&cfg).unwrap();
        c.bench_function(&format!("lookup/rewrite/{label}"), |b| {
            b.iter(|| black_box(rt.block_on(entry(&r, client, black_box(&q)))))
        });
    }
}

/// Instruction-count mode: `WARREN_LOOKUP_ITERS=N lookup <variant>`.
fn counted(iters: u64, variant: &str) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // `blocking_group` resolves a blocked name so the compiled table is on the path.
    let q = req(if variant.starts_with("blocking_group") {
        "x.ads.example."
    } else {
        "app.home.test."
    });
    let (_, extra, client) = variants()
        .into_iter()
        .find(|v| v.0 == variant)
        .expect("unknown variant");
    // Base tree has no `ratelimit`: `*_public` variants fall back to its plain config.
    let Some(cfg) = cfg(extra).or_else(|| cfg("")) else {
        println!("unsupported");
        return;
    };
    let r = Resolver::new(&cfg).unwrap();
    // Warm one-time paths (lazy statics, first allocation) out of the measured delta.
    for _ in 0..1000 {
        black_box(rt.block_on(entry(&r, client, &q)));
    }
    // Spawn-time choice, like the UDP listener: the per-query loop is plain `handle_bytes`
    // unless the limiter is on (base trees: always plain).
    if limited(&r) {
        for _ in 0..iters {
            black_box(rt.block_on(entry(&r, client, black_box(&q))));
        }
    } else {
        for _ in 0..iters {
            black_box(rt.block_on(r.handle_bytes(client, black_box(&q))));
        }
    }
}

criterion_group!(benches, bench);

fn main() {
    if let Ok(n) = std::env::var("WARREN_LOOKUP_ITERS") {
        let variant = std::env::args()
            .skip(1)
            .find(|a| !a.starts_with('-'))
            .unwrap_or_else(|| "default".into());
        counted(n.parse().unwrap(), &variant);
        return;
    }
    benches();
    Criterion::default().configure_from_args().final_summary();
}
