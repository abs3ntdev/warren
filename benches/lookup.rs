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
//! - `cache_hit`: pre-warmed fresh cache hit (plain EDNS query, no cookie).
//! - `cache_hit_cookie`: pre-warmed fresh cache hit with an RFC 7873 EDNS0 Option 10 client cookie.
//! - `authoritative_hit`: primary authoritative zone A-record hit.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{Criterion, criterion_group};
use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use warren::config::Config;
use warren::pipeline::Resolver;

#[derive(Clone, Copy)]
enum QueryKind {
    Plain(&'static str),
    Edns(&'static str),
    EdnsCookie(&'static str, [u8; 8]),
}

struct Variant {
    label: &'static str,
    bench_name: &'static str,
    extra: &'static str,
    client: IpAddr,
    bench_query: QueryKind,
    counted_query: QueryKind,
    prewarm_cache: Option<&'static str>,
}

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

fn variants() -> Vec<Variant> {
    let lan: IpAddr = "192.168.0.50".parse().unwrap();
    let public: IpAddr = "203.0.113.50".parse().unwrap();
    let rewrite_q = QueryKind::Plain("app.home.test.");
    let blocked_q = QueryKind::Plain("x.ads.example.");
    vec![
        Variant {
            label: "default",
            bench_name: "lookup/rewrite/default",
            extra: "",
            client: lan,
            bench_query: rewrite_q,
            counted_query: rewrite_q,
            prewarm_cache: None,
        },
        Variant {
            label: "rl_off_public",
            bench_name: "lookup/rewrite/rl_off_public",
            extra: r#""ratelimit": { "enabled": false },"#,
            client: public,
            bench_query: rewrite_q,
            counted_query: rewrite_q,
            prewarm_cache: None,
        },
        Variant {
            label: "rl_on_public",
            bench_name: "lookup/rewrite/rl_on_public",
            extra: r#""ratelimit": { "enabled": true, "qps": 1000000, "burst": 1000000 },"#,
            client: public,
            bench_query: rewrite_q,
            counted_query: rewrite_q,
            prewarm_cache: None,
        },
        // Blocking on with a LAN group (the canary rule lives in the group table on trees that have it).
        Variant {
            label: "blocking_group",
            bench_name: "lookup/rewrite/blocking_group",
            extra: r#""blocking": { "groups": [{ "name": "lan", "clients": ["192.168.0.0/16"], "block": ["ads.example"] }] },"#,
            client: lan,
            bench_query: rewrite_q,
            counted_query: blocked_q,
            prewarm_cache: None,
        },
        // Same table contents as a base tree: canary rule off (isolates code cost from table size).
        Variant {
            label: "blocking_group_nocanary",
            bench_name: "lookup/rewrite/blocking_group_nocanary",
            extra: r#""blocking": { "firefox_canary": false, "groups": [{ "name": "lan", "clients": ["192.168.0.0/16"], "block": ["ads.example"] }] },"#,
            client: lan,
            bench_query: rewrite_q,
            counted_query: blocked_q,
            prewarm_cache: None,
        },
        // Pre-warmed fresh cache hit with plain EDNS0 (no cookie).
        Variant {
            label: "cache_hit",
            bench_name: "lookup/cache_hit",
            extra: "",
            client: lan,
            bench_query: QueryKind::Edns("cached.example.test."),
            counted_query: QueryKind::Edns("cached.example.test."),
            prewarm_cache: Some("cached.example.test"),
        },
        // Pre-warmed fresh cache hit with RFC 7873 EDNS0 Option 10 client cookie.
        Variant {
            label: "cache_hit_cookie",
            bench_name: "lookup/cache_hit_cookie",
            extra: "",
            client: lan,
            bench_query: QueryKind::EdnsCookie(
                "cached.example.test.",
                [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            ),
            counted_query: QueryKind::EdnsCookie(
                "cached.example.test.",
                [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            ),
            prewarm_cache: Some("cached.example.test"),
        },
        // Primary authoritative zone A-record hit.
        Variant {
            label: "authoritative_hit",
            bench_name: "lookup/authoritative_hit",
            extra: r#""zones": [{ "name": "auth.test", "records": [{ "name": "www", "rtype": "A", "ttl": 300, "value": "192.0.2.10" }] }],"#,
            client: lan,
            bench_query: QueryKind::Plain("www.auth.test."),
            counted_query: QueryKind::Plain("www.auth.test."),
            prewarm_cache: None,
        },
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

fn req_query(kind: QueryKind) -> Vec<u8> {
    let (name, edns, cookie) = match kind {
        QueryKind::Plain(n) => (n, false, None),
        QueryKind::Edns(n) => (n, true, None),
        QueryKind::EdnsCookie(n, cc) => (n, true, Some(cc)),
    };
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    if edns {
        let mut e = Edns::new();
        e.set_max_payload(1232);
        if let Some(cc) = cookie {
            e.options_mut().insert(EdnsOption::Unknown(10, cc.to_vec()));
        }
        m.set_edns(e);
    }
    m.to_vec().unwrap()
}

fn prewarm_cache(r: &Resolver, name: &str) {
    let fqdn = format!("{name}.");
    let mut m = Message::response(0, OpCode::Query);
    let n = Name::from_ascii(&fqdn).unwrap();
    m.add_query(Query::query(n.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        n,
        3600,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
    ));
    r.cache()
        .insert(warren::cache::key(name, RecordType::A), &m);
}

fn verify_variant(rt: &tokio::runtime::Runtime, r: &Resolver, v: &Variant, q: &[u8]) {
    let wire = rt
        .block_on(entry(r, v.client, q))
        .expect("variant should produce a response");
    let msg = Message::from_vec(&wire).expect("valid DNS wire response");
    match v.label {
        "cache_hit" => {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert_eq!(msg.answers.len(), 1);
            assert!(msg.edns.is_some());
            assert!(
                msg.edns
                    .as_ref()
                    .and_then(|e| e.options().get(EdnsCode::Cookie))
                    .is_none()
            );
            assert!(r.cache().stats().hits >= 1, "expected fresh cache hit");
        }
        "cache_hit_cookie" => {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert_eq!(msg.answers.len(), 1);
            let cookie = msg
                .edns
                .as_ref()
                .and_then(|e| e.options().get(EdnsCode::Cookie));
            match cookie {
                Some(EdnsOption::Unknown(_, data)) => assert_eq!(data.len(), 16),
                other => panic!("expected 16-byte DNS cookie on cache_hit_cookie, got {other:?}"),
            }
            assert!(r.cache().stats().hits >= 1, "expected fresh cache hit");
        }
        "authoritative_hit" => {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            assert!(msg.metadata.authoritative, "expected AA=1");
            assert_eq!(msg.answers.len(), 1);
        }
        _ => {}
    }
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for v in variants() {
        let Some(cfg) = cfg(v.extra) else {
            eprintln!("skipping {}: config key unsupported on this tree", v.label);
            continue;
        };
        let r = Resolver::new(&cfg).unwrap();
        if let Some(name) = v.prewarm_cache {
            prewarm_cache(&r, name);
        }
        let q = req_query(v.bench_query);
        verify_variant(&rt, &r, &v, &q);
        c.bench_function(v.bench_name, |b| {
            b.iter(|| black_box(rt.block_on(entry(&r, v.client, black_box(&q)))))
        });
    }
}

/// Instruction-count mode: `WARREN_LOOKUP_ITERS=N lookup <variant>`.
fn counted(iters: u64, variant: &str) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let v = variants()
        .into_iter()
        .find(|v| v.label == variant)
        .expect("unknown variant");
    let q = req_query(v.counted_query);
    // Base tree has no `ratelimit`: `*_public` variants fall back to its plain config.
    let Some(cfg) = cfg(v.extra).or_else(|| cfg("")) else {
        println!("unsupported");
        return;
    };
    let r = Resolver::new(&cfg).unwrap();
    if let Some(name) = v.prewarm_cache {
        prewarm_cache(&r, name);
    }
    verify_variant(&rt, &r, &v, &q);
    // Warm one-time paths (lazy statics, first allocation) out of the measured delta.
    for _ in 0..1000 {
        black_box(rt.block_on(entry(&r, v.client, &q)));
    }
    // Spawn-time choice, like the UDP listener: the per-query loop is plain `handle_bytes`
    // unless the limiter is on (base trees: always plain).
    if limited(&r) {
        for _ in 0..iters {
            black_box(rt.block_on(entry(&r, v.client, black_box(&q))));
        }
    } else {
        for _ in 0..iters {
            black_box(rt.block_on(r.handle_bytes(v.client, black_box(&q))));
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
