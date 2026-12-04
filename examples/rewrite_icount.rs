//! Fixed-iteration rewrite lookup driver for instruction counting (load-independent):
//! `valgrind --tool=cachegrind target/release/examples/rewrite_icount <mix|covered|wildcard> [iters]`.
//! Same store as `benches/rewrite.rs`.

use std::hint::black_box;

use warren::rewrite::{RewriteRule, RewriteStore, RewriteTarget, ViewSpec};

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

fn main() {
    let mut a = std::env::args().skip(1);
    let mode = a.next().unwrap_or_else(|| "mix".into());
    let iters: usize = a.next().map(|n| n.parse().unwrap()).unwrap_or(100_000);
    let s = RewriteStore::default();
    if std::env::var_os("ICOUNT_NO_DEDUPE").is_some() {
        s.configure(false, &[]);
    }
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
    let mix = [
        "svc17.asdf.cafe",
        "ctr10.asdf.cafe",
        "ctr11.asdf.cafe",
        "unknown.asdf.cafe",
        "a.b.c.asdf.cafe",
        "pangolin.asdf.cafe",
        "host.lan",
        "www.example.com",
    ];
    let names: &[&str] = match mode.as_str() {
        "mix" => &mix,
        "covered" => &["svc17.asdf.cafe"],
        "wildcard" => &["unknown.asdf.cafe"],
        "none" => &[],
        m => panic!("unknown mode {m}"),
    };
    for _ in 0..iters {
        for n in names {
            black_box(s.lookup(black_box(n)));
        }
    }
}
