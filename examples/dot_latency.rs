//! Measure DoT upstream query latency: `cargo run --release --example dot_latency [url] [n]`.
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use warren::upstream::{Upstream, set_idle_timeout};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let url = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("tls://1.1.1.1:853#one.one.one.one");
    let n: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20);
    let up = Upstream::parse(url)?;
    for (name, idle) in [("no reuse", 0), ("pooled", 30_000)] {
        set_idle_timeout(Duration::from_millis(idle));
        let mut ts = Vec::new();
        for i in 0..n {
            let mut m = Message::query();
            m.metadata.id = i;
            m.metadata.recursion_desired = true;
            m.add_query(Query::query(
                Name::from_ascii("example.com.")?,
                RecordType::A,
            ));
            let t = Instant::now();
            up.query(&m).await?;
            ts.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        ts.sort_by(f64::total_cmp);
        let mean = ts.iter().sum::<f64>() / ts.len() as f64;
        println!(
            "{name:9} n={n} mean={mean:.1}ms p50={:.1}ms max={:.1}ms",
            ts[ts.len() / 2],
            ts[ts.len() - 1]
        );
    }
    Ok(())
}
