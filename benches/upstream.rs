//! `upstream::race()` ok path against a local fake UDP upstream (always NOERROR).
//!
//! `cargo bench --bench upstream`: guards that failure bookkeeping (failure ring) costs nothing
//! when the upstream answers. Never touches the network.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{Name, RecordType};
use tokio::net::UdpSocket;
use warren::upstream::{Upstream, race};

async fn fake() -> std::net::SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let Ok(mut m) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            m.metadata.message_type = MessageType::Response;
            let _ = sock.send_to(&m.to_vec().unwrap(), from).await;
        }
    });
    addr
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let ups =
        rt.block_on(async { vec![Upstream::parse(&format!("udp://{}", fake().await)).unwrap()] });
    let mut req = Message::query();
    req.add_query(Query::query(
        Name::from_ascii("bench.test.").unwrap(),
        RecordType::A,
    ));
    let mut g = c.benchmark_group("upstream_race_ok");
    g.throughput(Throughput::Elements(1));
    g.bench_function("udp_noerror", |b| {
        b.iter(|| {
            black_box(
                rt.block_on(race(&ups, &req, Duration::from_secs(2)))
                    .unwrap(),
            )
        });
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
