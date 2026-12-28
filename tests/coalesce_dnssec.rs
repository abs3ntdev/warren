//! In-flight coalescing (singleflight) and DNSSEC passthrough against mock UDP upstreams.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, NULL};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;
use warren::config::Config;
use warren::pipeline::Resolver;

#[derive(Clone, Copy)]
enum Mode {
    /// A 203.0.113.7 after `delay`; with DO=1 also an RRSIG and the AD bit.
    Answer,
    /// Never answer (forces the upstream timeout error path).
    Silent,
}

struct Mock {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    /// DO bit seen on each request.
    saw_do: Arc<std::sync::Mutex<Vec<bool>>>,
}

async fn mock(mode: Mode, delay: Duration) -> Mock {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let saw_do = Arc::new(std::sync::Mutex::new(vec![]));
    let (h, s) = (hits.clone(), saw_do.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            h.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let dnssec = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            s.lock().unwrap().push(dnssec);
            if matches!(mode, Mode::Silent) {
                continue;
            }
            let sock = sock.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.recursion_available = true;
                let q = req.queries[0].clone();
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    120,
                    RData::A(A("203.0.113.7".parse().unwrap())),
                ));
                if dnssec {
                    resp.metadata.authentic_data = true;
                    let rrsig = RData::Unknown {
                        code: RecordType::RRSIG,
                        rdata: NULL::with(vec![
                            0, 1, 13, 2, 0, 0, 0, 120, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 0xaa, 0xbb,
                        ]),
                    };
                    resp.add_answer(Record::from_rdata(q.name.clone(), 120, rrsig));
                    let mut e = Edns::new();
                    e.set_dnssec_ok(true);
                    resp.set_edns(e);
                }
                sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
            });
        }
    });
    Mock { addr, hits, saw_do }
}

fn resolver(up: SocketAddr, timeout_ms: u64, prefetch_secs: u32) -> Resolver {
    let mut cfg = Config::default();
    cfg.upstream.servers = vec![format!("udp://{up}")];
    cfg.upstream.timeout_ms = timeout_ms;
    cfg.cache.min_ttl = 0;
    cfg.cache.prefetch_secs = prefetch_secs;
    cfg.blocking.enabled = false;
    Resolver::new(&cfg).unwrap()
}

fn req(name: &str, dnssec: bool) -> Message {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.metadata.id = rand_id();
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut e = Edns::new();
    e.set_max_payload(1232);
    e.set_dnssec_ok(dnssec);
    m.set_edns(e);
    m
}

fn rand_id() -> u16 {
    static N: AtomicUsize = AtomicUsize::new(1);
    N.fetch_add(1, Ordering::SeqCst) as u16
}

async fn ask(r: &Resolver, m: &Message) -> Message {
    r.handle(IpAddr::from([127, 0, 0, 1]), m)
        .await
        .0
        .into_message()
        .expect("dropped")
}

async fn fan_out(r: &Resolver, name: &'static str, n: usize) -> Vec<Message> {
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let r = r.clone();
            tokio::spawn(async move {
                let q = req(name, false);
                let resp = ask(&r, &q).await;
                assert_eq!(
                    resp.metadata.id, q.metadata.id,
                    "each waiter gets its own id"
                );
                resp
            })
        })
        .collect();
    let mut out = vec![];
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_misses_send_one_upstream_query() {
    let up = mock(Mode::Answer, Duration::from_millis(100)).await;
    let r = resolver(up.addr, 2000, 10);
    let before = warren::metrics::global().upstream_coalesced_total();
    let answers = fan_out(&r, "herd.example.", 50).await;
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        1,
        "exactly one upstream query"
    );
    for a in &answers {
        assert_eq!(a.metadata.response_code, ResponseCode::NoError);
        let ips: Vec<_> = a.answers.iter().filter_map(|r| r.data.ip_addr()).collect();
        assert_eq!(ips, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
    }
    assert!(warren::metrics::global().upstream_coalesced_total() - before >= 49);
    // Entry was removed: the next miss for a different name goes upstream again; a repeat is cached.
    ask(&r, &req("herd.example.", false)).await;
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_error_fans_out_to_all_waiters() {
    let up = mock(Mode::Silent, Duration::ZERO).await;
    let r = resolver(up.addr, 300, 10);
    let answers = fan_out(&r, "fail.example.", 50).await;
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        1,
        "exactly one upstream query"
    );
    assert!(
        answers
            .iter()
            .all(|a| a.metadata.response_code == ResponseCode::ServFail)
    );
    // Once the flight ends, immediate retries use the failure cooldown.
    let retry = ask(&r, &req("fail.example.", false)).await;
    assert_eq!(retry.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefetch_refresh_runs_once_per_key() {
    let up = mock(Mode::Answer, Duration::from_millis(100)).await;
    // prefetch window larger than the TTL: every hit is a prefetch hit.
    let r = resolver(up.addr, 2000, 1000);
    ask(&r, &req("pre.example.", false)).await;
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
    let answers = fan_out(&r, "pre.example.", 50).await;
    assert!(answers.iter().all(|a| a.answers.len() == 1));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        up.hits.load(Ordering::SeqCst),
        2,
        "50 prefetch hits trigger one refresh"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnssec_passthrough_and_separate_cache() {
    let up = mock(Mode::Answer, Duration::ZERO).await;
    let r = resolver(up.addr, 2000, 10);

    let has_rrsig = |m: &Message| {
        m.answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    };
    let do_bit = |m: &Message| m.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);

    // Plain query: unchanged behaviour, DO=0 upstream, no RRSIG, no AD.
    let plain = ask(&r, &req("signed.example.", false)).await;
    assert!(!has_rrsig(&plain) && !plain.metadata.authentic_data && !do_bit(&plain));
    // DO query: not served from the non-DO cache entry; DO forwarded, RRSIG + AD kept.
    for _ in 0..2 {
        let d = ask(&r, &req("signed.example.", true)).await;
        assert!(has_rrsig(&d), "RRSIG kept");
        assert!(d.metadata.authentic_data, "AD passed through");
        assert!(do_bit(&d), "DO echoed");
        assert_eq!(d.answers.iter().filter_map(|r| r.data.ip_addr()).count(), 1);
        // Survives the wire round trip.
        let wire = Message::from_vec(&d.to_vec().unwrap()).unwrap();
        assert!(has_rrsig(&wire) && wire.metadata.authentic_data);
    }
    assert_eq!(
        *up.saw_do.lock().unwrap(),
        vec![false, true],
        "second DO query cached separately"
    );
    // Non-DO client still gets the stripped answer from its own cache entry.
    let plain2 = ask(&r, &req("signed.example.", false)).await;
    assert!(!has_rrsig(&plain2) && !plain2.metadata.authentic_data);
    assert_eq!(up.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_answers_never_carry_ad() {
    let up = mock(Mode::Answer, Duration::ZERO).await;
    let mut cfg = Config::default();
    cfg.upstream.servers = vec![format!("udp://{}", up.addr)];
    cfg.blocking.enabled = false;
    cfg.rewrites = vec![
        serde_json::from_value(
            serde_json::json!({ "name": "*.home.test", "answer": "192.168.0.9" }),
        )
        .unwrap(),
    ];
    let r = Resolver::new(&cfg).unwrap();
    let m = ask(&r, &req("nas.home.test.", true)).await;
    assert_eq!(m.answers.len(), 1);
    assert!(!m.metadata.authentic_data);
    assert!(
        !m.answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    );
    assert_eq!(up.hits.load(Ordering::SeqCst), 0);
}
