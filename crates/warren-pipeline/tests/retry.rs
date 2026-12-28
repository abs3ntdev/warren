//! Exercise retry policy through DNS responses and datagrams received by loopback peers.
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use tokio::net::UdpSocket;
use warren_config::Config;
use warren_pipeline::Resolver;

struct Peer {
    url: String,
    hits: AtomicUsize,
    reply: Mutex<Option<ResponseCode>>,
}

impl Peer {
    async fn start(reply: Option<ResponseCode>) -> Arc<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = Arc::new(Self {
            url: format!("udp://{}", socket.local_addr().unwrap()),
            hits: AtomicUsize::new(0),
            reply: Mutex::new(reply),
        });
        let p = peer.clone();
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok((n, addr)) = socket.recv_from(&mut buf).await {
                p.hits.fetch_add(1, Ordering::Relaxed);
                let Some(rcode) = *p.reply.lock().unwrap() else {
                    continue;
                };
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                resp.metadata.response_code = rcode;
                resp.metadata.authoritative = rcode == ResponseCode::ServFail;
                resp.add_query(req.queries[0].clone());
                if rcode == ResponseCode::NoError {
                    resp.add_answer(Record::from_rdata(
                        req.queries[0].name.clone(),
                        60,
                        RData::A(A([203, 0, 113, 9].into())),
                    ));
                }
                socket.send_to(&resp.to_vec().unwrap(), addr).await.unwrap();
            }
        });
        peer
    }

    fn count(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    fn config(&self) -> Config {
        let mut cfg = Config::default();
        cfg.upstream.servers = vec![self.url.clone()];
        cfg.upstream.timeout_ms = 100;
        cfg
    }
}

fn query(name: &str) -> Message {
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    req
}

async fn ask(r: &Resolver, name: &str) -> ResponseCode {
    let req = query(name);
    let wire = r
        .handle_bytes([127, 0, 0, 1].into(), &req.to_vec().unwrap())
        .await
        .unwrap();
    Message::from_vec(&wire).unwrap().metadata.response_code
}

// Only advance between requests; use real I/O timeouts while the peers are running.
async fn advance(ms: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(ms)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn returned_servfail_backs_off_expires_and_resets_after_negative_answer() {
    use ResponseCode::{NXDomain, ServFail};
    let peer = Peer::start(Some(ServFail)).await;
    let r = Resolver::new(&peer.config()).unwrap();
    let name = "broken.test.";
    for (i, seconds) in [1, 2, 4, 8, 10, 10].into_iter().enumerate() {
        assert_eq!(ask(&r, name).await, ServFail);
        advance(seconds * 1000 - 400).await;
        assert_eq!(ask(&r, name).await, ServFail);
        assert_eq!(peer.count(), i + 1, "expected {seconds}s cooldown");
        advance(410).await;
    }
    assert_eq!(r.retry_diagnostics()["suppressed"], 6);
    *peer.reply.lock().unwrap() = Some(NXDomain);
    assert_eq!(ask(&r, name).await, NXDomain);
    r.cache().clear();
    *peer.reply.lock().unwrap() = Some(ServFail);
    assert_eq!(ask(&r, name).await, ServFail);
    advance(1010).await;
    *peer.reply.lock().unwrap() = Some(ResponseCode::NoError);
    assert_eq!(ask(&r, name).await, ResponseCode::NoError);
}

#[tokio::test]
async fn failures_do_not_cross_flags_ecs_pool_reload_or_sandbox() {
    let primary = Peer::start(Some(ResponseCode::ServFail)).await;
    let pool = Peer::start(Some(ResponseCode::NoError)).await;
    let mut cfg = primary.config();
    cfg.acl.allow = vec!["198.51.100.0/23".parse().unwrap()];
    cfg.upstream.ecs =
        Some(serde_json::from_value(serde_json::json!({"enabled":true,"ipv4_prefix":24})).unwrap());
    cfg.upstream.pools =
        serde_json::from_value(serde_json::json!({"other":{"servers":[pool.url]}})).unwrap();
    cfg.blocking.groups = serde_json::from_value(serde_json::json!([
        {"name":"main","clients":["198.51.100.0/23"]},
        {"name":"alt","client_ids":["other"],"upstream":"other"}
    ]))
    .unwrap();
    let r = Resolver::new(&cfg).unwrap();
    let client: IpAddr = [198, 51, 100, 1].into();
    let req = query("shared.test.");
    for id in [12, 13] {
        let mut variant = req.clone();
        variant.metadata.id = id;
        let msg = r.handle(client, &variant).await.0.into_message().unwrap();
        assert_eq!(msg.metadata.id, variant.metadata.id);
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
    }
    assert_eq!(primary.count(), 1);
    let mut cd = req.clone();
    cd.metadata.checking_disabled = true;
    let mut signed = req.clone();
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    signed.set_edns(edns);
    for (ip, q) in [
        (client, &cd),
        (client, &signed),
        ([198, 51, 101, 1].into(), &req),
    ] {
        r.handle(ip, q).await;
    }
    assert_eq!(primary.count(), 4);
    let other = r
        .handle_with_client_id(client, &req, Some("other"))
        .await
        .0
        .into_message()
        .unwrap();
    assert_eq!(other.metadata.response_code, ResponseCode::NoError);
    assert_eq!(pool.count(), 1);
    let sandbox = r.sandbox(&cfg).unwrap();
    for _ in 0..2 {
        sandbox.handle(client, &req).await;
    }
    assert_eq!(primary.count(), 6);
    assert_eq!(sandbox.retry_diagnostics()["suppressed"], 0);
    r.reload(&cfg).unwrap();
    r.handle(client, &req).await;
    assert_eq!(primary.count(), 7);
}

#[tokio::test]
async fn dns_errors_do_not_disable_fallback_for_unrelated_names() {
    use ResponseCode::{FormErr, NoError, Refused, ServFail};
    for code in [ServFail, Refused, FormErr] {
        let primary = Peer::start(None).await;
        let backup = Peer::start(Some(code)).await;
        let mut cfg = primary.config();
        cfg.upstream.fallback_servers = vec![backup.url.clone()];
        let r = Resolver::new(&cfg).unwrap();
        for name in ["one.test.", "two.test.", "three.test."] {
            assert_eq!(ask(&r, name).await, ServFail);
        }
        assert_eq!(backup.count(), 3);
        let before = r.retry_diagnostics();
        *backup.reply.lock().unwrap() = Some(NoError);
        let (a, b) = tokio::join!(ask(&r, "good.test."), ask(&r, "good.test."));
        assert_eq!((a, b), (NoError, NoError), "after {code}: {before}");
        assert_eq!(before["outage"], false);
        assert_eq!((primary.count(), backup.count()), (4, 4));
    }
}

#[tokio::test]
async fn failed_fallback_cools_down_but_a_probe_can_restore_service() {
    use ResponseCode::{NoError, ServFail};
    let primary = Peer::start(None).await;
    let backup = Peer::start(None).await;
    let mut cfg = primary.config();
    cfg.upstream.fallback_servers = vec![backup.url.clone()];
    let healthy = Peer::start(Some(NoError)).await;
    cfg.upstream.pools = serde_json::from_value(serde_json::json!({
        "alt":{"servers":[primary.url],"fallback_servers":[healthy.url]}
    }))
    .unwrap();
    cfg.blocking.groups = serde_json::from_value(serde_json::json!([
        {"name":"pool","client_ids":["other"],"upstream":"alt"}
    ]))
    .unwrap();
    let r = Resolver::new(&cfg).unwrap();
    for name in ["one.test.", "two.test.", "three.test.", "four.test."] {
        assert_eq!(ask(&r, name).await, ServFail);
    }
    assert_eq!(primary.count(), 4);
    assert_eq!(backup.count(), 3);
    assert_eq!(r.retry_diagnostics()["fallback_deferred"], 1);
    assert_eq!(r.retry_diagnostics()["outage"], true);
    // The named pool's fallback must still be usable, and cannot clear a
    // connection outage on the default route.
    let answer = r
        .handle_with_client_id([127, 0, 0, 1].into(), &query("one.test."), Some("other"))
        .await
        .0
        .into_message()
        .unwrap();
    assert_eq!(answer.metadata.response_code, NoError);
    assert_eq!(healthy.count(), 1);
    assert_eq!(r.retry_diagnostics()["outage"], true);
    advance(1100).await;
    // While the first probe times out, concurrent unrelated queries may try
    // the primary, but must not create another fallback wave.
    let (a, b) = tokio::join!(ask(&r, "probe.test."), ask(&r, "concurrent.test."));
    assert_eq!((a, b), (ServFail, ServFail));
    assert_eq!(backup.count(), 4);
    *backup.reply.lock().unwrap() = Some(NoError);
    advance(2100).await;
    assert_eq!(ask(&r, "one.test.").await, NoError);
    assert_eq!(ask(&r, "five.test.").await, NoError);
    assert_eq!(backup.count(), 6);
    assert_eq!(r.retry_diagnostics()["outage"], false);
}

#[tokio::test]
async fn stale_survives_failed_refresh_and_broad_outage_until_a_client_recovers() {
    use ResponseCode::{NoError, ServFail};
    let peer = Peer::start(None).await;
    let mut cfg = peer.config();
    cfg.cache.min_ttl = 0;
    cfg.cache.serve_stale_secs = 60;
    cfg.cache.predictive.enabled = true;
    cfg.cache.predictive.share_popularity = true;
    cfg.cache.predictive.min_count = 100;
    warren_observability::metrics::global().vrrp_state("BACKUP");
    let r = Resolver::new(&cfg).unwrap();
    let req = query("a.broken.test.");
    let mut old = Message::response(1, req.metadata.op_code);
    old.add_query(req.queries[0].clone());
    old.add_answer(Record::from_rdata(
        req.queries[0].name.clone(),
        1,
        RData::A(A([203, 0, 113, 8].into())),
    ));
    r.cache().insert("a.broken.test|A".into(), &old);
    // DNS TTLs use wall time, not the monotonic retry clock.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let stale = || async {
        let answer = r
            .handle([127, 0, 0, 1].into(), &req)
            .await
            .0
            .into_message()
            .unwrap();
        assert_eq!(answer.answers[0].data, old.answers[0].data);
    };
    let refreshed = |field: &'static str| {
        let r = &r;
        async move {
            tokio::time::timeout(Duration::from_secs(2), async {
                while r.cache_diagnostics()[field] == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    };
    stale().await;
    refreshed("refresh_failed").await;
    stale().await;
    assert_eq!(r.retry_diagnostics()["refresh_deferred"], 1);
    for name in ["b.broken.test.", "c.broken.test.", "c.broken.test."] {
        assert_eq!(ask(&r, name).await, ServFail);
    }
    assert_eq!(peer.count(), 3, "one timeout per distinct name");
    assert_eq!(r.retry_diagnostics()["outage"], false);
    assert!(r.wants_popularity());
    for name in ["another.test.", "third.test."] {
        assert_eq!(ask(&r, name).await, ServFail);
    }
    assert_eq!(r.retry_diagnostics()["outage"], true);
    assert!(!r.wants_popularity());
    advance(1100).await;
    stale().await;
    assert_eq!(r.retry_diagnostics()["refresh_deferred"], 2);
    *peer.reply.lock().unwrap() = Some(NoError);
    assert_eq!(ask(&r, "another.test.").await, NoError);
    assert!(r.wants_popularity());
    stale().await;
    refreshed("refresh_ok").await;
    let answer = r
        .handle([127, 0, 0, 1].into(), &req)
        .await
        .0
        .into_message()
        .unwrap();
    assert_eq!(answer.answers[0].data, RData::A(A([203, 0, 113, 9].into())));
    assert_eq!(r.cache_diagnostics()["stale"], 4);
    assert_eq!(peer.count(), 7);
}
