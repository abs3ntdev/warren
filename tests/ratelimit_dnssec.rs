//! Per-client rate limiting over real UDP/TCP listeners, and the background upstream DNSSEC
//! check against mock upstreams that do or do not validate. Never touches the network.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use warren::config::Config;
use warren::server::Server;
use warren::upstream::Upstream;
use warren::upstream::dnssec::{self, DnssecCheckConfig};

async fn start(extra: &str, tag: &str) -> (std::sync::Arc<Server>, SocketAddr) {
    let dir = common::tmpdir(tag);
    let up = common::fake_upstream().await;
    let text = format!(
        r#"{{
          "server": {{ "listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": "{d}", "control_socket": "{d}/c.sock" }},
          "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 1000, "dnssec_check": {{ "enabled": false }} }},
          "cache": {{ "persist": false }},
          "blocking": {{ "enabled": false }},
          "acl": {{ "allow": ["127.0.0.0/8"] }},
          "rewrites": [ {{ "name": "app.home.test", "answer": "192.168.0.10" }} ],
          {extra}
        }}"#,
        d = dir.display()
    );
    std::fs::write(dir.join("config.jsonc"), text).unwrap();
    let cfg = Config::load(&dir.join("config.jsonc")).unwrap();
    let server = Server::start(cfg, Some(dir.join("config.jsonc")))
        .await
        .unwrap();
    let addr = server.dns_addrs[0];
    (server, addr)
}

fn req(id: u16) -> Vec<u8> {
    let mut m = Message::query();
    m.metadata.id = id;
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(
        Name::from_ascii("app.home.test.").unwrap(),
        RecordType::A,
    ));
    m.to_vec().unwrap()
}

/// Send `n` queries from `src` (a loopback alias), return the responses received.
async fn flood(src: &str, server: SocketAddr, n: u16) -> Vec<Message> {
    let sock = UdpSocket::bind(format!("{src}:0")).await.unwrap();
    for i in 0..n {
        sock.send_to(&req(i), server).await.unwrap();
    }
    let mut out = vec![];
    let mut buf = vec![0u8; 2048];
    while let Ok(Ok(k)) =
        tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut buf)).await
    {
        out.push(Message::from_vec(&buf[..k]).unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flood_from_one_client_is_limited_others_are_not() {
    let (server, addr) = start(r#""ratelimit": { "enabled": true, "qps": 5, "burst": 20, "exempt": ["127.0.0.9/32"], "action": "refused", "limit_private": true }"#, "rl-flood").await;
    let flooder = flood("127.0.0.2", addr, 200).await;
    let ok = flooder
        .iter()
        .filter(|m| m.metadata.response_code == ResponseCode::NoError)
        .count();
    let refused = flooder
        .iter()
        .filter(|m| m.metadata.response_code == ResponseCode::Refused)
        .count();
    let codes: Vec<_> = flooder
        .iter()
        .map(|m| m.metadata.response_code.to_string())
        .collect();
    assert!(
        (20..=25).contains(&ok),
        "burst admitted, got {ok} of {} {codes:?}",
        flooder.len()
    );
    assert!(refused >= 170, "rest refused, got {refused}");

    // A different client right after is untouched.
    let other = flood("127.0.0.3", addr, 10).await;
    assert_eq!(other.len(), 10);
    assert!(
        other
            .iter()
            .all(|m| m.metadata.response_code == ResponseCode::NoError && !m.answers.is_empty())
    );
    // Exempt client is never limited.
    let exempt = flood("127.0.0.9", addr, 100).await;
    assert!(
        exempt
            .iter()
            .all(|m| m.metadata.response_code == ResponseCode::NoError)
            && exempt.len() == 100
    );

    // TCP is covered too: the flooder keeps going over TCP and gets REFUSED once the
    // (partially refilled) bucket empties.
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut s: TcpStream = s.connect(addr).await.unwrap();
    let mut tcp_refused = 0;
    for i in 0..40 {
        let q = req(1000 + i);
        s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        s.write_all(&q).await.unwrap();
        let len = s.read_u16().await.unwrap();
        let mut b = vec![0u8; len as usize];
        s.read_exact(&mut b).await.unwrap();
        tcp_refused +=
            (Message::from_vec(&b).unwrap().metadata.response_code == ResponseCode::Refused) as u32;
    }
    assert!(tcp_refused >= 20, "tcp refused {tcp_refused}");

    let st = server
        .resolver
        .ratelimit()
        .status(&server.resolver.config().ratelimit, 10);
    assert_eq!(st["clients"][0]["client"], "127.0.0.2", "{st}");
    assert!(st["clients"][0]["limited"].as_u64().unwrap() >= 170);
    assert_eq!(
        st["clients"].as_array().unwrap().len(),
        1,
        "only the flooder: {st}"
    );
    let metrics = warren::metrics::global().render(Some(&server.resolver), &[], "h", 0);
    assert!(
        metrics.contains("warren_ratelimit_client_limited_total{client=\"127.0.0.2\"}"),
        "{metrics}"
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncate_action_sets_tc_and_drop_sends_nothing() {
    let (server, addr) = start(r#""ratelimit": { "enabled": true, "qps": 1, "burst": 2, "exempt": [], "action": "truncate", "limit_private": true }"#, "rl-tc").await;
    let r = flood("127.0.0.4", addr, 10).await;
    assert_eq!(r.len(), 10);
    assert_eq!(
        r.iter()
            .filter(|m| m.metadata.truncation && m.answers.is_empty())
            .count(),
        8
    );
    server.shutdown().await;

    let (server, addr) = start(r#""ratelimit": { "enabled": true, "qps": 1, "burst": 2, "exempt": [], "action": "drop", "limit_private": true }"#, "rl-drop").await;
    assert_eq!(flood("127.0.0.5", addr, 10).await.len(), 2);
    server.shutdown().await;
}

#[tokio::test]
async fn default_config_skips_lan_clients() {
    let cfg = Config::default();
    assert!(
        !cfg.ratelimit.enabled
            && cfg.ratelimit.qps == 200.0
            && cfg.ratelimit.burst == 400.0
            && !cfg.ratelimit.limit_private
    );
    // Enabled with a tight budget, but loopback/LAN clients are not limited by default.
    let (server, addr) = start(
        r#""ratelimit": { "enabled": true, "qps": 1, "burst": 1 }"#,
        "rl-default",
    )
    .await;
    assert_eq!(flood("127.0.0.1", addr, 50).await.len(), 50);
    assert_eq!(flood("127.0.0.6", addr, 50).await.len(), 50);
    assert_eq!(server.resolver.ratelimit().tracked(), 0);
    server.shutdown().await;
}

/// Mock upstream: `validating` sets AD on good names and SERVFAILs `dnssec-failed.org`;
/// otherwise it answers everything NOERROR without AD (like a non-validating forwarder).
async fn mock_upstream(validating: bool) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let q = Message::from_vec(&buf[..n]).unwrap();
            assert!(
                q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
                "probe must set DO"
            );
            let mut r = Message::response(q.metadata.id, OpCode::Query);
            r.metadata.recursion_available = true;
            let query = q.queries[0].clone();
            r.add_query(query.clone());
            let bad = query.name.to_ascii().starts_with("dnssec-failed.");
            if validating && bad {
                r.metadata.response_code = ResponseCode::ServFail;
            } else {
                r.metadata.authentic_data = validating;
                r.add_answer(Record::from_rdata(
                    query.name.clone(),
                    60,
                    RData::A(A("192.0.2.1".parse().unwrap())),
                ));
            }
            sock.send_to(&r.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

#[tokio::test]
async fn dnssec_check_against_mock_upstreams() {
    let good = Upstream::parse(&format!("udp://{}", mock_upstream(true).await)).unwrap();
    let bad = Upstream::parse(&format!("udp://{}", mock_upstream(false).await)).unwrap();
    // Nothing listens on port 9: unknown.
    let dead = Upstream::parse("udp://127.0.0.1:9").unwrap();
    let cfg = DnssecCheckConfig {
        timeout_ms: 300,
        ..Default::default()
    };
    dnssec::check_all(&[good.clone(), bad.clone(), dead.clone()], &cfg).await;
    let g = dnssec::status(&good.label());
    assert_eq!(g.validates, Some(true), "{g:?}");
    assert!(g.checked_at.is_some());
    let b = dnssec::status(&bad.label());
    assert_eq!(b.validates, Some(false), "{b:?}");
    assert!(
        b.detail.contains("no AD") && b.detail.contains("instead of SERVFAIL"),
        "{}",
        b.detail
    );
    assert!(!b.regressed, "never validated, so not a regression");
    assert_eq!(dnssec::status(&dead.label()).validates, None);

    let mut o = String::new();
    dnssec::render(&mut o);
    assert!(
        o.contains(&format!(
            "warren_upstream_dnssec_validates{{upstream=\"{}\"}} 1",
            good.label()
        )),
        "{o}"
    );
    assert!(
        o.contains(&format!(
            "warren_upstream_dnssec_validates{{upstream=\"{}\"}} 0",
            bad.label()
        )),
        "{o}"
    );
}

#[tokio::test]
async fn dnssec_regression_is_flagged() {
    // Same address flips from validating to not: bind a validating mock, check, then swap.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let validating = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let v = validating.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let q = Message::from_vec(&buf[..n]).unwrap();
            let mut r = Message::response(q.metadata.id, OpCode::Query);
            r.add_query(q.queries[0].clone());
            let ok = v.load(std::sync::atomic::Ordering::SeqCst);
            if ok && q.queries[0].name.to_ascii().starts_with("dnssec-failed.") {
                r.metadata.response_code = ResponseCode::ServFail;
            } else {
                r.metadata.authentic_data = ok;
            }
            sock.send_to(&r.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let u = Upstream::parse(&format!("udp://{addr}")).unwrap();
    let cfg = DnssecCheckConfig {
        timeout_ms: 500,
        ..Default::default()
    };
    dnssec::check_all(std::slice::from_ref(&u), &cfg).await;
    assert_eq!(dnssec::status(&u.label()).validates, Some(true));
    validating.store(false, std::sync::atomic::Ordering::SeqCst);
    dnssec::check_all(std::slice::from_ref(&u), &cfg).await;
    let st = dnssec::status(&u.label());
    assert!(st.validates == Some(false) && st.regressed, "{st:?}");
}
