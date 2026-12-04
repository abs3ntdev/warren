//! Real resolver with loopback DNS peers; record which queries cross each tier.
use std::sync::{Arc, Mutex};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use tokio::net::UdpSocket;
use warren::{config::Config, pipeline::Resolver, upstream::score};

async fn peer(fallback: bool) -> (String, Arc<Mutex<Vec<String>>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let label = format!("udp://{}", socket.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, addr)) = socket.recv_from(&mut buf).await {
            let req = Message::from_vec(&buf[..n]).unwrap();
            let q = req.queries[0].clone();
            let name = q.name.to_ascii();
            log.lock().unwrap().push(name.clone());
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.add_query(q.clone());
            if fallback {
                resp.add_answer(Record::from_rdata(
                    q.name,
                    600,
                    RData::A(A("93.184.216.34".parse().unwrap())),
                ));
            } else if name.starts_with("missing.") {
                resp.metadata.response_code = ResponseCode::NXDomain;
            } else if !name.starts_with("nodata.") {
                continue; // Deliberate timeout, also on the private forwarder.
            }
            socket.send_to(&resp.to_vec().unwrap(), addr).await.unwrap();
        }
    });
    (label, seen)
}

async fn ask(resolver: &Resolver, name: &str) -> Message {
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    resolver
        .handle([127, 0, 0, 1].into(), &req)
        .await
        .0
        .into_message()
        .unwrap()
}

#[tokio::test]
async fn timeout_uses_scored_cached_fallback_but_negative_and_private_queries_never_do() {
    let (primary, primary_log) = peer(false).await;
    let (private, private_log) = peer(false).await;
    let (backup, backup_log) = peer(true).await;
    let mut cfg = Config::default();
    cfg.blocking.enabled = false;
    cfg.upstream.timeout_ms = 150;
    cfg.upstream.servers = vec![primary];
    cfg.upstream.fallback_servers = vec![backup.clone()];
    cfg.forwarders =
        serde_json::from_value(serde_json::json!([{"zone":"private.test", "servers":[private]}]))
            .unwrap();
    let resolver = Resolver::new(&cfg).unwrap();
    for _ in 0..2 {
        let resp = ask(&resolver, "retry.test.").await;
        assert_eq!(
            resp.answers[0].data.ip_addr().unwrap().to_string(),
            "93.184.216.34"
        );
    }
    for (name, rcode) in [
        ("missing.test.", ResponseCode::NXDomain),
        ("nodata.test.", ResponseCode::NoError),
        ("hidden.private.test.", ResponseCode::ServFail),
    ] {
        let resp = ask(&resolver, name).await;
        assert_eq!(resp.metadata.response_code, rcode, "{name}");
        assert!(resp.answers.is_empty());
    }
    assert_eq!(
        *primary_log.lock().unwrap(),
        ["retry.test.", "missing.test.", "nodata.test."]
    );
    assert_eq!(*backup_log.lock().unwrap(), ["retry.test."]);
    assert_eq!(*private_log.lock().unwrap(), ["hidden.private.test."]);
    assert_eq!(score::board().rows(&[backup])[0].queries, 1);
}
