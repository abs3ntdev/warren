//! Observability e2e: scrape `/metrics` and `/health` from a real server.

use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use warren::config::Config;
use warren::server::Server;

async fn fake_upstream() -> std::net::SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            let q = req.queries[0].clone();
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name.clone(),
                120,
                RData::A(A("93.184.216.34".parse().unwrap())),
            ));
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

async fn query(dns: std::net::SocketAddr, name: &str) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    sock.send_to(&req.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 4096];
    tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_endpoint_scrape() {
    let up = fake_upstream().await;
    let dir = std::env::temp_dir().join(format!("warren-obs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("bl.txt"), "ads.example\n").unwrap();
    let text = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://{up}"] }},
  "rewrites": [{{ "name": "app.asdf.cafe", "answer": "192.168.0.229" }}],
  "blocking": {{
    "lists": {{ "bl": {{ "path": "{d}/bl.txt" }} }},
    "groups": [{{ "name": "lan", "clients": ["127.0.0.0/8"], "lists": ["bl"] }}],
  }},
}}
"#,
        d = dir.display()
    );
    std::fs::write(dir.join("config.jsonc"), text).unwrap();
    let cfg = Config::load(&dir.join("config.jsonc")).unwrap();
    let server = Server::start(cfg, Some(dir.join("config.jsonc")))
        .await
        .unwrap();
    let dns = server.dns_addrs[0];
    query(dns, "app.asdf.cafe.").await;
    query(dns, "x.ads.example.").await;
    query(dns, "example.com.").await;
    query(dns, "example.com.").await;

    let http = server.http_addr.unwrap();
    let m = http_get(http, "/metrics").await;
    assert!(m.starts_with("HTTP/1.1 200"), "{m}");
    assert!(m.contains("Content-Type: text/plain; version=0.0.4"));
    for needle in [
        r#"warren_queries_total{stage="rewrite",action="answer",group="lan",qtype="A"} 1"#,
        r#"warren_queries_total{stage="blocking",action="nxdomain",group="lan",qtype="A"} 1"#,
        r#"warren_queries_total{stage="cache",action="hit",group="lan",qtype="A"} 1"#,
        r#"warren_cache_requests_total{result="miss"} 1"#,
        r#"warren_cache_requests_total{result="hit"} 1"#,
        r#"warren_blocklist_entries{list="bl"} 1"#,
        &format!(r#"warren_upstream_duration_seconds_count{{upstream="udp://{up}"}}"#),
        "# TYPE warren_query_duration_seconds histogram",
        r#"warren_query_duration_seconds_bucket{le="+Inf"}"#,
    ] {
        assert!(m.contains(needle), "missing {needle}\n{m}");
    }
    // Every sample line parses as `name{labels} value`.
    for line in m
        .split("\r\n\r\n")
        .nth(1)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let v = line.rsplit(' ').next().unwrap();
        assert!(v.parse::<f64>().is_ok(), "bad sample {line}");
    }

    let h = http_get(http, "/health").await;
    let body: serde_json::Value =
        serde_json::from_str(h.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body["config_hash"].as_str().unwrap(),
        warren::cluster::config_hash(&server.resolver.config())
    );

    server.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}
