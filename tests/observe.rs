//! Observability e2e: compare authenticated diagnostics and public scrapes on a real server.

use std::collections::BTreeMap;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use warren::config::Config;

const READER: &str = "observe-reader-token";

#[derive(Deserialize)]
struct Diagnostics {
    upstream: Upstream,
    cache: Cache,
}

#[derive(Deserialize)]
struct Upstream {
    failures: BTreeMap<String, u64>,
    recursive: BTreeMap<String, u64>,
    efficiency: Vec<Efficiency>,
}

#[derive(Deserialize)]
struct Efficiency {
    upstream: String,
    attempts: u64,
    wins: u64,
    win_ms: f64,
}

#[derive(Deserialize)]
struct Cache {
    fresh: u64,
    stale: u64,
    misses: u64,
    stale_age: Vec<Bucket>,
    stale_age_sum_secs: u64,
    refresh_ok: u64,
    refresh_failed: u64,
    predictive_prefetch: u64,
    predictive_hits: u64,
    predictive_unused: u64,
    top_stale: Vec<StaleName>,
}

#[derive(Deserialize)]
struct Bucket {
    le_secs: Option<u64>,
    count: u64,
}

#[derive(Deserialize)]
struct StaleName {
    name: String,
    count: u64,
}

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
            let name = q.name.to_ascii();
            if name == "fail.example." {
                resp.metadata.response_code = ResponseCode::ServFail;
            } else {
                let ttl = if name == "private-stale.example." {
                    1
                } else {
                    120
                };
                resp.add_answer(Record::from_rdata(
                    q.name,
                    ttl,
                    RData::A(A("93.184.216.34".parse().unwrap())),
                ));
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    addr
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

async fn query(dns: std::net::SocketAddr, name: &str) -> ResponseCode {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    sock.send_to(&req.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap().metadata.response_code
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_endpoint_scrape() {
    let up = fake_upstream().await;
    let dir = std::env::temp_dir().join(format!("warren-obs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("bl.txt"), "ads.example\n").unwrap();
    std::fs::write(dir.join("reader.token"), READER).unwrap();
    let text = format!(
        r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://{up}"], "dnssec_check": {{ "enabled": false }} }},
  "api": {{ "tokens": [{{ "name": "viewer", "role": "read", "secret": {{ "file": "reader.token" }} }}] }},
  "querylog": {{ "enabled": true }},
  "cache": {{ "min_ttl": 0, "prefetch_secs": 0 }},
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
    let server = warren::server::start(cfg, Some(dir.join("config.jsonc")))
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

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let url = format!("http://{http}/api/v1/resolution-diagnostics");
    assert_eq!(client.get(&url).send().await.unwrap().status(), 401);

    // Expire a real entry, then wait for its asynchronous refresh to finish.
    let stale = "private-stale.example.";
    assert_eq!(query(dns, stale).await, ResponseCode::NoError);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(query(dns, stale).await, ResponseCode::NoError);
    assert_eq!(query(dns, "fail.example.").await, ResponseCode::ServFail);
    let Diagnostics { upstream, cache } = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let resp = client.get(&url).bearer_auth(READER).send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let d: Diagnostics = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
            if d.cache.refresh_ok > 0 {
                break d;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!((cache.fresh, cache.stale, cache.misses), (1, 1, 3));
    assert_eq!((cache.refresh_ok, cache.refresh_failed), (1, 0));
    assert_eq!(
        (
            cache.predictive_prefetch,
            cache.predictive_hits,
            cache.predictive_unused
        ),
        (0, 0, 0)
    );
    assert_eq!(cache.top_stale[0].name, "private-stale.example");
    assert_eq!(cache.top_stale[0].count, 1);
    assert_eq!(upstream.failures["returned"], 1);
    assert_eq!(upstream.recursive["timeout"], 0);
    let row = &upstream.efficiency[0];
    assert_eq!(row.upstream, format!("udp://{up}"));
    assert_eq!((row.attempts, row.wins), (4, 3));
    assert!(row.win_ms > 0.0);

    let m = http_get(http, "/metrics").await;
    assert!(!m.contains("private-stale") && !m.contains(READER));
    let sample = |key: &str| -> f64 {
        m.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("missing {key}"))
            .parse()
            .unwrap()
    };
    assert!(m.contains("# TYPE warren_cache_stale_age_seconds histogram\n"));
    assert!(cache.stale_age_sum_secs > 0);
    assert_eq!(cache.stale_age.last().unwrap().le_secs, None);
    for bucket in cache.stale_age {
        let le = bucket
            .le_secs
            .map_or_else(|| "+Inf".to_string(), |n| n.to_string());
        assert_eq!(
            bucket.count,
            u64::from(bucket.le_secs.is_none_or(|n| n >= cache.stale_age_sum_secs))
        );
        assert_eq!(
            sample(&format!(
                r#"warren_cache_stale_age_seconds_bucket{{le="{le}"}}"#
            )),
            bucket.count as f64
        );
    }
    assert_eq!(
        sample("warren_cache_stale_age_seconds_sum"),
        cache.stale_age_sum_secs as f64
    );
    assert_eq!(sample("warren_cache_stale_age_seconds_count"), 1.0);
    assert_eq!(sample(r#"warren_cache_refresh_total{result="ok"}"#), 1.0);
    assert_eq!(
        sample(r#"warren_cache_refresh_total{result="failed"}"#),
        0.0
    );
    assert_eq!(sample("warren_cache_predictive_unused_total"), 0.0);
    assert_eq!(
        sample(r#"warren_recursive_failures_total{reason="timeout"}"#),
        0.0
    );
    assert_eq!(sample(r#"warren_servfail_total{reason="returned"}"#), 1.0);
    let endpoint = |metric: &str| {
        sample(&format!(
            r#"warren_upstream_{metric}{{upstream="udp://{up}"}}"#
        ))
    };
    assert_eq!(endpoint("attempts_total"), 4.0);
    assert_eq!(endpoint("wins_total"), 3.0);
    assert!((endpoint("win_latency_seconds") * 1000.0 - row.win_ms).abs() < 1e-9);

    server.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}
