//! End-to-end tests: start the server on random ports, send real DNS queries.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::json;
use tokio::net::UdpSocket;
use warren::config::Config;
use warren::server::Server;

/// Fake upstream: answers every A query with a fixed IP; `private.test` gets 10.0.0.5.
async fn fake_upstream(answer: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            c.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_available = true;
            let q = req.queries[0].clone();
            let qn = q.name.to_ascii();
            let ip = if qn.starts_with("private.") {
                "10.0.0.5"
            } else if qn.starts_with("badip.") {
                "6.6.6.6"
            } else {
                answer
            };
            resp.add_query(q.clone());
            // `cloak.*`: CNAME chain whose second hop is on the blocklist.
            let mut owner = q.name.clone();
            if qn.starts_with("cloak.") {
                for t in ["edge.cdn-cloak.example.", "x.tracker.example."] {
                    let t = Name::from_ascii(t).unwrap();
                    resp.add_answer(Record::from_rdata(
                        owner.clone(),
                        120,
                        RData::CNAME(hickory_proto::rr::rdata::CNAME(t.clone())),
                    ));
                    owner = t;
                }
            }
            if q.query_type == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    owner,
                    120,
                    RData::A(A(ip.parse().unwrap())),
                ));
            }
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    (addr, count)
}

struct Harness {
    server: Arc<Server>,
    dir: PathBuf,
    socket: PathBuf,
    upstream_hits: Arc<AtomicUsize>,
}

#[tokio::test]
async fn imported_adguard_routes_select_the_correct_dns_peer() {
    let (default, d) = fake_upstream("93.184.216.34").await;
    let (private, p) = fake_upstream("93.184.216.35").await;
    let dir = std::env::temp_dir().join(format!(
        "warren-routes-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("upstreams.txt");
    std::fs::write(&file, format!("# defaults\n{default}\n[/corp.example/alt.example/]{private} udp://{private}\n[/public.corp.example/]#\n[/*.dev.example/]{private}\n[//]{private}\n")).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .arg("import-adguard-upstreams")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut cfg =
        Config::from_jsonc(std::str::from_utf8(&output.stdout).unwrap(), "CLI output").unwrap();
    assert_eq!(
        cfg.forwarders
            .iter()
            .find(|f| f.zone == "alt.example")
            .unwrap()
            .servers
            .len(),
        2
    );
    cfg.forwarders.push(
        serde_json::from_value(json!({"zone":"native.example","servers":[private.to_string()]}))
            .unwrap(),
    );
    cfg.server.listen = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.server.http_listen = None;
    cfg.server.control_socket = dir.join("control.sock");
    cfg.server.state_dir = dir.clone();
    let server = warren::server::start(cfg, None).await.unwrap();
    let harness = Harness {
        server,
        dir: dir.clone(),
        socket: dir.join("control.sock"),
        upstream_hits: d.clone(),
    };
    use RecordType::{A, DS};
    for (name, qt, private) in [
        ("corp.example", A, true),
        ("x.alt.example", A, true),
        ("x.public.corp.example", A, false),
        ("dev.example", A, false),
        ("x.y.dev.example", A, true),
        ("printer", A, true),
        ("other.example", A, false),
        ("x.dev.example", DS, false),
        ("public.corp.example", DS, true),
        ("native.example", DS, true),
    ] {
        let before = (d.load(Ordering::SeqCst), p.load(Ordering::SeqCst));
        let resp = harness.query_from("127.0.0.1", name, qt).await.unwrap();
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "{name}/{qt}"
        );
        assert_eq!(
            (
                d.load(Ordering::SeqCst) > before.0,
                p.load(Ordering::SeqCst) > before.1
            ),
            (!private, private),
            "{name}/{qt}"
        );
    }
    harness.server.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}

impl Harness {
    async fn start(extra: &str) -> Self {
        let (up, upstream_hits) = fake_upstream("93.184.216.34").await;
        let (lan, _) = fake_upstream("192.168.0.10").await;
        let dir = std::env::temp_dir().join(format!(
            "warren-it-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("blocklist.txt"),
            "*.ads.example\n||tracker.example^\n",
        )
        .unwrap();
        let socket = dir.join("control.sock");
        let text = format!(
            r#"// e2e harness config
{{
  "$schema": "./warren.schema.json",
  "server": {{
    "listen": ["127.0.0.1:0"],
    "http_listen": "127.0.0.1:0",
    "control_socket": "{sock}",
    "state_dir": "{dir}",
  }},
  "upstream": {{ "servers": ["udp://{up}"], "timeout_ms": 1000 }},
  "cache": {{ "min_ttl": 0 }},
  "rewrites": [
    {{ "name": "*.asdf.cafe", "answer": "192.168.0.229" }},
    {{ "name": "pangolin.asdf.cafe", "action": "upstream" }},
  ],
  "forwarders": [{{ "zone": "lan", "servers": ["udp://{lan}"] }}],
  "blocking": {{
    "lists": {{ "test": {{ "path": "{dir}/blocklist.txt" }} }},
    "groups": [
      {{ "name": "default-lan", "clients": ["127.0.0.0/8"], "lists": ["test"], "allow": ["ok.ads.example"], "block_ips": ["6.6.6.0/24"] }},
      {{ "name": "nocname", "clients": ["127.0.0.50/32"], "lists": ["test"], "cname_inspection": false }},
      {{ "name": "kids", "clients": ["127.0.0.60/32"], "services": ["tiktok"], "schedules": [{{ "name": "always", "start": "00:00", "end": "00:00", "services": ["youtube"] }}] }},
      {{ "name": "iot", "clients": ["127.0.0.40/32"], "block": ["blocked-for-iot.example"] }},
    ],
  }},
  {extra}
}}
"#,
            sock = socket.display(),
            dir = dir.display(),
        );
        std::fs::write(dir.join("config.jsonc"), text).unwrap();
        let cfg = Config::load(&dir.join("config.jsonc")).unwrap();
        let server = warren::server::start(cfg, Some(dir.join("config.jsonc")))
            .await
            .unwrap();
        Self {
            server,
            dir,
            socket,
            upstream_hits,
        }
    }

    fn dns(&self) -> SocketAddr {
        self.server.dns_addrs[0]
    }

    async fn query_from(&self, src: &str, name: &str, qtype: RecordType) -> Option<Message> {
        let sock = UdpSocket::bind(format!("{src}:0")).await.unwrap();
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        sock.send_to(&req.to_vec().unwrap(), self.dns())
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.metadata.id, req.metadata.id);
        Some(resp)
    }

    async fn query(&self, name: &str) -> Message {
        self.query_from("127.0.0.1", name, RecordType::A)
            .await
            .expect("no response")
    }

    async fn stop(self) {
        self.server.shutdown().await;
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

fn rand_suffix() -> u64 {
    static N: AtomicUsize = AtomicUsize::new(0);
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64
        + N.fetch_add(1, Ordering::SeqCst) as u64
}

fn ips(m: &Message) -> Vec<IpAddr> {
    m.answers.iter().filter_map(|r| r.data.ip_addr()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_wildcard_answers_locally() {
    let h = Harness::start("").await;
    let r = h.query("app.asdf.cafe.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ips(&r), vec!["192.168.0.229".parse::<IpAddr>().unwrap()]);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_upstream_override_goes_upstream() {
    let h = Harness::start("").await;
    let r = h.query("pangolin.asdf.cafe.").await;
    assert_eq!(ips(&r), vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_lists_allow_and_groups() {
    let h = Harness::start(r#""acl": { "allow": ["127.0.0.0/8"] },"#).await;
    let r = h.query("x.ads.example.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(r.authorities[0].ttl, 30);
    assert_eq!(
        h.query("tracker.example.").await.metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        h.query("ok.ads.example.").await.metadata.response_code,
        ResponseCode::NoError
    );
    // iot group: list not applied, own block entry applied.
    let iot = h
        .query_from("127.0.0.40", "x.ads.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(iot.metadata.response_code, ResponseCode::NoError);
    let iot = h
        .query_from("127.0.0.40", "a.blocked-for-iot.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(iot.metadata.response_code, ResponseCode::NXDomain);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_and_conditional_forwarder_and_rebinding() {
    let h = Harness::start("").await;
    h.query("example.com.").await;
    h.query("example.com.").await;
    assert_eq!(
        h.upstream_hits.load(Ordering::SeqCst),
        1,
        "second query served from cache"
    );
    // `.lan` goes to the LAN forwarder and keeps its private answer.
    assert_eq!(
        ips(&h.query("nas.lan.").await),
        vec!["192.168.0.10".parse::<IpAddr>().unwrap()]
    );
    // Public name resolving to a private IP is stripped.
    assert!(ips(&h.query("private.evil.example.").await).is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_queries_and_acl_are_dropped() {
    let h = Harness::start(r#""acl": { "allow": ["127.0.0.1/32"] },"#).await;
    // Readiness: poll until an allowed query is answered, so a drop below means
    // "dropped by policy" and not "server not yet serving / slow runner".
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while h
        .query_from("127.0.0.1", "app.asdf.cafe.", RecordType::A)
        .await
        .is_none()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "server never answered allowed query"
        );
    }
    assert!(
        h.query_from("127.0.0.1", "example.com.", RecordType::ANY)
            .await
            .is_none()
    );
    assert!(
        h.query_from("127.0.0.2", "example.com.", RecordType::A)
            .await
            .is_none()
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_over_control_socket_and_health() {
    let h = Harness::start("").await;
    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "app.asdf.cafe", "client": "127.0.0.1"}),
    )
    .await
    .unwrap();
    assert_eq!(v["decided_by"], "rewrite");
    assert_eq!(
        v["steps"].as_array().unwrap().last().unwrap()["rule"],
        "static:*.asdf.cafe"
    );
    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "x.ads.example", "client": "127.0.0.1"}),
    )
    .await
    .unwrap();
    assert_eq!(v["decided_by"], "blocking");
    assert_eq!(v["group"], "default-lan");
    assert_eq!(v["rcode"], "Non-Existent Domain");
    let v = warren::control::call(&h.socket, "explain", json!({"name": "pangolin.asdf.cafe"}))
        .await
        .unwrap();
    assert_eq!(v["decided_by"], "upstream");

    let stats = warren::control::call(&h.socket, "stats", json!(null))
        .await
        .unwrap();
    assert_eq!(stats["lists"][0]["entries"], 2);

    // CLI binary end-to-end.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .args([
            "--socket",
            h.socket.to_str().unwrap(),
            "--json",
            "explain",
            "app.asdf.cafe",
            "--client",
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["decided_by"], "rewrite");

    // /health
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(h.server.http_addr.unwrap())
        .await
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    s.read_to_string(&mut body).await.unwrap();
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.contains("\"ok\""));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_queries_work() {
    let h = Harness::start("").await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(h.dns()).await.unwrap();
    let mut req = Message::query();
    req.add_query(Query::query(
        Name::from_ascii("app.asdf.cafe.").unwrap(),
        RecordType::A,
    ));
    let b = req.to_vec().unwrap();
    s.write_all(&(b.len() as u16).to_be_bytes()).await.unwrap();
    s.write_all(&b).await.unwrap();
    let len = s.read_u16().await.unwrap();
    let mut buf = vec![0u8; len as usize];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(
        ips(&Message::from_vec(&buf).unwrap()),
        vec!["192.168.0.229".parse::<IpAddr>().unwrap()]
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_and_cache_persistence() {
    let h = Harness::start("").await;
    h.query("example.com.").await;
    // Change rewrites on disk, reload via control socket.
    let path = h.dir.join("config.jsonc");
    let cfg = std::fs::read_to_string(&path)
        .unwrap()
        .replace("192.168.0.229", "192.168.0.230");
    std::fs::write(&path, cfg).unwrap();
    warren::control::call(&h.socket, "reload", json!(null))
        .await
        .unwrap();
    assert_eq!(
        ips(&h.query("app.asdf.cafe.").await),
        vec!["192.168.0.230".parse::<IpAddr>().unwrap()]
    );

    let dir = h.dir.clone();
    h.server.shutdown().await;
    assert!(dir.join("cache.bin").exists());
    let cfg = Config::load(&path).unwrap();
    let c = warren::cache::Cache::new(&cfg.cache);
    assert!(
        c.load_with_policy(
            &dir.join("cache.bin"),
            warren::pipeline::cache_policy_hash(&cfg),
        )
        .unwrap()
            >= 1
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn example_config_validates() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/config.jsonc");
    let cfg = Config::load(&p).unwrap();
    assert!(cfg.rewrites.iter().any(|r| r.name == "*.asdf.cafe"));
    assert_eq!(cfg.blocking.groups.len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cname_uncloaking_and_answer_ips_per_group() {
    let h = Harness::start(r#""acl": { "allow": ["127.0.0.0/8"] },"#).await;
    // default-lan: second CNAME hop x.tracker.example is listed.
    let r = h.query("cloak.site.example.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    // Same upstream answer is cached once; other groups still get it.
    let iot = h
        .query_from("127.0.0.40", "cloak.site.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(iot.metadata.response_code, ResponseCode::NoError);
    assert_eq!(iot.answers.len(), 3);
    let nc = h
        .query_from("127.0.0.50", "cloak.site.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(nc.metadata.response_code, ResponseCode::NoError);
    // Cache hit is still blocked for default-lan.
    assert_eq!(
        h.query("cloak.site.example.").await.metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);

    // Answer-IP blocking.
    assert_eq!(
        h.query("badip.example.").await.metadata.response_code,
        ResponseCode::NXDomain
    );
    let iot = h
        .query_from("127.0.0.40", "badip.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(ips(&iot), vec!["6.6.6.6".parse::<IpAddr>().unwrap()]);

    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "cloak.site.example", "client": "127.0.0.1"}),
    )
    .await
    .unwrap();
    assert_eq!(v["decided_by"], "blocking");
    let last = v["steps"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["decision"], "cname");
    assert_eq!(last["rule"], "tracker.example");
    assert!(
        last["detail"]
            .as_str()
            .unwrap()
            .contains("cname hop 2 x.tracker.example"),
        "{last}"
    );
    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "badip.example", "client": "127.0.0.1"}),
    )
    .await
    .unwrap();
    assert_eq!(
        v["steps"].as_array().unwrap().last().unwrap()["decision"],
        "ip"
    );
    assert_eq!(
        v["steps"].as_array().unwrap().last().unwrap()["rule"],
        "6.6.6.0/24"
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn services_and_active_schedule_in_explain() {
    let h = Harness::start(r#""acl": { "allow": ["127.0.0.0/8"] },"#).await;
    let r = h
        .query_from("127.0.0.60", "www.tiktok.com.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    let r = h
        .query_from("127.0.0.60", "m.youtube.com.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(
        h.query("m.youtube.com.").await.metadata.response_code,
        ResponseCode::NoError
    );
    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "m.youtube.com", "client": "127.0.0.60"}),
    )
    .await
    .unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s["decision"] == "schedule" && s["rule"] == "always"),
        "{v}"
    );
    assert_eq!(
        steps.last().unwrap()["detail"],
        "schedule:always block (group kids)"
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_horizon_views() {
    let h = Harness::start(r#""acl": { "allow": ["127.0.0.0/8"] },"#).await;
    // Second fragment in a config directory: arrays append to the harness config.
    let cdir = h.dir.join("conf.d");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::copy(h.dir.join("config.jsonc"), cdir.join("00-base.jsonc")).unwrap();
    std::fs::write(
        cdir.join("10-views.jsonc"),
        r#"{
  "views": [ { "name": "lan", "clients": ["127.0.0.1/32"] }, { "name": "tailnet", "clients": ["127.0.0.2/32"] } ],
  "rewrites": [
    { "name": "jf.views.test", "answers": { "lan": "192.168.0.229", "tailnet": "100.64.0.5", "default": "203.0.113.1" } },
    { "name": "lan-only.views.test", "answer": "10.1.1.1", "views": ["lan"] },
  ],
}"#,
    )
    .unwrap();
    let cfg = Config::load(&cdir).unwrap();
    h.server.resolver.reload(&cfg).unwrap();
    let a = |m: Message| ips(&m).iter().map(|i| i.to_string()).collect::<Vec<_>>();
    assert_eq!(
        a(h.query_from("127.0.0.1", "jf.views.test.", RecordType::A)
            .await
            .unwrap()),
        ["192.168.0.229"]
    );
    assert_eq!(
        a(h.query_from("127.0.0.2", "jf.views.test.", RecordType::A)
            .await
            .unwrap()),
        ["100.64.0.5"]
    );
    assert_eq!(
        a(h.query_from("127.0.0.3", "jf.views.test.", RecordType::A)
            .await
            .unwrap()),
        ["203.0.113.1"]
    );
    assert_eq!(
        a(
            h.query_from("127.0.0.1", "lan-only.views.test.", RecordType::A)
                .await
                .unwrap()
        ),
        ["10.1.1.1"]
    );
    // Not in lan: goes upstream (fake upstream answer).
    assert_eq!(
        a(
            h.query_from("127.0.0.2", "lan-only.views.test.", RecordType::A)
                .await
                .unwrap()
        ),
        ["93.184.216.34"]
    );
    // Rewrite answers are never cached, so the view order cannot leak answers.
    assert_eq!(
        a(h.query_from("127.0.0.1", "jf.views.test.", RecordType::A)
            .await
            .unwrap()),
        ["192.168.0.229"]
    );
    let v = warren::control::call(
        &h.socket,
        "explain",
        json!({"name": "jf.views.test", "client": "127.0.0.2"}),
    )
    .await
    .unwrap();
    let steps = v["steps"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s["decision"] == "view" && s["rule"] == "tailnet"),
        "{v}"
    );
    assert_eq!(steps.last().unwrap()["detail"], "100.64.0.5 (view tailnet)");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_dedupe_suppresses_covered_provider_rules() {
    use warren::rewrite::{RewriteRule, RewriteTarget, ViewSpec};
    let h = Harness::start("").await;
    let rule = |p: &str, ip: &str| RewriteRule {
        pattern: p.into(),
        target: RewriteTarget::Answer {
            ips: vec![ip.parse().unwrap()],
            ttl: 300,
        },
        view: ViewSpec::default(),
    };
    let store = h.server.resolver.rewrites().clone();
    store.sink("docker").publish(vec![
        rule("app.asdf.cafe", "192.168.0.229"),
        rule("db.asdf.cafe", "192.168.0.50"),
    ]);
    store
        .sink("pangolin")
        .publish(vec![rule("svc.asdf.cafe", "192.168.0.229")]);
    let a229 = vec!["192.168.0.229".parse::<IpAddr>().unwrap()];
    let a50 = vec!["192.168.0.50".parse::<IpAddr>().unwrap()];

    // Answers are exactly what they would be without dedupe.
    assert_eq!(ips(&h.query("app.asdf.cafe.").await), a229);
    assert_eq!(ips(&h.query("svc.asdf.cafe.").await), a229);
    assert_eq!(ips(&h.query("db.asdf.cafe.").await), a50);
    assert_eq!(h.query("app.asdf.cafe.").await.answers[0].ttl, 300);

    let st = warren::control::call(&h.socket, "stats", json!(null))
        .await
        .unwrap();
    assert_eq!(st["rewrites_suppressed_redundant"], 2);
    assert_eq!(
        st["rewrites_suppressed_by_provider"],
        json!({"docker": 1, "pangolin": 1})
    );

    let ex = warren::control::call(&h.socket, "explain", json!({"name": "app.asdf.cafe"}))
        .await
        .unwrap();
    let steps = ex["steps"].as_array().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s["decision"] == "answer" && s["rule"] == "static:*.asdf.cafe"),
        "{ex}"
    );
    assert!(
        steps.iter().any(|s| s["decision"] == "suppressed"
            && s["rule"] == "docker:app.asdf.cafe"
            && s["detail"].as_str().unwrap().contains("*.asdf.cafe")),
        "{ex}"
    );

    // Remove the wildcard: the suppressed rules answer again.
    let path = h.dir.join("config.jsonc");
    let cfg = std::fs::read_to_string(&path).unwrap().replace(
        r#"{ "name": "*.asdf.cafe", "answer": "192.168.0.229" },"#,
        "",
    );
    std::fs::write(&path, cfg).unwrap();
    warren::control::call(&h.socket, "reload", json!(null))
        .await
        .unwrap();
    let st = warren::control::call(&h.socket, "stats", json!(null))
        .await
        .unwrap();
    assert_eq!(st["rewrites_suppressed_redundant"], 0);
    assert_eq!(ips(&h.query("app.asdf.cafe.").await), a229);
    assert_eq!(ips(&h.query("svc.asdf.cafe.").await), a229);
    let ex = warren::control::call(&h.socket, "explain", json!({"name": "app.asdf.cafe"}))
        .await
        .unwrap();
    assert!(
        ex["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["rule"] == "docker:app.asdf.cafe" && s["decision"] == "answer"),
        "{ex}"
    );
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    h.stop().await;
}

/// `search_leaks.answer`: `<public fqdn>.<suffix>` gets a local NXDOMAIN with `negative_ttl`;
/// real local names under the suffix still go to the forwarder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_leaks_answered_locally_when_enabled() {
    let h = Harness::start(
        r#""search_leaks": { "suffixes": ["lan"], "answer": true, "negative_ttl": 7200 },"#,
    )
    .await;
    let r = h.query("o4507249693229056.ingest.us.sentry.io.lan.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(r.authorities[0].ttl, 7200);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    let v = warren::control::call(&h.socket, "explain", json!({"name": "www.google.com.lan"}))
        .await
        .unwrap();
    assert_eq!(v["decided_by"], "rewrite", "{v}");
    assert!(
        v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["rule"] == "search_leak:lan"),
        "{v}"
    );
    // A real LAN name is forwarded as before.
    let r = h.query("printer.lan.").await;
    assert_eq!(ips(&r), vec!["192.168.0.10".parse::<IpAddr>().unwrap()]);
    h.stop().await;
}
