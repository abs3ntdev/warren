//! End-to-end integration tests for authoritative DNS zones (Primary, Secondary, Stub,
//! RFC 2136 dynamic UPDATE, TSIG, AXFR/IXFR, NOTIFY, and online DNSSEC signing).
//!
//! All tests bind real servers on `127.0.0.1:0` and never touch the external network.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, RRSIG};
use hickory_proto::dnssec::{PublicKey, TBS};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::tsig::TsigError;
use hickory_proto::rr::rdata::{A, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use warren::config::{
    BlockingConfig, Config, DnssecAlgorithm, GroupConfig, TsigAlgorithm, TsigKeyConfig, ViewConfig,
    ZoneAclEntry, ZoneConfig, ZoneDnssecConfig, ZoneKind, ZoneNotifyTarget, ZoneRecordConfig,
    ZoneSoaConfig,
};
use warren::pipeline::{Outcome, Stage};
use warren::tls_listen::TlsConfig;
use warren::zones::tsig::{TsigKey, sign_request, verify_chained_message};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("warren-auth-{prefix}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn base_config(dir: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.server.http_listen = None;
    cfg.server.control_socket = dir.join("control.sock");
    cfg.server.state_dir = dir.to_path_buf();
    cfg.upstream.servers = vec!["udp://127.0.0.1:9".into()];
    cfg.upstream.timeout_ms = 250;
    cfg.upstream.dnssec_check.enabled = false;
    cfg.cache.enabled = false;
    cfg.blocking.enabled = false;
    cfg
}

fn build_query(id: u16, name: &str, qtype: RecordType, dnssec_ok: bool) -> Message {
    let mut req = Message::new(id, MessageType::Query, OpCode::Query);
    req.metadata.recursion_desired = true;
    req.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    if dnssec_ok {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(true);
        req.set_edns(edns);
    }
    req
}

async fn udp_exchange(addr: SocketAddr, wire: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(wire, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("UDP response timed out")
        .unwrap();
    buf.truncate(n);
    buf
}

async fn udp_query(addr: SocketAddr, name: &str, qtype: RecordType, dnssec_ok: bool) -> Message {
    let req = build_query(0x4242, name, qtype, dnssec_ok);
    let resp_wire = udp_exchange(addr, &req.to_vec().unwrap()).await;
    Message::from_vec(&resp_wire).unwrap()
}

async fn tcp_exchange(addr: SocketAddr, wire: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let len = u16::try_from(wire.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(wire).await.unwrap();
    stream.flush().await.unwrap();

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .expect("TCP frame length timed out")
        .unwrap();
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resp))
        .await
        .expect("TCP frame body timed out")
        .unwrap();
    resp
}

fn make_tsig_cfg(name: &str, secret: &[u8]) -> (TsigKeyConfig, TsigKey) {
    let cfg = TsigKeyConfig {
        name: name.to_string(),
        algorithm: TsigAlgorithm::HmacSha256,
        secret: Some(BASE64_STANDARD.encode(secret)),
        secret_env: None,
        secret_file: None,
    };
    let key = TsigKey::new(
        Name::from_ascii(name).unwrap(),
        TsigAlgorithm::HmacSha256,
        secret.to_vec(),
        "test",
    )
    .unwrap();
    (cfg, key)
}

fn update_msg(id: u16, zone: &str) -> Message {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Update);
    msg.add_query(Query::query(
        Name::from_ascii(zone).unwrap(),
        RecordType::SOA,
    ));
    msg
}

fn prereq_empty(name: &str, class: DNSClass, rtype: RecordType) -> Record {
    let mut r = Record::update0(Name::from_ascii(name).unwrap(), 0, rtype);
    r.dns_class = class;
    r
}

fn verify_rrset_sig(rrset: &[Record], rrsig: &RRSIG, dnskeys: &[DNSKEY]) {
    let key_tag = rrsig.input().key_tag;
    let matching_key = dnskeys
        .iter()
        .find(|k| k.calculate_key_tag().ok() == Some(key_tag))
        .unwrap_or_else(|| {
            panic!(
                "no DNSKEY with key_tag {key_tag} found for RRSIG covering {}",
                rrsig.input().type_covered
            )
        });
    assert_eq!(
        matching_key.public_key().algorithm(),
        rrsig.input().algorithm
    );
    let owner = &rrset[0].name;
    let class = rrset[0].dns_class;
    let tbs = TBS::from_input(owner, class, rrsig.input(), rrset.iter()).unwrap();
    matching_key
        .public_key()
        .verify(tbs.as_ref(), rrsig.sig())
        .unwrap_or_else(|e| {
            panic!(
                "RRSIG cryptographic verification failed for `{owner}` {}: {e}",
                rrsig.input().type_covered
            )
        });
}

#[tokio::test]
async fn primary_zone_answers_records_wildcards_delegations_ent_and_nxdomain() {
    let dir = temp_dir("primary");
    let mut cfg = base_config(&dir);
    cfg.zones.push(ZoneConfig {
        name: "lab.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: Some(ZoneSoaConfig {
            mname: "ns1.lab.example.".into(),
            rname: "hostmaster.lab.example.".into(),
            serial: 42,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 120,
            ttl: Some(600),
        }),
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.lab.example.".into(),
            },
            ZoneRecordConfig {
                name: "ns1".into(),
                rtype: "A".into(),
                ttl: Some(3600),
                value: "192.0.2.10".into(),
            },
            ZoneRecordConfig {
                name: "web".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.20".into(),
            },
            ZoneRecordConfig {
                name: "web".into(),
                rtype: "AAAA".into(),
                ttl: Some(300),
                value: "2001:db8::20".into(),
            },
            ZoneRecordConfig {
                name: "web".into(),
                rtype: "TXT".into(),
                ttl: Some(300),
                value: "\"v=spf1 -all\"".into(),
            },
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "MX".into(),
                ttl: Some(300),
                value: "10 mail.lab.example.".into(),
            },
            ZoneRecordConfig {
                name: "mail".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.25".into(),
            },
            ZoneRecordConfig {
                name: "_http._tcp".into(),
                rtype: "SRV".into(),
                ttl: Some(300),
                value: "10 20 8080 web.lab.example.".into(),
            },
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "CAA".into(),
                ttl: Some(300),
                value: "0 issue \"letsencrypt.org\"".into(),
            },
            ZoneRecordConfig {
                name: "alias".into(),
                rtype: "CNAME".into(),
                ttl: Some(300),
                value: "web.lab.example.".into(),
            },
            ZoneRecordConfig {
                name: "*.app".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.99".into(),
            },
            ZoneRecordConfig {
                name: "deep.nested.ent".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.55".into(),
            },
            // Sub-zone delegation + glue + parent DS.
            ZoneRecordConfig {
                name: "sub".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.sub.lab.example.".into(),
            },
            ZoneRecordConfig {
                name: "ns1.sub".into(),
                rtype: "A".into(),
                ttl: Some(3600),
                value: "192.0.2.200".into(),
            },
            ZoneRecordConfig {
                name: "sub".into(),
                rtype: "DS".into(),
                ttl: Some(3600),
                value:
                    "12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
                        .into(),
            },
        ],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });

    let cfg_path = dir.join("warren.jsonc");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let server = warren::server::start(cfg, Some(cfg_path.clone()))
        .await
        .unwrap();
    let addr = server.dns_addrs[0];

    // 1. A, AAAA, TXT, MX, SRV, CAA.
    let a = udp_query(addr, "web.lab.example.", RecordType::A, false).await;
    assert_eq!(a.response_code, ResponseCode::NoError);
    assert!(a.authoritative);
    assert_eq!(a.answers.len(), 1);
    assert_eq!(a.answers[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 20))));

    let aaaa = udp_query(addr, "web.lab.example.", RecordType::AAAA, false).await;
    assert_eq!(aaaa.response_code, ResponseCode::NoError);
    assert!(aaaa.authoritative);
    assert_eq!(
        aaaa.answers[0].data,
        RData::AAAA(hickory_proto::rr::rdata::AAAA(
            "2001:db8::20".parse::<Ipv6Addr>().unwrap()
        ))
    );

    let txt = udp_query(addr, "web.lab.example.", RecordType::TXT, false).await;
    assert_eq!(txt.response_code, ResponseCode::NoError);
    assert!(txt.authoritative);
    assert_eq!(txt.answers.len(), 1);
    assert!(txt.answers[0].data.to_string().contains("v=spf1 -all"));

    let mx = udp_query(addr, "lab.example.", RecordType::MX, false).await;
    assert_eq!(mx.response_code, ResponseCode::NoError);
    assert!(mx.authoritative);
    assert_eq!(mx.answers.len(), 1);
    assert!(mx.answers[0].data.to_string().contains("mail.lab.example."));

    let srv = udp_query(addr, "_http._tcp.lab.example.", RecordType::SRV, false).await;
    assert_eq!(srv.response_code, ResponseCode::NoError);
    assert!(srv.authoritative);
    assert_eq!(srv.answers.len(), 1);
    assert!(srv.answers[0].data.to_string().contains("8080"));

    let caa = udp_query(addr, "lab.example.", RecordType::CAA, false).await;
    assert_eq!(caa.response_code, ResponseCode::NoError);
    assert!(caa.authoritative);
    assert_eq!(caa.answers.len(), 1);
    assert!(caa.answers[0].data.to_string().contains("letsencrypt.org"));

    // 2. In-zone CNAME chase.
    let cname = udp_query(addr, "alias.lab.example.", RecordType::A, false).await;
    assert_eq!(cname.response_code, ResponseCode::NoError);
    assert!(cname.authoritative);
    assert_eq!(cname.answers.len(), 2);
    assert_eq!(cname.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(
        cname.answers[1].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 20)))
    );

    // 3. Wildcard synthesis (*.app.lab.example.).
    let wild = udp_query(addr, "api.app.lab.example.", RecordType::A, false).await;
    assert_eq!(wild.response_code, ResponseCode::NoError);
    assert!(wild.authoritative);
    assert_eq!(wild.answers.len(), 1);
    assert_eq!(
        wild.answers[0].name,
        Name::from_ascii("api.app.lab.example.").unwrap()
    );
    assert_eq!(
        wild.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 99)))
    );

    // 4. Empty Non-Terminal (ENT) -> NOERROR + SOA (NODATA, not NXDOMAIN).
    let ent = udp_query(addr, "nested.ent.lab.example.", RecordType::A, false).await;
    assert_eq!(ent.response_code, ResponseCode::NoError);
    assert!(ent.authoritative);
    assert!(ent.answers.is_empty());
    assert!(
        ent.authorities
            .iter()
            .any(|r| r.record_type() == RecordType::SOA)
    );

    // 5. NXDOMAIN + SOA.
    let nx = udp_query(addr, "nonexistent.lab.example.", RecordType::A, false).await;
    assert_eq!(nx.response_code, ResponseCode::NXDomain);
    assert!(nx.authoritative);
    assert!(nx.answers.is_empty());
    assert!(
        nx.authorities
            .iter()
            .any(|r| r.record_type() == RecordType::SOA)
    );

    // 6. Sub-zone delegation referral (AA=0, NS in authority, glue A in additionals).
    let deleg = udp_query(addr, "www.sub.lab.example.", RecordType::A, false).await;
    assert_eq!(deleg.response_code, ResponseCode::NoError);
    assert!(!deleg.authoritative);
    assert!(deleg.answers.is_empty());
    assert!(
        deleg
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::NS
                && r.name == Name::from_ascii("sub.lab.example.").unwrap())
    );
    assert!(
        deleg
            .additionals
            .iter()
            .any(|r| r.data == RData::A(A(Ipv4Addr::new(192, 0, 2, 200))))
    );

    // 7. Parent DS at delegation cut (AA=1, DS in answers).
    let ds = udp_query(addr, "sub.lab.example.", RecordType::DS, false).await;
    assert_eq!(ds.response_code, ResponseCode::NoError);
    assert!(ds.authoritative);
    assert_eq!(ds.answers.len(), 1);
    assert_eq!(ds.answers[0].record_type(), RecordType::DS);

    // 8. AXFR over UDP is REFUSED (RFC 5936 requires TCP).
    let udp_axfr = udp_query(addr, "lab.example.", RecordType::AXFR, false).await;
    assert_eq!(udp_axfr.response_code, ResponseCode::Refused);

    // 9. `warren explain` reports stage `authoritative`.
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_warren"))
        .arg("-c")
        .arg(&cfg_path)
        .args(["explain", "web.lab.example", "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "warren explain failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let explained: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(explained["decided_by"], "authoritative");
    assert!(explained["steps"].as_array().unwrap().iter().any(|s| {
        s["stage"] == "authoritative"
            && s["decision"] == "answer"
            && s["rule"] == "zone:lab.example."
    }));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rfc2136_update_tsig_auth_prerequisites_and_persistence() {
    let dir = temp_dir("update");
    let zone_file = dir.join("dyn.example.zone");
    std::fs::write(
        &zone_file,
        "$ORIGIN dyn.example.\n\
         $TTL 300\n\
         @ 300 IN SOA ns1.dyn.example. hostmaster.dyn.example. 100 3600 600 604800 300\n\
         @ 3600 IN NS ns1.dyn.example.\n\
         ns1 3600 IN A 192.0.2.10\n\
         host 300 IN A 192.0.2.1\n",
    )
    .unwrap();

    let (tsig_cfg, tsig_key) =
        make_tsig_cfg("acme-key.dyn.example.", b"super-secret-acme-key-32b!");
    let (_, wrong_key) = make_tsig_cfg("acme-key.dyn.example.", b"wrong-secret-material-xxxx");

    let mut cfg = base_config(&dir);
    cfg.tsig_keys.push(tsig_cfg);
    cfg.zones.push(ZoneConfig {
        name: "dyn.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: Some(zone_file.clone()),
        soa: None,
        records: vec![],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![ZoneAclEntry {
            cidr: None,
            tsig_key: Some("acme-key.dyn.example.".into()),
        }],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });

    let server = warren::server::start(cfg, None).await.unwrap();
    let addr = server.dns_addrs[0];

    // 1. Unauthorized unsigned UPDATE -> REFUSED.
    let mut unsigned = update_msg(10, "dyn.example.");
    unsigned.add_authority(Record::from_rdata(
        Name::from_ascii("unauth.dyn.example.").unwrap(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
    ));
    let resp = Message::from_vec(&udp_exchange(addr, &unsigned.to_vec().unwrap()).await).unwrap();
    assert_eq!(resp.response_code, ResponseCode::Refused);

    // 2. Bad TSIG MAC -> NOTAUTH with BADSIG.
    let (bad_wire, _) = sign_request(&wrong_key, &unsigned, now_unix()).unwrap();
    let bad_resp = Message::from_vec(&udp_exchange(addr, &bad_wire).await).unwrap();
    assert_eq!(bad_resp.response_code, ResponseCode::NotAuth);
    assert_eq!(
        bad_resp.signature().and_then(|s| s.data.error),
        Some(TsigError::BadSig)
    );

    // 3. Failing NXRRSET prerequisite (`host.dyn.example.` TXT must exist).
    let mut bad_prereq = update_msg(11, "dyn.example.");
    bad_prereq.add_answer(prereq_empty(
        "host.dyn.example.",
        DNSClass::ANY,
        RecordType::TXT,
    ));
    bad_prereq.add_authority(Record::from_rdata(
        Name::from_ascii("shouldnotadd.dyn.example.").unwrap(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 70))),
    ));
    let (wire, mac) = sign_request(&tsig_key, &bad_prereq, now_unix()).unwrap();
    let resp_wire = udp_exchange(addr, &wire).await;
    verify_chained_message(&tsig_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NXRRSet);

    // 4. Failing YXDOMAIN prerequisite (`host.dyn.example.` must not exist).
    let mut yx_prereq = update_msg(12, "dyn.example.");
    yx_prereq.add_answer(prereq_empty(
        "host.dyn.example.",
        DNSClass::NONE,
        RecordType::ANY,
    ));
    let (wire, mac) = sign_request(&tsig_key, &yx_prereq, now_unix()).unwrap();
    let resp_wire = udp_exchange(addr, &wire).await;
    verify_chained_message(&tsig_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::YXDomain);

    // 5. Valid TSIG UPDATE over UDP: add `_acme-challenge` TXT + `new` A, delete `host` A.
    let mut good = update_msg(13, "dyn.example.");
    good.add_answer(prereq_empty(
        "host.dyn.example.",
        DNSClass::ANY,
        RecordType::A,
    ));
    good.add_answer(prereq_empty(
        "_acme-challenge.dyn.example.",
        DNSClass::NONE,
        RecordType::TXT,
    ));
    good.add_authority(Record::from_rdata(
        Name::from_ascii("_acme-challenge.dyn.example.").unwrap(),
        60,
        RData::TXT(TXT::try_new(std::iter::once("challenge-token-123".as_bytes())).unwrap()),
    ));
    good.add_authority(Record::from_rdata(
        Name::from_ascii("new.dyn.example.").unwrap(),
        120,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
    ));
    let mut del_host = Record::from_rdata(
        Name::from_ascii("host.dyn.example.").unwrap(),
        0,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    );
    del_host.dns_class = DNSClass::NONE;
    good.add_authority(del_host);

    let (wire, mac) = sign_request(&tsig_key, &good, now_unix()).unwrap();
    let resp_wire = udp_exchange(addr, &wire).await;
    verify_chained_message(&tsig_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NoError);

    // Verify SOA serial bumped 100 -> 101 and live queries reflect the update.
    let soa_resp = udp_query(addr, "dyn.example.", RecordType::SOA, false).await;
    let serial = match &soa_resp.answers[0].data {
        RData::SOA(s) => s.serial,
        other => panic!("expected SOA, got {other:?}"),
    };
    assert_eq!(serial, 101);

    let acme = udp_query(addr, "_acme-challenge.dyn.example.", RecordType::TXT, false).await;
    assert_eq!(acme.response_code, ResponseCode::NoError);
    assert!(
        acme.answers[0]
            .data
            .to_string()
            .contains("challenge-token-123")
    );

    let new_a = udp_query(addr, "new.dyn.example.", RecordType::A, false).await;
    assert_eq!(new_a.response_code, ResponseCode::NoError);
    assert_eq!(
        new_a.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 77)))
    );

    let gone = udp_query(addr, "host.dyn.example.", RecordType::A, false).await;
    assert_eq!(gone.response_code, ResponseCode::NXDomain);

    // Verify BIND zone file on disk was persisted atomically.
    let persisted = std::fs::read_to_string(&zone_file).unwrap();
    assert!(
        persisted.contains("101"),
        "missing bumped serial: {persisted}"
    );
    assert!(persisted.contains("$ORIGIN dyn.example."));
    assert!(persisted.contains("_acme-challenge"));
    assert!(persisted.contains("challenge-token-123"));
    assert!(persisted.contains("192.0.2.77"));
    assert!(!persisted.contains("192.0.2.1\n"));

    // 6. Valid TSIG UPDATE over TCP also succeeds and bumps serial to 102.
    let mut tcp_upd = update_msg(14, "dyn.example.");
    tcp_upd.add_authority(Record::from_rdata(
        Name::from_ascii("tcp-added.dyn.example.").unwrap(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 88))),
    ));
    let (wire, mac) = sign_request(&tsig_key, &tcp_upd, now_unix()).unwrap();
    let resp_wire = tcp_exchange(addr, &wire).await;
    verify_chained_message(&tsig_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NoError);

    let tcp_a = udp_query(addr, "tcp-added.dyn.example.", RecordType::A, false).await;
    assert_eq!(
        tcp_a.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 88)))
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn primary_to_secondary_axfr_notify_and_ixfr_replication() {
    let primary_dir = temp_dir("repl-primary");
    let secondary_dir = temp_dir("repl-secondary");

    let (xfer_tsig_cfg, _xfer_key) =
        make_tsig_cfg("xfer-key.repl.example.", b"transfer-shared-secret-key-01!");
    let (upd_tsig_cfg, upd_key) =
        make_tsig_cfg("upd-key.repl.example.", b"update-shared-secret-key-0002!");

    let primary_cfg_path = primary_dir.join("warren.jsonc");
    let mut primary_cfg = base_config(&primary_dir);
    primary_cfg.tsig_keys = vec![xfer_tsig_cfg.clone(), upd_tsig_cfg.clone()];
    primary_cfg.zones.push(ZoneConfig {
        name: "repl.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: Some(ZoneSoaConfig {
            mname: "ns1.repl.example.".into(),
            rname: "hostmaster.repl.example.".into(),
            serial: 10,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
            ttl: Some(300),
        }),
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.repl.example.".into(),
            },
            ZoneRecordConfig {
                name: "ns1".into(),
                rtype: "A".into(),
                ttl: Some(3600),
                value: "192.0.2.10".into(),
            },
            ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.20".into(),
            },
        ],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![ZoneAclEntry {
            cidr: Some("127.0.0.0/8".into()),
            tsig_key: Some("xfer-key.repl.example.".into()),
        }],
        also_notify: vec![],
        allow_update: vec![ZoneAclEntry {
            cidr: None,
            tsig_key: Some("upd-key.repl.example.".into()),
        }],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });
    std::fs::write(
        &primary_cfg_path,
        serde_json::to_string_pretty(&primary_cfg).unwrap(),
    )
    .unwrap();

    let primary = warren::server::start(primary_cfg.clone(), Some(primary_cfg_path.clone()))
        .await
        .unwrap();
    let primary_addr = primary.dns_addrs[0];

    // 1. Unauthorized AXFR over TCP is REFUSED (no TSIG key presented).
    let unauth_axfr = build_query(55, "repl.example.", RecordType::AXFR, false);
    let axfr_resp =
        Message::from_vec(&tcp_exchange(primary_addr, &unauth_axfr.to_vec().unwrap()).await)
            .unwrap();
    assert_eq!(axfr_resp.response_code, ResponseCode::Refused);

    // 2. Start Secondary configured to pull from Primary with TSIG.
    let mut secondary_cfg = base_config(&secondary_dir);
    secondary_cfg.tsig_keys = vec![xfer_tsig_cfg];
    secondary_cfg.zones.push(ZoneConfig {
        name: "repl.example.".into(),
        kind: ZoneKind::Secondary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![],
        primaries: vec![primary_addr.to_string()],
        primary_tsig: Some("xfer-key.repl.example.".into()),
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });
    let secondary = warren::server::start(secondary_cfg, None).await.unwrap();
    let secondary_addr = secondary.dns_addrs[0];

    // Wait for automatic initial AXFR pull to complete.
    let mut synced = false;
    for _ in 0..100 {
        let resp = udp_query(secondary_addr, "www.repl.example.", RecordType::A, false).await;
        if resp.response_code == ResponseCode::NoError
            && resp.authoritative
            && resp.answers.len() == 1
            && resp.answers[0].data == RData::A(A(Ipv4Addr::new(192, 0, 2, 20)))
        {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(synced, "secondary did not complete initial AXFR sync");

    let status = secondary
        .resolver
        .zone_sync_status("repl.example.")
        .expect("secondary sync status should be recorded");
    assert!(status.last_sync_unix.is_some());
    assert_eq!(status.last_error, None);

    // 3. Configure `also_notify` on Primary pointing at Secondary and reload Primary.
    primary_cfg.zones[0].also_notify = vec![ZoneNotifyTarget {
        addr: secondary_addr.to_string(),
        tsig_key: Some("xfer-key.repl.example.".into()),
    }];
    std::fs::write(
        &primary_cfg_path,
        serde_json::to_string_pretty(&primary_cfg).unwrap(),
    )
    .unwrap();
    primary.reload().await.unwrap();

    // 4. Send TSIG-signed RFC 2136 UPDATE to Primary -> triggers NOTIFY -> Secondary pulls IXFR.
    let mut upd = update_msg(77, "repl.example.");
    upd.add_authority(Record::from_rdata(
        Name::from_ascii("fresh.repl.example.").unwrap(),
        120,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 88))),
    ));
    let (wire, mac) = sign_request(&upd_key, &upd, now_unix()).unwrap();
    let resp_wire = udp_exchange(primary_addr, &wire).await;
    verify_chained_message(&upd_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(resp.response_code, ResponseCode::NoError);

    // Wait for NOTIFY -> IXFR propagation to Secondary.
    let mut replicated = false;
    for _ in 0..100 {
        let q = udp_query(secondary_addr, "fresh.repl.example.", RecordType::A, false).await;
        if q.response_code == ResponseCode::NoError
            && q.authoritative
            && q.answers.len() == 1
            && q.answers[0].data == RData::A(A(Ipv4Addr::new(192, 0, 2, 88)))
        {
            replicated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        replicated,
        "secondary did not receive NOTIFY + IXFR update for fresh.repl.example."
    );

    let sec_zone = secondary
        .resolver
        .zones()
        .get_zone("repl.example.")
        .unwrap();
    assert_eq!(sec_zone.serial, 11);
    assert_eq!(
        sec_zone.journal.len(),
        1,
        "expected incremental IXFR delta in secondary journal"
    );
    assert_eq!(sec_zone.journal[0].from_serial, 10);
    assert_eq!(sec_zone.journal[0].to_serial, 11);

    let sec_status = secondary
        .resolver
        .zone_sync_status("repl.example.")
        .unwrap();
    assert!(sec_status.last_notify_unix.is_some());

    secondary.shutdown().await;
    primary.shutdown().await;
    let _ = std::fs::remove_dir_all(&primary_dir);
    let _ = std::fs::remove_dir_all(&secondary_dir);
}

#[tokio::test]
async fn authoritative_dnssec_signed_zone_verifies_cryptographically_and_resigns_on_update() {
    let dir = temp_dir("dnssec");
    let (upd_tsig_cfg, upd_key) =
        make_tsig_cfg("acme.sec.example.", b"dnssec-update-tsig-secret-12345!");

    let mut cfg = base_config(&dir);
    cfg.tsig_keys.push(upd_tsig_cfg);
    cfg.zones.push(ZoneConfig {
        name: "sec.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: Some(ZoneSoaConfig {
            mname: "ns1.sec.example.".into(),
            rname: "hostmaster.sec.example.".into(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
            ttl: Some(300),
        }),
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.sec.example.".into(),
            },
            ZoneRecordConfig {
                name: "ns1".into(),
                rtype: "A".into(),
                ttl: Some(3600),
                value: "192.0.2.10".into(),
            },
            ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.44".into(),
            },
        ],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![ZoneAclEntry {
            cidr: None,
            tsig_key: Some("acme.sec.example.".into()),
        }],
        dnssec: ZoneDnssecConfig {
            enabled: true,
            algorithm: DnssecAlgorithm::EcdsaP256Sha256,
            nsec3: true,
            ..ZoneDnssecConfig::default()
        },
        views: vec![],
        clients: vec![],
    });

    let server = warren::server::start(cfg, None).await.unwrap();
    let addr = server.dns_addrs[0];

    // 1. Query DNSKEY with DO=1 and verify RRSIG(DNSKEY).
    let dk_resp = udp_query(addr, "sec.example.", RecordType::DNSKEY, true).await;
    assert_eq!(dk_resp.response_code, ResponseCode::NoError);
    assert!(dk_resp.authoritative);

    let dnskey_rrs: Vec<Record> = dk_resp
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .cloned()
        .collect();
    let dnskey_sigs: Vec<&RRSIG> = dk_resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig))
                if sig.input().type_covered == RecordType::DNSKEY =>
            {
                Some(sig)
            }
            _ => None,
        })
        .collect();
    assert!(dnskey_rrs.len() >= 2, "expected KSK + ZSK DNSKEY records");
    assert!(!dnskey_sigs.is_empty(), "expected RRSIG covering DNSKEY");

    let dnskeys: Vec<DNSKEY> = dnskey_rrs
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
            _ => None,
        })
        .collect();
    for sig in &dnskey_sigs {
        verify_rrset_sig(&dnskey_rrs, sig, &dnskeys);
    }

    // 2. Query A for `www.sec.example.` with DO=1 and cryptographically verify RRSIG(A).
    let a_resp = udp_query(addr, "www.sec.example.", RecordType::A, true).await;
    assert_eq!(a_resp.response_code, ResponseCode::NoError);
    assert!(a_resp.authoritative);
    let a_rrs: Vec<Record> = a_resp
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::A)
        .cloned()
        .collect();
    let a_sigs: Vec<&RRSIG> = a_resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) if sig.input().type_covered == RecordType::A => {
                Some(sig)
            }
            _ => None,
        })
        .collect();
    assert_eq!(a_rrs.len(), 1);
    assert_eq!(a_sigs.len(), 1);
    verify_rrset_sig(&a_rrs, a_sigs[0], &dnskeys);

    // 3. Query NXDOMAIN with DO=1 and cryptographically verify RRSIG(SOA) and RRSIG(NSEC3).
    let nx_resp = udp_query(addr, "missing.sec.example.", RecordType::A, true).await;
    assert_eq!(nx_resp.response_code, ResponseCode::NXDomain);
    assert!(nx_resp.authoritative);

    let soa_rrs: Vec<Record> = nx_resp
        .authorities
        .iter()
        .filter(|r| r.record_type() == RecordType::SOA)
        .cloned()
        .collect();
    let soa_sigs: Vec<&RRSIG> = nx_resp
        .authorities
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig))
                if sig.input().type_covered == RecordType::SOA =>
            {
                Some(sig)
            }
            _ => None,
        })
        .collect();
    assert_eq!(soa_rrs.len(), 1);
    assert_eq!(soa_sigs.len(), 1);
    verify_rrset_sig(&soa_rrs, soa_sigs[0], &dnskeys);

    let mut nsec3_by_owner: BTreeMap<Name, Vec<Record>> = BTreeMap::new();
    for r in &nx_resp.authorities {
        if r.record_type() == RecordType::NSEC3 {
            nsec3_by_owner
                .entry(r.name.clone())
                .or_default()
                .push(r.clone());
        }
    }
    assert!(
        !nsec3_by_owner.is_empty(),
        "expected NSEC3 records in NXDOMAIN authority"
    );
    let mut verified_nsec3_sigs = 0usize;
    for r in &nx_resp.authorities {
        if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data
            && sig.input().type_covered == RecordType::NSEC3
        {
            let rrset = nsec3_by_owner
                .get(&r.name)
                .expect("RRSIG(NSEC3) must match an NSEC3 owner in authority");
            verify_rrset_sig(rrset, sig, &dnskeys);
            verified_nsec3_sigs += 1;
        }
    }
    assert_eq!(verified_nsec3_sigs, nsec3_by_owner.len());

    // 4. Send TSIG-signed RFC 2136 UPDATE adding a TXT record and verify the very next query
    //    immediately returns a cryptographically valid, freshly signed RRSIG(TXT)!
    let mut upd = update_msg(88, "sec.example.");
    upd.add_authority(Record::from_rdata(
        Name::from_ascii("_acme-challenge.sec.example.").unwrap(),
        60,
        RData::TXT(TXT::try_new(std::iter::once("dnssec-acme-tok".as_bytes())).unwrap()),
    ));
    let (wire, mac) = sign_request(&upd_key, &upd, now_unix()).unwrap();
    let resp_wire = udp_exchange(addr, &wire).await;
    verify_chained_message(&upd_key, &resp_wire, &mac, true, now_unix()).unwrap();
    let upd_resp = Message::from_vec(&resp_wire).unwrap();
    assert_eq!(upd_resp.response_code, ResponseCode::NoError);

    let txt_resp = udp_query(addr, "_acme-challenge.sec.example.", RecordType::TXT, true).await;
    assert_eq!(txt_resp.response_code, ResponseCode::NoError);
    assert!(txt_resp.authoritative);
    let txt_rrs: Vec<Record> = txt_resp
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::TXT)
        .cloned()
        .collect();
    let txt_sigs: Vec<&RRSIG> = txt_resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig))
                if sig.input().type_covered == RecordType::TXT =>
            {
                Some(sig)
            }
            _ => None,
        })
        .collect();
    assert_eq!(txt_rrs.len(), 1);
    assert!(txt_rrs[0].data.to_string().contains("dnssec-acme-tok"));
    assert_eq!(txt_sigs.len(), 1, "expected fresh RRSIG for updated TXT");
    verify_rrset_sig(&txt_rrs, txt_sigs[0], &dnskeys);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tcp_stub_does_not_downgrade_or_warm_a_different_primary() {
    let dir = temp_dir("stub-tcp");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let primary = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; stream.read_u16().await.unwrap() as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let req = Message::from_vec(&buf).unwrap();
        let q = req.queries[0].clone();
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(
            q.name,
            120,
            RData::A(A(Ipv4Addr::LOCALHOST)),
        ));
        let wire = resp.to_vec().unwrap();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    });
    let mut cfg = base_config(&dir);
    cfg.cache.enabled = true;
    cfg.zones.push(
        serde_json::from_value(serde_json::json!({
            "name": "stub.test", "kind": "stub", "primaries": [format!("tcp://{addr}")]
        }))
        .unwrap(),
    );
    let resolver = warren::pipeline::Resolver::new(&cfg).unwrap();
    let req = build_query(1, "host.stub.test.", RecordType::A, false);
    let (out, _) = resolver.handle(Ipv4Addr::LOCALHOST.into(), &req).await;
    let msg = out.into_message().unwrap();
    assert_eq!(msg.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers[0].data, RData::A(A(Ipv4Addr::LOCALHOST)));
    primary.await.unwrap();

    let path = dir.join("cache.bin");
    let (cache, policy) = resolver.cache_and_policy();
    assert_eq!(cache.save_with_policy(&path, policy).unwrap(), 1);
    cfg.zones[0].primaries = vec![addr.to_string()];
    let restarted = warren::pipeline::Resolver::new(&cfg).unwrap();
    let (cache, policy) = restarted.cache_and_policy();
    assert_eq!(cache.load_with_policy(&path, policy).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stub_zone_forwards_to_authoritative_primary_skipping_blocking() {
    let dir = temp_dir("stub");

    // Start a fake authoritative UDP primary returning a private IP for `blocked.stub.example.`.
    let fake_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_sock.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = hits.clone();
    let fake_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = fake_sock.recv_from(&mut buf).await else {
                return;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let q = req.queries[0].clone();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.add_query(q.clone());
            if q.query_type == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    q.name,
                    120,
                    RData::A(A(Ipv4Addr::new(10, 99, 0, 5))),
                ));
            }
            let _ = fake_sock.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let mut cfg = base_config(&dir);
    let mut lan_group = GroupConfig::new("lan");
    lan_group.clients = vec!["127.0.0.0/8".parse().unwrap()];
    lan_group.block = vec!["stub.example".into()];
    cfg.blocking = BlockingConfig {
        enabled: true,
        groups: vec![lan_group],
        ..BlockingConfig::default()
    };
    cfg.rebinding.enabled = true;
    cfg.zones.push(ZoneConfig {
        name: "stub.example.".into(),
        kind: ZoneKind::Stub,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![],
        primaries: vec![fake_addr.to_string()],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });

    let server = warren::server::start(cfg, None).await.unwrap();
    let addr = server.dns_addrs[0];

    // Live UDP query should forward to `fake_addr`, skip blocking, and skip rebinding.
    let resp = udp_query(addr, "blocked.stub.example.", RecordType::A, false).await;
    assert_eq!(resp.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(
        resp.answers[0].data,
        RData::A(A(Ipv4Addr::new(10, 99, 0, 5)))
    );
    assert!(hits.load(Ordering::SeqCst) >= 1);

    // Pipeline trace should show `Stage::Authoritative` with `decision == "stub"`.
    let req = build_query(99, "blocked.stub.example.", RecordType::A, false);
    let (_out, trace) = server
        .resolver
        .handle(IpAddr::V4(Ipv4Addr::LOCALHOST), &req)
        .await;
    assert!(trace.steps.iter().any(|s| {
        s.stage == Stage::Authoritative
            && s.decision == "stub"
            && s.rule.as_deref() == Some("zone:stub.example.")
    }));

    fake_task.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn xot_transfer_over_loopback_dot_axfr_and_ixfr() {
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let primary_dir = temp_dir("xot-primary");
    let secondary_dir = temp_dir("xot-secondary");

    let ck = rcgen::generate_simple_self_signed(vec!["xot.test".into()]).unwrap();
    let cert_path = primary_dir.join("cert.pem");
    let key_path = primary_dir.join("key.pem");
    std::fs::write(&cert_path, ck.cert.pem()).unwrap();
    std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_client_cfg.alpn_protocols = vec![b"dot".to_vec()];
    let tls_client_cfg = Arc::new(tls_client_cfg);

    let (xfer_tsig_cfg, _xfer_key) =
        make_tsig_cfg("xot-key.xot.example.", b"xot-transfer-secret-32-bytes!!!!");
    let (upd_tsig_cfg, upd_key) =
        make_tsig_cfg("upd-key.xot.example.", b"xot-update-secret-32-bytes!!!!!!");

    let mut primary_cfg = base_config(&primary_dir);
    primary_cfg.server.tls = Some(TlsConfig {
        dot_listen: vec!["127.0.0.1:0".parse().unwrap()],
        doh_listen: vec![],
        doh_path: "/dns-query".into(),
        doq_listen: vec![],
        doh3_listen: vec![],
        pad_responses: true,
        cert_file: Some(cert_path),
        key_file: Some(key_path),
        acme: None,
        acl: vec![],
        trusted_proxies: vec![],
        client_id: false,
        ddr: Default::default(),
    });
    primary_cfg.tsig_keys = vec![xfer_tsig_cfg.clone(), upd_tsig_cfg];
    primary_cfg.zones.push(ZoneConfig {
        name: "xot.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: Some(ZoneSoaConfig {
            mname: "ns1.xot.example.".into(),
            rname: "hostmaster.xot.example.".into(),
            serial: 50,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
            ttl: Some(300),
        }),
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.xot.example.".into(),
            },
            ZoneRecordConfig {
                name: "ns1".into(),
                rtype: "A".into(),
                ttl: Some(3600),
                value: "192.0.2.10".into(),
            },
            ZoneRecordConfig {
                name: "tls-host".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.60".into(),
            },
        ],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![ZoneAclEntry {
            cidr: Some("127.0.0.0/8".into()),
            tsig_key: Some("xot-key.xot.example.".into()),
        }],
        also_notify: vec![],
        allow_update: vec![ZoneAclEntry {
            cidr: None,
            tsig_key: Some("upd-key.xot.example.".into()),
        }],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });

    let primary = warren::server::start(primary_cfg, None).await.unwrap();
    let primary_udp = primary.dns_addrs[0];
    let primary_dot = primary.tls_addrs.dot[0];

    let mut secondary_cfg = base_config(&secondary_dir);
    secondary_cfg.tsig_keys = vec![xfer_tsig_cfg];
    secondary_cfg.zones.push(ZoneConfig {
        name: "xot.example.".into(),
        kind: ZoneKind::Secondary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![],
        primaries: vec![format!("tls://{primary_dot}#xot.test")],
        primary_tsig: Some("xot-key.xot.example.".into()),
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });
    let secondary = warren::server::start(secondary_cfg, None).await.unwrap();
    let secondary_addr = secondary.dns_addrs[0];

    // 1. Initial AXFR over TLS (RFC 9103 XoT) via real loopback DoT listener.
    let serial = warren::zones::transfer::pull_zone_with_tls_config(
        secondary.resolver.zones(),
        &secondary.resolver.tsig(),
        "xot.example.",
        &secondary_dir,
        tls_client_cfg.clone(),
    )
    .await
    .unwrap();
    assert_eq!(serial, 50);

    let resp = udp_query(
        secondary_addr,
        "tls-host.xot.example.",
        RecordType::A,
        false,
    )
    .await;
    assert_eq!(resp.response_code, ResponseCode::NoError);
    assert!(resp.authoritative);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(
        resp.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 60)))
    );

    // 2. Apply TSIG-signed RFC 2136 UPDATE on Primary, then pull incremental IXFR over TLS.
    let mut upd = update_msg(91, "xot.example.");
    upd.add_authority(Record::from_rdata(
        Name::from_ascii("ixfr-xot.xot.example.").unwrap(),
        120,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 91))),
    ));
    let (wire, mac) = sign_request(&upd_key, &upd, now_unix()).unwrap();
    let resp_wire = udp_exchange(primary_udp, &wire).await;
    verify_chained_message(&upd_key, &resp_wire, &mac, true, now_unix()).unwrap();
    assert_eq!(
        Message::from_vec(&resp_wire).unwrap().response_code,
        ResponseCode::NoError
    );

    let serial2 = warren::zones::transfer::pull_zone_with_tls_config(
        secondary.resolver.zones(),
        &secondary.resolver.tsig(),
        "xot.example.",
        &secondary_dir,
        tls_client_cfg,
    )
    .await
    .unwrap();
    assert_eq!(serial2, 51);

    let resp2 = udp_query(
        secondary_addr,
        "ixfr-xot.xot.example.",
        RecordType::A,
        false,
    )
    .await;
    assert_eq!(resp2.response_code, ResponseCode::NoError);
    assert!(resp2.authoritative);
    assert_eq!(
        resp2.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 91)))
    );
    let sec_zone = secondary.resolver.zones().get_zone("xot.example.").unwrap();
    assert_eq!(sec_zone.journal.len(), 1);
    assert_eq!(sec_zone.journal[0].from_serial, 50);
    assert_eq!(sec_zone.journal[0].to_serial, 51);

    secondary.shutdown().await;
    primary.shutdown().await;
    let _ = std::fs::remove_dir_all(&primary_dir);
    let _ = std::fs::remove_dir_all(&secondary_dir);
}

#[tokio::test]
async fn split_horizon_view_scoped_zones_and_aname_apex_flattening() {
    let dir = temp_dir("views-aname");

    // Start fake upstream UDP server returning A and AAAA for `cdn.provider.test.` with TTL 600.
    let fake_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_sock.local_addr().unwrap();
    let fake_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = fake_sock.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            let q = req.queries[0].clone();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_available = true;
            resp.add_query(q.clone());
            if q.name.to_ascii().eq_ignore_ascii_case("cdn.provider.test.") {
                match q.query_type {
                    RecordType::A => {
                        resp.add_answer(Record::from_rdata(
                            q.name,
                            600,
                            RData::A(A(Ipv4Addr::new(198, 51, 100, 77))),
                        ));
                    }
                    RecordType::AAAA => {
                        resp.add_answer(Record::from_rdata(
                            q.name,
                            600,
                            RData::AAAA(hickory_proto::rr::rdata::AAAA(
                                "2001:db8::77".parse::<Ipv6Addr>().unwrap(),
                            )),
                        ));
                    }
                    _ => {}
                }
            }
            let _ = fake_sock.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let mut cfg = base_config(&dir);
    cfg.upstream.servers = vec![format!("udp://{fake_addr}")];
    cfg.acl.allow = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    cfg.views = vec![
        ViewConfig {
            name: "internal".into(),
            clients: vec!["10.0.0.0/8".parse().unwrap()],
            providers: vec![],
        },
        ViewConfig {
            name: "loopback".into(),
            clients: vec!["127.0.0.1/32".parse().unwrap()],
            providers: vec![],
        },
    ];
    cfg.zones.push(ZoneConfig {
        name: "split.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![ZoneRecordConfig {
            name: "www".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "10.0.0.10".into(),
        }],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec!["internal".into()],
        clients: vec![],
    });
    cfg.zones.push(ZoneConfig {
        name: "split.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![ZoneRecordConfig {
            name: "www".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "192.168.50.10".into(),
        }],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec!["192.168.50.0/24".into()],
    });
    cfg.zones.push(ZoneConfig {
        name: "split.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![ZoneRecordConfig {
            name: "www".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "203.0.113.10".into(),
        }],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });
    cfg.zones.push(ZoneConfig {
        name: "localview.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![ZoneRecordConfig {
            name: "app".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "127.0.0.42".into(),
        }],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec!["loopback".into()],
        clients: vec![],
    });
    cfg.zones.push(ZoneConfig {
        name: "localview.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![ZoneRecordConfig {
            name: "app".into(),
            rtype: "A".into(),
            ttl: Some(300),
            value: "203.0.113.42".into(),
        }],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });
    cfg.zones.push(ZoneConfig {
        name: "aname.example.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        default_ttl: 300,
        file: None,
        soa: None,
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "ANAME".into(),
                ttl: Some(120),
                value: "cdn.provider.test.".into(),
            },
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "TXT".into(),
                ttl: Some(300),
                value: "\"v=spf1 -all\"".into(),
            },
            ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.5".into(),
            },
        ],
        primaries: vec![],
        primary_tsig: None,
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: ZoneDnssecConfig::default(),
        views: vec![],
        clients: vec![],
    });

    let server = warren::server::start(cfg, None).await.unwrap();
    let addr = server.dns_addrs[0];

    // 1. Split-horizon view-scoped and client-CIDR-scoped zones answer per client IP.
    let q = build_query(101, "www.split.example.", RecordType::A, false);
    for (client_ip, expected_ip) in [
        ("10.1.2.3", Ipv4Addr::new(10, 0, 0, 10)),
        ("192.168.50.9", Ipv4Addr::new(192, 168, 50, 10)),
        ("198.51.100.5", Ipv4Addr::new(203, 0, 113, 10)),
    ] {
        let (out, _trace) = server
            .resolver
            .handle(client_ip.parse::<IpAddr>().unwrap(), &q)
            .await;
        let Outcome::Respond(msg) = out else {
            panic!("expected response for {client_ip}");
        };
        assert_eq!(msg.response_code, ResponseCode::NoError);
        assert!(msg.authoritative);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].data, RData::A(A(expected_ip)));
    }

    // Real UDP query from 127.0.0.1 hits the `loopback` view-scoped zone variant.
    let local_udp = udp_query(addr, "app.localview.example.", RecordType::A, false).await;
    assert_eq!(local_udp.response_code, ResponseCode::NoError);
    assert!(local_udp.authoritative);
    assert_eq!(
        local_udp.answers[0].data,
        RData::A(A(Ipv4Addr::new(127, 0, 0, 42)))
    );

    // 2. ANAME apex flattening over live UDP for both A and AAAA, clamping TTL <= 120.
    let aname_a = udp_query(addr, "aname.example.", RecordType::A, false).await;
    assert_eq!(aname_a.response_code, ResponseCode::NoError);
    assert!(aname_a.authoritative);
    assert_eq!(aname_a.answers.len(), 1);
    assert_eq!(
        aname_a.answers[0].name,
        Name::from_ascii("aname.example.").unwrap()
    );
    assert_eq!(
        aname_a.answers[0].data,
        RData::A(A(Ipv4Addr::new(198, 51, 100, 77)))
    );
    assert!(aname_a.answers[0].ttl <= 120);

    let aname_aaaa = udp_query(addr, "aname.example.", RecordType::AAAA, false).await;
    assert_eq!(aname_aaaa.response_code, ResponseCode::NoError);
    assert!(aname_aaaa.authoritative);
    assert_eq!(aname_aaaa.answers.len(), 1);
    assert_eq!(
        aname_aaaa.answers[0].name,
        Name::from_ascii("aname.example.").unwrap()
    );
    assert_eq!(
        aname_aaaa.answers[0].data,
        RData::AAAA(hickory_proto::rr::rdata::AAAA(
            "2001:db8::77".parse::<Ipv6Addr>().unwrap()
        ))
    );
    assert!(aname_aaaa.answers[0].ttl <= 120);

    // Non-A/AAAA apex records and sibling records still resolve authoritatively alongside ANAME.
    let aname_txt = udp_query(addr, "aname.example.", RecordType::TXT, false).await;
    assert_eq!(aname_txt.response_code, ResponseCode::NoError);
    assert!(aname_txt.authoritative);
    assert!(
        aname_txt.answers[0]
            .data
            .to_string()
            .contains("v=spf1 -all")
    );

    let sibling_a = udp_query(addr, "www.aname.example.", RecordType::A, false).await;
    assert_eq!(sibling_a.response_code, ResponseCode::NoError);
    assert!(sibling_a.authoritative);
    assert_eq!(
        sibling_a.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 5)))
    );

    fake_task.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pull_zone_xot_over_tls_axfr_and_ixfr_with_tsig() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;
    use warren::config::{Config, ZoneConfig, ZoneKind};
    use warren::zones::transfer::pull_zone_with_tls_config;
    use warren::zones::tsig::TsigStore;
    use warren::zones::{ZoneStore, canonical_name};

    let dir = std::env::temp_dir().join(format!(
        "warren-xot-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let ck =
        rcgen::generate_simple_self_signed(vec!["xot.test".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, ck.cert.pem()).unwrap();
    std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();

    let tsig_secret_b64 = BASE64_STANDARD.encode(b"xot-loopback-tsig-secret-32bytes");
    let mut primary_cfg = Config::from_jsonc(
        &format!(
            r#"{{
              "acl": {{ "allow": ["127.0.0.0/8"] }},
              "blocking": {{ "enabled": false }},
              "tsig_keys": [
                {{ "name": "xot-key.example.com.", "algorithm": "hmac-sha256", "secret": "{tsig_secret_b64}" }}
              ],
              "zones": [
                {{
                  "name": "example.com.",
                  "kind": "primary",
                  "soa": {{
                    "mname": "ns1.example.com.",
                    "rname": "hostmaster.example.com.",
                    "serial": 200,
                    "refresh": 3600,
                    "retry": 600,
                    "expire": 604800,
                    "minimum": 300
                  }},
                  "records": [
                    {{ "name": "@", "rtype": "NS", "value": "ns1.example.com." }},
                    {{ "name": "www", "rtype": "A", "ttl": 300, "value": "192.0.2.55" }}
                  ],
                  "allow_transfer": [
                    {{ "cidr": "127.0.0.1/32", "tsig_key": "xot-key.example.com." }}
                  ]
                }}
              ]
            }}"#
        ),
        "xot-primary.jsonc",
    )
    .unwrap();
    primary_cfg.server.state_dir = dir.join("primary-state");

    let primary_resolver = warren::pipeline::Resolver::new(&primary_cfg).unwrap();
    let tls_cfg = warren::tls_listen::TlsConfig {
        dot_listen: vec!["127.0.0.1:0".parse().unwrap()],
        doh_listen: vec![],
        doh_path: "/dns-query".into(),
        doq_listen: vec![],
        doh3_listen: vec![],
        pad_responses: true,
        cert_file: Some(cert_path),
        key_file: Some(key_path),
        acme: None,
        acl: vec![],
        trusted_proxies: vec![],
        client_id: false,
        ddr: Default::default(),
    };

    let mut tasks = tokio::task::JoinSet::new();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (bound, _cert_store) = warren::tls_listen::start(
        &tls_cfg,
        primary_resolver.clone(),
        &dir,
        &mut tasks,
        stop_rx,
    )
    .await
    .unwrap();
    let dot_addr = bound.dot[0];

    // Configure Secondary pointing to `tls://127.0.0.1:<port>#xot.test`.
    let mut sec_cfg = Config {
        tsig_keys: primary_cfg.tsig_keys.clone(),
        ..Config::default()
    };
    sec_cfg.zones.push(ZoneConfig {
        name: "example.com.".into(),
        kind: ZoneKind::Secondary,
        enabled: true,
        default_ttl: 3600,
        file: None,
        soa: None,
        records: Vec::new(),
        primaries: vec![format!("tls://{dot_addr}#xot.test")],
        primary_tsig: Some("xot-key.example.com.".into()),
        allow_transfer: Vec::new(),
        also_notify: Vec::new(),
        allow_update: Vec::new(),
        dnssec: Default::default(),
        views: Vec::new(),
        clients: Vec::new(),
    });
    let secondary_store = ZoneStore::from_config(&sec_cfg).unwrap();
    let tsig_store = TsigStore::from_config(&sec_cfg.tsig_keys).unwrap();

    // Build client TLS config trusting the self-signed test cert with ALPN "dot".
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"dot".to_vec()];
    let client_tls = Arc::new(client_tls);

    let sec_state = dir.join("secondary-state");

    // 1. Cold XoT AXFR over TLS/853.
    let serial = pull_zone_with_tls_config(
        &secondary_store,
        &tsig_store,
        "example.com.",
        &sec_state,
        client_tls.clone(),
    )
    .await
    .unwrap();
    assert_eq!(serial, 200);
    let z = secondary_store.get_zone("example.com.").unwrap();
    assert_eq!(
        z.get_rrset(
            &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
            RecordType::A
        )
        .unwrap()[0]
            .data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 55)))
    );

    // 2. Mutate primary (serial 200 -> 201) and pull incremental IXFR over TLS.
    primary_resolver
        .zones()
        .add_record(
            "example.com.",
            Record::from_rdata(
                Name::from_ascii("xot-new.example.com.").unwrap(),
                120,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 88))),
            ),
        )
        .unwrap();
    let serial2 = pull_zone_with_tls_config(
        &secondary_store,
        &tsig_store,
        "example.com.",
        &sec_state,
        client_tls,
    )
    .await
    .unwrap();
    assert_eq!(serial2, 201);
    let z2 = secondary_store.get_zone("example.com.").unwrap();
    assert!(
        z2.get_rrset(
            &canonical_name(&Name::from_ascii("xot-new.example.com.").unwrap()),
            RecordType::A
        )
        .is_some()
    );

    let _ = stop_tx.send(true);
    tasks.abort_all();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_picks_up_primary_bind_file_edits() {
    let dir = temp_dir("primary-bind-reload");
    let zone_file = dir.join("reload.test.zone");
    let cfg_file = dir.join("warren.jsonc");

    let write_zone = |serial: u32, ip: &str| {
        std::fs::write(
            &zone_file,
            format!(
                "$ORIGIN reload.test.\n\
                 $TTL 300\n\
                 @ IN SOA ns1.reload.test. hostmaster.reload.test. {serial} 3600 600 86400 300\n\
                 @ IN NS ns1.reload.test.\n\
                 ns1 IN A 192.0.2.53\n\
                 www IN A {ip}\n"
            ),
        )
        .unwrap();
    };
    write_zone(2026010101, "192.0.2.1");

    let mut cfg = base_config(&dir);
    cfg.cache.enabled = true;
    cfg.zones.push(ZoneConfig {
        name: "reload.test.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        file: Some(zone_file.clone()),
        default_ttl: 300,
        soa: None,
        records: Vec::new(),
        primaries: Vec::new(),
        primary_tsig: None,
        allow_transfer: Vec::new(),
        also_notify: Vec::new(),
        allow_update: Vec::new(),
        dnssec: Default::default(),
        views: Vec::new(),
        clients: Vec::new(),
    });
    std::fs::write(&cfg_file, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let server = warren::server::start(Config::load(&cfg_file).unwrap(), Some(cfg_file.clone()))
        .await
        .unwrap();
    let dns_addr = server.dns_addrs[0];

    let a1 = udp_query(dns_addr, "www.reload.test.", RecordType::A, false).await;
    assert_eq!(a1.metadata.response_code, ResponseCode::NoError);
    assert_eq!(a1.answers[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
    let soa1 = udp_query(dns_addr, "reload.test.", RecordType::SOA, false).await;
    let serial1 = match &soa1.answers[0].data {
        RData::SOA(s) => s.serial,
        other => panic!("expected SOA, got {other:?}"),
    };
    assert_eq!(serial1, 2026010101);

    // Edit ONLY the BIND zone file without touching the JSON config file.
    write_zone(2026010102, "192.0.2.2");
    server.reload().await.unwrap();

    let a2 = udp_query(dns_addr, "www.reload.test.", RecordType::A, false).await;
    assert_eq!(a2.metadata.response_code, ResponseCode::NoError);
    assert_eq!(a2.answers[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 2))));
    let soa2 = udp_query(dns_addr, "reload.test.", RecordType::SOA, false).await;
    let serial2 = match &soa2.answers[0].data {
        RData::SOA(s) => s.serial,
        other => panic!("expected SOA, got {other:?}"),
    };
    assert_eq!(serial2, 2026010102);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_horizon_primary_views_both_dnssec_signed_on_start_and_reload() {
    let dir = temp_dir("split-dnssec-views");

    let make_zone = |clients: Vec<String>, ip: &str, serial: u32| ZoneConfig {
        name: "split-dnssec.test.".into(),
        kind: ZoneKind::Primary,
        enabled: true,
        file: None,
        default_ttl: 300,
        soa: Some(ZoneSoaConfig {
            mname: "ns1.split-dnssec.test.".into(),
            rname: "hostmaster.split-dnssec.test.".into(),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
            ttl: None,
        }),
        records: vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(300),
                value: "ns1.split-dnssec.test.".into(),
            },
            ZoneRecordConfig {
                name: "ns1".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.53".into(),
            },
            ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: ip.into(),
            },
        ],
        primaries: Vec::new(),
        primary_tsig: None,
        allow_transfer: Vec::new(),
        also_notify: Vec::new(),
        allow_update: Vec::new(),
        dnssec: ZoneDnssecConfig {
            enabled: true,
            algorithm: DnssecAlgorithm::EcdsaP256Sha256,
            ..Default::default()
        },
        views: Vec::new(),
        clients,
    };

    let mut cfg = base_config(&dir);
    cfg.acl.allow = vec!["0.0.0.0/0".parse().unwrap()];
    cfg.zones
        .push(make_zone(vec![], "203.0.113.10", 2026010101));
    cfg.zones.push(make_zone(
        vec!["10.1.0.0/24".into()],
        "10.1.0.10",
        2026010101,
    ));

    let resolver = warren::pipeline::Resolver::new(&cfg).unwrap();

    let assert_signed_a = |resp: &Message, expected_ip: Ipv4Addr, dnskeys: &[DNSKEY]| {
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        let a_recs: Vec<&Record> = resp
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::A)
            .collect();
        assert_eq!(
            a_recs.len(),
            1,
            "expected 1 A record, got {:?}",
            resp.answers
        );
        assert_eq!(a_recs[0].data, RData::A(A(expected_ip)));

        let rrsigs: Vec<&RRSIG> = resp
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(sig),
                _ => None,
            })
            .filter(|sig| sig.input().type_covered == RecordType::A)
            .collect();
        assert!(
            !rrsigs.is_empty(),
            "expected RRSIG covering A for {expected_ip}, got {:?}",
            resp.answers
        );
        let sig = rrsigs[0];
        let tbs = TBS::from_input(
            &Name::from_ascii("www.split-dnssec.test.").unwrap(),
            DNSClass::IN,
            sig.input(),
            a_recs.iter().copied(),
        )
        .unwrap();
        let verified = dnskeys.iter().any(|k| {
            k.calculate_key_tag().ok() == Some(sig.input().key_tag)
                && k.public_key().verify(tbs.as_ref(), sig.sig()).is_ok()
        });
        assert!(
            verified,
            "RRSIG for {expected_ip} failed cryptographic verification"
        );
    };

    async fn fetch_dnskeys(res: &warren::pipeline::Resolver, client: IpAddr) -> Vec<DNSKEY> {
        let req = build_query(1, "split-dnssec.test.", RecordType::DNSKEY, true);
        let (out, _) = res.handle(client, &req).await;
        let msg = out.into_message().unwrap();
        msg.answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
                _ => None,
            })
            .collect()
    }

    let lan_client: IpAddr = "10.1.0.5".parse().unwrap();
    let default_client: IpAddr = "192.0.2.5".parse().unwrap();

    // Startup: both views have distinct A answers and valid cryptographic RRSIGs.
    let dnskeys = fetch_dnskeys(&resolver, default_client).await;
    assert!(!dnskeys.is_empty());

    let (lan_out, _) = resolver
        .handle(
            lan_client,
            &build_query(2, "www.split-dnssec.test.", RecordType::A, true),
        )
        .await;
    assert_signed_a(
        &lan_out.into_message().unwrap(),
        Ipv4Addr::new(10, 1, 0, 10),
        &dnskeys,
    );

    let (def_out, _) = resolver
        .handle(
            default_client,
            &build_query(3, "www.split-dnssec.test.", RecordType::A, true),
        )
        .await;
    assert_signed_a(
        &def_out.into_message().unwrap(),
        Ipv4Addr::new(203, 0, 113, 10),
        &dnskeys,
    );

    // Reload with updated records in both views: both must re-sign independently.
    cfg.zones[0].records[2].value = "203.0.113.20".into();
    cfg.zones[0].soa.as_mut().unwrap().serial = 2026010102;
    cfg.zones[1].records[2].value = "10.1.0.20".into();
    cfg.zones[1].soa.as_mut().unwrap().serial = 2026010102;
    resolver.reload(&cfg).unwrap();

    let (lan_out2, _) = resolver
        .handle(
            lan_client,
            &build_query(4, "www.split-dnssec.test.", RecordType::A, true),
        )
        .await;
    assert_signed_a(
        &lan_out2.into_message().unwrap(),
        Ipv4Addr::new(10, 1, 0, 20),
        &dnskeys,
    );

    let (def_out2, _) = resolver
        .handle(
            default_client,
            &build_query(5, "www.split-dnssec.test.", RecordType::A, true),
        )
        .await;
    assert_signed_a(
        &def_out2.into_message().unwrap(),
        Ipv4Addr::new(203, 0, 113, 20),
        &dnskeys,
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_horizon_secondary_views_sync_and_restore_independently() {
    let dir = temp_dir("split-secondary-views");
    let p1_dir = dir.join("primary-a");
    let p2_dir = dir.join("primary-b");
    let sec_dir = dir.join("secondary");
    std::fs::create_dir_all(&p1_dir).unwrap();
    std::fs::create_dir_all(&p2_dir).unwrap();
    std::fs::create_dir_all(&sec_dir).unwrap();

    let make_primary_cfg = |d: &Path, ip: &str, serial: u32| {
        let mut cfg = base_config(d);
        cfg.zones.push(ZoneConfig {
            name: "split-sec.test.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            file: None,
            default_ttl: 300,
            soa: Some(ZoneSoaConfig {
                mname: "ns1.split-sec.test.".into(),
                rname: "hostmaster.split-sec.test.".into(),
                serial,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
                ttl: None,
            }),
            records: vec![
                ZoneRecordConfig {
                    name: "@".into(),
                    rtype: "NS".into(),
                    ttl: Some(300),
                    value: "ns1.split-sec.test.".into(),
                },
                ZoneRecordConfig {
                    name: "ns1".into(),
                    rtype: "A".into(),
                    ttl: Some(300),
                    value: "127.0.0.1".into(),
                },
                ZoneRecordConfig {
                    name: "www".into(),
                    rtype: "A".into(),
                    ttl: Some(300),
                    value: ip.into(),
                },
            ],
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer: vec![ZoneAclEntry {
                cidr: Some("127.0.0.0/8".into()),
                tsig_key: None,
            }],
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        cfg
    };

    let primary_a = warren::server::start(make_primary_cfg(&p1_dir, "10.10.1.1", 1001), None)
        .await
        .unwrap();
    let primary_b = warren::server::start(make_primary_cfg(&p2_dir, "10.20.2.2", 2002), None)
        .await
        .unwrap();
    let addr_a = primary_a.dns_addrs[0];
    let addr_b = primary_b.dns_addrs[0];

    let make_sec_cfg = |prim_a: String, prim_b: String| {
        let mut cfg = base_config(&sec_dir);
        cfg.acl.allow = vec!["0.0.0.0/0".parse().unwrap()];
        cfg.zones.push(ZoneConfig {
            name: "split-sec.test.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            file: None,
            default_ttl: 300,
            soa: None,
            records: Vec::new(),
            primaries: vec![prim_a],
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: vec!["10.1.0.0/24".into()],
        });
        cfg.zones.push(ZoneConfig {
            name: "split-sec.test.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            file: None,
            default_ttl: 300,
            soa: None,
            records: Vec::new(),
            primaries: vec![prim_b],
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        cfg
    };

    let sec = warren::server::start(make_sec_cfg(addr_a.to_string(), addr_b.to_string()), None)
        .await
        .unwrap();

    let lan_client: IpAddr = "10.1.0.5".parse().unwrap();
    let def_client: IpAddr = "192.0.2.5".parse().unwrap();

    async fn query_a(res: &warren::pipeline::Resolver, client: IpAddr) -> Option<Ipv4Addr> {
        let req = build_query(9, "www.split-sec.test.", RecordType::A, false);
        let (out, _) = res.handle(client, &req).await;
        out.into_message().and_then(|m| {
            if m.metadata.response_code != ResponseCode::NoError {
                return None;
            }
            m.answers.into_iter().find_map(|r| match r.data {
                RData::A(A(ip)) => Some(ip),
                _ => None,
            })
        })
    }

    // Wait for background zone_daemon to sync BOTH split-horizon secondary variants independently.
    let mut synced = false;
    for _ in 0..60 {
        let a = query_a(&sec.resolver, lan_client).await;
        let b = query_a(&sec.resolver, def_client).await;
        if a == Some(Ipv4Addr::new(10, 10, 1, 1)) && b == Some(Ipv4Addr::new(10, 20, 2, 2)) {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        synced,
        "both split-horizon secondary variants must sync independently: lan={:?} default={:?}",
        query_a(&sec.resolver, lan_client).await,
        query_a(&sec.resolver, def_client).await
    );

    // Shut down secondary AND both primaries so restart must preload distinct disk caches.
    sec.shutdown().await;
    primary_a.shutdown().await;
    primary_b.shutdown().await;

    let restarted = warren::server::start(
        make_sec_cfg("127.0.0.1:9".into(), "127.0.0.1:9".into()),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        query_a(&restarted.resolver, lan_client).await,
        Some(Ipv4Addr::new(10, 10, 1, 1))
    );
    assert_eq!(
        query_a(&restarted.resolver, def_client).await,
        Some(Ipv4Addr::new(10, 20, 2, 2))
    );

    restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
