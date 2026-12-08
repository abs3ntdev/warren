//! Real-Time Threat Heuristics plugin (`threat-intel`):
//! - DNS tunneling & DGA detection (Shannon entropy, label/QNAME length, digit/hex ratio,
//!   consonant runs, vowel ratio, plus per-client 60s sliding-window high-entropy & TXT/NULL bursts)
//! - IDN / punycode (`xn--`) homograph detection & configurable high-risk TLD checks
//! - Optional Newly Registered Domain (NRD) feed fetching via `blocklist-source.fetch`
//!   so warren compiles feeds directly into `CompiledSet` with zero hot-path WASM cost
//! - `alert` mode (default): off-path `query-log` analysis with zero hot-path WASM entry
//! - `block` mode: additionally enforces `request-block` on the hot path
//! - `control` methods: `stats`, `events`, `check`

// Host-target builds (`cargo test`) only run pure-Rust modules and tests; WASM glue is wasm-only.
#![cfg_attr(not(target_family = "wasm"), allow(dead_code, unused_imports))]

pub mod config;
pub mod detector;
pub mod state;

use std::cell::RefCell;
#[cfg(target_family = "wasm")]
use std::time::Duration;

use warren_plugin_sdk::log;
use warren_plugin_sdk::prelude::*;

use crate::config::{Cfg, Mode, SCHEMA};
use crate::state::Engine;

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
}

fn with_engine<T>(f: impl FnOnce(&mut Engine) -> T) -> Result<T, String> {
    ENGINE.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .map(f)
            .ok_or_else(|| "threat-intel plugin not initialized".to_string())
    })
}

/// Filters returned by `init`: in `alert` mode, use reserved qtype 0 so the host never enters
/// WebAssembly on the hot `request-block` path (zero hot-path overhead).
pub fn init_filters_for_mode(mode: Mode) -> Filters {
    match mode {
        Mode::Alert => Filters {
            zones: vec![],
            qtypes: vec![0],
            clients: vec![],
            groups: vec![],
        },
        Mode::Block => Filters::default(),
    }
}

#[cfg(target_family = "wasm")]
async fn fetch_url(url: &str, timeout: Duration) -> Result<String, String> {
    use wstd::http::{Body, Client, Request};
    let mut client = Client::new();
    client.set_connect_timeout(timeout);
    client.set_first_byte_timeout(timeout);
    client.set_between_bytes_timeout(timeout);
    let req = Request::get(url)
        .header("user-agent", "warren-plugin-threat-intel/0.1")
        .body(Body::empty())
        .map_err(|e| format!("{url}: {e}"))?;
    let resp = client
        .send(req)
        .await
        .map_err(|e| format!("{url}: {e:?}"))?;
    let status = resp.status();
    let text = resp
        .into_body()
        .str_contents()
        .await
        .map_err(|e| format!("{url}: reading body: {e:?}"))?
        .to_string();
    if !status.is_success() {
        return Err(format!("{url}: HTTP {status}"));
    }
    Ok(text)
}

#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
struct P;

impl Plugin for P {
    const HOOKS: &'static [Hook] = &[
        Hook::QueryLog,
        Hook::QueryLogExt,
        Hook::RequestBlock,
        Hook::BlocklistSource,
        Hook::Control,
    ];

    fn config_schema() -> String {
        SCHEMA.into()
    }

    fn init(config: String) -> Result<Filters, String> {
        let cfg: Cfg = parse_config(&config)?;
        let mode = cfg.mode;
        let engine = Engine::try_new(cfg)?;
        ENGINE.with(|cell| *cell.borrow_mut() = Some(engine));
        Ok(init_filters_for_mode(mode))
    }

    fn block(q: Query) -> BlockAction {
        let hit = ENGINE.with(|cell| {
            let borrow = cell.borrow();
            let engine = borrow.as_ref()?;
            engine.detector.should_block(&q.name, q.qtype, &q.client)
        });
        if let Some(res) = hit {
            if let Some(cat) = res.category {
                host::counter(
                    "threat_intel_blocked",
                    &[("category".into(), cat.as_str().into())],
                    1,
                );
            }
            BlockAction::Block
        } else {
            BlockAction::Pass
        }
    }

    fn log_batch(events: Vec<QueryEvent>) -> Result<(), String> {
        Self::log_batch_tagged(
            events
                .into_iter()
                .map(|event| TaggedEvent { event, tags: 0 })
                .collect(),
        )
    }

    fn log_batch_tagged(events: Vec<TaggedEvent>) -> Result<(), String> {
        let (bumps, alerts) = with_engine(|engine| {
            let mut bumps = Vec::new();
            let mut alerts = Vec::new();
            for TaggedEvent { event: e, tags } in &events {
                if e.rcode.is_none() || e.name.is_empty() {
                    continue;
                }
                let outcome = engine.record_query(
                    e.timestamp_ms,
                    &e.client,
                    &e.name,
                    e.qtype,
                    tags & TAG_SYSTEM != 0,
                );
                bumps.extend(outcome.counter_bumps);
                alerts.extend(outcome.alerts);
            }
            (bumps, alerts)
        })?;

        for cat in bumps {
            host::counter(
                "threat_intel_findings",
                &[("category".into(), cat.as_str().into())],
                1,
            );
        }
        for alert in alerts {
            log::warn(format!("{}: {}", alert.title, alert.body));
            let prio = if alert.high_priority {
                host::Priority::High
            } else {
                host::Priority::Default
            };
            host::alert(&alert.title, &alert.body, prio);
        }
        Ok(())
    }

    fn fetch_blocklist() -> Result<ListData, String> {
        let cfg = with_engine(|engine| engine.cfg().clone())?;
        if cfg.nrd_urls.is_empty() {
            return Ok(ListData::default());
        }
        #[cfg(target_family = "wasm")]
        {
            let timeout = Duration::from_millis(cfg.nrd_timeout_ms);
            let mut raw = Vec::with_capacity(cfg.nrd_urls.len());
            for url in &cfg.nrd_urls {
                match wstd::runtime::block_on(fetch_url(url, timeout)) {
                    Ok(text) => {
                        host::counter(
                            "threat_intel_nrd_bytes",
                            &[("url".into(), url.clone())],
                            text.len() as u64,
                        );
                        raw.push(RawList::new(text, cfg.nrd_format.as_deref()));
                    }
                    Err(e) if cfg.nrd_skip_failed_urls => {
                        log::warn(format!("skipping NRD feed {e}"))
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(ListData {
                entries: vec![],
                raw,
            })
        }
        #[cfg(not(target_family = "wasm"))]
        {
            Ok(ListData::default())
        }
    }

    fn control(method: String, params: String) -> Result<String, String> {
        let p: serde_json::Value = serde_json::from_str(&params).unwrap_or(serde_json::Value::Null);
        let out = with_engine(|engine| engine.control(&method, &p))??;
        Ok(out.to_string())
    }
}

#[cfg(target_family = "wasm")]
warren_plugin_sdk::export!(P);

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::config::{Cfg, Mode, Net, SCHEMA};
    use crate::detector::{
        Category, Detector, QTYPE_NULL, QTYPE_TXT, consonant_run_and_vowel_ratio, digit_hex_ratio,
        shannon_entropy,
    };
    use crate::state::Engine;

    #[test]
    fn shannon_entropy_properties() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaa"), 0.0);
        assert!((shannon_entropy("0123456789abcdef") - 4.0).abs() < 1e-9);
        assert!(shannon_entropy("google") < 2.5);
        assert!(shannon_entropy("xk9q2m7v4p8w1z6n3b5c") > 4.0);
    }

    #[test]
    fn lexical_feature_helpers() {
        let (d, h) = digit_hex_ratio("4a7f9c2e8b1d6f0a");
        assert!((h - 1.0).abs() < 1e-9);
        assert!(d > 0.4 && d < 0.7);

        let (run, vr) = consonant_run_and_vowel_ratio("xkqmvpwznbctrdfghj");
        assert_eq!(run, 18);
        assert_eq!(vr, 0.0);

        let (run_ok, vr_ok) = consonant_run_and_vowel_ratio("international-conference");
        assert!(run_ok <= 3);
        assert!(vr_ok > 0.35);
    }

    #[test]
    fn detects_dga_and_tunneling_without_false_positives() {
        let det = Detector::try_new(Cfg::default()).unwrap();

        // DGA 2-label domain
        let dga = det.evaluate("xk9q2m7v4p8w1z6n3b5c.com", 1);
        assert!(dga.flagged);
        assert_eq!(dga.category, Some(Category::Dga));
        assert!(dga.entropy >= 3.8);

        // DGA behind www.
        let dga_www = det.evaluate("www.qwrtypsdfghjklzxcvbn.net", 1);
        assert!(dga_www.flagged);
        assert_eq!(dga_www.category, Some(Category::Dga));

        // High-entropy subdomain tunneling
        let tun = det.evaluate("a1b2c3d4e5f6g7h8i9j0k1l2.tunnel.example.com", QTYPE_TXT);
        assert!(tun.flagged);
        assert_eq!(tun.category, Some(Category::Tunneling));

        // Pure hex subdomain tunneling
        let hex_tun = det.evaluate("4a7f9c2e8b1d6f0a3c5e9b2d.c2.example.org", 1);
        assert!(hex_tun.flagged);
        assert_eq!(hex_tun.category, Some(Category::Tunneling));

        // Chunked multi-label tunneling payload
        let chunked = det.evaluate(
            "a1b2c3d4e5.f6a7b8c9d0.9876543210.fedcba9876.exfil.example.com",
            1,
        );
        assert!(chunked.flagged);
        assert_eq!(chunked.category, Some(Category::Tunneling));

        // Excessive QNAME length (>= 120)
        let long_qname = format!(
            "{}.{}.{}.example.com",
            "a".repeat(45),
            "b".repeat(45),
            "c".repeat(45)
        );
        let len_res = det.evaluate(&long_qname, 1);
        assert!(len_res.flagged);
        assert_eq!(len_res.category, Some(Category::Tunneling));

        // Clean domains must NOT flag
        for clean in [
            "google.com",
            "api.github.com",
            "international-conference-registration.example.org",
            "docs.rust-lang.org",
            "mail.google.com",
        ] {
            let r = det.evaluate(clean, 1);
            assert!(!r.flagged, "unexpected flag for {clean}: {:?}", r.reasons);
        }
    }

    #[test]
    fn benign_infra_cdn_and_allow_domains_exempt() {
        let cfg = Cfg {
            allow_domains: vec!["trusted-tunnel.example.com".into(), "safe.zip".into()],
            ..Default::default()
        };
        let det = Detector::try_new(cfg).unwrap();

        for benign in [
            "1.0.168.192.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "_dmarc.example.com",
            "s20240101._domainkey.example.com",
            "xk9q2m7v4p8w1z6n3b5c.local",
            "a1b2c3d4e5f6g7h8i9j0k1l2.lan",
            "a1b2c3d4e5f6g7h8i9j0k1l2.cloudfront.net",
            "a1b2c3d4e5f6g7h8i9j0k1l2.trusted-tunnel.example.com",
            "download.safe.zip",
            "xn--pple-43d.trusted-tunnel.example.com",
        ] {
            let r = det.evaluate(benign, QTYPE_TXT);
            assert!(!r.flagged, "expected {benign} to be exempt, got {:?}", r);
        }
    }

    #[test]
    fn punycode_homograph_detection_and_toggles() {
        let det = Detector::try_new(Cfg::default()).unwrap();

        // Mixed-script homograph (ASCII prefix + punycode delta)
        let mixed = det.evaluate("xn--pple-43d.com", 1);
        assert!(mixed.flagged);
        assert_eq!(mixed.category, Some(Category::Homograph));
        assert!(mixed.score >= 0.9);

        // Pure non-ASCII IDN punycode label + ASCII TLD
        let idn = det.evaluate("xn--fsq.com", 1);
        assert!(idn.flagged);
        assert_eq!(idn.category, Some(Category::Homograph));
        assert!(mixed.score > idn.score);

        // Alert toggle off
        let cfg = Cfg {
            alert_punycode: false,
            ..Default::default()
        };
        let det_no_alert = Detector::try_new(cfg).unwrap();
        assert!(!det_no_alert.evaluate("xn--pple-43d.com", 1).flagged);

        // Block mode respects block_punycode
        let cfg_block = Cfg {
            mode: Mode::Block,
            block_punycode: false,
            ..Default::default()
        };
        let det_no_block = Detector::try_new(cfg_block).unwrap();
        assert!(
            det_no_block
                .should_block("xn--pple-43d.com", 1, "10.0.0.5")
                .is_none()
        );
    }

    #[test]
    fn high_risk_tlds_default_custom_and_empty() {
        let det = Detector::try_new(Cfg::default()).unwrap();
        for domain in [
            "invoice.zip",
            "video.mov",
            "free.tk",
            "promo.xyz",
            "clickbait.click",
        ] {
            let r = det.evaluate(domain, 1);
            assert!(r.flagged, "expected {domain} to flag");
            assert_eq!(r.category, Some(Category::HighRiskTld));
        }
        assert!(!det.evaluate("example.com", 1).flagged);

        // Empty list disables high-risk TLD checks
        let cfg = Cfg {
            high_risk_tlds: vec![],
            ..Default::default()
        };
        let det_empty = Detector::try_new(cfg).unwrap();
        assert!(!det_empty.evaluate("invoice.zip", 1).flagged);

        // Custom TLD normalized with leading dot / uppercase
        let cfg_custom = Cfg {
            high_risk_tlds: vec![".BADTLD".into()],
            ..Default::default()
        };
        let det_custom = Detector::try_new(cfg_custom).unwrap();
        assert_eq!(
            det_custom.evaluate("foo.badtld", 1).category,
            Some(Category::HighRiskTld)
        );
    }

    #[test]
    fn per_client_txt_and_high_entropy_burst_detection() {
        let cfg = Cfg {
            tunnel_queries_per_min: 5,
            txt_queries_per_min: 4,
            alert_cooldown_secs: 300,
            ..Default::default()
        };
        let mut eng = Engine::try_new(cfg).unwrap();

        // 4 TXT queries at threshold -> NOT yet exceeding txt_queries_per_min (4)
        for i in 0..4 {
            let out = eng.record_query(
                100_000 + i * 1000,
                "10.0.0.10",
                &format!("q{i}.example.com"),
                QTYPE_TXT,
                false,
            );
            assert!(out.findings.is_empty());
        }
        // 5th NULL query within 60s -> exceeds 4, triggers Tunneling burst!
        let out = eng.record_query(105_000, "10.0.0.10", "q4.example.com", QTYPE_NULL, false);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].category, Category::Tunneling);
        assert!(out.findings[0].reason.contains("TXT/NULL query burst"));
        assert_eq!(out.alerts.len(), 1);

        // Benign _dmarc TXT queries do NOT trigger TXT burst for another client
        for i in 0..20 {
            let out = eng.record_query(
                100_000 + i * 1000,
                "10.0.0.11",
                "_dmarc.example.com",
                QTYPE_TXT,
                false,
            );
            assert!(out.findings.is_empty());
        }

        // High-entropy medium-length (14 char, below min_label_len=18) burst exceeds tunnel_queries_per_min (5)
        for i in 0..5 {
            let dom = format!("xk9q2m7v4p8w1{i}.sub.example.com");
            let out = eng.record_query(200_000 + i * 1000, "10.0.0.20", &dom, 1, false);
            assert!(
                out.findings.is_empty(),
                "single 14-char label should not flag individually"
            );
        }
        let burst = eng.record_query(
            206_000,
            "10.0.0.20",
            "xk9q2m7v4p8w19.sub.example.com",
            1,
            false,
        );
        assert_eq!(burst.findings.len(), 1);
        assert_eq!(burst.findings[0].category, Category::Tunneling);
        assert!(
            burst.findings[0]
                .reason
                .contains("high-entropy query burst")
        );

        // Sliding window expires after 60 seconds
        let later = eng.record_query(
            300_000,
            "10.0.0.20",
            "xk9q2m7v4p8w1z.sub.example.com",
            1,
            false,
        );
        assert!(later.findings.is_empty());
    }

    #[test]
    fn mode_block_allow_clients_and_filters() {
        assert_eq!(init_filters_for_mode(Mode::Alert).qtypes, vec![0]);
        assert!(init_filters_for_mode(Mode::Block).qtypes.is_empty());

        let cfg = Cfg {
            mode: Mode::Alert,
            ..Default::default()
        };
        let det_alert = Detector::try_new(cfg).unwrap();
        assert!(
            det_alert
                .should_block("evil.zip", 1, "192.168.1.5")
                .is_none()
        );

        let cfg = Cfg {
            mode: Mode::Block,
            allow_clients: vec!["192.168.1.0/24".into(), "fd00::1".into()],
            ..Default::default()
        };
        let det_block = Detector::try_new(cfg).unwrap();
        // Exempt client CIDR/IP is never blocked
        assert!(
            det_block
                .should_block("evil.zip", 1, "192.168.1.42")
                .is_none()
        );
        assert!(
            det_block
                .should_block("xn--pple-43d.com", 1, "fd00::1")
                .is_none()
        );
        // Non-exempt client IS blocked
        assert!(det_block.should_block("evil.zip", 1, "10.0.0.5").is_some());
        assert!(
            det_block
                .should_block("xn--pple-43d.com", 1, "10.0.0.5")
                .is_some()
        );
        assert!(
            det_block
                .should_block("xk9q2m7v4p8w1z6n3b5c.com", 1, "10.0.0.5")
                .is_some()
        );
        assert!(
            det_block
                .should_block("example.com", 1, "10.0.0.5")
                .is_none()
        );
    }

    #[test]
    fn control_check_stats_events_and_ring_bounds() {
        let cfg = Cfg {
            max_events: 3,
            alert_cooldown_secs: 60,
            nrd_urls: vec!["https://feeds.example.test/nrd.txt".into()],
            ..Default::default()
        };
        let mut eng = Engine::try_new(cfg).unwrap();

        // Populate 4 findings (ring capacity = 3 -> oldest evicted)
        let o1 = eng.record_query(1_000, "10.0.0.1", "first.zip", 1, false);
        assert_eq!(o1.alerts.len(), 1);
        // Same client + category within cooldown -> alert suppressed, finding still recorded
        let o2 = eng.record_query(2_000, "10.0.0.1", "second.zip", 1, false);
        assert_eq!(o2.alerts.len(), 0);
        let o3 = eng.record_query(3_000, "10.0.0.2", "xn--pple-43d.com", 1, false);
        assert_eq!(o3.alerts.len(), 1);
        let o4 = eng.record_query(4_000, "10.0.0.3", "xk9q2m7v4p8w1z6n3b5c.com", 1, false);
        assert_eq!(o4.alerts.len(), 1);

        // `stats`
        let stats = eng.control("stats", &Value::Null).unwrap();
        assert_eq!(stats["mode"], "alert");
        assert_eq!(stats["nrd_feeds"], 1);
        assert_eq!(stats["totals"]["high_risk_tld"], 2);
        assert_eq!(stats["totals"]["homograph"], 1);
        assert_eq!(stats["totals"]["dga"], 1);
        assert_eq!(stats["totals"]["total"], 4);
        assert_eq!(stats["alerts_sent"], 3);
        assert_eq!(stats["stored_events"], 3);
        assert_eq!(stats["active_client_scores"].as_array().unwrap().len(), 3);

        // `events` newest-first, bounded to 3 (first.zip evicted)
        let evs = eng.control("events", &json!({"limit": "10"})).unwrap();
        let rows = evs["events"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["domain"], "xk9q2m7v4p8w1z6n3b5c.com");
        assert_eq!(rows[1]["domain"], "xn--pple-43d.com");
        assert_eq!(rows[2]["domain"], "second.zip");

        // `events` filtered by category and client
        let filtered = eng
            .control(
                "events",
                &json!({"category": "homograph", "client": "10.0.0.2"}),
            )
            .unwrap();
        assert_eq!(filtered["events"].as_array().unwrap().len(), 1);
        assert!(
            eng.control("events", &json!({"category": "bogus"}))
                .is_err()
        );

        // `check`
        let chk = eng
            .control(
                "check",
                &json!({"domain": "xn--pple-43d.com", "qtype": "TXT"}),
            )
            .unwrap();
        assert_eq!(chk["flagged"], true);
        assert_eq!(chk["category"], "homograph");
        assert!(chk["entropy"].as_f64().unwrap() > 0.0);
        assert!(!chk["reasons"].as_array().unwrap().is_empty());

        let clean = eng
            .control("check", &json!({"domain": "example.com"}))
            .unwrap();
        assert_eq!(clean["flagged"], false);
        assert!(clean["category"].is_null());

        assert!(eng.control("check", &json!({})).is_err());
        assert!(eng.control("unknown", &Value::Null).is_err());
    }

    #[test]
    fn config_schema_and_validation() {
        let schema: Value = serde_json::from_str(SCHEMA).expect("SCHEMA must be valid JSON");
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        let props = schema["properties"].as_object().expect("schema properties");

        // Default Cfg serializes cleanly and every field is documented in SCHEMA
        let default_cfg: Cfg = serde_json::from_str("{}").expect("empty config must parse");
        default_cfg
            .validate()
            .expect("default config must validate");
        let serialized = serde_json::to_value(&default_cfg).unwrap();
        for key in serialized.as_object().unwrap().keys() {
            assert!(props.contains_key(key), "SCHEMA missing property {key:?}");
        }
        assert_eq!(props.len(), serialized.as_object().unwrap().len());

        // Invalid values fail validation
        let bad = Cfg {
            allow_clients: vec!["not-an-ip".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad2 = Cfg {
            entropy_threshold: 9.5,
            ..Default::default()
        };
        assert!(bad2.validate().is_err());

        assert!(
            Net::parse("192.168.1.0/24")
                .unwrap()
                .contains(&"192.168.1.99".parse().unwrap())
        );
        assert!(
            !Net::parse("192.168.1.0/24")
                .unwrap()
                .contains(&"192.168.2.1".parse().unwrap())
        );
        assert!(Net::parse("192.168.1.0/33").is_none());
    }
}
