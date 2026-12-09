//! Declarative offline DNS contract testing (`warren test <spec>`).
//!
//! Evaluates a JSONC suite of DNS assertions against a target warren config completely
//! offline (without sending packets to upstream servers or downloading remote blocklists).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use serde::{Deserialize, Serialize};

use crate::{Resolver, Stage, TAG_WOULD_BLOCK};
use warren_blocking::{ListUpdate, parse_bytes};
use warren_config::{Config, parse_jsonc};
use warren_dns_data::rewrite::normalize;

/// Top-level JSONC contract test specification.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractSpec {
    /// Optional JSON Schema reference (ignored).
    #[serde(rename = "$schema", default)]
    pub schema: Option<String>,
    /// Optional path to a config file/dir (relative to the spec file); overrides `-c`.
    #[serde(default)]
    pub config: Option<PathBuf>,
    /// Ordered list of DNS contract assertions.
    #[serde(default)]
    pub cases: Vec<ContractCase>,
}

/// One declarative DNS test case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractCase {
    pub name: String,
    pub qname: String,
    #[serde(default = "default_qtype")]
    pub qtype: String,
    #[serde(default = "default_client")]
    pub client: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub expect_stage: Option<String>,
    #[serde(default)]
    pub expect_decision: Option<String>,
    #[serde(default)]
    pub expect_rcode: Option<String>,
    #[serde(default)]
    pub expect_answers: Option<Vec<String>>,
    #[serde(default)]
    pub expect_rule_contains: Option<String>,
    #[serde(default)]
    pub expect_would_block: Option<bool>,
}

fn default_qtype() -> String {
    "A".into()
}

fn default_client() -> String {
    "127.0.0.1".into()
}

/// Result of running a single contract test case.
#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    pub name: String,
    pub qname: String,
    pub qtype: String,
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub passed: bool,
    pub actual_stage: Option<String>,
    pub actual_decision: Option<String>,
    pub actual_rcode: String,
    pub actual_answers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_rule: Option<String>,
    pub actual_would_block: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

/// Summary report for a full contract test run.
#[derive(Debug, Clone, Serialize)]
pub struct ContractReport {
    pub config: String,
    pub spec: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub all_passed: bool,
    pub results: Vec<CaseResult>,
}

/// Load a JSONC spec from disk, build an offline resolver from the resolved config,
/// and evaluate every case.
pub async fn run_spec(config_path: &Path, spec_path: &Path) -> Result<ContractReport> {
    let text = std::fs::read_to_string(spec_path)
        .with_context(|| format!("reading contract spec {}", spec_path.display()))?;
    let spec: ContractSpec = parse_jsonc(&text, &spec_path.display().to_string())
        .context("parsing contract test spec")?;

    let target_cfg = match &spec.config {
        Some(p) if p.is_relative() => spec_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join(p))
            .unwrap_or_else(|| p.clone()),
        Some(p) => p.clone(),
        None => config_path.to_path_buf(),
    };
    let cfg = Config::load(&target_cfg)
        .with_context(|| format!("loading config {}", target_cfg.display()))?;

    run_spec_with_config(
        &cfg,
        &spec,
        &target_cfg.display().to_string(),
        &spec_path.display().to_string(),
    )
    .await
}

/// Run a parsed [`ContractSpec`] against an in-memory [`Config`] completely offline.
pub async fn run_spec_with_config(
    cfg: &Config,
    spec: &ContractSpec,
    config_label: &str,
    spec_label: &str,
) -> Result<ContractReport> {
    let resolver = build_offline_resolver(cfg)?;
    let mut results = Vec::with_capacity(spec.cases.len());
    for case in &spec.cases {
        results.push(eval_case(&resolver, case).await);
    }
    let total = results.len();
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = total - passed;
    Ok(ContractReport {
        config: config_label.to_string(),
        spec: spec_label.to_string(),
        total,
        passed,
        failed,
        all_passed: failed == 0,
        results,
    })
}

/// CLI entry point for `warren test <spec>`. Prints formatted output (or JSON) and returns
/// `Ok(true)` when all cases pass, `Ok(false)` when any case fails.
pub async fn run_cli(config_path: &Path, spec_path: &Path, json: bool) -> Result<bool> {
    let report = run_spec(config_path, spec_path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", format_report(&report));
    }
    Ok(report.all_passed)
}

/// Format a human-readable pass/fail report.
pub fn format_report(report: &ContractReport) -> String {
    let mut out = String::new();
    for r in &report.results {
        if r.passed {
            out.push_str(&format!("PASS  {}\n", r.name));
        } else {
            out.push_str(&format!("FAIL  {}\n", r.name));
            for f in &r.failures {
                out.push_str(&format!("  - {f}\n"));
            }
            out.push_str(&format!(
                "  actual: stage={} decision={} rcode={} group={} rule={} would_block={} answers={:?}\n",
                r.actual_stage.as_deref().unwrap_or("-"),
                r.actual_decision.as_deref().unwrap_or("-"),
                r.actual_rcode,
                r.group.as_deref().unwrap_or("-"),
                r.actual_rule.as_deref().unwrap_or("-"),
                r.actual_would_block,
                r.actual_answers,
            ));
        }
    }
    out.push_str(&format!(
        "{}/{} passed ({} failed)",
        report.passed, report.total, report.failed
    ));
    out
}

/// Build an offline [`Resolver`] whose upstreams never touch the network and whose
/// local / cached blocklists are loaded synchronously from disk.
fn build_offline_resolver(cfg: &Config) -> Result<Resolver> {
    let mut offline = cfg.clone();
    offline.upstream.servers.clear();
    offline.upstream.fallback_servers.clear();
    offline.upstream.timeout_ms = 50;
    offline.upstream.dnssec_check.enabled = false;
    offline.cache.predictive.enabled = false;
    for pool in offline.upstream.pools.values_mut() {
        pool.servers.clear();
        pool.fallback_servers.clear();
    }
    for fwd in &mut offline.forwarders {
        if fwd.adguard.is_none() {
            // Non-AdGuard forwarders still match and record `Stage::Forwarder` with empty servers.
            fwd.servers.clear();
        } else if !fwd.servers.is_empty() {
            // AdGuard rules with empty servers mean "reset to default upstreams", so keep one
            // closed loopback address (refused synchronously without leaving the host).
            fwd.servers = vec!["tcp://127.0.0.1:1".into()];
        }
    }

    let resolver = Resolver::new(&offline)?;
    load_offline_lists(&resolver, &offline);
    Ok(resolver)
}

fn load_offline_lists(resolver: &Resolver, cfg: &Config) {
    let mut updates = Vec::new();
    for (name, list_cfg) in &cfg.blocking.lists {
        let path = match &list_cfg.path {
            Some(p) => p.clone(),
            None => cfg
                .server
                .state_dir
                .join("lists")
                .join(format!("{name}.txt")),
        };
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(parsed) = parse_bytes(list_cfg, &bytes)
        {
            updates.push(ListUpdate::from_parsed(name, parsed));
        }
    }
    if !updates.is_empty() {
        resolver.blocker().set_lists(updates);
    }
}

async fn eval_case(resolver: &Resolver, case: &ContractCase) -> CaseResult {
    let parsed = (|| -> Result<(RecordType, IpAddr, Message)> {
        let qtype: RecordType = case
            .qtype
            .to_uppercase()
            .parse()
            .map_err(|e| anyhow!("invalid qtype {:?}: {e}", case.qtype))?;
        let client: IpAddr = case
            .client
            .parse()
            .with_context(|| format!("invalid client IP {:?}", case.client))?;
        let norm = normalize(&case.qname);
        let fqdn = if norm.is_empty() {
            Name::root()
        } else {
            Name::from_ascii(format!("{norm}."))
                .with_context(|| format!("invalid qname {:?}", case.qname))?
        };
        let mut req = Message::query();
        req.metadata.recursion_desired = true;
        req.add_query(Query::query(fqdn, qtype));
        Ok((qtype, client, req))
    })();

    let (_, client, req) = match parsed {
        Ok(v) => v,
        Err(e) => {
            return CaseResult {
                name: case.name.clone(),
                qname: case.qname.clone(),
                qtype: case.qtype.clone(),
                client: case.client.clone(),
                client_id: case.client_id.clone(),
                group: None,
                passed: false,
                actual_stage: None,
                actual_decision: None,
                actual_rcode: "INVALID".into(),
                actual_answers: vec![],
                actual_rule: None,
                actual_would_block: false,
                failures: vec![format!("{e:#}")],
            };
        }
    };

    let (out, trace) = resolver
        .handle_with_client_id(client, &req, case.client_id.as_deref())
        .await;

    let (actual_rcode, actual_answers) = match out.into_message() {
        None => ("DROPPED".to_string(), vec![]),
        Some(m) => (
            format_rcode(m.metadata.response_code),
            m.answers.iter().map(|r| r.data.to_string()).collect(),
        ),
    };

    let decided_step = trace.decided_by.and_then(|st| {
        trace
            .steps
            .iter()
            .rev()
            .find(|step| step.stage == st)
            .cloned()
    });

    let actual_would_block = (trace.tags & TAG_WOULD_BLOCK) != 0;
    let would_block_step = actual_would_block.then(|| {
        trace
            .steps
            .iter()
            .rev()
            .find(|s| s.stage == Stage::Blocking && s.decision == "would_block")
            .cloned()
    });
    let would_block_step = would_block_step.flatten();

    // When a query matches a conditional forwarder and reaches our stubbed offline upstream,
    // surface the forwarder stage/decision/rule so forwarder routing can be asserted offline.
    let fwd_step = trace
        .steps
        .iter()
        .rev()
        .find(|s| s.stage == Stage::Forwarder && s.decision == "forward");
    let offline_forward = trace.decided_by == Some(Stage::Upstream)
        && decided_step
            .as_ref()
            .is_some_and(|s| s.decision == "servfail")
        && fwd_step.is_some();

    let (actual_stage, actual_decision, mut actual_rule) = if offline_forward {
        let f = fwd_step.expect("checked is_some");
        (
            Some(Stage::Forwarder.as_str().to_string()),
            Some(f.decision.clone()),
            f.rule.clone(),
        )
    } else {
        (
            trace.decided_by.map(|s| s.as_str().to_string()),
            decided_step.as_ref().map(|s| s.decision.clone()),
            decided_step.as_ref().and_then(|s| s.rule.clone()),
        )
    };

    if actual_rule.is_none()
        && let Some(wb) = &would_block_step
    {
        actual_rule = wb.rule.clone();
    }

    let mut failures = Vec::new();

    if let Some(exp) = &case.expect_stage {
        let got = actual_stage.as_deref().unwrap_or("");
        if !got.eq_ignore_ascii_case(exp) {
            failures.push(format!("stage: expected {exp:?}, got {got:?}"));
        }
    }

    if let Some(exp) = &case.expect_decision {
        let got = actual_decision.as_deref().unwrap_or("");
        let rewrite_alias = actual_stage.as_deref() == Some("rewrite")
            && got.eq_ignore_ascii_case("answer")
            && exp.eq_ignore_ascii_case("rewrite");
        if !got.eq_ignore_ascii_case(exp) && !rewrite_alias {
            failures.push(format!("decision: expected {exp:?}, got {got:?}"));
        }
    }

    if let Some(exp) = &case.expect_rcode {
        let exp_norm = normalize_rcode(exp);
        let got_norm = normalize_rcode(&actual_rcode);
        if exp_norm != got_norm {
            failures.push(format!("rcode: expected {exp:?}, got {actual_rcode:?}"));
        }
    }

    if let Some(expected_answers) = &case.expect_answers {
        if expected_answers.is_empty() {
            if !actual_answers.is_empty() {
                failures.push(format!(
                    "answers: expected empty answers, got {actual_answers:?}"
                ));
            }
        } else {
            for exp in expected_answers {
                let matched = actual_answers.iter().any(|act| answer_matches(exp, act));
                if !matched {
                    failures.push(format!("answers: expected {exp:?} in {actual_answers:?}"));
                }
            }
        }
    }

    if let Some(substr) = &case.expect_rule_contains {
        let rule_matches = actual_rule
            .as_deref()
            .is_some_and(|r| r.contains(substr.as_str()));
        let wb_matches = would_block_step.as_ref().is_some_and(|wb| {
            wb.rule
                .as_deref()
                .is_some_and(|r| r.contains(substr.as_str()))
                || wb
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains(substr.as_str()))
        });
        if !rule_matches && !wb_matches {
            failures.push(format!(
                "rule: expected substring {substr:?}, got {:?}",
                actual_rule.as_deref().unwrap_or("")
            ));
        }
    }

    if let Some(exp_wb) = case.expect_would_block
        && actual_would_block != exp_wb
    {
        failures.push(format!(
            "would_block: expected {exp_wb}, got {actual_would_block}"
        ));
    }

    CaseResult {
        name: case.name.clone(),
        qname: case.qname.clone(),
        qtype: case.qtype.clone(),
        client: case.client.clone(),
        client_id: case.client_id.clone(),
        group: trace.group,
        passed: failures.is_empty(),
        actual_stage,
        actual_decision,
        actual_rcode,
        actual_answers,
        actual_rule,
        actual_would_block,
        failures,
    }
}

fn format_rcode(rc: ResponseCode) -> String {
    match rc {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        other => format!("{other:?}").to_ascii_uppercase(),
    }
}

fn normalize_rcode(s: &str) -> String {
    match s.trim().to_ascii_uppercase().as_str() {
        "NO ERROR" | "NOERROR" => "NOERROR".into(),
        "NON-EXISTENT DOMAIN" | "NXDOMAIN" => "NXDOMAIN".into(),
        "SERVER FAILURE" | "SERVFAIL" => "SERVFAIL".into(),
        "FORMAT ERROR" | "FORMERR" => "FORMERR".into(),
        "NOT IMPLEMENTED" | "NOTIMP" => "NOTIMP".into(),
        other => other.to_string(),
    }
}

fn answer_matches(expected: &str, actual: &str) -> bool {
    let e = expected.trim().trim_end_matches('.');
    let a = actual.trim().trim_end_matches('.');
    e.eq_ignore_ascii_case(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "warren-contract-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn contract_tests_cover_rewrite_blocking_safesearch_default_deny_shadow_client_id() {
        let dir = temp_dir("full");
        let ads_list = dir.join("ads.txt");
        let shadow_list = dir.join("shadow.txt");
        std::fs::write(&ads_list, "ads.example\ntracker.example\n").unwrap();
        std::fs::write(&shadow_list, "telemetry.example\n").unwrap();

        let cfg_path = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
                  "acl": {{ "allow": ["127.0.0.1/32", "192.168.0.0/16", "10.0.0.0/8"] }},
                  "rewrites": [
                    {{ "name": "app.example.com", "answer": "192.168.0.229" }},
                    {{ "name": "*.lan.example", "answer": "192.168.0.10" }}
                  ],
                  "forwarders": [
                    {{ "zone": "corp.internal", "servers": ["10.0.0.53:53"] }}
                  ],
                  "blocking": {{
                    "enabled": true,
                    "lists": {{
                      "ads": {{ "path": "{}" }},
                      "trial": {{ "path": "{}" }}
                    }},
                    "groups": [
                      {{
                        "name": "lan",
                        "clients": ["192.168.0.0/16"],
                        "lists": ["ads"],
                        "audit_lists": ["trial"],
                        "allow": ["ok.ads.example"],
                        "block_qtypes": ["HTTPS"]
                      }},
                      {{
                        "name": "kids",
                        "clients": ["10.0.1.0/24"],
                        "client_ids": ["kids-ipad"],
                        "safesearch": {{ "enabled": true }},
                        "default_action": "block",
                        "allow": ["www.google.com", "school.edu"]
                      }}
                    ]
                  }}
                }}"#,
                ads_list.display(),
                shadow_list.display(),
            ),
        )
        .unwrap();

        let spec_path = dir.join("contracts.jsonc");
        std::fs::write(
            &spec_path,
            r#"{
              // Relative config path overrides -c
              "config": "./warren.jsonc",
              "cases": [
                {
                  "name": "static rewrite resolves locally",
                  "qname": "app.example.com",
                  "client": "192.168.0.5",
                  "expect_stage": "rewrite",
                  "expect_decision": "rewrite",
                  "expect_rcode": "NOERROR",
                  "expect_answers": ["192.168.0.229"],
                  "expect_rule_contains": "static:",
                  "expect_would_block": false,
                },
                {
                  "name": "blocklist blocks ads domain",
                  "qname": "sub.ads.example",
                  "client": "192.168.0.5",
                  "expect_stage": "blocking",
                  "expect_decision": "nxdomain",
                  "expect_rcode": "NXDOMAIN",
                  "expect_answers": [],
                  "expect_rule_contains": "ads.example",
                  "expect_would_block": false
                },
                {
                  "name": "qtype HTTPS blocked as NODATA",
                  "qname": "example.org",
                  "qtype": "HTTPS",
                  "client": "192.168.0.5",
                  "expect_stage": "blocking",
                  "expect_decision": "block_qtype",
                  "expect_rcode": "NOERROR",
                  "expect_answers": [],
                  "expect_rule_contains": "qtype:HTTPS"
                },
                {
                  "name": "shadow audit list flags would_block without blocking",
                  "qname": "ping.telemetry.example",
                  "client": "192.168.0.5",
                  "expect_would_block": true,
                  "expect_rule_contains": "telemetry.example"
                },
                {
                  "name": "safesearch rewrites google via ClientID override",
                  "qname": "www.google.com",
                  "client": "192.168.0.5",
                  "client_id": "kids-ipad",
                  "expect_stage": "blocking",
                  "expect_decision": "safesearch",
                  "expect_rcode": "NOERROR",
                  "expect_answers": ["forcesafesearch.google.com"],
                  "expect_rule_contains": "safesearch:"
                },
                {
                  "name": "default-deny blocks unknown domain for kids group",
                  "qname": "random-site.example",
                  "client": "10.0.1.20",
                  "expect_stage": "blocking",
                  "expect_decision": "nxdomain",
                  "expect_rcode": "NXDOMAIN",
                  "expect_rule_contains": "default_deny:kids"
                },
                {
                  "name": "conditional forwarder routes corp zone offline",
                  "qname": "git.corp.internal",
                  "client": "192.168.0.5",
                  "expect_stage": "forwarder",
                  "expect_decision": "forward",
                  "expect_rule_contains": "corp.internal"
                },
                {
                  "name": "ACL drops unauthorized client",
                  "qname": "app.example.com",
                  "client": "203.0.113.9",
                  "expect_stage": "acl",
                  "expect_decision": "drop",
                  "expect_rcode": "DROPPED"
                }
              ]
            }"#,
        )
        .unwrap();

        let report = run_spec(Path::new("/nonexistent/ignored.jsonc"), &spec_path)
            .await
            .unwrap();
        assert!(
            report.all_passed,
            "expected all cases to pass:\n{}",
            format_report(&report)
        );
        assert_eq!(report.total, 8);
        assert_eq!(report.passed, 8);
        assert_eq!(report.failed, 0);

        // Verify ClientID selected the `kids` group despite a `lan` IP.
        let ss_case = report
            .results
            .iter()
            .find(|r| r.name.contains("ClientID"))
            .unwrap();
        assert_eq!(ss_case.group.as_deref(), Some("kids"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn contract_test_reports_all_mismatches_clearly() {
        let cfg = Config::from_jsonc(
            r#"{
              "acl": { "allow": ["127.0.0.1/32"] },
              "rewrites": [{ "name": "app.example.com", "answer": "192.168.0.229" }]
            }"#,
            "test.jsonc",
        )
        .unwrap();
        let spec: ContractSpec = parse_jsonc(
            r#"{
              "cases": [
                {
                  "name": "deliberate mismatch",
                  "qname": "app.example.com",
                  "expect_stage": "blocking",
                  "expect_decision": "nxdomain",
                  "expect_rcode": "NXDOMAIN",
                  "expect_answers": ["10.0.0.1"],
                  "expect_rule_contains": "ads",
                  "expect_would_block": true
                }
              ]
            }"#,
            "fail.jsonc",
        )
        .unwrap();

        let report = run_spec_with_config(&cfg, &spec, "mem", "fail.jsonc")
            .await
            .unwrap();
        assert!(!report.all_passed);
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 1);
        let r = &report.results[0];
        assert!(!r.passed);
        assert_eq!(r.failures.len(), 6, "{:?}", r.failures);
        let rendered = format_report(&report);
        assert!(rendered.contains("FAIL  deliberate mismatch"), "{rendered}");
        assert!(rendered.contains("0/1 passed (1 failed)"), "{rendered}");
    }
}
