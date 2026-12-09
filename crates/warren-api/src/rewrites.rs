//! Rewrite inventory and lossless, revision-guarded static configuration editing.
use super::{ApiError, ApiResponse, ApiResult, AppState, edit, files_hash, modify, ok};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use warren_config::{RewriteConfig, ViewConfig};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Rewrite {
    pub name: String,
    #[serde(default)]
    pub answer: Vec<IpAddr>,
    pub action: String,
    pub ttl: Option<u32>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<BTreeMap<String, Vec<IpAddr>>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txt: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mx: Vec<warren_config::MxRecordConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv: Vec<warren_config::SrvRecordConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caa: Vec<warren_config::CaaRecordConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RewritesDocument {
    pub hash: String,
    pub rewrites: Vec<RewriteConfig>,
}

fn sources(state: &AppState) -> ApiResult<BTreeMap<String, String>> {
    let path = state
        .server
        .config_path
        .as_ref()
        .ok_or_else(|| ApiError::conflict("server has no config path"))?;
    // An identity-only sibling is not part of the editable source set. Only refuse
    // overlays that actually own rewrites, rather than disabling ordinary layouts.
    if path.is_file()
        && path
            .file_name()
            .is_some_and(|n| n != warren_config::LOCAL_FILE)
    {
        let overlay = path.with_file_name(warren_config::LOCAL_FILE);
        if overlay.exists() {
            let text = std::fs::read_to_string(&overlay)
                .map_err(|e| ApiError::conflict(format!("cannot read local overlay: {e}")))?;
            let value: serde_json::Value =
                warren_config::parse_jsonc(&text, warren_config::LOCAL_FILE)
                    .map_err(|e| ApiError::conflict(format!("invalid local overlay: {e:#}")))?;
            if value.get("rewrites").is_some() {
                return Err(ApiError::conflict(
                    "local.jsonc defines rewrites; use directory config or the JSONC editor to preserve overlay rules",
                ));
            }
        }
    }
    Ok(edit::read_sources(path)?.1)
}

pub fn get(state: &AppState) -> ApiResult<ApiResponse> {
    let files = sources(state)?;
    let cfg = edit::validate(&files)
        .map_err(|e| ApiError::conflict(format!("config on disk is invalid: {e:#}")))?;
    ok(RewritesDocument {
        hash: files_hash(&files),
        rewrites: cfg.rewrites,
    })
}

pub async fn put(state: &AppState, mut document: RewritesDocument) -> ApiResult<ApiResponse> {
    sources(state)?;
    for rule in &mut document.rewrites {
        let empty_answer =
            matches!(&rule.answer, Some(warren_config::OneOrMany::Many(ips)) if ips.is_empty());
        if empty_answer && rule.has_rich_records() {
            rule.answer = None;
            continue;
        }
        if rule.action != Some(warren_config::RewriteAction::Upstream)
            && empty_answer
            && rule
                .answers
                .as_ref()
                .is_none_or(|answers| answers.is_empty())
        {
            return Err(ApiError::bad_request(format!(
                "rewrite {}: answer must not be empty without per-view answers",
                rule.name
            )));
        }
    }
    let value =
        serde_json::to_value(document.rewrites).map_err(|e| ApiError::internal(e.into()))?;
    modify(
        state,
        Some(&document.hash),
        "api: rewrites updated",
        |_, files, _| {
            sources(state)?;
            edit::set_section(files, &[], "rewrites", &value)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    get(state)
}

pub fn views(state: &AppState) -> Vec<ViewConfig> {
    state.cfg().views.clone()
}

pub fn list(state: &AppState) -> Vec<Rewrite> {
    let cfg = state.cfg();
    let store = state.server.resolver.rewrites();
    let covered = |source: &str, name: &str| {
        let n = warren_dns_data::rewrite::normalize(name);
        store
            .suppressed_for(&n)
            .into_iter()
            .find(|s| s.provider == source)
            .map(|s| s.covered_by)
    };
    let mut out: Vec<Rewrite> = cfg
        .rewrites
        .iter()
        .map(|r| Rewrite {
            name: r.name.clone(),
            answer: r.answer.as_ref().map(|a| a.to_vec()).unwrap_or_default(),
            action: if r.action == Some(warren_config::RewriteAction::Upstream) {
                "upstream".into()
            } else {
                "answer".into()
            },
            ttl: r.ttl,
            source: "config".into(),
            answers: r
                .answers
                .as_ref()
                .map(|a| a.iter().map(|(k, v)| (k.clone(), v.to_vec())).collect()),
            views: r.views.clone(),
            covered_by: covered("static", &r.name),
            cname: r.cname.clone(),
            txt: r.txt.clone(),
            mx: r.mx.clone(),
            srv: r.srv.clone(),
            ptr: r.ptr.clone(),
            caa: r.caa.clone(),
            shadowed_by: None,
        })
        .collect();
    for (provider, rule) in store.all() {
        if provider == "static" {
            continue;
        }
        let shadowed_by = if rule.pattern.starts_with("*.") || !rule.view.is_empty() {
            None
        } else {
            store
                .lookup(&rule.pattern)
                .filter(|m| m.provider != provider && m.rule.pattern == rule.pattern)
                .map(|m| format!("{}:{}", m.provider, m.rule.pattern))
        };
        let (answer, action, ttl) = match rule.target {
            warren_dns_data::rewrite::RewriteTarget::Answer { ips, ttl } => {
                (ips, "answer", Some(ttl))
            }
            warren_dns_data::rewrite::RewriteTarget::Upstream => (vec![], "upstream", None),
        };
        let covered_by = covered(&provider, &rule.pattern);
        out.push(Rewrite {
            name: rule.pattern,
            answer,
            action: action.into(),
            ttl,
            source: provider,
            answers: Some(rule.view.answers).filter(|a| !a.is_empty()),
            views: rule.view.views,
            covered_by,
            cname: None,
            txt: vec![],
            mx: vec![],
            srv: vec![],
            ptr: None,
            caa: vec![],
            shadowed_by,
        });
    }
    for (provider, p) in store.all_ptr() {
        let shadowed_by = store
            .lookup(&p.pattern)
            .filter(|m| m.provider != provider)
            .map(|m| format!("{}:{}", m.provider, m.rule.pattern));
        out.push(Rewrite {
            name: p.pattern,
            answer: vec![],
            action: "ptr".into(),
            ttl: Some(p.ttl),
            source: provider,
            answers: None,
            views: vec![],
            covered_by: None,
            cname: None,
            txt: vec![],
            mx: vec![],
            srv: vec![],
            ptr: Some(p.name),
            caa: vec![],
            shadowed_by,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiRequest, handle};
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use warren_config::{CaaRecordConfig, Config, MxRecordConfig, SrvRecordConfig};

    #[tokio::test(flavor = "multi_thread")]
    async fn typed_rewrites_roundtrip_normalizes_empty_answer_and_lists_all_fields() {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "warren-rewrites-typed-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.token"), "rw-admin").unwrap();
        let cfg_path = dir.join("config.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"// keep header
{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "api": {{"tokens": [{{"name": "admin", "role": "admin", "secret": {{"file": "admin.token"}}}}]}},
  "rewrites": [{{"name": "base.lan", "answer": "10.0.0.1"}}]
}}"#,
                state = json!(dir.join("state")),
                sock = json!(dir.join("control.sock"))
            ),
        )
        .unwrap();

        let server = crate::start_server(
            Config::load(&cfg_path).unwrap(),
            Some(cfg_path.clone()),
            None,
        )
        .await
        .unwrap();
        let state = AppState::new(server.clone());

        let doc_resp = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/rewrites/config").bearer("rw-admin"),
        )
        .await;
        assert_eq!(doc_resp.status, 200, "{:?}", doc_resp.body);
        let hash = doc_resp.body.unwrap()["hash"].as_str().unwrap().to_string();

        // Empty answer with NO rich records must still be rejected.
        let bad = handle(
            &state,
            ApiRequest::new("PUT", "/api/v1/rewrites")
                .bearer("rw-admin")
                .json(json!({
                    "hash": hash,
                    "rewrites": [{"name": "empty.lan", "answer": []}]
                })),
        )
        .await;
        assert_eq!(bad.status, 400, "{:?}", bad.body);

        // Typed records with empty answer: [] must succeed and normalize answer to null.
        let payload = json!({
            "hash": hash,
            "rewrites": [
                {"name": "alias.lan", "answer": [], "cname": "target.lan", "ttl": 120},
                {"name": "txt.lan", "answer": [], "txt": ["v=spf1 -all", "k=v"]},
                {"name": "mail.lan", "answer": [], "mx": [{"preference": 10, "exchange": "mx1.lan"}]},
                {"name": "_sip._tcp.lan", "answer": [], "srv": [{"priority": 10, "weight": 20, "port": 5060, "target": "sip.lan"}]},
                {"name": "1.0.0.10.in-addr.arpa", "answer": [], "ptr": "host.lan"},
                {"name": "apex.lan", "answer": ["10.0.0.9"], "caa": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]}
            ]
        });
        let put_resp = handle(
            &state,
            ApiRequest::new("PUT", "/api/v1/rewrites")
                .bearer("rw-admin")
                .json(payload),
        )
        .await;
        assert_eq!(put_resp.status, 200, "{:?}", put_resp.body);

        let disk = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(disk.starts_with("// keep header"));
        assert!(!disk.contains("\"answer\": []"), "{disk}");

        // GET /api/v1/rewrites/config returns all typed records cleanly.
        let cfg_doc = put_resp.body.unwrap();
        let rules = cfg_doc["rewrites"].as_array().unwrap();
        assert_eq!(rules.len(), 6);
        assert!(rules[0]["answer"].is_null());
        assert_eq!(rules[0]["cname"], "target.lan");
        assert_eq!(rules[1]["txt"], json!(["v=spf1 -all", "k=v"]));
        assert_eq!(
            rules[2]["mx"],
            json!([{"preference": 10, "exchange": "mx1.lan"}])
        );
        assert_eq!(
            rules[3]["srv"],
            json!([{"priority": 10, "weight": 20, "port": 5060, "target": "sip.lan"}])
        );
        assert_eq!(rules[4]["ptr"], "host.lan");
        assert_eq!(
            rules[5]["caa"],
            json!([{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}])
        );

        // Also register a dynamic provider rule to confirm provider rows omit rich fields.
        let sink = server.resolver.rewrites().sink("docker");
        sink.publish(vec![warren_dns_data::rewrite::RewriteRule {
            pattern: "app.lan".into(),
            target: warren_dns_data::rewrite::RewriteTarget::Answer {
                ips: vec!["10.0.0.50".parse().unwrap()],
                ttl: 60,
            },
            view: Default::default(),
        }]);

        // GET /api/v1/rewrites populates rich fields on static rules and omits them on provider rules.
        let list_resp = handle(
            &state,
            ApiRequest::new("GET", "/api/v1/rewrites").bearer("rw-admin"),
        )
        .await;
        assert_eq!(list_resp.status, 200, "{:?}", list_resp.body);
        let listed: Vec<Rewrite> = serde_json::from_value(list_resp.body.clone().unwrap()).unwrap();
        let raw_list: Vec<Value> = serde_json::from_value(list_resp.body.unwrap()).unwrap();

        let alias = listed.iter().find(|r| r.name == "alias.lan").unwrap();
        assert_eq!(alias.cname.as_deref(), Some("target.lan"));
        assert!(alias.answer.is_empty());

        let txt = listed.iter().find(|r| r.name == "txt.lan").unwrap();
        assert_eq!(txt.txt, vec!["v=spf1 -all", "k=v"]);

        let mail = listed.iter().find(|r| r.name == "mail.lan").unwrap();
        assert_eq!(
            mail.mx,
            vec![MxRecordConfig {
                preference: 10,
                exchange: "mx1.lan".into()
            }]
        );

        let srv = listed.iter().find(|r| r.name == "_sip._tcp.lan").unwrap();
        assert_eq!(
            srv.srv,
            vec![SrvRecordConfig {
                priority: 10,
                weight: 20,
                port: 5060,
                target: "sip.lan".into()
            }]
        );

        let ptr = listed
            .iter()
            .find(|r| r.name == "1.0.0.10.in-addr.arpa" && r.source == "config")
            .unwrap();
        assert_eq!(ptr.ptr.as_deref(), Some("host.lan"));

        let apex = listed.iter().find(|r| r.name == "apex.lan").unwrap();
        assert_eq!(apex.answer, vec!["10.0.0.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            apex.caa,
            vec![CaaRecordConfig {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into()
            }]
        );

        let docker_row = raw_list
            .iter()
            .find(|r| r["name"] == "app.lan" && r["source"] == "docker")
            .unwrap();
        for k in ["cname", "txt", "mx", "srv", "ptr", "caa"] {
            assert!(
                docker_row.get(k).is_none(),
                "unexpected {k} on provider row"
            );
        }

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
