//! Rewrite inventory and lossless, revision-guarded static configuration editing.
use super::{ApiError, ApiResponse, ApiResult, AppState, edit, files_hash, modify, ok};
use crate::config::{RewriteConfig, ViewConfig};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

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
    pub ptr: Option<String>,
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
            .is_some_and(|n| n != crate::config::LOCAL_FILE)
    {
        let overlay = path.with_file_name(crate::config::LOCAL_FILE);
        if overlay.exists() {
            let text = std::fs::read_to_string(&overlay)
                .map_err(|e| ApiError::conflict(format!("cannot read local overlay: {e}")))?;
            let value: serde_json::Value =
                crate::config::parse_jsonc(&text, crate::config::LOCAL_FILE)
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

pub async fn put(state: &AppState, document: RewritesDocument) -> ApiResult<ApiResponse> {
    sources(state)?;
    for rule in &document.rewrites {
        if rule.action != Some(crate::config::RewriteAction::Upstream)
            && matches!(&rule.answer, Some(crate::config::OneOrMany::Many(ips)) if ips.is_empty())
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
        let n = crate::rewrite::normalize(name);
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
            action: if r.action == Some(crate::config::RewriteAction::Upstream) {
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
            ptr: None,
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
            crate::rewrite::RewriteTarget::Answer { ips, ttl } => (ips, "answer", Some(ttl)),
            crate::rewrite::RewriteTarget::Upstream => (vec![], "upstream", None),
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
            ptr: None,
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
            ptr: Some(p.name),
            shadowed_by,
        });
    }
    out
}
