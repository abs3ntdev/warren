//! Unused rule cleanup: `GET /rules/stale`, `POST /rules/stale/remove`.
//!
//! Hits come from the query-log plugin's history (`rule_hits` on pg-querylog), which already
//! records the deciding stage, its rule string and the client group for every query. The DNS
//! path is unchanged: no per-rule counters in core.
//!
//! What counts as a hit for each config rule:
//! - `rewrite` (answer): rows decided by stage `rewrite` with rule `static:<pattern>` (exact).
//! - `rewrite` (`action: upstream`) and group `allow`: these only add a trace step, the answer
//!   is decided later, so a hit is a query for a covered name (exact / suffix) that was not
//!   decided by acl / temp rules / rewrites (allow: also not blocked) in that group. Marked
//!   `approximate`.
//! - group / schedule `block`: rows decided by `blocking` in that group whose rule is the
//!   entry (the deepest matching suffix; a list entry with the same name counts too).
//! - `forwarder`: queries under the zone not decided by acl / temp rules / rewrites / plugins
//!   (a longer zone that wins inside it is not subtracted, `approximate`).
//!
//! History only reaches back `retention_days` (pg-querylog prunes older rows), so a rule with
//! no rows is "never matched within retention", never "never matched".

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::edit::{self, Sel};
use super::{ApiError, ApiResponse, ApiResult, AppState, modify, ok, querylog_plugin};
use warren_config::{Config, RewriteAction};

#[derive(Debug, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct StaleQuery {
    /// Unused for this many days (default 30, 1..=3650).
    pub days: Option<u64>,
    /// `true` (or `1`) = return every rule (with hits), not only unused ones.
    #[schemars(with = "Option<bool>")]
    pub all: Option<Value>,
}

impl StaleQuery {
    fn all(&self) -> bool {
        matches!(&self.all, Some(Value::Bool(true)))
            || matches!(&self.all, Some(Value::String(s)) if s == "true")
            || self.all.as_ref().and_then(Value::as_u64) == Some(1)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Rewrite,
    Allow,
    Block,
    ScheduleBlock,
    Forwarder,
}

/// Identifies one config rule. `group` for allow / block / schedule_block, `schedule` for
/// schedule_block. `name` is the rule exactly as written in the config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    pub kind: RuleKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct StaleRule {
    #[serde(flatten)]
    pub rule: RuleRef,
    /// `config` (editable through this API). Provider-generated rewrites are not listed.
    pub source: String,
    /// Config file that defines the rule (`config.jsonc`, `local.jsonc`, a fragment).
    pub file: Option<String>,
    /// Rows matched over the whole query-log history (= within retention).
    pub hits: u64,
    /// Rows matched in the last `days`.
    pub hits_in_window: u64,
    /// Last matched (Unix ms), `null` = never matched within retention.
    pub last_hit_ms: Option<i64>,
    /// `active`, `stale` (last hit older than `days`) or `never_matched_within_retention`.
    pub status: String,
    /// Hits are inferred from names rather than the logged rule (see module docs).
    pub approximate: bool,
    /// Short human-readable detail (answer, servers, matching).
    pub detail: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StaleResp {
    pub days: u64,
    /// Query-log plugin the hits came from.
    pub querylog_plugin: String,
    /// pg-querylog `retention_days` (0 = keep forever).
    pub retention_days: u64,
    /// Oldest row in the query log (Unix ms), `null` if empty.
    pub history_start_ms: Option<i64>,
    /// History is shorter than `days`: "stale" means "no hit since history_start".
    pub history_shorter_than_window: bool,
    /// Config rules checked (static rewrites, group allow / block, schedule block, forwarders).
    pub checked: usize,
    pub rules: Vec<StaleRule>,
    /// Raw config hash; pass back on remove (409 when the config changed in between).
    pub hash: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StaleRemoveReq {
    pub rules: Vec<RuleRef>,
    /// `hash` from `GET /rules/stale`; optional optimistic-concurrency check.
    #[serde(default)]
    pub hash: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StaleRemoved {
    /// Removed rules with the file each was removed from.
    pub removed: Vec<RemovedRule>,
    pub config_hash: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RemovedRule {
    #[serde(flatten)]
    pub rule: RuleRef,
    pub file: String,
}

/// A config rule plus its `rule_hits` spec.
struct Candidate {
    rule: RuleRef,
    spec: Value,
    approximate: bool,
    detail: String,
}

const DECIDED_EARLY: [&str; 4] = ["acl", "temp_rules", "rewrite", "plugin"];

fn candidates(cfg: &Config) -> Vec<Candidate> {
    let mut out = vec![];
    let norm = warren_dns_data::rewrite::normalize;
    for r in &cfg.rewrites {
        let pat = norm(&r.name);
        let rule = RuleRef {
            kind: RuleKind::Rewrite,
            name: r.name.clone(),
            group: None,
            schedule: None,
        };
        if r.action == Some(RewriteAction::Upstream) {
            let (domain, matching) = match pat.strip_prefix("*.") {
                Some(b) => (b.to_string(), "subdomains"),
                None => (pat.clone(), "exact"),
            };
            out.push(Candidate {
                rule,
                spec: json!({"domain": domain, "matching": matching, "exclude_stages": DECIDED_EARLY}),
                approximate: true,
                detail: "action upstream".into(),
            });
        } else {
            let ans: Vec<String> = r
                .answer
                .as_ref()
                .map(|a| a.to_vec().iter().map(|ip| ip.to_string()).collect())
                .unwrap_or_default();
            let detail = if ans.is_empty() && r.answers.is_some() {
                "per-view answers".to_string()
            } else {
                format!("answer {}", ans.join(", "))
            };
            out.push(Candidate {
                rule,
                spec: json!({"stage": "rewrite", "rule": format!("static:{pat}")}),
                approximate: false,
                detail,
            });
        }
    }
    for g in &cfg.blocking.groups {
        for d in &g.allow {
            let mut ex = DECIDED_EARLY.to_vec();
            ex.push("blocking");
            out.push(Candidate {
                rule: RuleRef { kind: RuleKind::Allow, name: d.clone(), group: Some(g.name.clone()), schedule: None },
                spec: json!({"group": g.name, "domain": norm(d), "matching": "suffix", "exclude_stages": ex}),
                approximate: true,
                detail: "allow (suffix)".into(),
            });
        }
        for d in &g.block {
            out.push(Candidate {
                rule: RuleRef {
                    kind: RuleKind::Block,
                    name: d.clone(),
                    group: Some(g.name.clone()),
                    schedule: None,
                },
                spec: json!({"group": g.name, "stage": "blocking", "rule": norm(d)}),
                approximate: false,
                detail: "block (suffix)".into(),
            });
        }
        for s in &g.schedules {
            for d in &s.block {
                out.push(Candidate {
                    rule: RuleRef {
                        kind: RuleKind::ScheduleBlock,
                        name: d.clone(),
                        group: Some(g.name.clone()),
                        schedule: Some(s.name.clone()),
                    },
                    spec: json!({"group": g.name, "stage": "blocking", "rule": norm(d)}),
                    approximate: false,
                    detail: format!("schedule {} {}-{}", s.name, s.start, s.end),
                });
            }
        }
    }
    for f in &cfg.forwarders {
        out.push(Candidate {
            rule: RuleRef { kind: RuleKind::Forwarder, name: f.zone.clone(), group: None, schedule: None },
            spec: json!({"domain": norm(&f.zone), "matching": "suffix", "exclude_stages": DECIDED_EARLY}),
            approximate: true,
            detail: format!("-> {}", f.servers.join(", ")),
        });
    }
    out
}

fn path_of(r: &RuleRef) -> ApiResult<Vec<Sel<'_>>> {
    let group = || {
        r.group.as_deref().ok_or_else(|| {
            ApiError::bad_request(format!("{:?} rule {} needs `group`", r.kind, r.name))
        })
    };
    Ok(match r.kind {
        RuleKind::Rewrite => vec![Sel::Key("rewrites"), Sel::Named("name", &r.name)],
        RuleKind::Forwarder => vec![Sel::Key("forwarders"), Sel::Named("zone", &r.name)],
        RuleKind::Allow | RuleKind::Block => {
            let k = if r.kind == RuleKind::Allow {
                "allow"
            } else {
                "block"
            };
            vec![
                Sel::Key("blocking"),
                Sel::Key("groups"),
                Sel::Named("name", group()?),
                Sel::Key(k),
                Sel::Str(&r.name),
            ]
        }
        RuleKind::ScheduleBlock => {
            let s = r.schedule.as_deref().ok_or_else(|| {
                ApiError::bad_request(format!("schedule_block rule {} needs `schedule`", r.name))
            })?;
            vec![
                Sel::Key("blocking"),
                Sel::Key("groups"),
                Sel::Named("name", group()?),
                Sel::Key("schedules"),
                Sel::Named("name", s),
                Sel::Key("block"),
                Sel::Str(&r.name),
            ]
        }
    })
}

fn classify(hits: u64, in_window: u64, last: Option<i64>) -> &'static str {
    match (hits, in_window, last) {
        (0, ..) | (_, _, None) => "never_matched_within_retention",
        (_, 0, _) => "stale",
        _ => "active",
    }
}

pub async fn list(state: &AppState, q: StaleQuery) -> ApiResult<ApiResponse> {
    let days = q.days.unwrap_or(30);
    if !(1..=3650).contains(&days) {
        return Err(ApiError::bad_request("days must be 1..=3650"));
    }
    let cfg = state.cfg();
    let plugin = querylog_plugin(&cfg).ok_or_else(|| {
        ApiError::not_found("no query-log plugin configured: rule hits come from the query history")
    })?;
    let cands = candidates(&cfg);
    let since_ms = warren_plugins::bg::now_ms() as i64 - days as i64 * 86_400_000;
    let specs: Vec<Value> = cands
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut s = c.spec.clone();
            s["id"] = json!(i);
            s
        })
        .collect();
    let raw = state
        .server
        .plugins
        .call(
            &plugin,
            "rule_hits",
            &json!({"since": since_ms, "rules": specs}).to_string(),
        )
        .await
        .map_err(|e| ApiError::new(502, "plugin_error", format!("{e:#}")))?;
    let v: Value = serde_json::from_str(&raw).map_err(|_| {
        ApiError::new(
            502,
            "plugin_error",
            format!("plugin {plugin} returned invalid JSON"),
        )
    })?;
    let mut hits: BTreeMap<usize, (u64, u64, Option<i64>)> = BTreeMap::new();
    for h in v["hits"].as_array().into_iter().flatten() {
        let id = h["id"].as_u64().unwrap_or(u64::MAX) as usize;
        hits.insert(
            id,
            (
                h["hits"].as_u64().unwrap_or(0),
                h["hits_since"].as_u64().unwrap_or(0),
                h["last_hit_ms"].as_i64(),
            ),
        );
    }
    let history_start_ms = v["oldest_ms"].as_i64();
    let (files, hash) = match &state.server.config_path {
        Some(p) => {
            let (_, f) = edit::read_sources(p)?;
            let h = super::files_hash(&f);
            (f, Some(h))
        }
        None => (BTreeMap::new(), None),
    };
    let checked = cands.len();
    let mut rules: Vec<StaleRule> = cands
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let (h, w, last) = hits.get(&i).copied().unwrap_or((0, 0, None));
            let file = path_of(&c.rule).ok().and_then(|p| edit::locate(&files, &p));
            StaleRule {
                status: classify(h, w, last).into(),
                rule: c.rule,
                source: "config".into(),
                file,
                hits: h,
                hits_in_window: w,
                last_hit_ms: last,
                approximate: c.approximate,
                detail: c.detail,
            }
        })
        .filter(|r| q.all() || r.status != "active")
        .collect();
    rules.sort_by(|a, b| {
        a.last_hit_ms
            .unwrap_or(0)
            .cmp(&b.last_hit_ms.unwrap_or(0))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    ok(StaleResp {
        days,
        querylog_plugin: plugin,
        retention_days: v["retention_days"].as_u64().unwrap_or(0),
        history_start_ms,
        history_shorter_than_window: history_start_ms.is_none_or(|s| s > since_ms),
        checked,
        rules,
        hash,
    })
}

pub async fn remove(state: &AppState, r: StaleRemoveReq) -> ApiResult<ApiResponse> {
    if r.rules.is_empty() {
        return Err(ApiError::bad_request("no rules given"));
    }
    let mut removed = vec![];
    let label = if r.rules.len() == 1 {
        format!("{:?} {}", r.rules[0].kind, r.rules[0].name).to_lowercase()
    } else {
        format!("{} rules", r.rules.len())
    };
    modify(
        state,
        r.hash.as_deref(),
        &format!("api: removed unused {label}"),
        |_, files, _| {
            let mut cur = files.clone();
            for rule in &r.rules {
                let path = path_of(rule)?;
                let (next, file) = edit::remove_element(&cur, &path).map_err(|_| {
                    ApiError::not_found(format!(
                        "{:?} rule {} not found in the config",
                        rule.kind, rule.name
                    ))
                })?;
                cur = next;
                removed.push(RemovedRule {
                    rule: rule.clone(),
                    file,
                });
            }
            Ok(cur)
        },
    )
    .await?;
    ok(StaleRemoved {
        removed,
        config_hash: warren_server::cluster::config_hash(&state.cfg()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_wording() {
        assert_eq!(classify(0, 0, None), "never_matched_within_retention");
        assert_eq!(classify(5, 0, Some(1)), "stale");
        assert_eq!(classify(5, 2, Some(1)), "active");
    }

    #[test]
    fn candidates_cover_every_kind() {
        let cfg: Config = Config::from_sources(&[(
            "w.jsonc".into(),
            r#"{ "rewrites": [ {"name": "*.Lan.Test", "answer": "10.0.0.1"}, {"name": "hole.lan.test", "action": "upstream"} ],
                 "forwarders": [ {"zone": "corp", "servers": ["udp://10.0.0.53:53"]} ],
                 "blocking": { "groups": [ {"name": "kids", "clients": [], "allow": ["ok.test"], "block": ["Bad.Test"],
                   "schedules": [ {"name": "night", "days": ["mon"], "start": "22:00", "end": "06:00", "block": ["game.test"]} ] } ] } }"#
                .into(),
        )])
        .unwrap();
        let c = candidates(&cfg);
        let kinds: Vec<RuleKind> = c.iter().map(|c| c.rule.kind).collect();
        assert_eq!(
            kinds,
            [
                RuleKind::Rewrite,
                RuleKind::Rewrite,
                RuleKind::Allow,
                RuleKind::Block,
                RuleKind::ScheduleBlock,
                RuleKind::Forwarder
            ]
        );
        assert_eq!(
            c[0].spec,
            json!({"stage": "rewrite", "rule": "static:*.lan.test"})
        );
        assert_eq!(c[1].spec["matching"], "exact");
        assert_eq!(
            c[3].spec,
            json!({"group": "kids", "stage": "blocking", "rule": "bad.test"})
        );
        assert_eq!(
            c[3].rule.name, "Bad.Test",
            "name stays as written so remove can find it"
        );
        assert!(c[2].approximate && !c[3].approximate);
    }
}
