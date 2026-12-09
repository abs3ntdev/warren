//! Blocklist catalog routes: `GET /blocklists/catalog`, `POST /blocklists/catalog/apply`,
//! `GET /blocklists/overlap`, `GET /blocklists/test`.
//!
//! The catalog is data (`src/blocking/catalog.jsonc`); these handlers only join it with the
//! configured lists (by URL) and edit `blocking.lists` / group `lists` through [`modify`].

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::*;
use warren_blocking::catalog::{self, Catalog, Entry};
use warren_blocking::overlap::{Overlap, RuleMatch};

#[derive(Debug, Serialize, JsonSchema)]
pub struct CatalogResp {
    pub version: u32,
    pub updated: String,
    /// Raw config hash (pass back as `hash` on apply; 409 when stale). `null` without a config path.
    pub hash: Option<String>,
    pub providers: Vec<catalog::Provider>,
    pub lists: Vec<CatalogList>,
    /// Configured lists that match no catalog entry.
    pub unmatched: Vec<String>,
    /// Table bytes (slots + arena + masks) per stored domain in the current build (0 if empty).
    pub bytes_per_entry: f64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CatalogList {
    #[serde(flatten)]
    pub entry: Entry,
    pub enabled: bool,
    /// Live state when enabled (`null` otherwise).
    pub live: Option<LiveList>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct LiveList {
    /// Config list name (may differ from the catalog id).
    pub name: String,
    pub url: String,
    /// Distinct domains in the current table.
    pub entries: usize,
    /// Domains only this list provides.
    pub unique: usize,
    pub updated_at: Option<u64>,
    pub error: Option<String>,
    pub used_by: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogApply {
    /// Catalog ids to add (already-enabled ids are skipped).
    #[serde(default)]
    pub enable: Vec<String>,
    /// Catalog ids to remove (list + every group/schedule reference).
    #[serde(default)]
    pub disable: Vec<String>,
    /// Groups that get enabled lists (default: every group).
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    /// `hash` from `GET /blocklists/catalog`; 409 if the config changed since.
    #[serde(default)]
    pub hash: Option<String>,
    /// Fetch newly enabled lists right away (default true).
    #[serde(default)]
    pub refresh: Option<bool>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CatalogApplied {
    /// (catalog id, config list name) added.
    pub enabled: Vec<(String, String)>,
    /// (catalog id, config list name) removed.
    pub disabled: Vec<(String, String)>,
    pub catalog: CatalogResp,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OverlapResp {
    #[serde(flatten)]
    #[schemars(with = "Value")]
    pub overlap: Overlap,
    /// List name -> catalog id (for catalog lists).
    pub catalog_ids: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestQuery {
    pub name: String,
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub qtype: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct TestMatch {
    #[serde(flatten)]
    #[schemars(with = "Value")]
    pub m: RuleMatch,
    pub catalog_id: Option<String>,
}

/// config list name -> catalog id, for configured lists with a URL in the catalog.
fn configured(cat: &Catalog, cfg: &Config) -> BTreeMap<String, String> {
    cfg.blocking
        .lists
        .iter()
        .filter_map(|(n, l)| Some((n.clone(), cat.match_url(l.url.as_deref()?)?.id.clone())))
        .collect()
}

fn raw_hash(state: &AppState) -> Option<String> {
    let p = state.server.config_path.as_ref()?;
    edit::read_sources(p).ok().map(|(_, f)| files_hash(&f))
}

pub fn get(state: &AppState) -> CatalogResp {
    let cat = catalog::get();
    let cfg = state.cfg();
    let by_id: BTreeMap<String, String> = configured(&cat, &cfg)
        .into_iter()
        .map(|(n, id)| (id, n))
        .collect();
    let stats = state.server.resolver.blocker().stats();
    let live: BTreeMap<String, BlockList> = blocklists(state)
        .into_iter()
        .map(|l| (l.name.clone(), l))
        .collect();
    let lists = cat
        .lists
        .iter()
        .map(|e| {
            let live = by_id
                .get(&e.id)
                .and_then(|n| live.get(n))
                .map(|l| LiveList {
                    name: l.name.clone(),
                    url: l.url.clone().unwrap_or_default(),
                    entries: l.entries,
                    unique: stats
                        .lists
                        .iter()
                        .find(|s| s.name == l.name)
                        .map(|s| s.unique)
                        .unwrap_or(0),
                    updated_at: l.updated_at,
                    error: l.error.clone(),
                    used_by: l.used_by.clone(),
                });
            CatalogList {
                entry: e.clone(),
                enabled: live.is_some(),
                live,
            }
        })
        .collect();
    let matched: BTreeSet<&String> = by_id.values().collect();
    let bytes = (stats.table_bytes + stats.arena_bytes + stats.mask_bytes) as f64;
    CatalogResp {
        version: cat.version,
        updated: cat.updated.clone(),
        hash: raw_hash(state),
        providers: cat.providers.clone(),
        lists,
        unmatched: cfg
            .blocking
            .lists
            .keys()
            .filter(|n| !matched.contains(n))
            .cloned()
            .collect(),
        bytes_per_entry: if stats.stored > 0 {
            bytes / stats.stored as f64
        } else {
            0.0
        },
    }
}

pub async fn apply(state: &AppState, r: CatalogApply) -> ApiResult<ApiResponse> {
    let cat = catalog::get();
    for id in r.enable.iter().chain(&r.disable) {
        if cat.get(id).is_none() {
            return Err(ApiError::bad_request(format!("unknown catalog id {id}")));
        }
    }
    if let Some(id) = r.enable.iter().find(|id| r.disable.contains(id)) {
        return Err(ApiError::bad_request(format!(
            "{id} is both enabled and disabled"
        )));
    }
    let mut enabled = Vec::new();
    let mut disabled = Vec::new();
    let what = format!(
        "api: catalog +[{}] -[{}]",
        r.enable.join(","),
        r.disable.join(",")
    );
    modify(state, r.hash.as_deref(), &what, |cur, files, _| {
        let have = configured(&cat, cur);
        let mut lists = cur.blocking.lists.clone();
        let mut groups = cur.blocking.groups.clone();
        if let Some(gs) = &r.groups
            && let Some(g) = gs.iter().find(|g| !groups.iter().any(|x| &x.name == *g))
        {
            return Err(ApiError::bad_request(format!("unknown group {g}")));
        }
        for id in &r.disable {
            for (name, _) in have.iter().filter(|(_, i)| *i == id) {
                lists.remove(name);
                for g in &mut groups {
                    g.lists.retain(|l| l != name);
                    for s in &mut g.schedules {
                        s.lists.retain(|l| l != name);
                    }
                }
                disabled.push((id.clone(), name.clone()));
            }
        }
        for id in &r.enable {
            if have.values().any(|i| i == id) {
                continue;
            }
            let e = cat.get(id).expect("checked");
            let name = if lists.contains_key(id) {
                format!("catalog-{id}")
            } else {
                id.clone()
            };
            if lists.contains_key(&name) {
                return Err(ApiError::conflict(format!("list name {name} is taken")));
            }
            let mut l = ListConfig::url(e.url.clone());
            if let Some(f) = e.format {
                l.format = f;
            }
            lists.insert(name.clone(), l);
            for g in groups
                .iter_mut()
                .filter(|g| r.groups.as_ref().is_none_or(|gs| gs.contains(&g.name)))
            {
                if !g.lists.contains(&name) {
                    g.lists.push(name.clone());
                }
            }
            enabled.push((id.clone(), name));
        }
        if enabled.is_empty() && disabled.is_empty() {
            return Ok(files.clone());
        }
        let f = set_lists(files, &lists)?;
        set_groups(&f, &groups)
    })
    .await?;
    if r.refresh.unwrap_or(true) && !enabled.is_empty() {
        // Fetch only the new lists; reloads alone wait for the periodic refresh.
        let cfg = state.cfg();
        let mut b = cfg.blocking.clone();
        b.lists.retain(|n, _| enabled.iter().any(|(_, x)| x == n));
        let blocker = state.server.resolver.blocker().clone();
        let dir = cfg.server.state_dir.clone();
        tokio::spawn(async move {
            warren_blocking::refresh_all(&blocker, &b, &dir).await;
        });
    }
    ok(CatalogApplied {
        enabled,
        disabled,
        catalog: get(state),
    })
}

pub async fn overlap(state: &AppState) -> ApiResult<ApiResponse> {
    let b = state.server.resolver.blocker().clone();
    let o = tokio::task::spawn_blocking(move || b.overlap())
        .await
        .map_err(|e| ApiError::internal(e.into()))?;
    let catalog_ids = configured(&catalog::get(), &state.cfg());
    ok(OverlapResp {
        overlap: (*o).clone(),
        catalog_ids,
    })
}

pub async fn test(state: &AppState, q: TestQuery) -> ApiResult<ApiResponse> {
    let name = q.name.trim().to_string();
    if warren_blocking::parse::normalize_name(&name).is_none() {
        return Err(ApiError::bad_request("bad domain"));
    }
    let ids = configured(&catalog::get(), &state.cfg());
    let matches: Vec<TestMatch> = state
        .server
        .resolver
        .blocker()
        .matches(&name)
        .into_iter()
        .map(|m| TestMatch {
            catalog_id: if m.kind == "list" {
                ids.get(&m.source).cloned()
            } else {
                None
            },
            m,
        })
        .collect();
    let qtype: RecordType = q
        .qtype
        .as_deref()
        .unwrap_or("A")
        .to_uppercase()
        .parse()
        .map_err(|e| ApiError::bad_request(format!("bad qtype: {e}")))?;
    let client: IpAddr = q
        .client
        .as_deref()
        .unwrap_or("127.0.0.1")
        .parse()
        .map_err(|_| ApiError::bad_request("bad client ip"))?;
    let explain = state
        .server
        .resolver
        .explain(&name, qtype, client)
        .await
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    ok(json!({"name": name, "matches": matches, "explain": explain}))
}
