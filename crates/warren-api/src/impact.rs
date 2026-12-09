//! Blocklist impact simulator ("what would this break?"): `POST /blocklists/impact`,
//! `GET /blocklists/impact[/{id}]`, `DELETE /blocklists/impact/{id}`.
//!
//! A job builds a candidate [`Blocker`] (live lists + the change), pages distinct
//! `(client, qname)` pairs of the last N days from the query-log plugin (`pairs`), replays them
//! through both blockers in `spawn_blocking` ([`warren_blocking::impact::Sim`]) and keeps the
//! report. Jobs run on their own task, never on the DNS path; results are cached per request +
//! live table generation for [`CACHE_SECS`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::*;
use warren_blocking::Blocker;
use warren_blocking::impact::{Pair, Report, Sim};

/// Finished results are reused for identical requests while the live table is unchanged.
pub const CACHE_SECS: u64 = 600;
/// Most pairs replayed per job (the rest is reported as `truncated`).
pub const MAX_PAIRS: u64 = 500_000;
const PAGE: u32 = 10_000;
const KEEP_JOBS: usize = 32;
const MAX_CONCURRENT_JOBS: usize = 4;
const MAX_ACTIVE_JOBS: usize = 16;

static IMPACT_SEMAPHORE: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_JOBS);

fn impact_http_client() -> &'static reqwest::Client {
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .expect("impact HTTP client")
    });
    &CLIENT
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Block,
    Allow,
}

/// A single candidate rule (suffix match, like group `allow` / `block`).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct CandidateRule {
    pub domain: String,
    pub action: RuleAction,
}

/// Exactly one of `catalog_id`, `url`, `remove_list`, `rule`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct ImpactReq {
    /// Catalog entry to add (`GET /blocklists/catalog`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_id: Option<String>,
    /// Blocklist URL to add (any supported format).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Configured list to remove (from every group and schedule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_list: Option<String>,
    /// A single block or allow rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<CandidateRule>,
    /// Groups the change applies to (default: every group; for `remove_list`, its users).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    /// Days of history to replay (default 7, 1..=90).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days: Option<u32>,
    /// Domains allowed in the candidate (preview with exceptions before enabling).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<String>,
    /// Heavy-hitter warning threshold: queries for one client + domain (default 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heavy: Option<u64>,
    /// Ignore a cached result.
    #[serde(default, skip_serializing)]
    pub fresh: bool,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Queued,
    Fetching,
    Running,
    Done,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Progress {
    pub pairs_done: u64,
    /// Distinct pairs in the window (`null` until the first page).
    pub pairs_total: Option<u64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ImpactResult {
    /// Short name for the change (catalog id, list name, URL host or rule).
    pub label: String,
    pub days: u32,
    pub since_ms: i64,
    /// Domains in the candidate list (`catalog_id` / `url`).
    pub list_entries: Option<usize>,
    /// More than [`MAX_PAIRS`] pairs: only the first were replayed.
    pub truncated: bool,
    pub heavy: u64,
    #[serde(flatten)]
    pub report: Report,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Job {
    pub id: String,
    pub state: JobState,
    pub request: ImpactReq,
    pub progress: Progress,
    pub created_ms: i64,
    pub finished_ms: Option<i64>,
    /// Served from the result cache.
    pub cached: bool,
    pub error: Option<String>,
    /// Set when `state` is `done` (omitted from the job list).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<ImpactResult>")]
    pub result: Option<Arc<ImpactResult>>,
}

struct Entry {
    job: Job,
    key: u64,
    cancel: Arc<AtomicBool>,
}

static JOBS: LazyLock<Mutex<Vec<Entry>>> = LazyLock::new(Default::default);
static NEXT: AtomicU64 = AtomicU64::new(1);

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

fn update(id: &str, f: impl FnOnce(&mut Job)) {
    if let Some(e) = JOBS.lock().unwrap().iter_mut().find(|e| e.job.id == id) {
        f(&mut e.job);
    }
}

fn key_of(r: &ImpactReq, generation: u64, cfg_hash: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let mut r = r.clone();
    r.fresh = false;
    r.hash(&mut h);
    generation.hash(&mut h);
    cfg_hash.hash(&mut h);
    h.finish()
}

fn norm(d: &str) -> ApiResult<String> {
    let d = warren_dns_data::rewrite::normalize(d.trim().trim_start_matches("*."));
    warren_blocking::parse::normalize_name(&d)
        .map(String::from)
        .ok_or_else(|| ApiError::bad_request(format!("bad domain {d:?}")))
}

/// Validated request: the candidate blocking config, list to fetch, label.
struct Plan {
    cand: warren_config::BlockingConfig,
    fetch: Option<(String, ListConfig)>,
    label: String,
}

fn plan(cfg: &Config, r: &ImpactReq) -> ApiResult<Plan> {
    let n = [
        r.catalog_id.is_some(),
        r.url.is_some(),
        r.remove_list.is_some(),
        r.rule.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if n != 1 {
        return Err(ApiError::bad_request(
            "give exactly one of catalog_id, url, remove_list, rule",
        ));
    }
    let mut b = cfg.blocking.clone();
    if let Some(gs) = &r.groups
        && let Some(g) = gs.iter().find(|g| !b.groups.iter().any(|x| &x.name == *g))
    {
        return Err(ApiError::bad_request(format!("unknown group {g}")));
    }
    let targets = |name: &str| {
        r.groups
            .as_ref()
            .is_none_or(|gs| gs.iter().any(|g| g == name))
    };
    let mut fetch = None;
    let label;
    // A name no config list uses, so the candidate list never collides.
    let new_list = |base: &str| {
        let mut n = format!("whatif-{base}");
        while b.lists.contains_key(&n) {
            n.push('_');
        }
        n
    };
    if let Some(id) = &r.catalog_id {
        let cat = warren_blocking::catalog::get();
        let e = cat
            .get(id)
            .ok_or_else(|| ApiError::bad_request(format!("unknown catalog id {id}")))?;
        let mut l = ListConfig::url(e.url.clone());
        if let Some(f) = e.format {
            l.format = f;
        }
        let name = new_list(id);
        fetch = Some((name, l));
        label = id.clone();
    } else if let Some(u) = &r.url {
        let url = u.trim();
        let parsed: ::http::Uri = url.parse().map_err(|_| ApiError::bad_request("bad url"))?;
        if !matches!(parsed.scheme_str(), Some("http" | "https")) || parsed.host().is_none() {
            return Err(ApiError::bad_request("url must be http(s)://host/..."));
        }
        label = parsed.host().unwrap_or("list").to_string();
        fetch = Some((new_list("url"), ListConfig::url(url)));
    } else if let Some(list) = &r.remove_list {
        if !b.lists.contains_key(list) && !b.groups.iter().any(|g| g.lists.contains(list)) {
            return Err(ApiError::not_found(format!("no list {list}")));
        }
        for g in b.groups.iter_mut().filter(|g| targets(&g.name)) {
            g.lists.retain(|l| l != list);
            for s in &mut g.schedules {
                s.lists.retain(|l| l != list);
            }
        }
        label = format!("removing {list}");
    } else {
        let rule = r.rule.as_ref().expect("checked");
        let d = norm(&rule.domain)?;
        for g in b.groups.iter_mut().filter(|g| targets(&g.name)) {
            match rule.action {
                RuleAction::Block => {
                    g.allow.retain(|x| *x != d);
                    g.block.push(d.clone());
                }
                RuleAction::Allow => {
                    g.block.retain(|x| *x != d);
                    g.allow.push(d.clone());
                }
            }
        }
        label = format!(
            "{} {d}",
            if rule.action == RuleAction::Block {
                "blocking"
            } else {
                "allowing"
            }
        );
    }
    if let Some((name, _)) = &fetch {
        for g in b.groups.iter_mut().filter(|g| targets(&g.name)) {
            g.lists.push(name.clone());
        }
    }
    for e in &r.exceptions {
        let d = norm(e)?;
        for g in b.groups.iter_mut().filter(|g| targets(&g.name)) {
            g.allow.push(d.clone());
        }
    }
    if let Some(d) = r.days
        && !(1..=90).contains(&d)
    {
        return Err(ApiError::bad_request("days must be 1..=90"));
    }
    Ok(Plan {
        cand: b,
        fetch,
        label,
    })
}

async fn fetch_list(l: &ListConfig) -> anyhow::Result<warren_blocking::parse::Parsed> {
    let url = l.url.as_deref().unwrap_or_default();
    let max_bytes = usize::try_from(l.max_bytes).unwrap_or(usize::MAX);
    let mut resp = impact_http_client()
        .get(url)
        .send()
        .await?
        .error_for_status()?;
    if let Some(cl) = resp.content_length()
        && cl > l.max_bytes
    {
        anyhow::bail!(
            "list body is {cl} bytes, exceeds limit of {} bytes",
            l.max_bytes
        );
    }
    let mut bytes = Vec::with_capacity(
        resp.content_length()
            .map(|c| (c as usize).min(max_bytes).min(1024 * 1024))
            .unwrap_or(0),
    );
    while let Some(chunk) = resp.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("list download exceeds limit of {max_bytes} bytes");
        }
        bytes.extend_from_slice(&chunk);
    }
    let l = l.clone();
    tokio::task::spawn_blocking(move || warren_blocking::parse_bytes(&l, &bytes)).await?
}

/// Client IP -> device name from the devices plugin (empty when it is not configured).
async fn device_names(server: &Server) -> HashMap<IpAddr, String> {
    let name = server.resolver.config().api.devices_plugin;
    let Ok(out) = server.plugins.call(&name, "list", "null").await else {
        return HashMap::new();
    };
    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            Some((
                d.get("ip")?.as_str()?.parse().ok()?,
                d.get("name")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

pub async fn start(state: &AppState, r: ImpactReq) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let p = plan(&cfg, &r)?;
    let ql = super::querylog_plugin(&cfg);
    if ql.is_none() && !state.server.querylog.enabled() {
        return Err(ApiError::not_found(
            "no query-log plugin or local querylog configured",
        ));
    }
    let live = state.server.resolver.blocker().clone();
    let key = key_of(
        &r,
        live.generation(),
        &warren_server::cluster::config_hash(&cfg),
    );
    {
        let mut jobs = JOBS.lock().unwrap();
        let now = now_ms();
        jobs.retain(|e| {
            e.job
                .finished_ms
                .is_none_or(|f| now - f < (CACHE_SECS * 1000) as i64)
                || e.job.state != JobState::Done
        });
        if !r.fresh
            && let Some(e) = jobs.iter().find(|e| {
                e.key == key
                    && matches!(
                        e.job.state,
                        JobState::Done | JobState::Queued | JobState::Fetching | JobState::Running
                    )
            })
        {
            let mut j = e.job.clone();
            j.cached = j.state == JobState::Done;
            return ok(j);
        }
        while jobs.len() >= KEEP_JOBS {
            let Some(i) = jobs.iter().position(|e| e.job.finished_ms.is_some()) else {
                break;
            };
            jobs.remove(i);
        }
        let active = jobs.iter().filter(|e| e.job.finished_ms.is_none()).count();
        if active >= MAX_ACTIVE_JOBS {
            return Err(ApiError::new(
                429,
                "too_many_requests",
                format!("too many impact jobs active (max {MAX_ACTIVE_JOBS})"),
            ));
        }
    }
    let id = format!("imp-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let job = Job {
        id: id.clone(),
        state: JobState::Queued,
        request: r.clone(),
        progress: Progress::default(),
        created_ms: now_ms(),
        finished_ms: None,
        cached: false,
        error: None,
        result: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    JOBS.lock().unwrap().push(Entry {
        job: job.clone(),
        key,
        cancel: cancel.clone(),
    });
    let st = state.server.clone();
    let jid = id.clone();
    tokio::spawn(async move {
        let _permit = match IMPACT_SEMAPHORE.acquire().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let out = if cancel.load(Ordering::Relaxed) {
            Err("cancelled".into())
        } else {
            run(&st, &jid, ql.as_deref(), r, p, live, &cancel).await
        };
        update(&jid, |j| {
            j.finished_ms = Some(now_ms());
            match out {
                _ if cancel.load(Ordering::Relaxed) => j.state = JobState::Cancelled,
                Ok(res) => {
                    j.state = JobState::Done;
                    j.result = Some(Arc::new(res));
                }
                Err(e) => {
                    j.state = JobState::Failed;
                    j.error = Some(e);
                }
            }
        });
    });
    Ok(ApiResponse {
        status: 202,
        body: Some(serde_json::to_value(job).unwrap()),
        raw: None,
        headers: vec![],
    })
}

async fn run(
    server: &Server,
    id: &str,
    ql: Option<&str>,
    r: ImpactReq,
    p: Plan,
    live: Blocker,
    cancel: &AtomicBool,
) -> Result<ImpactResult, String> {
    let days = r.days.unwrap_or(7);
    let heavy = r.heavy.unwrap_or(500).max(1);
    // Live snapshot (shares the compiled table) so a rebuild mid-run doesn't skew the baseline.
    let cfg = server.resolver.config();
    let base = Blocker::new(&cfg.blocking);
    let cand = Blocker::new(&p.cand);
    let mut list_entries = None;
    {
        let (live, base, cand) = (live.clone(), base.clone(), cand.clone());
        tokio::task::spawn_blocking(move || {
            base.copy_lists_from(&live);
            cand.copy_lists_from(&live);
        })
        .await
        .map_err(|e| e.to_string())?;
    }
    if let Some((name, l)) = &p.fetch {
        update(id, |j| j.state = JobState::Fetching);
        let parsed = fetch_list(l)
            .await
            .map_err(|e| format!("fetching list: {e:#}"))?;
        list_entries = Some(parsed.entries.len());
        let (cand, name) = (cand.clone(), name.clone());
        tokio::task::spawn_blocking(move || cand.set_list(&name, parsed))
            .await
            .map_err(|e| e.to_string())?;
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    update(id, |j| j.state = JobState::Running);
    let since_ms = now_ms() - i64::from(days) * 86_400_000;
    let names = device_names(server).await;
    let mut sim = Some(Sim::new(base, cand));
    let mut cursor: Option<String> = None;
    let mut done = 0u64;
    let mut truncated = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let params = json!({"since": since_ms, "limit": PAGE, "cursor": cursor});
        let v: Value = match ql {
            Some(name) => match server
                .plugins
                .call(name, "pairs", &params.to_string())
                .await
            {
                Ok(out) => serde_json::from_str(&out)
                    .map_err(|_| "query log returned invalid JSON".to_string())?,
                Err(e) if e.to_string().contains("is not running") && server.querylog.enabled() => {
                    server.querylog.pairs(&params)
                }
                Err(e) => return Err(format!("query log: {e:#}")),
            },
            None => server.querylog.pairs(&params),
        };
        if let Some(t) = v["total"].as_u64() {
            update(id, |j| j.progress.pairs_total = Some(t));
        }
        let page: Vec<Pair> = v["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let int = |i: usize| r.get(i).and_then(Value::as_u64).unwrap_or(0);
                Some(Pair {
                    client: r.get(0)?.as_str()?.parse().ok()?,
                    name: r.get(1)?.as_str()?.to_string(),
                    queries: int(2),
                    rewritten: int(4),
                })
            })
            .collect();
        let n = page.len() as u64;
        let mut s = sim.take().expect("sim");
        s = tokio::task::spawn_blocking(move || {
            for p in &page {
                s.add(p);
            }
            s
        })
        .await
        .map_err(|e| e.to_string())?;
        sim = Some(s);
        done += n;
        update(id, |j| j.progress.pairs_done = done);
        cursor = v["next_cursor"].as_str().map(String::from);
        if cursor.is_none() {
            break;
        }
        if done >= MAX_PAIRS {
            truncated = true;
            break;
        }
    }
    let label = p.label.clone();
    let mut report = sim.take().expect("sim").finish(&names, heavy, &label);
    // Show the candidate list as `candidate:<label>`, not its internal table name.
    if let Some((name, _)) = &p.fetch {
        let internal = format!("list:{name}");
        for d in &mut report.by_domain {
            if let Some(s) = d.source.as_mut() {
                *s = s
                    .split(',')
                    .map(|x| {
                        if x == internal {
                            format!("candidate:{label}")
                        } else {
                            x.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
            }
        }
    }
    Ok(ImpactResult {
        label,
        days,
        since_ms,
        list_entries,
        truncated,
        heavy,
        report,
    })
}

pub fn get(id: &str) -> ApiResult<ApiResponse> {
    let jobs = JOBS.lock().unwrap();
    let e = jobs
        .iter()
        .find(|e| e.job.id == id)
        .ok_or_else(|| ApiError::not_found(format!("no impact job {id}")))?;
    ok(&e.job)
}

pub fn list() -> ApiResult<ApiResponse> {
    let jobs: Vec<Job> = JOBS
        .lock()
        .unwrap()
        .iter()
        .rev()
        .map(|e| Job {
            result: None,
            ..e.job.clone()
        })
        .collect();
    ok(jobs)
}

pub fn cancel(id: &str) -> ApiResult<ApiResponse> {
    let mut jobs = JOBS.lock().unwrap();
    let e = jobs
        .iter_mut()
        .find(|e| e.job.id == id)
        .ok_or_else(|| ApiError::not_found(format!("no impact job {id}")))?;
    if e.job.finished_ms.is_none() {
        e.cancel.store(true, Ordering::Relaxed);
        e.job.state = JobState::Cancelled;
    }
    ok(&e.job)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        warren_config::parse_jsonc(
            r#"{ "upstream": { "servers": ["udp://127.0.0.1:9"] },
                 "blocking": { "lists": { "ads": { "path": "/x" } },
                   "groups": [ { "name": "lan", "clients": ["10.0.0.0/8"], "lists": ["ads"] },
                               { "name": "kids", "clients": ["192.168.0.0/16"], "lists": ["ads"], "schedules": [] } ] } }"#,
            "t",
        )
        .unwrap()
    }

    #[test]
    fn plan_validation_and_candidates() {
        let c = cfg();
        let bad = |r: ImpactReq| plan(&c, &r).err().unwrap().message;
        assert!(bad(ImpactReq::default()).contains("exactly one"));
        assert!(
            bad(ImpactReq {
                url: Some("ftp://x/y".into()),
                ..Default::default()
            })
            .contains("http")
        );
        assert!(
            bad(ImpactReq {
                catalog_id: Some("nope".into()),
                ..Default::default()
            })
            .contains("unknown catalog")
        );
        assert!(
            bad(ImpactReq {
                remove_list: Some("zzz".into()),
                ..Default::default()
            })
            .contains("no list")
        );
        assert!(
            bad(ImpactReq {
                rule: Some(CandidateRule {
                    domain: "a b".into(),
                    action: RuleAction::Block
                }),
                ..Default::default()
            })
            .contains("bad domain")
        );
        assert!(
            bad(ImpactReq {
                remove_list: Some("ads".into()),
                groups: Some(vec!["x".into()]),
                ..Default::default()
            })
            .contains("unknown group")
        );
        assert!(
            bad(ImpactReq {
                remove_list: Some("ads".into()),
                days: Some(0),
                ..Default::default()
            })
            .contains("days")
        );

        let p = plan(
            &c,
            &ImpactReq {
                remove_list: Some("ads".into()),
                groups: Some(vec!["kids".into()]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.cand.groups[0].lists, ["ads"]);
        assert!(p.cand.groups[1].lists.is_empty());
        let p = plan(
            &c,
            &ImpactReq {
                url: Some("https://lists.example/smarttv.txt".into()),
                exceptions: vec!["*.YouTube.com".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.label, "lists.example");
        assert_eq!(p.cand.groups[1].lists, ["ads", "whatif-url"]);
        assert_eq!(p.cand.groups[0].allow, ["youtube.com"]);
        let p = plan(
            &c,
            &ImpactReq {
                rule: Some(CandidateRule {
                    domain: "Ads.Example.".into(),
                    action: RuleAction::Block,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            (p.label.as_str(), p.cand.groups[0].block.as_slice()),
            (
                "blocking ads.example",
                ["ads.example".to_string()].as_slice()
            )
        );
    }

    #[test]
    fn cache_key_ignores_fresh_and_tracks_generation() {
        let r = ImpactReq {
            remove_list: Some("ads".into()),
            ..Default::default()
        };
        let f = ImpactReq {
            fresh: true,
            ..r.clone()
        };
        assert_eq!(key_of(&r, 1, "h"), key_of(&f, 1, "h"));
        assert_ne!(key_of(&r, 1, "h"), key_of(&r, 2, "h"));
        assert_ne!(key_of(&r, 1, "h"), key_of(&r, 1, "i"));
    }
}
