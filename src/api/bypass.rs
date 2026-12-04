//! Bypass detector API (`/bypass`): suspects from the devices plugin plus the
//! `blocking.firefox_canary` and per-group `block_encrypted_dns` toggles.
//!
//! The analysis runs in the devices plugin's background instance on request (never per
//! query). Without the plugin, `GET /bypass` still returns the toggles with `suspects: []`
//! and `detector: null`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::{
    ApiError, ApiResponse, ApiResult, AppState, edit, has_plugin, modify, ok, query_map,
    querylog_plugin, set_groups,
};
use crate::blocking::{ENCRYPTED_DNS_LIST, FIREFOX_CANARY, encrypted_dns_domains};
use crate::bypass::{self as bp, DohSet, Excluded, Flow, FlowsReply, FlowsRequest, Traffic};
use crate::config::Config;

/// One suspect device (devices plugin `bypass`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Suspect {
    /// Primary IP (first inventory address, or the querying client).
    pub ip: String,
    #[serde(default)]
    pub ips: Vec<String>,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub network: Option<String>,
    pub vlan: Option<u32>,
    /// Presence from the devices plugin's inventory source; null when no source knows the device.
    pub online: Option<bool>,
    /// Queries counted here for any of `ips`.
    pub queries: u64,
    pub last_query: Option<u64>,
    pub reasons: Vec<Reason>,
    /// 0..100: how likely the device resolves names without warren (see `evidence`).
    #[serde(default)]
    pub score: u32,
    /// Human-readable evidence behind `score`, strongest first.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Traffic cross-check for this device (null without a flow source or no flows).
    #[serde(default)]
    pub traffic: Option<crate::bypass::Traffic>,
    /// Why the device is never a suspect (warren host, gateway, `bypass.exclude`, forwards to
    /// warren's own upstreams). Set only in `dismissed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Reason {
    /// `no_queries` (active in the inventory source with traffic, no queries here), `encrypted_dns` (looked up a
    /// DoH/DoT provider), `firefox_canary` (Firefox probed `use-application-dns.net`), and from
    /// the traffic cross-check: `dot` (port 853 to a non-warren resolver), `plain_dns` (port 53
    /// to an internet resolver), `doh_ip` (HTTPS to a known DoH resolver IP warren never
    /// answered) and `unresolved` (traffic to IPs with no matching warren answer).
    pub kind: String,
    pub detail: String,
    #[serde(default)]
    pub count: Option<u64>,
    pub last_seen: Option<u64>,
}

/// `GET /bypass`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct BypassResp {
    /// Devices plugin answering the analysis, null when not configured.
    pub detector: Option<String>,
    pub window_hours: Option<u64>,
    pub generated_at: Option<u64>,
    /// Inventory source state of the devices plugin `{name, polled_at, clients, error}`, null
    /// when it has none. `name` is plugin-defined (e.g. `unifi`).
    #[schemars(with = "Option<Value>")]
    pub source: Option<Value>,
    pub suspects: Vec<Suspect>,
    /// Devices below `bypass.traffic.min_score` or excluded, with their evidence.
    #[serde(default)]
    pub dismissed: Vec<Suspect>,
    /// Traffic cross-check state, null without a `hooks.flows` plugin or with
    /// `bypass.traffic.enabled: false`.
    #[serde(default)]
    pub traffic: Option<TrafficState>,
    pub toggles: Toggles,
}

/// `BypassResp.traffic`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TrafficState {
    pub generated_at: u64,
    pub window_mins: u64,
    /// Outgoing internet flows analysed.
    pub flows: usize,
    pub devices: usize,
    /// Plugins that supplied flows (`hooks.flows: true`).
    #[serde(default)]
    pub sources: Vec<String>,
    /// `querylog` (per-client answers from pg-querylog + cache) or `cache` (answer cache only,
    /// not per client: weaker).
    pub dns_source: String,
    pub error: Option<String>,
    /// Traffic evidence is usable for scoring (fresh or `stale`). false: every flow source
    /// failed and no earlier result exists, so traffic is not scored (and does not inflate).
    #[serde(default = "yes")]
    pub available: bool,
    /// Every flow source failed: this is the last good analysis from `generated_at`.
    #[serde(default)]
    pub stale: bool,
    /// Oldest source fetch time (unix s) of the flows, for sources that cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flows_cached_at: Option<u64>,
    /// A source returned an incomplete window (e.g. UniFi's result cap); `complete_since_ms` is
    /// where its flows become complete.
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_since_ms: Option<u64>,
}

fn yes() -> bool {
    true
}

/// What the cross-check can say for scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficMode {
    /// No flow source configured: "no queries" keeps its own weight.
    Off,
    /// Flows analysed from a fresh fetch.
    Ok,
    /// Every flow source failed: scoring uses the last good analysis. Traffic evidence still
    /// counts, but its absence proves nothing (see `encrypted_dns`).
    Stale,
    /// Flow source configured but failing with no earlier result: traffic-derived signals are
    /// unknown, so "no queries" is not promoted (it would flag every quiet device).
    Unavailable,
}

/// Current toggles (also the response of `PUT /bypass/settings`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Toggles {
    pub firefox_canary: bool,
    pub groups: Vec<GroupToggle>,
    /// Hostnames in `builtin:encrypted-dns`.
    pub encrypted_dns_domains: usize,
    pub list: String,
    pub canary: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GroupToggle {
    pub name: String,
    pub block_encrypted_dns: bool,
}

/// `PUT /bypass/settings` (admin). Omitted fields are unchanged.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BypassSettings {
    #[serde(default)]
    pub firefox_canary: Option<bool>,
    /// Group name -> `block_encrypted_dns`.
    #[serde(default)]
    pub groups: std::collections::BTreeMap<String, bool>,
}

pub fn toggles(cfg: &Config) -> Toggles {
    Toggles {
        firefox_canary: cfg.blocking.firefox_canary,
        groups: cfg
            .blocking
            .groups
            .iter()
            .map(|g| GroupToggle {
                name: g.name.clone(),
                block_encrypted_dns: g.block_encrypted_dns,
            })
            .collect(),
        encrypted_dns_domains: encrypted_dns_domains().count(),
        list: ENCRYPTED_DNS_LIST.into(),
        canary: FIREFOX_CANARY.into(),
    }
}

pub async fn get(state: &AppState, q: &str) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let toggles = toggles(&cfg);
    let qm = query_map(q);
    let name = cfg.api.devices_plugin.clone();
    let detector = has_plugin(&cfg, &name);
    let (mut window_hours, mut generated_at, mut source_state, mut suspects) =
        (None, None, None, vec![]);
    if detector {
        let mut params = json!({});
        if let Some(w) = qm.get("window_hours") {
            let w: u64 = w
                .parse()
                .map_err(|_| ApiError::bad_request("window_hours: expected a positive integer"))?;
            params["window_hours"] = json!(w);
        }
        let out = state
            .server
            .plugins
            .call(&name, "bypass", &params.to_string())
            .await
            .map_err(|e| ApiError::new(502, "plugin_error", format!("{e:#}")))?;
        let v: Value = serde_json::from_str(&out).map_err(|_| {
            ApiError::new(
                502,
                "plugin_error",
                format!("plugin {name} returned invalid JSON"),
            )
        })?;
        suspects = serde_json::from_value(v.get("suspects").cloned().unwrap_or(json!([])))
            .map_err(|e| {
                ApiError::new(502, "plugin_error", format!("plugin {name} bypass: {e}"))
            })?;
        window_hours = v.get("window_hours").and_then(|w| w.as_u64());
        generated_at = v.get("generated_at").and_then(|w| w.as_u64());
        // `source` (generic); `unifi` is the pre-0.x devices plugin key.
        source_state = v
            .get("source")
            .or_else(|| v.get("unifi"))
            .cloned()
            .filter(|u| !u.is_null());
        if let Some(Value::Object(o)) = &mut source_state {
            o.entry("name").or_insert_with(|| json!("unifi"));
        }
    }
    let refresh = qm.get("refresh").is_some_and(|v| v == "1" || v == "true");
    let analysis = traffic_analysis(state, &cfg, refresh).await;
    let (traffic, devices, excluded) = match analysis {
        Some(a) => (Some(a.state.clone()), a.devices.clone(), a.excluded.clone()),
        None => (None, vec![], Excluded::default()),
    };
    let mut all = merge(suspects, devices);
    let min = cfg.bypass.traffic.min_score;
    let mode = match &traffic {
        None => TrafficMode::Off,
        Some(t) if t.available && t.stale => TrafficMode::Stale,
        Some(t) if t.available => TrafficMode::Ok,
        Some(_) => TrafficMode::Unavailable,
    };
    let (mut keep, mut dismissed) = (vec![], vec![]);
    for mut s in all.drain(..) {
        score(&mut s, mode, cfg.bypass.traffic.window_mins, &excluded);
        if s.excluded.is_some() || s.score < min {
            dismissed.push(s);
        } else {
            keep.push(s);
        }
    }
    let ord = |a: &Suspect, b: &Suspect| b.score.cmp(&a.score).then(a.ip.cmp(&b.ip));
    keep.sort_by(ord);
    dismissed.sort_by(ord);
    ok(BypassResp {
        detector: detector.then_some(name),
        window_hours,
        generated_at,
        source: source_state,
        suspects: keep,
        dismissed,
        traffic,
        toggles,
    })
}

/// One cached traffic analysis (flow sources can take seconds; never per query).
struct Analysis {
    at: std::time::Instant,
    key: String,
    state: TrafficState,
    devices: Vec<Traffic>,
    excluded: Excluded,
}

static ANALYSIS: std::sync::OnceLock<tokio::sync::Mutex<Option<Arc<Analysis>>>> =
    std::sync::OnceLock::new();

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// warren's own addresses: listen / advertise IPs, literal peers, `bypass.exclude`.
fn base_excluded(cfg: &Config) -> Excluded {
    let mut e = Excluded::default();
    for ip in cfg
        .server
        .listen
        .iter()
        .map(|a| a.ip())
        .chain(cfg.api.advertise_addresses.iter().copied())
    {
        e.add_ip(ip, "warren listen / advertise address");
    }
    for ip in crate::ratelimit::peer_ips(&cfg.cluster.peers) {
        e.add_ip(ip, "warren cluster peer");
    }
    for x in &cfg.bypass.exclude {
        e.add(x, "bypass.exclude");
    }
    e
}

/// IPs warren itself resolves through (its upstreams): DoT from a warren node to these is expected.
fn upstream_ips(cfg: &Config) -> HashSet<IpAddr> {
    cfg.upstream
        .servers
        .iter()
        .chain(cfg.forwarders.iter().flat_map(|f| f.servers.iter()))
        .filter_map(|s| {
            let rest = s.split_once("://").map_or(s.as_str(), |(_, r)| r);
            let host = rest.split('#').next()?;
            host.parse::<std::net::SocketAddr>()
                .map(|a| a.ip())
                .ok()
                .or_else(|| host.trim_matches(['[', ']']).parse().ok())
        })
        .collect()
}

/// Enabled plugins declaring `hooks.flows: true` (config order).
pub fn flow_plugins(cfg: &Config) -> Vec<String> {
    cfg.plugins
        .iter()
        .filter(|p| p.enabled && p.hooks.flows)
        .map(|p| p.name.clone())
        .collect()
}

async fn traffic_analysis(state: &AppState, cfg: &Config, refresh: bool) -> Option<Arc<Analysis>> {
    let b = &cfg.bypass;
    let sources = flow_plugins(cfg);
    if sources.is_empty() || !b.traffic.enabled {
        return None;
    }
    let key = format!(
        "{}|{}",
        serde_json::to_string(b).unwrap_or_default(),
        sources.join(",")
    );
    let lock = ANALYSIS.get_or_init(Default::default);
    let mut g = lock.lock().await;
    if !refresh
        && let Some(a) = g.as_ref()
        && a.key == key
        && a.at.elapsed().as_secs() < b.traffic.cache_secs
    {
        return Some(a.clone());
    }
    let mut a = run_analysis(state, cfg, &sources, key, refresh).await;
    if !a.state.available
        && let Some(prev) = g.as_ref().filter(|p| p.key == a.key && p.state.available)
    {
        // Every source failed: keep the last good analysis (marked stale, with the error) rather
        // than dropping traffic evidence and re-scoring every device blind.
        let mut st = prev.state.clone();
        st.stale = true;
        st.error = a.state.error.take();
        a = Analysis {
            at: a.at,
            key: a.key,
            state: st,
            devices: prev.devices.clone(),
            excluded: prev.excluded.clone(),
        };
    }
    let a = Arc::new(a);
    *g = Some(a.clone());
    Some(a)
}

/// Freshness of what the sources returned (`TrafficState` fields).
#[derive(Default)]
struct Freshness {
    cached_at: Option<u64>,
    truncated: bool,
    complete_since_ms: Option<u64>,
    notes: Vec<String>,
}

/// Ask every flow source for `[since, until]`; errors are collected, not fatal while one answers.
async fn collect_flows(
    state: &AppState,
    sources: &[String],
    req: &FlowsRequest,
    excluded: &mut Excluded,
    fr: &mut Freshness,
) -> (Vec<Flow>, Vec<String>) {
    let (mut flows, mut errs) = (vec![], vec![]);
    let params = serde_json::to_string(req).unwrap_or_default();
    for name in sources {
        let r = state
            .server
            .plugins
            .call(name, "flows", &params)
            .await
            .and_then(|t| {
                serde_json::from_str::<FlowsReply>(&t)
                    .map_err(|e| anyhow::anyhow!("invalid flows reply: {e}"))
            });
        match r {
            Ok(rep) => {
                for x in &rep.exclude {
                    excluded.add(&x.addr, &x.reason);
                }
                flows.extend(rep.flows.iter().filter_map(Flow::from_row));
                if let Some(c) = rep.cached_at {
                    fr.cached_at = Some(fr.cached_at.map_or(c, |x| x.min(c)));
                }
                if rep.truncated {
                    fr.truncated = true;
                    if let Some(c) = rep.complete_since {
                        fr.complete_since_ms = Some(fr.complete_since_ms.map_or(c, |x| x.max(c)));
                    }
                }
                if let Some(e) = rep.error {
                    fr.notes.push(format!(
                        "{name} flows refresh failed, serving older flows: {e}"
                    ));
                }
            }
            Err(e) => errs.push(format!("{name} flows: {e:#}")),
        }
    }
    flows.sort_by_key(|f| std::cmp::Reverse(f.time_ms));
    flows.truncate(req.limit);
    (flows, errs)
}

async fn run_analysis(
    state: &AppState,
    cfg: &Config,
    sources: &[String],
    key: String,
    refresh: bool,
) -> Analysis {
    let tc = &cfg.bypass.traffic;
    let t = now_secs();
    let mut excluded = base_excluded(cfg);
    let mut st = TrafficState {
        generated_at: t,
        window_mins: tc.window_mins,
        flows: 0,
        devices: 0,
        sources: sources.to_vec(),
        dns_source: "cache".into(),
        error: None,
        available: true,
        stale: false,
        flows_cached_at: None,
        truncated: false,
        complete_since_ms: None,
    };
    let to = t * 1000;
    let from = to.saturating_sub(tc.window_mins.max(1) * 60_000);
    let req = FlowsRequest {
        since: from,
        until: to,
        limit: tc.max_flows.max(1),
        clients: None,
        refresh,
    };
    let mut fr = Freshness::default();
    let (flows, mut errs) = collect_flows(state, sources, &req, &mut excluded, &mut fr).await;
    if errs.len() == sources.len() {
        st.error = Some(errs.join("; "));
        st.available = false;
        return Analysis {
            at: std::time::Instant::now(),
            key,
            state: st,
            devices: vec![],
            excluded,
        };
    }
    st.flows = flows.len();
    (st.flows_cached_at, st.truncated, st.complete_since_ms) =
        (fr.cached_at, fr.truncated, fr.complete_since_ms);
    errs.append(&mut fr.notes);
    // warren's answers: per client from pg-querylog when configured, else the shared cache.
    let cache_ips = state.server.resolver.cache().answer_ips();
    let mut per: HashMap<IpAddr, HashSet<IpAddr>> = HashMap::new();
    let mut global: HashSet<IpAddr> = cache_ips.clone();
    let mut per_client = false;
    let mut notes = errs;
    if let Some(ql) = querylog_plugin(cfg) {
        let since = to.saturating_sub(tc.dns_lookback_hours.max(1) * 3_600_000);
        let srcs: BTreeSet<String> = flows.iter().map(|f| f.src_ip.to_string()).collect();
        let params = json!({ "since": since, "clients": srcs, "limit": 200_000 });
        match state
            .server
            .plugins
            .call(&ql, "answer_ips", &params.to_string())
            .await
        {
            Ok(out) => {
                let v: Value = serde_json::from_str(&out).unwrap_or_default();
                for r in v
                    .get("rows")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let (Some(c), Some(a)) = (
                        r.get(0).and_then(Value::as_str),
                        r.get(1).and_then(Value::as_str),
                    ) else {
                        continue;
                    };
                    if let (Ok(c), Ok(a)) = (c.parse::<IpAddr>(), a.parse::<IpAddr>()) {
                        per.entry(c).or_default().insert(a);
                        global.insert(a);
                    }
                }
                per_client = true;
                st.dns_source = "querylog".into();
            }
            Err(e) => notes.push(format!(
                "{ql} answer_ips: {e:#} (falling back to the answer cache)"
            )),
        }
    }
    if !notes.is_empty() {
        st.error = Some(notes.join("; "));
    }
    let warren: HashSet<IpAddr> = excluded.host_ips().into_iter().collect();
    let doh = DohSet::new(&tc.doh_ips);
    let answers = |ips: &[IpAddr]| -> HashSet<IpAddr> {
        if per_client {
            ips.iter()
                .filter_map(|i| per.get(i))
                .flatten()
                .copied()
                .collect()
        } else {
            cache_ips.clone()
        }
    };
    let mut devices = bp::analyze(&flows, &answers, &global, &warren, &doh);
    // DoT / plain DNS only to warren's own upstreams: a resolver host, not a bypass.
    let ups = upstream_ips(cfg);
    for d in &mut devices {
        let only_up = |v: &[bp::Dest]| {
            !v.is_empty()
                && v.iter()
                    .all(|x| x.ip.parse().is_ok_and(|ip: IpAddr| ups.contains(&ip)))
        };
        if only_up(&d.dot) || only_up(&d.plain_dns) {
            d.upstream_only = true;
        }
    }
    st.devices = devices.len();
    Analysis {
        at: std::time::Instant::now(),
        key,
        state: st,
        devices,
        excluded,
    }
}

/// Attach traffic to plugin suspects (by MAC, then IP) and add devices only traffic flagged.
pub fn merge(mut suspects: Vec<Suspect>, devices: Vec<Traffic>) -> Vec<Suspect> {
    for d in devices {
        let hit = suspects.iter().position(|s| {
            (d.mac.is_some() && s.mac.as_deref().and_then(bp::norm_mac) == d.mac)
                || d.ips.iter().any(|ip| ip == &s.ip || s.ips.contains(ip))
        });
        match hit {
            Some(i) => suspects[i].traffic = Some(d),
            None => {
                let flagged = !d.dot.is_empty()
                    || !d.doh.is_empty()
                    || !d.plain_dns.is_empty()
                    || d.unresolved_count > 0;
                if flagged {
                    suspects.push(Suspect {
                        ip: d.ips.first().cloned().unwrap_or_default(),
                        ips: d.ips.clone(),
                        mac: d.mac.clone(),
                        name: d.name.clone(),
                        vendor: None,
                        network: d.network.clone(),
                        vlan: None,
                        online: Some(true),
                        queries: 0,
                        last_query: None,
                        reasons: vec![],
                        score: 0,
                        evidence: vec![],
                        traffic: Some(d),
                        excluded: None,
                    });
                }
            }
        }
    }
    suspects
}

fn dests(v: &[bp::Dest]) -> String {
    let mut s: Vec<String> = v
        .iter()
        .take(3)
        .map(|d| {
            if d.domains.is_empty() {
                format!("{}:{}", d.ip, d.port)
            } else {
                format!("{}:{} ({})", d.ip, d.port, d.domains.join(", "))
            }
        })
        .collect();
    if v.len() > 3 {
        s.push(format!("+{} more", v.len() - 3));
    }
    s.join(", ")
}

/// Score 0..100 with evidence. Strong: DoT/DoQ, plain DNS to the internet, DoH resolver IPs.
/// Medium: encrypted-DNS lookups (unscored when fresh flows show no encrypted-DNS traffic),
/// traffic to many IPs warren never answered. Weak: no queries.
/// Quiet devices (no internet flows in the window) and resolver hosts are scored down.
pub fn score(s: &mut Suspect, mode: TrafficMode, window_mins: u64, excluded: &Excluded) {
    let mut sc: i64 = 0;
    let mut ev: Vec<(i64, String)> = vec![];
    let ips: Vec<IpAddr> = s
        .ips
        .iter()
        .chain(std::iter::once(&s.ip))
        .filter_map(|i| i.parse().ok())
        .collect();
    if let Some(why) = excluded.why(&ips, s.mac.as_deref()) {
        s.excluded = Some(why);
    }
    let now = now_secs();
    let push = |r: &mut Vec<Reason>, kind: &str, detail: String, count: Option<u64>| {
        if !r.iter().any(|x| x.kind == kind) {
            r.push(Reason {
                kind: kind.into(),
                detail,
                count,
                last_seen: Some(now),
            });
        }
    };
    if let Some(t) = s.traffic.clone() {
        let w = if t.upstream_only { 15 } else { 60 };
        if !t.dot.is_empty() {
            let d = format!("DoT/DoQ (port 853) to {}", dests(&t.dot));
            ev.push((w, d.clone()));
            push(
                &mut s.reasons,
                "dot",
                d,
                Some(t.dot.iter().map(|x| x.flows).sum()),
            );
        }
        if !t.plain_dns.is_empty() {
            let d = format!("plain DNS (port 53) to {}", dests(&t.plain_dns));
            ev.push((if t.upstream_only { 15 } else { 50 }, d.clone()));
            push(
                &mut s.reasons,
                "plain_dns",
                d,
                Some(t.plain_dns.iter().map(|x| x.flows).sum()),
            );
        }
        if !t.doh.is_empty() {
            let d = format!(
                "HTTPS to known DoH resolver {} without a warren answer",
                dests(&t.doh)
            );
            ev.push((45, d.clone()));
            push(
                &mut s.reasons,
                "doh_ip",
                d,
                Some(t.doh.iter().map(|x| x.flows).sum()),
            );
        }
        if t.upstream_only {
            ev.push((0, "port 853/53 traffic goes only to warren's own upstreams (likely a resolver host; add it to bypass.exclude)".into()));
        }
        let ext = t.destinations.max(1);
        if t.unresolved_count > 0 {
            let ratio = t.unresolved_count as f64 / ext as f64;
            let w = if s.queries == 0 {
                35
            } else if ratio >= 0.5 && t.unresolved_count >= 3 {
                25
            } else {
                (t.unresolved_count as i64 * 3).min(12)
            };
            let d = format!(
                "{} of {} internet destinations (web ports) had no matching warren answer for this client (e.g. {}){}",
                t.unresolved_count,
                t.destinations,
                dests(&t.unresolved),
                if t.resolved_elsewhere > 0 {
                    format!(
                        "; {} more were answered to other clients",
                        t.resolved_elsewhere
                    )
                } else {
                    String::new()
                }
            );
            ev.push((w, d.clone()));
            push(
                &mut s.reasons,
                "unresolved",
                d,
                Some(t.unresolved_count as u64),
            );
        } else if t.destinations > 0 && t.unresolved_other == 0 {
            ev.push((
                -10,
                format!(
                    "all {} internet destinations match warren answers",
                    t.destinations
                ),
            ));
        }
        if t.unresolved_other > 0 {
            ev.push((0, format!("{} destinations on non-web ports without a lookup (P2P / NTP / VPN style, not scored)", t.unresolved_other)));
        }
    }
    for r in &s.reasons {
        match r.kind.as_str() {
            "encrypted_dns" => {
                // A lookup alone is weak: browsers and OSes probe DoH endpoints without using them.
                // With fresh flows showing no DoT/DoQ, no DoH-resolver HTTPS and every web
                // destination resolved through warren, keep it as information only.
                let quiet = mode == TrafficMode::Ok
                    && s.traffic.as_ref().is_none_or(|t| {
                        t.dot.is_empty() && t.doh.is_empty() && t.unresolved_count == 0
                    });
                if quiet {
                    ev.push((
                        0,
                        format!(
                            "{}, but no encrypted-DNS traffic seen in {window_mins}m (not scored)",
                            r.detail
                        ),
                    ));
                } else {
                    ev.push((30, format!("encrypted DNS lookups: {}", r.detail)));
                }
            }
            "firefox_canary" => ev.push((5, r.detail.clone())),
            "no_queries" => {
                if mode == TrafficMode::Off {
                    ev.push((25, r.detail.clone()));
                } else if mode == TrafficMode::Unavailable {
                    ev.push((
                        5,
                        format!("{} (traffic data unavailable, not scored higher)", r.detail),
                    ));
                } else if s.traffic.is_none() {
                    ev.push((5, format!("{} but no outgoing internet flows in {window_mins}m (quiet or LAN-only device)", r.detail)));
                } else {
                    ev.push((20, r.detail.clone()));
                }
            }
            _ => {}
        }
    }
    ev.sort_by_key(|e| std::cmp::Reverse(e.0));
    for (w, _) in &ev {
        sc += w;
    }
    s.score = sc.clamp(0, 100) as u32;
    if let Some(x) = &s.excluded {
        ev.insert(0, (0, format!("excluded: {x}")));
    }
    s.evidence = ev
        .into_iter()
        .map(|(w, e)| {
            if w > 0 {
                format!("+{w} {e}")
            } else if w < 0 {
                format!("{w} {e}")
            } else {
                e
            }
        })
        .collect();
}

pub async fn put_settings(state: &AppState, s: BypassSettings) -> ApiResult<ApiResponse> {
    let cfg = modify(state, None, "api: bypass settings", |cur, files, _| {
        let mut files = files.clone();
        if !s.groups.is_empty() {
            let mut gs = cur.blocking.groups.clone();
            for (name, on) in &s.groups {
                let g = gs
                    .iter_mut()
                    .find(|g| &g.name == name)
                    .ok_or_else(|| ApiError::not_found(format!("no group {name}")))?;
                g.block_encrypted_dns = *on;
            }
            files = set_groups(&files, &gs)?;
        }
        if let Some(on) = s.firefox_canary {
            files = edit::set_section(&files, &["blocking"], "firefox_canary", &json!(on))
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        }
        Ok(files)
    })
    .await?;
    ok(toggles(&cfg))
}
