//! Per-client settings, blocking pause and one-click allow/block (`/clients`, `/pause`, `/rules`).
//!
//! Everything persists through existing mechanisms:
//! - pause (global, per group, per client) = a temp rule `allow *` scoped to that target
//!   (`temp_rules::ANY`), so it survives restarts via `state_dir/temp_rules.json`;
//! - group assignment = an exact `/32` (`/128`) entry in that group's `clients` (longest prefix wins);
//! - "block this client" = `acl.deny`;
//! - permanent allow/block = the group's `allow` / `block` through the comment-preserving editor.

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResponse, ApiResult, AppState, created, edit, modify, ok, set_groups};
use warren_config::GroupConfig;
use warren_dns_data::temp_rules::{ANY, FOREVER, TempAction, TempRule};

/// An active blocking pause.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Pause {
    /// Temp rule id (`DELETE /temp-rules/{id}` also resumes).
    pub id: u64,
    /// Unix seconds. Far in the future when `forever`.
    pub expires_at: u64,
    /// Paused "until resumed".
    pub forever: bool,
    pub group: Option<String>,
    pub client: Option<String>,
}

impl Pause {
    pub fn from_rule(r: &TempRule) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            id: r.id,
            expires_at: r.expires_at,
            forever: r.expires_at > now + FOREVER.as_secs() / 2,
            group: r.group.clone(),
            client: r.client.map(|c| c.to_string()),
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct PauseReq {
    /// Seconds. Omitted / `null` = until resumed.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PeerSync {
    pub peer: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PauseState {
    /// `null` = blocking active.
    pub pause: Option<Pause>,
    /// Result of mirroring the change to `cluster.peers` (empty when none or when this call came from a peer).
    pub peers: Vec<PeerSync>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ClientInfo {
    pub ip: String,
    /// Group by longest CIDR match (`null` = no group, not filtered).
    pub group: Option<String>,
    /// The group was assigned to exactly this IP (`/32` / `/128` in its `clients`).
    pub group_exact: bool,
    /// Where the membership comes from: `config` (a `clients` CIDR) or the opaque `source`
    /// string a `hooks.rules.groups` plugin returned (plugin-defined, default
    /// `plugin:<name>`; e.g. `kea:lan`, `unifi:IoT`). `null` = no group.
    pub group_source: Option<String>,
    /// Split-horizon view.
    pub view: Option<String>,
    /// In `acl.deny`: every query is dropped.
    pub blocked: bool,
    /// Pause that applies to this client (its own, its group's or the global one).
    pub pause: Option<Pause>,
    /// Temp rules scoped to this client.
    #[schemars(with = "Vec<Value>")]
    pub temp_rules: Vec<TempRule>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientGroupReq {
    /// Target group, or `null` to drop the exact assignment (back to CIDR matching).
    pub group: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientBlockReq {
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Client,
    Group,
    Everyone,
}

/// One-click allow/block. Temporary (`ttl_secs` set) = temp rule, permanent = config.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleReq {
    pub domain: String,
    #[schemars(with = "String")]
    pub action: TempAction,
    pub scope: Scope,
    /// Required for `scope: client`; for `scope: group` it picks the client's group when `group` is omitted.
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    /// Temporary rule lifetime. `null` = permanent (config; not allowed for `scope: client`).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RuleResult {
    /// `temp` or `config`.
    pub kind: String,
    /// The temp rule (`kind: temp`).
    #[schemars(with = "Option<Value>")]
    pub rule: Option<TempRule>,
    /// Normalized domain.
    pub domain: String,
    #[schemars(with = "String")]
    pub action: TempAction,
    /// Groups whose config `allow` / `block` was changed (`kind: config`).
    pub groups: Vec<String>,
}

/// Undo of a permanent rule: removes `domain` from `allow` / `block` of `groups`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleRemoveReq {
    pub domain: String,
    #[schemars(with = "String")]
    pub action: TempAction,
    pub groups: Vec<String>,
}

fn parse_ip(s: &str) -> ApiResult<IpAddr> {
    s.parse()
        .map_err(|_| ApiError::bad_request(format!("bad client ip {s:?}")))
}

fn host_net(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

fn ttl(t: Option<u64>) -> ApiResult<Duration> {
    match t {
        None => Ok(FOREVER),
        Some(0) => Err(ApiError::bad_request("ttl_secs must be > 0")),
        Some(s) => Ok(Duration::from_secs(s).min(FOREVER)),
    }
}

fn norm_domain(d: &str) -> ApiResult<String> {
    let d = warren_dns_data::rewrite::normalize(d.trim().trim_start_matches("*."));
    if d.is_empty() || d == ANY || d.contains(['/', ' ', '*']) {
        return Err(ApiError::bad_request("bad domain"));
    }
    Ok(d)
}

pub fn client_info(state: &AppState, ip: &str) -> ApiResult<ClientInfo> {
    let addr = parse_ip(ip)?;
    let r = &state.server.resolver;
    let cfg = state.cfg();
    let group = r.blocker().group_for(addr);
    let group_exact = group.as_ref().is_some_and(|g| {
        cfg.blocking
            .groups
            .iter()
            .any(|x| &x.name == g && x.clients.contains(&host_net(addr)))
    });
    let dynamic = if group_exact {
        None
    } else {
        r.blocker()
            .dynamic_members()
            .remove(&addr)
            .filter(|d| Some(&d.group) == group.as_ref())
    };
    let group_source = group
        .as_ref()
        .map(|_| dynamic.map(|d| d.source).unwrap_or_else(|| "config".into()));
    let view = cfg
        .views
        .iter()
        .find(|v| v.clients.is_empty() || v.clients.iter().any(|n| n.contains(&addr)))
        .map(|v| v.name.clone());
    let temps = r.temp_rules();
    let pause = temps
        .pause_for(None, Some(addr))
        .or_else(|| {
            group
                .as_deref()
                .and_then(|g| temps.pause_for(Some(g), None))
        })
        .or_else(|| temps.pause_for(None, None));
    Ok(ClientInfo {
        ip: addr.to_string(),
        group,
        group_exact,
        group_source,
        view,
        blocked: cfg.acl.deny.iter().any(|n| n.contains(&addr)),
        pause: pause.as_ref().map(Pause::from_rule),
        temp_rules: temps
            .list()
            .into_iter()
            .filter(|t| t.client == Some(addr))
            .collect(),
    })
}

pub async fn client_group(state: &AppState, ip: &str, r: ClientGroupReq) -> ApiResult<ApiResponse> {
    let addr = parse_ip(ip)?;
    let net = host_net(addr);
    let label = r.group.clone().unwrap_or_else(|| "none".into());
    modify(
        state,
        None,
        &format!("api: client {addr} -> group {label}"),
        |cur, files, _| {
            let mut gs: Vec<GroupConfig> = cur.blocking.groups.clone();
            if let Some(g) = &r.group
                && !gs.iter().any(|x| &x.name == g)
            {
                return Err(ApiError::not_found(format!("no group {g}")));
            }
            for g in gs.iter_mut() {
                g.clients.retain(|c| *c != net);
                if r.group.as_ref() == Some(&g.name) {
                    g.clients.push(net);
                }
            }
            set_groups(files, &gs)
        },
    )
    .await?;
    ok(client_info(state, ip)?)
}

pub async fn client_block(state: &AppState, ip: &str, r: ClientBlockReq) -> ApiResult<ApiResponse> {
    let addr = parse_ip(ip)?;
    let net = host_net(addr);
    let verb = if r.blocked { "blocked" } else { "unblocked" };
    modify(
        state,
        None,
        &format!("api: client {addr} {verb}"),
        |cur, files, _| {
            let mut deny = cur.acl.deny.clone();
            deny.retain(|n| *n != net);
            if r.blocked {
                deny.push(net);
            }
            edit::set_section(
                files,
                &["acl"],
                "deny",
                &json!(deny.iter().map(|n| n.to_string()).collect::<Vec<_>>()),
            )
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    if !r.blocked && state.cfg().acl.deny.iter().any(|n| n.contains(&addr)) {
        return Err(ApiError::conflict(format!(
            "{addr} is still inside a wider acl.deny network; edit the config"
        )));
    }
    ok(client_info(state, ip)?)
}

pub fn client_pause(state: &AppState, ip: &str, r: PauseReq) -> ApiResult<ApiResponse> {
    let addr = parse_ip(ip)?;
    let t = state.server.resolver.temp_rules();
    t.resume(None, Some(addr));
    t.add_for_client(
        ANY,
        TempAction::Allow,
        None,
        Some(addr),
        ttl(r.ttl_secs)?,
        Some("pause".into()),
    );
    state.server.sync.push_temp_rules(t.list());
    ok(client_info(state, ip)?)
}

pub fn client_resume(state: &AppState, ip: &str) -> ApiResult<ApiResponse> {
    let addr = parse_ip(ip)?;
    let t = state.server.resolver.temp_rules();
    t.resume(None, Some(addr));
    state.server.sync.push_temp_rules(t.list());
    ok(client_info(state, ip)?)
}

pub fn global_pause(state: &AppState) -> Option<Pause> {
    state
        .server
        .resolver
        .temp_rules()
        .pause_for(None, None)
        .as_ref()
        .map(Pause::from_rule)
}

/// Pause (`Some(req)`) or resume (`None`) blocking for everyone. Mirrored to `cluster.peers`
/// (same API path, same bearer: peers share the synced config and so the same tokens)
/// unless `from_peer` (prevents loops).
pub async fn pause_set(
    state: &AppState,
    req: Option<PauseReq>,
    auth: Option<&str>,
    from_peer: bool,
) -> ApiResult<ApiResponse> {
    let t = state.server.resolver.temp_rules();
    let body = match &req {
        Some(r) => {
            let d = ttl(r.ttl_secs)?;
            t.resume(None, None);
            t.add_for_client(ANY, TempAction::Allow, None, None, d, Some("pause".into()));
            Some(json!({"ttl_secs": r.ttl_secs}))
        }
        None => {
            t.resume(None, None);
            None
        }
    };
    let peers = if from_peer {
        vec![]
    } else {
        sync_peers(state, body, auth).await
    };
    ok(PauseState {
        pause: global_pause(state),
        peers,
    })
}

fn peer_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .expect("peer HTTP client")
    });
    &CLIENT
}

async fn sync_peers(state: &AppState, body: Option<Value>, auth: Option<&str>) -> Vec<PeerSync> {
    let cfg = state.cfg();
    let peers = cfg.cluster.peers.clone();
    if peers.is_empty() {
        return vec![];
    }
    let auth_header: Option<String> =
        warren_server::config_sync::peer_token(&cfg, state.server.config_path.as_deref())
            .map(|t| format!("Bearer {t}"))
            .or_else(|| auth.map(String::from));
    let client = peer_http_client();
    let futs = peers.into_iter().map(|peer| {
        let body = body.clone();
        let auth_header = auth_header.clone();
        async move {
            let url = format!(
                "{}{}/pause?from_peer=1",
                peer.trim_end_matches('/'),
                super::PREFIX
            );
            let mut rb = match &body {
                Some(b) => client
                    .post(&url)
                    .header("content-type", "application/json")
                    .body(b.to_string()),
                None => client.delete(&url),
            };
            if let Some(a) = &auth_header {
                rb = rb.header("authorization", a);
            }
            let (ok, error) = match rb.send().await {
                Ok(r) if r.status().is_success() => (true, None),
                Ok(r) => (false, Some(format!("HTTP {}", r.status().as_u16()))),
                Err(e) => (false, Some(e.to_string())),
            };
            PeerSync { peer, ok, error }
        }
    });
    futures::future::join_all(futs).await
}

fn target_groups(state: &AppState, r: &RuleReq) -> ApiResult<Option<String>> {
    let cfg = state.cfg();
    let check = |g: &str| -> ApiResult<()> {
        if cfg.blocking.groups.iter().any(|x| x.name == g) {
            Ok(())
        } else {
            Err(ApiError::bad_request(format!("unknown group {g}")))
        }
    };
    match r.scope {
        Scope::Everyone => Ok(None),
        Scope::Group => {
            let g = match (&r.group, &r.client) {
                (Some(g), _) => g.clone(),
                (None, Some(c)) => state
                    .server
                    .resolver
                    .blocker()
                    .group_for(parse_ip(c)?)
                    .ok_or_else(|| ApiError::bad_request(format!("client {c} is in no group")))?,
                (None, None) => {
                    return Err(ApiError::bad_request(
                        "scope group needs `group` or `client`",
                    ));
                }
            };
            check(&g)?;
            Ok(Some(g))
        }
        Scope::Client => {
            if let Some(g) = &r.group {
                check(g)?;
            }
            Ok(r.group.clone())
        }
    }
}

pub async fn rule_add(state: &AppState, r: RuleReq) -> ApiResult<ApiResponse> {
    let domain = norm_domain(&r.domain)?;
    let group = target_groups(state, &r)?;
    let client = match r.scope {
        Scope::Client => {
            Some(parse_ip(r.client.as_deref().ok_or_else(|| {
                ApiError::bad_request("scope client needs `client`")
            })?)?)
        }
        _ => None,
    };
    if let Some(s) = r.ttl_secs {
        let temps = state.server.resolver.temp_rules();
        let rule = temps.add_for_client(
            &domain,
            r.action,
            group.clone(),
            client,
            ttl(Some(s))?,
            r.reason.clone(),
        );
        state.server.sync.push_temp_rules(temps.list());
        return created(RuleResult {
            kind: "temp".into(),
            rule: Some(rule),
            domain,
            action: r.action,
            groups: group.into_iter().collect(),
        });
    }
    if client.is_some() {
        return Err(ApiError::bad_request(
            "permanent rules apply to a group or everyone; assign the client its own group first",
        ));
    }
    let verb = if r.action == TempAction::Allow {
        "allow"
    } else {
        "block"
    };
    let label = group.clone().unwrap_or_else(|| "all groups".into());
    let mut touched = vec![];
    modify(
        state,
        None,
        &format!("api: {verb} {domain} ({label})"),
        |cur, files, _| {
            let mut gs = cur.blocking.groups.clone();
            for g in gs
                .iter_mut()
                .filter(|g| group.as_ref().is_none_or(|n| &g.name == n))
            {
                let (add, other) = if r.action == TempAction::Allow {
                    (&mut g.allow, &mut g.block)
                } else {
                    (&mut g.block, &mut g.allow)
                };
                other.retain(|d| *d != domain);
                if !add.contains(&domain) {
                    add.push(domain.clone());
                }
                touched.push(g.name.clone());
            }
            if touched.is_empty() {
                return Err(ApiError::not_found("no groups configured"));
            }
            set_groups(files, &gs)
        },
    )
    .await?;
    created(RuleResult {
        kind: "config".into(),
        rule: None,
        domain,
        action: r.action,
        groups: touched,
    })
}

pub async fn rule_remove(state: &AppState, r: RuleRemoveReq) -> ApiResult<ApiResponse> {
    let domain = norm_domain(&r.domain)?;
    let verb = if r.action == TempAction::Allow {
        "allow"
    } else {
        "block"
    };
    modify(
        state,
        None,
        &format!("api: undo {verb} {domain}"),
        |cur, files, _| {
            let mut gs = cur.blocking.groups.clone();
            for g in gs.iter_mut().filter(|g| r.groups.contains(&g.name)) {
                let l = if r.action == TempAction::Allow {
                    &mut g.allow
                } else {
                    &mut g.block
                };
                l.retain(|d| *d != domain);
            }
            set_groups(files, &gs)
        },
    )
    .await?;
    ok(json!({"removed": true}))
}
