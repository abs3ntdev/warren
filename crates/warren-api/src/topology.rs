//! `GET /api/v1/topology`: one read-only snapshot of everything the UI topology map draws.
//!
//! Pure aggregation of state the API already exposes elsewhere (config, provider/plugin status,
//! upstream scoreboard, cumulative metrics). It never queries DNS and never touches the hot path:
//! the per-query metric shards are merged exactly like a `/metrics` scrape does.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use super::{AppState, BlockList};

#[derive(Debug, Serialize, JsonSchema)]
pub struct Topology {
    pub node: String,
    pub version: String,
    pub uptime_secs: u64,
    pub config_hash: String,
    /// keepalived state reported via `warren notify-state` (`MASTER`, `BACKUP`, ...), if any.
    pub vrrp_state: Option<String>,
    /// Client-facing listeners with cumulative request counts per transport.
    pub listeners: Vec<Listener>,
    pub acl: AclInfo,
    pub views: Vec<ViewInfo>,
    pub groups: Vec<GroupInfo>,
    pub temp_rules: usize,
    pub forwarders: Vec<ForwarderInfo>,
    /// Rewrite rules per source (`config`, `docker`, `plugin:<name>`, ...).
    pub rewrites: BTreeMap<String, usize>,
    /// Provider health (same as `/status.providers`).
    #[schemars(with = "BTreeMap<String, Value>")]
    pub providers: BTreeMap<String, warren_server::providers::ProviderStatus>,
    pub blocklists: Vec<BlockList>,
    pub cache: CacheInfo,
    /// Same body as `GET /upstreams`.
    pub upstream: Value,
    /// Same body as `GET /recursor`.
    pub recursor: super::RecursorApiResp,
    pub plugins: Vec<PluginNode>,
    /// Plugin backing `/querylog/*`, if configured.
    pub querylog_plugin: Option<String>,
    /// Plugin backing `/devices`, if configured.
    pub devices_plugin: Option<String>,
    /// Cumulative served queries by deciding stage and action. Rates = delta between polls.
    pub decisions: Vec<Decision>,
    pub cluster: ClusterInfo,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Listener {
    /// `udp`, `tcp`, `dot`, `doh` or `doq`.
    pub proto: String,
    pub addr: String,
    /// Requests received over this transport (all addresses of the transport).
    pub queries: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct AclInfo {
    pub allow: Vec<String>,
    pub drop_any: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ViewInfo {
    pub name: String,
    pub clients: Vec<String>,
    pub providers: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct GroupInfo {
    pub name: String,
    pub enabled: bool,
    pub clients: Vec<String>,
    pub lists: Vec<String>,
    pub allow: usize,
    pub block: usize,
    pub services: Vec<String>,
    pub cname_inspection: bool,
    pub block_ips: usize,
    pub schedules: usize,
    pub active_schedules: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ForwarderInfo {
    pub zone: String,
    pub servers: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CacheInfo {
    pub enabled: bool,
    pub max_entries: u64,
    pub entries: u64,
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PluginNode {
    pub name: String,
    pub enabled: bool,
    /// Rewrite provider key (`plugin:<name>`).
    pub provider: String,
    /// Hooks the running module exports (`rules.refresh`, `query-log.batch`, ...).
    pub exports: Vec<String>,
    pub load_error: Option<String>,
    #[schemars(with = "Option<Value>")]
    pub status: Option<warren_server::providers::ProviderStatus>,
    /// Circuit breaker of hot hooks, if any.
    pub breaker: Option<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Decision {
    pub stage: String,
    pub action: String,
    pub count: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ClusterInfo {
    pub interval_secs: u64,
    pub peers: Vec<PeerInfo>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PeerInfo {
    pub url: String,
    /// `None` until the first drift check ran.
    pub reachable: Option<bool>,
    pub in_sync: Option<bool>,
}

pub async fn topology(state: &AppState) -> Topology {
    use warren_observability::metrics::{Transport, global};
    let s = &state.server;
    let r = &s.resolver;
    let cfg = r.config();
    let m = global();
    let mut listeners = vec![];
    for a in &s.dns_addrs {
        for p in [Transport::Udp, Transport::Tcp] {
            listeners.push(Listener {
                proto: p.as_str().into(),
                addr: a.to_string(),
                queries: m.transport_total(p),
            });
        }
    }
    for (p, addrs) in [
        (Transport::Dot, &s.tls_addrs.dot),
        (Transport::Doh, &s.tls_addrs.doh),
        (Transport::Doq, &s.tls_addrs.doq),
    ] {
        for a in addrs {
            listeners.push(Listener {
                proto: p.as_str().into(),
                addr: a.to_string(),
                queries: m.transport_total(p),
            });
        }
    }
    let mut rewrites: BTreeMap<String, usize> = BTreeMap::new();
    for (provider, _) in r.rewrites().all() {
        *rewrites
            .entry(if provider == "static" {
                "config".into()
            } else {
                provider
            })
            .or_default() += 1;
    }
    let cs = r.cache().stats();
    let plugins = s
        .plugins
        .info()
        .await
        .into_iter()
        .map(|i| PluginNode {
            name: i.name,
            enabled: i.enabled,
            provider: i.provider,
            exports: i.exports.iter().map(|e| e.to_string()).collect(),
            load_error: i.load_error,
            status: i.status,
            breaker: i.breaker.and_then(|b| serde_json::to_value(b).ok()),
        })
        .collect();
    let ip = |v: &[ipnet::IpNet]| v.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    Topology {
        node: warren_observability::alerts::hostname(),
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_secs: s.started.elapsed().as_secs(),
        config_hash: warren_server::cluster::config_hash(&cfg),
        vrrp_state: m.current_vrrp_state(),
        listeners,
        acl: AclInfo {
            allow: ip(&cfg.acl.allow),
            drop_any: cfg.acl.drop_any,
        },
        views: cfg
            .views
            .iter()
            .map(|v| ViewInfo {
                name: v.name.clone(),
                clients: ip(&v.clients),
                providers: v.providers.clone(),
            })
            .collect(),
        groups: cfg
            .blocking
            .groups
            .iter()
            .map(|g| GroupInfo {
                name: g.name.clone(),
                enabled: g.enabled,
                clients: ip(&g.clients),
                lists: g.lists.clone(),
                allow: g.allow.len(),
                block: g.block.len(),
                services: g.services.clone(),
                cname_inspection: g.cname_inspection,
                block_ips: g.block_ips.len(),
                schedules: g.schedules.len(),
                active_schedules: super::active_schedules(g),
            })
            .collect(),
        temp_rules: r.temp_rules().list().len(),
        forwarders: cfg
            .forwarders
            .iter()
            .map(|f| ForwarderInfo {
                zone: f.zone.clone(),
                servers: f.servers.clone(),
            })
            .collect(),
        rewrites,
        providers: s.providers.snapshot(),
        blocklists: super::blocklists(state),
        cache: CacheInfo {
            enabled: cfg.cache.enabled,
            max_entries: cfg.cache.max_entries,
            entries: cs.entries,
            hits: cs.hits,
            stale_hits: cs.stale_hits,
            misses: cs.misses,
        },
        upstream: super::upstreams(state),
        recursor: super::recursor_status(state),
        plugins,
        querylog_plugin: super::querylog_plugin(&cfg),
        devices_plugin: super::has_plugin(&cfg, &cfg.api.devices_plugin)
            .then(|| cfg.api.devices_plugin.clone()),
        decisions: m
            .decision_counts()
            .into_iter()
            .map(|((stage, action), count)| Decision {
                stage,
                action,
                count,
            })
            .collect(),
        cluster: cluster_info(&cfg),
    }
}

/// Configured peers with the drift checker's last result (also used by `/status`).
pub fn cluster_info(cfg: &warren_config::Config) -> ClusterInfo {
    let seen = warren_observability::metrics::global().peer_snapshot();
    ClusterInfo {
        interval_secs: cfg.cluster.interval_secs,
        peers: cfg
            .cluster
            .peers
            .iter()
            .map(|p| {
                let s = seen.get(p);
                PeerInfo {
                    url: p.clone(),
                    reachable: s.map(|s| s.0),
                    in_sync: s.map(|s| s.1),
                }
            })
            .collect(),
    }
}
