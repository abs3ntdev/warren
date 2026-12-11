//! Authoritative DNS zone and TSIG management endpoints (`/api/v1/zones`, `/api/v1/tsig`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::edit::{self, Sel};
use super::{ApiError, ApiResponse, ApiResult, AppState, files_hash, modify, ok};
use warren_config::{
    TsigAlgorithm, TsigKeyConfig, ZoneAclEntry, ZoneConfig, ZoneKind, ZoneNotifyTarget,
    ZoneRecordConfig, ZoneSoaConfig,
};
use warren_server::server::Server;
use warren_zones::bind::{
    format_bind_zone_with_anames, format_owner, format_rdata, parse_aname_config,
    parse_bind_zone_extended, parse_record_config,
};
use warren_zones::dnssec::{self, ZoneDnssecStatus};
use warren_zones::tsig::TsigKeyMeta;
use warren_zones::update::{persist_primary, write_zone_file_content_atomic};
use warren_zones::{
    AnameTarget, CanonicalName, ZoneData, ZoneEvent, ZoneStore, ZoneSyncStatus, canonical_name,
    next_serial, parse_fqdn, zone_key,
};

// ---------------------------------------------------------------------------
// Request / response types

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZonesListResp {
    pub hash: String,
    pub zones: Vec<ZoneSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneSummary {
    pub name: String,
    pub kind: ZoneKind,
    pub enabled: bool,
    pub serial: u32,
    pub record_count: usize,
    pub default_ttl: u32,
    pub file: Option<PathBuf>,
    pub primaries: Vec<String>,
    pub dnssec_enabled: bool,
    pub dnssec_signed: bool,
    pub sig_expiration: Option<u32>,
    pub last_sync_unix: Option<u64>,
    pub last_error: Option<String>,
    pub allow_transfer_count: usize,
    pub allow_update_count: usize,
    pub also_notify_count: usize,
    pub views: Vec<String>,
    pub clients: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneRecordView {
    pub name: String,
    pub rtype: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneDetailResp {
    pub hash: String,
    pub config: ZoneConfig,
    pub serial: u32,
    pub record_count: usize,
    pub live_records: Vec<ZoneRecordView>,
    pub dnssec: Option<ZoneDnssecStatus>,
    pub sync: Option<ZoneSyncStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneWriteReq {
    #[serde(default)]
    pub hash: Option<String>,
    pub zone: ZoneConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneOkResp {
    pub ok: bool,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneRecordAddReq {
    pub record: ZoneRecordConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneRecordDeleteReq {
    pub name: String,
    pub rtype: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneExportResp {
    pub zone: String,
    pub serial: u32,
    pub bind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneImportReq {
    pub bind: String,
    #[serde(default)]
    pub replace: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneTransferResp {
    pub ok: bool,
    pub serial: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NotifyTargetResult {
    pub addr: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ZoneNotifyResp {
    pub sent: Vec<NotifyTargetResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnssecRolloverReq {
    /// `"zsk"` or `"ksk"`.
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TsigListResp {
    pub hash: String,
    pub keys: Vec<TsigKeyMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TsigCreateReq {
    #[serde(default)]
    pub hash: Option<String>,
    pub name: String,
    #[serde(default)]
    pub algorithm: TsigAlgorithm,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    #[serde(default)]
    pub generate: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TsigCreateResp {
    pub hash: String,
    pub key: TsigKeyMeta,
    pub generated_secret: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplicatePeerReq {
    /// Target peer base URL from `cluster.peers` (default: first configured peer).
    #[serde(default)]
    pub peer: Option<String>,
    /// Configure the peer secondary to pull via RFC 9103 XFR-over-TLS (`tls://<ip>:853`).
    #[serde(default)]
    pub use_tls: Option<bool>,
    /// Explicit primary address for the peer secondary to pull from (e.g. `192.168.0.2:53` or `tls://192.168.0.2:853#dns.lan`).
    #[serde(default)]
    pub primary_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReplicatePeerResp {
    pub ok: bool,
    pub peer: String,
    pub tsig_key: String,
    pub primary_addr: String,
    pub secondary_created: bool,
    pub notified: bool,
}

// ---------------------------------------------------------------------------
// Shared helpers (also used by `src/control.rs`)

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_hash_for_server(server: &Server) -> String {
    if let Some(path) = server.config_path.as_deref()
        && let Ok((_, files)) = edit::read_sources(path)
    {
        return files_hash(&files);
    }
    warren_server::cluster::config_hash(&server.resolver.config())
}

fn same_dns_name(a: &str, b: &str) -> bool {
    match (parse_fqdn(a), parse_fqdn(b)) {
        (Ok(na), Ok(nb)) => canonical_name(&na) == canonical_name(&nb),
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
}

fn effective_selector<'a>(name: &'a str, query: &'a BTreeMap<String, String>) -> &'a str {
    query
        .get("key")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
}

fn sorted_unique_views(views: &[String]) -> Vec<String> {
    let mut out = views.to_vec();
    out.sort();
    out.dedup();
    out
}

fn sorted_unique_clients(clients: &[String]) -> Vec<String> {
    let mut out: Vec<String> = clients
        .iter()
        .map(|c| {
            c.parse::<IpNet>()
                .map(|n| n.to_string())
                .unwrap_or_else(|_| c.trim().to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Match a `|`-delimited scoped zone selector such as `<apex>|<views>|<clients>`,
/// `<apex>|<view>`, `<apex>|<cidr>`, or `<apex>|` (unscoped).
fn matches_pipe_selector(z: &ZoneConfig, selector: &str) -> bool {
    let Some((zname, rest)) = selector.split_once('|') else {
        return false;
    };
    if !same_dns_name(&z.name, zname) {
        return false;
    }
    let views = sorted_unique_views(&z.views);
    let clients = sorted_unique_clients(&z.clients);
    if rest.is_empty() {
        return views.is_empty() && clients.is_empty();
    }
    if let Some((v_part, c_part)) = rest.split_once('|') {
        let mut req_v: Vec<String> = v_part
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        req_v.sort();
        req_v.dedup();
        let req_c = sorted_unique_clients(
            &c_part
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect::<Vec<_>>(),
        );
        return views == req_v && clients == req_c;
    }
    let mut tokens: Vec<String> = rest
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    tokens.sort();
    tokens.dedup();
    let norm_clients = sorted_unique_clients(&tokens);
    (views == tokens && clients.is_empty())
        || (clients == norm_clients && views.is_empty())
        || rest == format!("views={};clients={}", views.join(","), clients.join(","))
}

fn find_zone_index(zones: &[ZoneConfig], selector: &str) -> Option<usize> {
    if let Some(pos) = zones.iter().position(|z| zone_key(z) == selector) {
        return Some(pos);
    }
    if selector.contains('|')
        && let Some(pos) = zones
            .iter()
            .position(|z| matches_pipe_selector(z, selector))
    {
        return Some(pos);
    }
    if let Some(pos) = zones.iter().position(|z| {
        z.views.is_empty() && z.clients.is_empty() && same_dns_name(&z.name, selector)
    }) {
        return Some(pos);
    }
    zones.iter().position(|z| same_dns_name(&z.name, selector))
}

fn resolve_zone_from_store(store: &ZoneStore, selector: &str) -> Option<std::sync::Arc<ZoneData>> {
    if let Some(z) = store.get_zone_by_key(selector) {
        return Some(z);
    }
    if selector.contains('|')
        && let Some(z) = store
            .list_zones()
            .into_iter()
            .find(|z| zone_key(&z.config) == selector || matches_pipe_selector(&z.config, selector))
    {
        return Some(z);
    }
    store.get_zone(selector)
}

fn is_aname_type(rtype: &str) -> bool {
    let trimmed = rtype.trim();
    trimmed.eq_ignore_ascii_case("ANAME") || trimmed.eq_ignore_ascii_case("ALIAS")
}

fn resolve_aname_target_fqdn(apex: &Name, raw: &str) -> Option<CanonicalName> {
    let probe = ZoneRecordConfig {
        name: "@".into(),
        rtype: "ANAME".into(),
        ttl: None,
        value: raw.to_string(),
    };
    parse_aname_config(apex, 300, &probe)
        .ok()
        .flatten()
        .map(|(_, target, _)| canonical_name(&target))
}

fn is_dnssec_overlay(rt: RecordType) -> bool {
    matches!(
        rt,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
    )
}

fn resolve_owner(apex: &Name, raw: &str) -> Result<CanonicalName> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        bail!("invalid record owner name {raw:?}");
    }
    let apex_key = canonical_name(apex);
    if trimmed == "@" {
        return Ok(apex_key);
    }
    if trimmed.ends_with('.') {
        let fqdn = parse_fqdn(trimmed)?;
        let key = canonical_name(&fqdn);
        if !apex_key.zone_of(&key) {
            bail!("record owner `{key}` is outside zone `{apex_key}`");
        }
        return Ok(key);
    }
    if let Ok(as_fqdn) = parse_fqdn(trimmed) {
        let key = canonical_name(&as_fqdn);
        if apex_key.zone_of(&key) {
            return Ok(key);
        }
    }
    let mut rel = Name::parse(trimmed, Some(apex))
        .with_context(|| format!("invalid record owner {raw:?}"))?;
    rel.set_fqdn(true);
    let key = canonical_name(&rel);
    if !apex_key.zone_of(&key) {
        bail!("record owner `{key}` is outside zone `{apex_key}`");
    }
    Ok(key)
}

fn live_record_views(zone: &ZoneData) -> Vec<ZoneRecordView> {
    let mut out: Vec<ZoneRecordView> = zone
        .all_records()
        .into_iter()
        .filter(|rec| !is_dnssec_overlay(rec.record_type()))
        .map(|rec| ZoneRecordView {
            name: rec.name.to_string(),
            rtype: rec.record_type().to_string(),
            ttl: rec.ttl,
            value: format_rdata(&rec.data),
        })
        .collect();
    for (owner, targets) in &zone.anames {
        let owner_name = Name::from(owner.clone());
        for t in targets {
            out.push(ZoneRecordView {
                name: format_owner(&owner_name, &zone.apex),
                rtype: "ANAME".into(),
                ttl: t.ttl,
                value: t.target.to_string(),
            });
        }
    }
    out
}

fn soa_to_config(soa: &SOA, ttl: Option<u32>, default_ttl: u32) -> ZoneSoaConfig {
    ZoneSoaConfig {
        mname: soa.mname.to_string(),
        rname: soa.rname.to_string(),
        serial: soa.serial,
        refresh: u32::try_from(soa.refresh).unwrap_or(3600),
        retry: u32::try_from(soa.retry).unwrap_or(600),
        expire: u32::try_from(soa.expire).unwrap_or(604800),
        minimum: soa.minimum,
        ttl: ttl.filter(|&t| t != default_ttl),
    }
}

fn bump_config_soa(z: &mut ZoneConfig, live_zone: &ZoneData, new_serial: u32) {
    if let Some(soa) = z.soa.as_mut() {
        soa.serial = new_serial;
        return;
    }
    if let Some(soa_rec) = live_zone.soa_record()
        && let RData::SOA(soa) = &soa_rec.data
    {
        let mut cfg = soa_to_config(soa, Some(soa_rec.ttl), z.default_ttl);
        cfg.serial = new_serial;
        z.soa = Some(cfg);
    }
}

fn validate_inline_records(z: &ZoneConfig) -> ApiResult<()> {
    let apex =
        parse_fqdn(&z.name).map_err(|e| ApiError::bad_request(format!("zone name: {e:#}")))?;
    let apex_key = canonical_name(&apex);
    for rec in &z.records {
        if let Some((owner_name, _, _)) = parse_aname_config(&apex, z.default_ttl, rec)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?
        {
            let owner = canonical_name(&owner_name);
            if !apex_key.zone_of(&owner) {
                return Err(ApiError::bad_request(format!(
                    "ANAME owner `{owner}` is outside zone `{apex_key}`"
                )));
            }
            continue;
        }
        let parsed = parse_record_config(&apex, z.default_ttl, rec)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        let owner = canonical_name(&parsed.name);
        if !apex_key.zone_of(&owner) {
            return Err(ApiError::bad_request(format!(
                "record owner `{owner}` is outside zone `{apex_key}`"
            )));
        }
    }
    Ok(())
}

/// Build [`ZoneSummary`] entries for all configured zones (used by REST API and control socket).
pub fn zone_summaries(server: &Server) -> Vec<ZoneSummary> {
    let resolver = &server.resolver;
    let sync_map = resolver.all_zone_sync_statuses();
    resolver
        .zones()
        .list_zones()
        .into_iter()
        .map(|z| {
            let sync = sync_map.get(&z.zone_key());
            let last_sync_unix = sync.and_then(|s| s.last_sync_unix).or_else(|| {
                if z.kind == ZoneKind::Secondary {
                    z.last_refreshed_unix
                } else {
                    None
                }
            });
            let last_error = sync.and_then(|s| s.last_error.clone());
            let sig_expiration = dnssec::signature_window(&z).map(|(_, exp)| exp);
            ZoneSummary {
                name: z.config.name.clone(),
                kind: z.kind,
                enabled: z.config.enabled,
                serial: z.serial,
                record_count: z.record_count(),
                default_ttl: z.config.default_ttl,
                file: z.config.file.clone(),
                primaries: z.config.primaries.clone(),
                dnssec_enabled: z.config.dnssec.enabled,
                dnssec_signed: z.is_signed(),
                sig_expiration,
                last_sync_unix,
                last_error,
                allow_transfer_count: z.config.allow_transfer.len(),
                allow_update_count: z.config.allow_update.len(),
                also_notify_count: z.config.also_notify.len(),
                views: z.config.views.clone(),
                clients: z.config.clients.clone(),
            }
        })
        .collect()
}

/// Build [`ZoneDetailResp`] for one zone (used by REST API and control socket).
pub fn zone_detail_for_server(server: &Server, name: &str) -> ApiResult<ZoneDetailResp> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let cfg = resolver.config();
    let dnssec = if zone.kind == ZoneKind::Primary
        && (zone.config.dnssec.enabled
            || zone.is_signed()
            || dnssec::has_stored_keys(&zone, &cfg.server.state_dir))
    {
        dnssec::zone_status(&zone, &cfg.server.state_dir, now_unix()).ok()
    } else {
        None
    };
    let sync = resolver.zone_sync_status(&zone.zone_key()).or_else(|| {
        if zone.kind == ZoneKind::Secondary && zone.last_refreshed_unix.is_some() {
            Some(ZoneSyncStatus {
                last_sync_unix: zone.last_refreshed_unix,
                last_error: None,
                last_notify_unix: None,
            })
        } else {
            None
        }
    });
    Ok(ZoneDetailResp {
        hash: current_hash_for_server(server),
        config: zone.config.clone(),
        serial: zone.serial,
        record_count: zone.record_count(),
        live_records: live_record_views(&zone),
        dnssec,
        sync,
    })
}

/// Export one zone in BIND master format (used by REST API and control socket).
pub fn export_for_server(server: &Server, name: &str) -> ApiResult<ZoneExportResp> {
    let zone = resolve_zone_from_store(server.resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let bind = format_bind_zone_with_anames(&zone.apex, &zone.all_records(), &zone.anames);
    Ok(ZoneExportResp {
        zone: zone.apex.to_string(),
        serial: zone.serial,
        bind,
    })
}

/// Trigger an immediate AXFR/IXFR transfer for a secondary zone (used by REST API and control socket).
pub async fn transfer_for_server(server: &Server, name: &str) -> ApiResult<ZoneTransferResp> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Secondary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?}, expected secondary",
            zone.apex, zone.kind
        )));
    }
    let zkey = zone_key(&zone.config);
    let state_dir = resolver.config().server.state_dir;
    let tsig = resolver.tsig();
    match warren_zones::transfer::pull_zone_by_key(resolver.zones(), &tsig, &zkey, &state_dir).await
    {
        Ok(serial) => {
            resolver.record_zone_sync(&zkey, Some(now_unix()), None);
            Ok(ZoneTransferResp { ok: true, serial })
        }
        Err(e) => {
            let msg = format!("{e:#}");
            resolver.record_zone_sync(&zkey, None, Some(msg.clone()));
            Err(ApiError::new(502, "transfer_failed", msg))
        }
    }
}

/// Send RFC 1996 NOTIFY messages to all `also_notify` targets (used by REST API and control socket).
pub async fn notify_for_server(server: &Server, name: &str) -> ApiResult<ZoneNotifyResp> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let tsig = resolver.tsig();
    let results = warren_zones::transfer::send_notify(&zone, &tsig).await;
    if !results.is_empty() {
        resolver.record_zone_notify(&zone.zone_key(), now_unix());
    }
    let sent = results
        .into_iter()
        .map(|(addr, res)| match res {
            Ok(()) => NotifyTargetResult {
                addr: addr.to_string(),
                ok: true,
                error: None,
            },
            Err(e) => NotifyTargetResult {
                addr: addr.to_string(),
                ok: false,
                error: Some(format!("{e:#}")),
            },
        })
        .collect();
    Ok(ZoneNotifyResp { sent })
}

/// Read-only DNSSEC status for one zone (used by REST API and control socket).
pub fn dnssec_status_for_server(server: &Server, name: &str) -> ApiResult<ZoneDnssecStatus> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let state_dir = resolver.config().server.state_dir;
    dnssec::zone_status(&zone, &state_dir, now_unix()).map_err(ApiError::internal)
}

/// Force immediate DNSSEC signing for a primary zone (used by REST API and control socket).
pub fn dnssec_sign_for_server(server: &Server, name: &str) -> ApiResult<ZoneDnssecStatus> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be locally DNSSEC-signed",
            zone.apex, zone.kind
        )));
    }
    let zkey = zone_key(&zone.config);
    let state_dir = resolver.config().server.state_dir;
    let status = dnssec::sign_and_apply_by_key(resolver.zones(), &zkey, &state_dir, now_unix())
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey));
    Ok(status)
}

/// Advance a DNSSEC ZSK or KSK rollover, re-sign, and notify secondaries (used by REST API and control socket).
pub fn dnssec_rollover_for_server(
    server: &Server,
    name: &str,
    kind: &str,
) -> ApiResult<ZoneDnssecStatus> {
    let resolver = &server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot roll DNSSEC keys",
            zone.apex, zone.kind
        )));
    }
    let state_dir = resolver.config().server.state_dir;
    match kind.trim().to_ascii_lowercase().as_str() {
        "zsk" => {
            dnssec::rollover_zsk(&zone.apex, &zone.config.dnssec, &state_dir)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        }
        "ksk" => {
            dnssec::rollover_ksk(&zone.apex, &zone.config.dnssec, &state_dir)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid rollover kind {other:?}: expected \"zsk\" or \"ksk\""
            )));
        }
    }
    let zkey = zone_key(&zone.config);
    let status = dnssec::sign_and_apply_by_key(resolver.zones(), &zkey, &state_dir, now_unix())
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey));
    Ok(status)
}

// ---------------------------------------------------------------------------
// REST handlers

pub fn list(state: &AppState) -> ZonesListResp {
    ZonesListResp {
        hash: current_hash_for_server(&state.server),
        zones: zone_summaries(&state.server),
    }
}

pub fn get(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(zone_detail_for_server(&state.server, selector)?)
}

pub async fn create(state: &AppState, req: ZoneWriteReq) -> ApiResult<ApiResponse> {
    validate_inline_records(&req.zone)?;
    let zone_val = serde_json::to_value(&req.zone).map_err(|e| ApiError::internal(e.into()))?;
    let name = req.zone.name.clone();
    let new_key = zone_key(&req.zone);
    modify(
        state,
        req.hash.as_deref(),
        &format!("api: zone {name} created"),
        |cur, files, _| {
            if cur.zones.iter().any(|z| zone_key(z) == new_key) {
                return Err(ApiError::conflict(format!(
                    "zone `{new_key}` already exists"
                )));
            }
            edit::append_element(files, &[], "zones", &zone_val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(zone_detail_for_server(&state.server, &new_key)?)
}

pub async fn update(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: ZoneWriteReq,
) -> ApiResult<ApiResponse> {
    validate_inline_records(&req.zone)?;
    let selector = effective_selector(name, query).to_string();
    let new_key = zone_key(&req.zone);
    modify(
        state,
        req.hash.as_deref(),
        &format!("api: zone {selector} updated"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = find_zone_index(&zones, &selector)
                .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
            if zones
                .iter()
                .enumerate()
                .any(|(i, z)| i != pos && zone_key(z) == new_key)
            {
                return Err(ApiError::conflict(format!(
                    "zone `{new_key}` already exists"
                )));
            }
            zones[pos] = req.zone.clone();
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(zone_detail_for_server(&state.server, &new_key)?)
}

pub async fn delete(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let expect_hash = query.get("hash").map(String::as_str);
    let selector = effective_selector(name, query).to_string();
    modify(
        state,
        expect_hash,
        &format!("api: zone {selector} deleted"),
        |cur, files, _| {
            let pos = find_zone_index(&cur.zones, &selector)
                .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
            let matched = &cur.zones[pos];
            let same_name_count = cur
                .zones
                .iter()
                .filter(|z| same_dns_name(&z.name, &matched.name))
                .count();
            if same_name_count == 1
                && let Ok((out, _)) = edit::remove_element(
                    files,
                    &[Sel::Key("zones"), Sel::Named("name", &matched.name)],
                )
            {
                return Ok(out);
            }
            let mut remaining = cur.zones.clone();
            remaining.remove(pos);
            let val = serde_json::to_value(&remaining).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(ZoneOkResp {
        ok: true,
        hash: current_hash_for_server(&state.server),
    })
}

// set_section edits exactly one fragment. Replace just that file, so a failure
// cannot leave a partially rewritten directory or disturb unrelated sources.
struct ZoneConfigEdit {
    path: PathBuf,
    old: BTreeMap<String, String>,
    new: BTreeMap<String, String>,
}

fn prepare_zone_edit(
    server: &Server,
    old: &ZoneData,
    next: &mut ZoneData,
) -> ApiResult<Option<ZoneConfigEdit>> {
    let Some(path) = &server.config_path else {
        // Without an editable config, keep the original inline seed metadata so
        // persistence still marks a snapshot after deleting the last inline RR.
        next.config.clone_from(&old.config);
        return Ok(None);
    };
    if old.config.soa.is_some()
        && let Some(rr) = next.soa_record()
        && let RData::SOA(soa) = &rr.data
    {
        next.config.soa = Some(soa_to_config(soa, Some(rr.ttl), next.config.default_ttl));
    }
    // Check the effective source even for mutations that only write the BIND file.
    let (effective, mut files) = warren_config::Config::load_for_edit(path)
        .map_err(|e| ApiError::conflict(format!("invalid config: {e:#}")))?;
    let key = old.zone_key();
    let pos = effective
        .zones
        .iter()
        .position(|z| zone_key(z) == key)
        .ok_or_else(|| ApiError::conflict("zone removed from config"))?;
    if effective.zones[pos] != old.config {
        return Err(ApiError::conflict(
            "zone config changed; reload before editing",
        ));
    }
    if next.config == old.config {
        return Ok(None);
    }

    // A node-local file or seed can be a partial override. Don't materialize it
    // in shared JSONC: like a server without a config path, persist the complete
    // snapshot against the original seeds instead.
    let local = files.remove(warren_config::LOCAL_FILE);
    if let Some(text) = &local {
        let overlay: serde_json::Value =
            warren_config::parse_jsonc(text, warren_config::LOCAL_FILE)?;
        if overlay["zones"].as_array().is_some_and(|zones| {
            zones.iter().any(|z| {
                z["name"] == old.config.name
                    && ["file", "soa", "records"]
                        .iter()
                        .any(|k| z.get(k).is_some())
            })
        }) {
            next.config.clone_from(&old.config);
            return Ok(None);
        }
    }

    // Named overlays preserve the shared array's order and only append new
    // names. Edit the raw array, not the path-resolved or merged zone list.
    let source = edit::locate(&files, &[Sel::Key("zones")])
        .ok_or_else(|| ApiError::conflict("missing shared zones"))?;
    let mut raw: serde_json::Value = warren_config::parse_jsonc(&files[&source], &source)?;
    let zone = raw["zones"]
        .get_mut(pos)
        .filter(|z| z["name"] == old.config.name)
        .ok_or_else(|| ApiError::bad_request("zones split across files; edit them by hand"))?;
    if next.config.soa != old.config.soa {
        zone["soa"] = serde_json::to_value(&next.config.soa).context("serializing SOA")?;
    }
    if next.config.records != old.config.records {
        zone["records"] =
            serde_json::to_value(&next.config.records).context("serializing records")?;
    }
    let mut new = edit::set_section(&files, &[], "zones", &raw["zones"])
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    if let Some(text) = local {
        new.insert(warren_config::LOCAL_FILE.into(), text);
    }
    let validated = edit::validate(&new).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let base = warren_plugins::base_dir(Some(path));
    super::Auth::with_state_dir(&validated.api, &base, Some(&validated.server.state_dir))
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    Ok(Some(ZoneConfigEdit {
        path: if path.is_dir() {
            path.join(&source)
        } else {
            path.clone()
        },
        old: BTreeMap::from([files
            .remove_entry(&source)
            .context("missing original zone config")?]),
        new: BTreeMap::from([new
            .remove_entry(&source)
            .context("missing edited zone config")?]),
    }))
}

async fn commit_file_zone(
    state: &AppState,
    old: &ZoneData,
    mut next: ZoneData,
) -> ApiResult<ApiResponse> {
    let server = &state.server;
    let _guard = server.sync.write_lock.lock().await;
    let store = server.resolver.zones();
    let key = old.zone_key();
    let path = old.config.file.as_deref().context("missing primary file")?;
    let config = prepare_zone_edit(server, old, &mut next)?;
    if next.config.dnssec.enabled {
        let keys = dnssec::load_or_generate_keys(
            &next.apex,
            &next.config.dnssec,
            &server.resolver.config().server.state_dir,
        )
        .map_err(ApiError::internal)?;
        next.dnssec_records = dnssec::sign_zone(&next, &keys, now_unix())
            .map_err(ApiError::internal)?
            .dnssec_records;
    }
    // UPDATE uses the same store lock. Don't overwrite a newer snapshot if a
    // concurrent writer won while we parsed, validated or signed this one.
    let (published, backup) = store.mutate_zone_by_key_with_persist(
        &key,
        |current| {
            if !current.is_some_and(|z| std::ptr::eq(z, old)) {
                return Err(ApiError::conflict("zone changed; retry the edit"));
            }
            let original =
                std::fs::read_to_string(path).map_err(|e| ApiError::internal(e.into()))?;
            if old.source_file_hash != Some(Sha256::digest(original.as_bytes()).into()) {
                return Err(ApiError::conflict(
                    "zone file changed; reload before editing",
                ));
            }
            let backup = if let Some(edit) = &config {
                edit::write_sources(&edit.path, false, &edit.new)
                    .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
                Some(original)
            } else {
                None
            };
            if let Err(e) = persist_primary(&mut next) {
                if let Some(edit) = &config {
                    edit::write_sources(&edit.path, false, &edit.old).with_context(|| {
                        format!("zone write failed ({e:#}); config rollback failed")
                    })?;
                }
                return Err(ApiError::internal(e));
            }
            Ok((Some(next), backup))
        },
        |_| Ok(()),
    )?;
    if let (Some(edit), Some(original)) = (config, backup)
        && let Err(e) = server
            .reload_with_reason(&format!("api: zone {key} edited"))
            .await
    {
        let cfg_result = edit::write_sources(&edit.path, false, &edit.old);
        let zone_result = store.mutate_zone_by_key_with_persist(
            &key,
            |current| -> Result<_> {
                anyhow::ensure!(
                    current.and_then(|z| z.source_file_hash)
                        == published.as_ref().and_then(|z| z.source_file_hash),
                    "zone changed during reload"
                );
                Ok((Some(old.clone()), ()))
            },
            |_| write_zone_file_content_atomic(path, &original),
        );
        if cfg_result.is_err() || zone_result.is_err() {
            return Err(ApiError::internal(anyhow::anyhow!(
                "reload failed ({e:#}); rollback errors: config {:?}, zone {:?}",
                cfg_result.err(),
                zone_result.err()
            )));
        }
        return Err(ApiError::bad_request(format!(
            "reload failed, change reverted: {e:#}"
        )));
    }
    server
        .resolver
        .emit_zone_event(ZoneEvent::NotifySecondaries(key.clone()));
    ok(zone_detail_for_server(server, &key)?)
}

pub async fn add_record(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: ZoneRecordAddReq,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    let resolver = &state.server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), selector)
        .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be mutated locally",
            zone.apex, zone.kind
        )));
    }
    let zkey = zone_key(&zone.config);

    if let Some((owner_name, target_name, ttl)) =
        parse_aname_config(&zone.apex, zone.config.default_ttl, &req.record)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?
    {
        let owner = canonical_name(&owner_name);
        if !zone.apex_key.zone_of(&owner) {
            return Err(ApiError::bad_request(format!(
                "ANAME owner `{owner}` is outside zone `{}`",
                zone.apex_key
            )));
        }

        if zone.config.file.is_some() {
            let mut next = (*zone).clone();
            next.bump_serial_in_place()
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            let entry = AnameTarget {
                target: target_name,
                ttl,
            };
            let list = next.anames.entry(owner).or_default();
            if !list.contains(&entry) {
                list.push(entry);
            }
            return commit_file_zone(state, &zone, next).await;
        }

        let new_serial = next_serial(zone.serial);
        let live_zone = zone.clone();
        let rec = req.record;
        let zkey_for_edit = zkey.clone();
        modify(
            state,
            None,
            &format!("api: zone {zkey} ANAME record added"),
            |cur, files, _| {
                let mut zones = cur.zones.clone();
                let pos = find_zone_index(&zones, &zkey_for_edit)
                    .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
                zones[pos].records.push(rec.clone());
                bump_config_soa(&mut zones[pos], &live_zone, new_serial);
                let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
                edit::set_section(files, &[], "zones", &val)
                    .map_err(|e| ApiError::bad_request(format!("{e:#}")))
            },
        )
        .await?;
        resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey.clone()));
        return ok(zone_detail_for_server(&state.server, &zkey)?);
    }

    let parsed = parse_record_config(&zone.apex, zone.config.default_ttl, &req.record)
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let owner = canonical_name(&parsed.name);
    if !zone.apex_key.zone_of(&owner) {
        return Err(ApiError::bad_request(format!(
            "record owner `{owner}` is outside zone `{}`",
            zone.apex_key
        )));
    }

    if zone.config.file.is_some() {
        let mut next = (*zone).clone();
        if !next
            .apply_delta_in_place(Vec::new(), vec![parsed])
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?
        {
            return ok(zone_detail_for_server(&state.server, &zkey)?);
        }
        return commit_file_zone(state, &zone, next).await;
    }

    let new_serial = next_serial(zone.serial);
    let live_zone = zone.clone();
    let rec = req.record;
    let zkey_for_edit = zkey.clone();
    modify(
        state,
        None,
        &format!("api: zone {zkey} record added"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = find_zone_index(&zones, &zkey_for_edit)
                .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
            zones[pos].records.push(rec.clone());
            bump_config_soa(&mut zones[pos], &live_zone, new_serial);
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey.clone()));
    ok(zone_detail_for_server(&state.server, &zkey)?)
}

pub async fn delete_record(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: ZoneRecordDeleteReq,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    let resolver = &state.server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), selector)
        .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be mutated locally",
            zone.apex, zone.kind
        )));
    }
    let target_owner = resolve_owner(&zone.apex, &req.name)
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let zkey = zone_key(&zone.config);

    if is_aname_type(&req.rtype) {
        let wanted_target: Option<CanonicalName> = req
            .value
            .as_deref()
            .and_then(|v| resolve_aname_target_fqdn(&zone.apex, v));
        let matches_aname = |owner: &CanonicalName, target: &Name| -> bool {
            if owner != &target_owner {
                return false;
            }
            match &req.value {
                None => true,
                Some(raw_val) => {
                    if let Some(wanted) = &wanted_target
                        && &canonical_name(target) == wanted
                    {
                        return true;
                    }
                    same_dns_name(&target.to_string(), raw_val)
                }
            }
        };

        if zone.config.file.is_some() {
            let mut next = (*zone).clone();
            let list = next
                .anames
                .get_mut(&target_owner)
                .ok_or_else(|| ApiError::not_found("no matching record found"))?;
            let before = list.len();
            list.retain(|t| !matches_aname(&target_owner, &t.target));
            if before == list.len() {
                return Err(ApiError::not_found("no matching record found"));
            }
            if list.is_empty() {
                next.anames.remove(&target_owner);
            }
            next.bump_serial_in_place()
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            next.config.records.retain(|rc| {
                !parse_aname_config(&zone.apex, zone.config.default_ttl, rc)
                    .ok()
                    .flatten()
                    .is_some_and(|(o, t, _)| matches_aname(&canonical_name(&o), &t))
            });
            return commit_file_zone(state, &zone, next).await;
        }

        let new_serial = next_serial(zone.serial);
        let live_zone = zone.clone();
        let apex = zone.apex.clone();
        let default_ttl = zone.config.default_ttl;
        let zkey_for_edit = zkey.clone();
        modify(
            state,
            None,
            &format!("api: zone {zkey} ANAME record deleted"),
            |cur, files, _| {
                let mut zones = cur.zones.clone();
                let pos = find_zone_index(&zones, &zkey_for_edit)
                    .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
                let z = &mut zones[pos];
                let before = z.records.len();
                z.records.retain(|rc| {
                    parse_aname_config(&apex, default_ttl, rc)
                        .ok()
                        .flatten()
                        .map(|(o, t, _)| !matches_aname(&canonical_name(&o), &t))
                        .unwrap_or(true)
                });
                if z.records.len() == before {
                    return Err(ApiError::not_found("no matching record found"));
                }
                bump_config_soa(z, &live_zone, new_serial);
                let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
                edit::set_section(files, &[], "zones", &val)
                    .map_err(|e| ApiError::bad_request(format!("{e:#}")))
            },
        )
        .await?;
        resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey.clone()));
        return ok(zone_detail_for_server(&state.server, &zkey)?);
    }

    let target_rtype: RecordType =
        req.rtype.trim().to_ascii_uppercase().parse().map_err(|e| {
            ApiError::bad_request(format!("unknown record type {:?}: {e}", req.rtype))
        })?;
    if target_rtype == RecordType::SOA && target_owner == zone.apex_key {
        return Err(ApiError::bad_request("cannot delete apex SOA record"));
    }

    let parsed_target_rdata: Option<RData> = match &req.value {
        Some(v) => {
            let probe = ZoneRecordConfig {
                name: req.name.clone(),
                rtype: target_rtype.to_string(),
                ttl: Some(zone.config.default_ttl),
                value: v.clone(),
            };
            parse_record_config(&zone.apex, zone.config.default_ttl, &probe)
                .ok()
                .map(|r| r.data)
        }
        None => None,
    };

    let matches_rec = |rec: &Record| -> bool {
        if canonical_name(&rec.name) != target_owner || rec.record_type() != target_rtype {
            return false;
        }
        match &req.value {
            None => true,
            Some(raw_val) => {
                if let Some(target_rdata) = &parsed_target_rdata
                    && &rec.data == target_rdata
                {
                    return true;
                }
                format_rdata(&rec.data).trim() == raw_val.trim()
            }
        }
    };

    if zone.config.file.is_some() {
        let to_delete: Vec<Record> = zone
            .get_rrset(&target_owner, target_rtype)
            .unwrap_or_default()
            .iter()
            .filter(|r| matches_rec(r))
            .cloned()
            .collect();
        if to_delete.is_empty() {
            return Err(ApiError::not_found("no matching record found"));
        }
        let mut next = (*zone).clone();
        next.apply_delta_in_place(to_delete, Vec::new())
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        next.config.records.retain(|rc| {
            !parse_record_config(&zone.apex, zone.config.default_ttl, rc)
                .is_ok_and(|r| matches_rec(&r))
        });
        return commit_file_zone(state, &zone, next).await;
    }

    let new_serial = next_serial(zone.serial);
    let live_zone = zone.clone();
    let apex = zone.apex.clone();
    let default_ttl = zone.config.default_ttl;
    let zkey_for_edit = zkey.clone();
    modify(
        state,
        None,
        &format!("api: zone {zkey} record deleted"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = find_zone_index(&zones, &zkey_for_edit)
                .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
            let z = &mut zones[pos];
            let before = z.records.len();
            z.records.retain(|rc| {
                parse_record_config(&apex, default_ttl, rc)
                    .map(|r| !matches_rec(&r))
                    .unwrap_or(true)
            });
            if z.records.len() == before {
                return Err(ApiError::not_found("no matching record found"));
            }
            bump_config_soa(z, &live_zone, new_serial);
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey.clone()));
    ok(zone_detail_for_server(&state.server, &zkey)?)
}

pub fn export(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(export_for_server(&state.server, selector)?)
}

pub async fn import(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: ZoneImportReq,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    let resolver = &state.server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), selector)
        .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot import BIND records",
            zone.apex, zone.kind
        )));
    }
    let (parsed, parsed_anames) =
        parse_bind_zone_extended(&req.bind, &zone.apex, zone.config.default_ttl)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;

    let mut imported_soa: Option<Record> = None;
    let mut imported_records: Vec<Record> = Vec::new();
    for mut rec in parsed {
        rec.name.set_fqdn(true);
        let owner = canonical_name(&rec.name);
        if !zone.apex_key.zone_of(&owner) {
            return Err(ApiError::bad_request(format!(
                "imported record owner `{owner}` is outside zone `{}`",
                zone.apex_key
            )));
        }
        let rt = rec.record_type();
        if is_dnssec_overlay(rt) {
            continue;
        }
        if rt == RecordType::SOA && owner == zone.apex_key {
            imported_soa = Some(rec);
        } else {
            imported_records.push(rec);
        }
    }
    for (owner_name, _, _) in &parsed_anames {
        let owner = canonical_name(owner_name);
        if !zone.apex_key.zone_of(&owner) {
            return Err(ApiError::bad_request(format!(
                "imported ANAME owner `{owner}` is outside zone `{}`",
                zone.apex_key
            )));
        }
    }

    let replace = req.replace.unwrap_or(true);
    let zkey = zone_key(&zone.config);

    if zone.config.file.is_some() {
        let mut final_records = Vec::new();
        let mut final_anames: BTreeMap<CanonicalName, Vec<AnameTarget>> = if replace {
            BTreeMap::new()
        } else {
            zone.anames.clone()
        };
        if !replace {
            for rec in zone.all_records() {
                if !(rec.record_type() == RecordType::SOA
                    && canonical_name(&rec.name) == zone.apex_key)
                {
                    final_records.push(rec);
                }
            }
        }
        final_records.extend(imported_records);
        for (owner_name, target, ttl) in parsed_anames {
            let owner = canonical_name(&owner_name);
            let entry = AnameTarget { target, ttl };
            let list = final_anames.entry(owner).or_default();
            if !list.contains(&entry) {
                list.push(entry);
            }
        }

        let soa_rec = if let Some(s) = imported_soa {
            s
        } else if let Some(mut cur_soa) = zone.soa_record().cloned() {
            if let RData::SOA(s) = &cur_soa.data {
                cur_soa.data = RData::SOA(SOA::new(
                    s.mname.clone(),
                    s.rname.clone(),
                    next_serial(zone.serial),
                    s.refresh,
                    s.retry,
                    s.expire,
                    s.minimum,
                ));
            }
            cur_soa
        } else {
            return Err(ApiError::bad_request("imported zone has no SOA record"));
        };
        final_records.push(soa_rec);

        let mut new_data = ZoneData::from_records(
            zone.apex.clone(),
            ZoneKind::Primary,
            zone.config.clone(),
            Vec::new(),
            final_records,
            Some(now_unix()),
        )
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        new_data.anames = final_anames;
        new_data.client_nets = zone.client_nets.clone();

        if replace {
            new_data.config.records.clear();
        }
        return commit_file_zone(state, &zone, new_data).await;
    }

    // Config-backed primary zone: convert records to ZoneRecordConfig + ZoneSoaConfig.
    let mut new_record_cfgs: Vec<ZoneRecordConfig> = imported_records
        .iter()
        .map(|rec| ZoneRecordConfig {
            name: format_owner(&rec.name, &zone.apex),
            rtype: rec.record_type().to_string(),
            ttl: (rec.ttl != zone.config.default_ttl).then_some(rec.ttl),
            value: format_rdata(&rec.data),
        })
        .collect();
    for (owner_name, target, ttl) in parsed_anames {
        new_record_cfgs.push(ZoneRecordConfig {
            name: format_owner(&owner_name, &zone.apex),
            rtype: "ANAME".into(),
            ttl: (ttl != zone.config.default_ttl).then_some(ttl),
            value: target.to_string(),
        });
    }
    let imported_soa_cfg = imported_soa.and_then(|rec| match &rec.data {
        RData::SOA(s) => Some(soa_to_config(s, Some(rec.ttl), zone.config.default_ttl)),
        _ => None,
    });
    let live_zone = zone.clone();
    let bumped_serial = next_serial(zone.serial);
    let zkey_for_edit = zkey.clone();

    modify(
        state,
        None,
        &format!("api: zone {zkey} imported"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = find_zone_index(&zones, &zkey_for_edit)
                .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
            let z = &mut zones[pos];
            if replace {
                z.records = new_record_cfgs.clone();
            } else {
                z.records.extend(new_record_cfgs.clone());
            }
            if let Some(soa_cfg) = &imported_soa_cfg {
                z.soa = Some(soa_cfg.clone());
            } else {
                bump_config_soa(z, &live_zone, bumped_serial);
            }
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zkey.clone()));
    ok(zone_detail_for_server(&state.server, &zkey)?)
}

pub async fn transfer(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(transfer_for_server(&state.server, selector).await?)
}

pub async fn notify(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(notify_for_server(&state.server, selector).await?)
}

pub fn dnssec_status(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(dnssec_status_for_server(&state.server, selector)?)
}

pub fn dnssec_sign(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(dnssec_sign_for_server(&state.server, selector)?)
}

pub fn dnssec_rollover(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: DnssecRolloverReq,
) -> ApiResult<ApiResponse> {
    let selector = effective_selector(name, query);
    ok(dnssec_rollover_for_server(
        &state.server,
        selector,
        &req.kind,
    )?)
}

fn format_primary_addr(ip: IpAddr, use_tls: bool) -> String {
    if use_tls {
        match ip {
            IpAddr::V4(v4) => format!("tls://{v4}:853"),
            IpAddr::V6(v6) => format!("tls://[{v6}]:853"),
        }
    } else {
        SocketAddr::new(ip, 53).to_string()
    }
}

fn derive_local_ip(peer_ip: IpAddr, cfg: &warren_config::Config) -> IpAddr {
    let bind_addr = match peer_ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    if let Ok(sock) = std::net::UdpSocket::bind(bind_addr)
        && sock.connect(SocketAddr::new(peer_ip, 53)).is_ok()
        && let Ok(local) = sock.local_addr()
        && !local.ip().is_unspecified()
        && (!local.ip().is_loopback() || peer_ip.is_loopback())
    {
        return local.ip();
    }
    for sa in &cfg.server.listen {
        if !sa.ip().is_unspecified() {
            return sa.ip();
        }
    }
    if peer_ip.is_ipv6() {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}

async fn resolve_peer_ip(peer_url: &str) -> ApiResult<IpAddr> {
    let parsed = reqwest::Url::parse(peer_url)
        .map_err(|e| ApiError::bad_request(format!("invalid peer URL {peer_url:?}: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ApiError::bad_request(format!("peer URL {peer_url:?} has no host")))?;
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let mut addrs = tokio::net::lookup_host((bare_host, port))
        .await
        .map_err(|e| ApiError::bad_request(format!("resolving peer host {bare_host:?}: {e}")))?;
    addrs
        .next()
        .map(|sa| sa.ip())
        .ok_or_else(|| ApiError::bad_request(format!("peer host {bare_host:?} resolved to no IPs")))
}

/// One-click HA peer replication: provisions a shared `ha-zone-sync` TSIG key on both nodes,
/// configures `allow_transfer` + `also_notify` on this Primary, creates/updates a matching
/// `Secondary` zone on the target peer, and sends an immediate RFC 1996 `NOTIFY`.
pub async fn replicate_peer(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
    req: ReplicatePeerReq,
) -> ApiResult<ApiResponse> {
    const HA_TSIG_KEY: &str = "ha-zone-sync";

    let selector = effective_selector(name, query);
    let resolver = &state.server.resolver;
    let zone = resolve_zone_from_store(resolver.zones(), selector)
        .ok_or_else(|| ApiError::not_found(format!("no zone {selector}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?}, expected primary",
            zone.apex, zone.kind
        )));
    }
    let zkey = zone_key(&zone.config);

    let cfg = state.cfg();
    let peer_url = match req.peer.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => {
            let norm = p.trim_end_matches('/');
            cfg.cluster
                .peers
                .iter()
                .map(|u| u.trim().trim_end_matches('/'))
                .find(|u| *u == norm)
                .map(str::to_string)
                .ok_or_else(|| {
                    ApiError::bad_request(format!(
                        "peer {p:?} is not configured in `cluster.peers`"
                    ))
                })?
        }
        None => cfg
            .cluster
            .peers
            .first()
            .map(|p| p.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::bad_request("no cluster peer configured in `cluster.peers`")
            })?,
    };
    let peer_token =
        warren_server::config_sync::peer_token(&cfg, state.server.config_path.as_deref())
            .ok_or_else(|| {
                ApiError::bad_request(
                    "cluster peer token is not configured (`cluster.peer_token_file`)",
                )
            })?;

    // Ensure `ha-zone-sync` TSIG key exists locally (reusing existing secret or generating a new 32-byte key).
    let (tsig_alg, tsig_secret) = if let Some(existing) = resolver.tsig().get(HA_TSIG_KEY) {
        (existing.algorithm, existing.secret_base64())
    } else {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("generating TSIG secret: {e}")))?;
        let encoded = BASE64_STANDARD.encode(bytes);
        let key_cfg = TsigKeyConfig {
            name: HA_TSIG_KEY.into(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: Some(encoded.clone()),
            secret_env: None,
            secret_file: None,
        };
        let key_val = serde_json::to_value(&key_cfg).map_err(|e| ApiError::internal(e.into()))?;
        modify(
            state,
            None,
            "api: ha-zone-sync TSIG key created",
            |cur, files, _| {
                if cur
                    .tsig_keys
                    .iter()
                    .any(|k| same_dns_name(&k.name, HA_TSIG_KEY))
                {
                    return Ok(files.clone());
                }
                edit::append_element(files, &[], "tsig_keys", &key_val)
                    .map_err(|e| ApiError::bad_request(format!("{e:#}")))
            },
        )
        .await?;
        let loaded = resolver.tsig().get(HA_TSIG_KEY);
        match loaded {
            Some(k) => (k.algorithm, k.secret_base64()),
            None => (TsigAlgorithm::HmacSha256, encoded),
        }
    };

    // Derive peer IP, ACL CIDR, notify target, and local `primary_addr`.
    let peer_ip = resolve_peer_ip(&peer_url).await?;
    let peer_cidr = match peer_ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    };
    let peer_notify_addr = SocketAddr::new(peer_ip, 53).to_string();
    let use_tls = req.use_tls == Some(true);
    let primary_addr = match req
        .primary_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            warren_config::parse_zone_primary(explicit)
                .map_err(|e| ApiError::bad_request(format!("invalid primary_addr: {e:#}")))?;
            explicit.to_string()
        }
        None => {
            let local_ip = derive_local_ip(peer_ip, &cfg);
            format_primary_addr(local_ip, use_tls)
        }
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::internal(e.into()))?;

    // Push TSIG key to peer (ignoring 409 if already present with the same name).
    let tsig_url = format!("{peer_url}/api/v1/tsig");
    let tsig_body = serde_json::json!({
        "name": HA_TSIG_KEY,
        "algorithm": tsig_alg,
        "secret": tsig_secret,
    });
    let tsig_bytes = serde_json::to_vec(&tsig_body).map_err(|e| ApiError::internal(e.into()))?;
    let tsig_resp = client
        .post(&tsig_url)
        .bearer_auth(&peer_token)
        .header("content-type", "application/json")
        .body(tsig_bytes)
        .send()
        .await
        .map_err(|e| ApiError::new(502, "peer_error", format!("pushing TSIG key to peer: {e}")))?;
    let tsig_status = tsig_resp.status().as_u16();
    if tsig_status != 200 && tsig_status != 201 && tsig_status != 409 {
        let body = tsig_resp.text().await.unwrap_or_default();
        return Err(ApiError::new(
            502,
            "peer_error",
            format!("{tsig_url}: HTTP {tsig_status}: {body}"),
        ));
    }

    // Idempotently add allow_transfer and also_notify entries on the local Primary zone & reload.
    let zkey_for_edit = zkey.clone();
    let acl_entry = ZoneAclEntry {
        cidr: Some(peer_cidr),
        tsig_key: Some(HA_TSIG_KEY.into()),
    };
    let notify_entry = ZoneNotifyTarget {
        addr: peer_notify_addr,
        tsig_key: Some(HA_TSIG_KEY.into()),
    };
    modify(
        state,
        None,
        &format!("api: zone {zkey} replicate-peer"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = find_zone_index(&zones, &zkey_for_edit)
                .ok_or_else(|| ApiError::not_found(format!("no zone {zkey_for_edit}")))?;
            let z = &mut zones[pos];
            let has_acl = z.allow_transfer.iter().any(|e| {
                e.cidr == acl_entry.cidr
                    && e.tsig_key
                        .as_deref()
                        .is_some_and(|k| same_dns_name(k, HA_TSIG_KEY))
            });
            if !has_acl {
                z.allow_transfer.push(acl_entry.clone());
            }
            let has_notify = z.also_notify.iter().any(|t| {
                t.addr == notify_entry.addr
                    && t.tsig_key
                        .as_deref()
                        .is_some_and(|k| same_dns_name(k, HA_TSIG_KEY))
            });
            if !has_notify {
                z.also_notify.push(notify_entry.clone());
            }
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;

    // Configure matching Secondary zone on the peer (POST, falling back to PUT on 409).
    let peer_zone = ZoneConfig {
        name: zone.config.name.clone(),
        kind: ZoneKind::Secondary,
        enabled: true,
        default_ttl: zone.config.default_ttl,
        file: None,
        soa: None,
        records: vec![],
        primaries: vec![primary_addr.clone()],
        primary_tsig: Some(HA_TSIG_KEY.into()),
        allow_transfer: vec![],
        also_notify: vec![],
        allow_update: vec![],
        dnssec: Default::default(),
        views: zone.config.views.clone(),
        clients: zone.config.clients.clone(),
    };
    let peer_zone_body = serde_json::json!({ "zone": peer_zone });
    let peer_zone_bytes =
        serde_json::to_vec(&peer_zone_body).map_err(|e| ApiError::internal(e.into()))?;
    let zones_url = format!("{peer_url}/api/v1/zones");
    let post_resp = client
        .post(&zones_url)
        .bearer_auth(&peer_token)
        .header("content-type", "application/json")
        .body(peer_zone_bytes.clone())
        .send()
        .await
        .map_err(|e| {
            ApiError::new(
                502,
                "peer_error",
                format!("creating secondary zone on peer: {e}"),
            )
        })?;
    let post_status = post_resp.status().as_u16();
    let secondary_created = if post_status == 200 || post_status == 201 {
        true
    } else if post_status == 409 {
        let encoded_name: String =
            form_urlencoded::byte_serialize(zone.config.name.as_bytes()).collect();
        let put_url = if zone.is_scoped() {
            let encoded_key: String = form_urlencoded::byte_serialize(zkey.as_bytes()).collect();
            format!("{peer_url}/api/v1/zones/{encoded_name}?key={encoded_key}")
        } else {
            format!("{peer_url}/api/v1/zones/{encoded_name}")
        };
        let put_resp = client
            .put(&put_url)
            .bearer_auth(&peer_token)
            .header("content-type", "application/json")
            .body(peer_zone_bytes)
            .send()
            .await
            .map_err(|e| {
                ApiError::new(
                    502,
                    "peer_error",
                    format!("updating secondary zone on peer: {e}"),
                )
            })?;
        let put_status = put_resp.status().as_u16();
        if put_status != 200 && put_status != 201 {
            let body = put_resp.text().await.unwrap_or_default();
            return Err(ApiError::new(
                502,
                "peer_error",
                format!("{put_url}: HTTP {put_status}: {body}"),
            ));
        }
        false
    } else {
        let body = post_resp.text().await.unwrap_or_default();
        return Err(ApiError::new(
            502,
            "peer_error",
            format!("{zones_url}: HTTP {post_status}: {body}"),
        ));
    };

    // Send immediate RFC 1996 NOTIFY to configured secondaries.
    let notified = if let Some(live_zone) = resolve_zone_from_store(resolver.zones(), &zkey) {
        let results = warren_zones::transfer::send_notify(&live_zone, &resolver.tsig()).await;
        if !results.is_empty() {
            resolver.record_zone_notify(&live_zone.zone_key(), now_unix());
        }
        results.iter().any(|(_, r)| r.is_ok())
    } else {
        false
    };

    ok(ReplicatePeerResp {
        ok: true,
        peer: peer_url,
        tsig_key: HA_TSIG_KEY.into(),
        primary_addr,
        secondary_created,
        notified,
    })
}

pub fn tsig_list(state: &AppState) -> TsigListResp {
    TsigListResp {
        hash: current_hash_for_server(&state.server),
        keys: state.server.resolver.tsig().list(),
    }
}

pub async fn tsig_create(state: &AppState, req: TsigCreateReq) -> ApiResult<ApiResponse> {
    let key_name = req.name.trim();
    if key_name.is_empty() {
        return Err(ApiError::bad_request("TSIG key `name` must not be empty"));
    }
    parse_fqdn(key_name)
        .map_err(|e| ApiError::bad_request(format!("invalid TSIG key name {key_name:?}: {e:#}")))?;

    let explicit_sources = usize::from(req.secret.is_some())
        + usize::from(req.secret_env.is_some())
        + usize::from(req.secret_file.is_some());
    let (secret, generated_secret) = if req.generate == Some(true) && explicit_sources == 0 {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("generating TSIG secret: {e}")))?;
        let encoded = BASE64_STANDARD.encode(bytes);
        (Some(encoded.clone()), Some(encoded))
    } else if explicit_sources == 1 {
        (req.secret.clone(), None)
    } else {
        return Err(ApiError::bad_request(
            "set exactly one of `secret`, `secret_env`, or `secret_file` (or `generate: true`)",
        ));
    };

    let key_cfg = TsigKeyConfig {
        name: key_name.to_string(),
        algorithm: req.algorithm,
        secret,
        secret_env: req.secret_env.clone(),
        secret_file: req.secret_file.clone(),
    };
    let key_val = serde_json::to_value(&key_cfg).map_err(|e| ApiError::internal(e.into()))?;
    let name_owned = key_cfg.name.clone();

    modify(
        state,
        req.hash.as_deref(),
        &format!("api: tsig key {name_owned} created"),
        |cur, files, _| {
            if cur
                .tsig_keys
                .iter()
                .any(|k| same_dns_name(&k.name, &name_owned))
            {
                return Err(ApiError::conflict(format!(
                    "TSIG key `{name_owned}` already exists"
                )));
            }
            edit::append_element(files, &[], "tsig_keys", &key_val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;

    let meta = state
        .server
        .resolver
        .tsig()
        .get(&name_owned)
        .map(|k| TsigKeyMeta {
            name: k.name.to_string(),
            algorithm: k.algorithm,
            source: k.source.clone(),
        })
        .ok_or_else(|| {
            ApiError::internal(anyhow::anyhow!(
                "TSIG key `{name_owned}` missing after reload"
            ))
        })?;

    ok(TsigCreateResp {
        hash: current_hash_for_server(&state.server),
        key: meta,
        generated_secret,
    })
}

pub async fn tsig_delete(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let expect_hash = query.get("hash").map(String::as_str);
    modify(
        state,
        expect_hash,
        &format!("api: tsig key {name} deleted"),
        |cur, files, _| {
            let matched = cur
                .tsig_keys
                .iter()
                .find(|k| same_dns_name(&k.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no TSIG key {name}")))?;

            let matches_key =
                |ref_name: &str| ref_name == matched.name || same_dns_name(ref_name, &matched.name);
            for z in &cur.zones {
                if z.primary_tsig.as_deref().is_some_and(matches_key)
                    || z.allow_transfer
                        .iter()
                        .any(|e| e.tsig_key.as_deref().is_some_and(matches_key))
                    || z.allow_update
                        .iter()
                        .any(|e| e.tsig_key.as_deref().is_some_and(matches_key))
                    || z.also_notify
                        .iter()
                        .any(|t| t.tsig_key.as_deref().is_some_and(matches_key))
                {
                    return Err(ApiError::bad_request(format!(
                        "TSIG key `{}` is still referenced by zone `{}`",
                        matched.name, z.name
                    )));
                }
            }

            if let Ok((out, _)) = edit::remove_element(
                files,
                &[Sel::Key("tsig_keys"), Sel::Named("name", &matched.name)],
            ) {
                return Ok(out);
            }
            let remaining: Vec<TsigKeyConfig> = cur
                .tsig_keys
                .iter()
                .filter(|k| !same_dns_name(&k.name, &matched.name))
                .cloned()
                .collect();
            let val = serde_json::to_value(&remaining).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "tsig_keys", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(ZoneOkResp {
        ok: true,
        hash: current_hash_for_server(&state.server),
    })
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::{Value, json};

    use super::*;
    use crate::{ApiRequest, handle};
    use warren_config::Config;

    const ADMIN: &str = "zones-admin-tok";
    const READER: &str = "zones-read-tok";

    fn write_zones_config(extra_json: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "warren-api-zones-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.tok"), format!("{ADMIN}\n")).unwrap();
        std::fs::write(dir.join("read.tok"), format!("{READER}\n")).unwrap();
        let cfg_path = dir.join("config.jsonc");
        let extra = if extra_json.is_empty() {
            String::new()
        } else {
            format!(",\n  {extra_json}")
        };
        std::fs::write(
            &cfg_path,
            format!(
                r#"// keep zones comment
{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "api": {{"tokens": [
    {{"name": "admin", "role": "admin", "secret": {{"file": "admin.tok"}}}},
    {{"name": "reader", "role": "read", "secret": {{"file": "read.tok"}}}}
  ]}}{extra}
}}"#,
                state = json!(dir.join("state")),
                sock = json!(dir.join("control.sock")),
            ),
        )
        .unwrap();
        dir
    }

    async fn start_zones_server(extra_json: &str) -> (PathBuf, Arc<Server>, Arc<AppState>) {
        let dir = write_zones_config(extra_json);
        let cfg_path = dir.join("config.jsonc");
        let cfg = Config::load(&cfg_path).unwrap();
        let server = crate::start_server(cfg, Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        (dir, server, state)
    }

    async fn req(
        state: &AppState,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut r = ApiRequest::new(method, &format!("/api/v1{path}")).bearer(token);
        if let Some(b) = body {
            r = r.json(b);
        }
        let resp = handle(state, r).await;
        (resp.status, resp.body.unwrap_or(Value::Null))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn zone_crud_records_import_export_and_rbac() {
        let (dir, server, state) = start_zones_server("").await;

        // 1. Empty list works for Read token.
        let (st, body) = req(&state, "GET", "/zones", READER, None).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["zones"].as_array().unwrap().len(), 0);
        let initial_hash = body["hash"].as_str().unwrap().to_string();

        // 2. Read token is forbidden from mutating zones.
        let zone_payload = json!({
            "hash": initial_hash,
            "zone": {
                "name": "example.test",
                "kind": "primary",
                "default_ttl": 300,
                "records": [
                    {"name": "@", "rtype": "A", "value": "192.0.2.1"},
                    {"name": "www", "rtype": "A", "value": "192.0.2.2"}
                ]
            }
        });
        let (st, _) = req(&state, "POST", "/zones", READER, Some(zone_payload.clone())).await;
        assert_eq!(st, 403);

        // 3. Stale hash returns 409 Conflict.
        let (st, _) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "hash": "0000000000000000",
                "zone": {"name": "example.test"}
            })),
        )
        .await;
        assert_eq!(st, 409);

        // 4. Create zone succeeds and preserves JSONC comments.
        let (st, body) = req(&state, "POST", "/zones", ADMIN, Some(zone_payload)).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["config"]["name"], "example.test");
        assert_eq!(body["serial"], 1);
        assert_eq!(body["record_count"], 3); // SOA + 2 A records
        let hash2 = body["hash"].as_str().unwrap().to_string();
        assert_ne!(hash2, initial_hash);

        let disk = std::fs::read_to_string(dir.join("config.jsonc")).unwrap();
        assert!(disk.starts_with("// keep zones comment"), "{disk}");

        // 5. Duplicate zone returns 409 Conflict.
        let (st, _) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({"zone": {"name": "EXAMPLE.TEST."}})),
        )
        .await;
        assert_eq!(st, 409);

        // 6. Add record bumps SOA serial and persists.
        let (st, body) = req(
            &state,
            "POST",
            "/zones/example.test/records",
            ADMIN,
            Some(json!({
                "record": {"name": "api", "rtype": "AAAA", "ttl": 60, "value": "2001:db8::10"}
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 2);
        let live = body["live_records"].as_array().unwrap();
        assert!(live.iter().any(|r| {
            r["name"] == "api.example.test." && r["rtype"] == "AAAA" && r["value"] == "2001:db8::10"
        }));

        // 7. Delete record removes matching record and bumps SOA serial.
        let (st, body) = req(
            &state,
            "DELETE",
            "/zones/example.test/records",
            ADMIN,
            Some(json!({"name": "www", "rtype": "A", "value": "192.0.2.2"})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 3);
        let live = body["live_records"].as_array().unwrap();
        assert!(!live.iter().any(|r| r["name"] == "www.example.test."));

        // 8. Export BIND zone works for Read token.
        let (st, exp) = req(&state, "GET", "/zones/example.test/export", READER, None).await;
        assert_eq!(st, 200, "{exp}");
        assert_eq!(exp["zone"], "example.test.");
        assert_eq!(exp["serial"], 3);
        let bind_text = exp["bind"].as_str().unwrap();
        assert!(bind_text.contains("$ORIGIN example.test."), "{bind_text}");
        assert!(bind_text.contains("2001:db8::10"), "{bind_text}");

        // 9. Import invalid BIND returns 400.
        let (st, _) = req(
            &state,
            "POST",
            "/zones/example.test/import",
            ADMIN,
            Some(json!({"bind": "@ IN NOTATYPE ???"})),
        )
        .await;
        assert_eq!(st, 400);

        // 10. Import valid BIND replaces SOA + records cleanly.
        let import_bind = r#"
$ORIGIN example.test.
$TTL 600
@       IN SOA  ns1.example.test. admin.example.test. 2026120801 3600 600 604800 300
@       IN NS   ns1.example.test.
ns1     IN A    192.0.2.10
mail    IN MX   10 mail.example.test.
mail    IN A    192.0.2.20
"#;
        let (st, body) = req(
            &state,
            "POST",
            "/zones/example.test/import",
            ADMIN,
            Some(json!({"bind": import_bind, "replace": true})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 2026120801);
        let live = body["live_records"].as_array().unwrap();
        assert!(
            live.iter()
                .any(|r| r["name"] == "mail.example.test." && r["rtype"] == "MX")
        );
        assert!(!live.iter().any(|r| r["name"] == "api.example.test."));

        // 11. PUT updates zone config.
        let mut updated_cfg = body["config"].clone();
        updated_cfg["default_ttl"] = json!(900);
        let (st, body) = req(
            &state,
            "PUT",
            "/zones/example.test",
            ADMIN,
            Some(json!({"hash": body["hash"], "zone": updated_cfg})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["config"]["default_ttl"], 900);

        // 12. DELETE removes zone.
        let (st, body) = req(&state, "DELETE", "/zones/example.test", ADMIN, None).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["ok"], true);
        let (st, list_body) = req(&state, "GET", "/zones", READER, None).await;
        assert_eq!(st, 200);
        assert!(list_body["zones"].as_array().unwrap().is_empty());

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tsig_create_redaction_and_reference_guard() {
        let (dir, server, state) = start_zones_server("").await;

        // Generate a random TSIG key.
        let (st, created) = req(
            &state,
            "POST",
            "/tsig",
            ADMIN,
            Some(json!({
                "name": "xfer-key.example.test.",
                "algorithm": "hmac-sha256",
                "generate": true
            })),
        )
        .await;
        assert_eq!(st, 200, "{created}");
        let gen_secret = created["generated_secret"].as_str().unwrap().to_string();
        assert_eq!(BASE64_STANDARD.decode(&gen_secret).unwrap().len(), 32);
        assert_eq!(created["key"]["name"], "xfer-key.example.test.");
        assert_eq!(created["key"]["algorithm"], "hmac-sha256");

        // GET /tsig works for Read token and NEVER returns secret bytes.
        let (st, listed) = req(&state, "GET", "/tsig", READER, None).await;
        assert_eq!(st, 200, "{listed}");
        let raw_list = listed.to_string();
        assert!(!raw_list.contains(&gen_secret), "secret leaked: {raw_list}");
        let keys = listed["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys[0].get("secret").is_none());

        // Create a zone referencing the TSIG key.
        let (st, zbody) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "signed-xfer.test",
                    "kind": "primary",
                    "allow_transfer": [{"tsig_key": "xfer-key.example.test."}]
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{zbody}");

        // Deleting a referenced TSIG key must return 400.
        let (st, err) = req(
            &state,
            "DELETE",
            "/tsig/xfer-key.example.test.",
            ADMIN,
            None,
        )
        .await;
        assert_eq!(st, 400, "{err}");

        // Delete zone, then delete TSIG key succeeds.
        let (st, _) = req(&state, "DELETE", "/zones/signed-xfer.test", ADMIN, None).await;
        assert_eq!(st, 200);
        let (st, del) = req(
            &state,
            "DELETE",
            "/tsig/xfer-key.example.test.",
            ADMIN,
            None,
        )
        .await;
        assert_eq!(st, 200, "{del}");
        assert_eq!(del["ok"], true);

        let (st, listed) = req(&state, "GET", "/tsig", READER, None).await;
        assert_eq!(st, 200);
        assert!(listed["keys"].as_array().unwrap().is_empty());

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dnssec_status_sign_rollover_and_no_private_key_leak() {
        let (dir, server, state) = start_zones_server(
            r#""zones": [{
    "name": "sec.test",
    "kind": "primary",
    "records": [
      {"name": "@", "rtype": "A", "value": "192.0.2.50"},
      {"name": "www", "rtype": "A", "value": "192.0.2.51"}
    ],
    "dnssec": {"enabled": true, "algorithm": "ecdsa-p256-sha256", "nsec3": true}
  }]"#,
        )
        .await;

        // Zone detail excludes RRSIG/NSEC/NSEC3/NSEC3PARAM from live_records and includes dnssec.
        let (st, detail) = req(&state, "GET", "/zones/sec.test", READER, None).await;
        assert_eq!(st, 200, "{detail}");
        for r in detail["live_records"].as_array().unwrap() {
            let rt = r["rtype"].as_str().unwrap();
            assert!(
                !matches!(rt, "RRSIG" | "NSEC" | "NSEC3" | "NSEC3PARAM"),
                "unexpected DNSSEC overlay type in live_records: {rt}"
            );
        }
        assert_eq!(detail["dnssec"]["enabled"], true);
        assert_eq!(detail["dnssec"]["keys"].as_array().unwrap().len(), 2);
        assert_eq!(detail["dnssec"]["ds_records"].as_array().unwrap().len(), 2);

        // GET /zones/:name/dnssec works for Read token and has no private key fields.
        let (st, dstatus) = req(&state, "GET", "/zones/sec.test/dnssec", READER, None).await;
        assert_eq!(st, 200, "{dstatus}");
        let raw = dstatus.to_string();
        assert!(!raw.contains("pkcs8"), "private key leaked: {raw}");
        assert!(!raw.contains("private"), "private key leaked: {raw}");

        // Read token cannot force sign or rollover.
        assert_eq!(
            req(&state, "POST", "/zones/sec.test/dnssec/sign", READER, None)
                .await
                .0,
            403
        );
        assert_eq!(
            req(
                &state,
                "POST",
                "/zones/sec.test/dnssec/rollover",
                READER,
                Some(json!({"kind": "zsk"}))
            )
            .await
            .0,
            403
        );

        // Force sign succeeds for Admin.
        let (st, signed) = req(&state, "POST", "/zones/sec.test/dnssec/sign", ADMIN, None).await;
        assert_eq!(st, 200, "{signed}");
        assert!(signed["sig_expiration"].as_u64().is_some());

        // ZSK rollover step 1 adds a Published ZSK.
        let (st, zsk1) = req(
            &state,
            "POST",
            "/zones/sec.test/dnssec/rollover",
            ADMIN,
            Some(json!({"kind": "zsk"})),
        )
        .await;
        assert_eq!(st, 200, "{zsk1}");
        let keys = zsk1["keys"].as_array().unwrap();
        assert!(
            keys.iter()
                .any(|k| k["role"] == "zsk" && k["state"] == "published"),
            "{keys:?}"
        );

        // KSK rollover step 1 adds a second Active KSK (4 DS records: 2 per KSK).
        let (st, ksk1) = req(
            &state,
            "POST",
            "/zones/sec.test/dnssec/rollover",
            ADMIN,
            Some(json!({"kind": "ksk"})),
        )
        .await;
        assert_eq!(st, 200, "{ksk1}");
        assert_eq!(ksk1["ds_records"].as_array().unwrap().len(), 4);

        // Invalid rollover kind returns 400.
        let (st, _) = req(
            &state,
            "POST",
            "/zones/sec.test/dnssec/rollover",
            ADMIN,
            Some(json!({"kind": "invalid"})),
        )
        .await;
        assert_eq!(st, 400);

        // Notify with empty also_notify returns 200 with empty sent list.
        let (st, nresp) = req(&state, "POST", "/zones/sec.test/notify", ADMIN, None).await;
        assert_eq!(st, 200, "{nresp}");
        assert!(nresp["sent"].as_array().unwrap().is_empty());

        // Transfer on Primary returns 400.
        let (st, _) = req(&state, "POST", "/zones/sec.test/transfer", ADMIN, None).await;
        assert_eq!(st, 400);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_zone_mutations_and_control_socket_rpc() {
        let dir = std::env::temp_dir().join(format!(
            "warren-api-zones-file-{}-{}",
            std::process::id(),
            warren_plugins::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.tok"), format!("{ADMIN}\n")).unwrap();
        let zone_file = dir.join("file.test.zone");
        std::fs::write(
            &zone_file,
            "$ORIGIN file.test.\n@ 300 IN SOA ns1.file.test. hostmaster.file.test. 10 3600 600 604800 300\n@ 300 IN A 192.0.2.1\n",
        )
        .unwrap();
        let sock_path = dir.join("control.sock");
        let cfg_path = dir.join("config.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "api": {{"tokens": [{{"name": "admin", "role": "admin", "secret": {{"file": "admin.tok"}}}}]}},
  "zones": [{{
    "name": "file.test",
    "kind": "primary",
    "file": "file.test.zone",
    "dnssec": {{"enabled": true}}
  }}]
}}"#,
                state = json!(dir.join("state")),
                sock = json!(&sock_path),
            ),
        )
        .unwrap();

        let server = crate::start_server(Config::load(&cfg_path).unwrap(), Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());

        // Add record updates file on disk and bumps serial 10 -> 11.
        let (st, body) = req(
            &state,
            "POST",
            "/zones/file.test/records",
            ADMIN,
            Some(json!({"record": {"name": "db", "rtype": "A", "value": "192.0.2.40"}})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 11);
        let on_disk = std::fs::read_to_string(&zone_file).unwrap();
        assert!(on_disk.contains("192.0.2.40"), "{on_disk}");

        // Delete record updates file on disk and bumps serial 11 -> 12.
        let (st, body) = req(
            &state,
            "DELETE",
            "/zones/file.test/records",
            ADMIN,
            Some(json!({"name": "db.file.test.", "rtype": "A"})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 12);
        let on_disk = std::fs::read_to_string(&zone_file).unwrap();
        assert!(!on_disk.contains("192.0.2.40"), "{on_disk}");

        // Control socket RPCs: zones.list, zones.show, zones.export, zones.dnssec.status/sign/rollover.
        let list_rpc = crate::control::call(&sock_path, "zones.list", Value::Null)
            .await
            .unwrap();
        assert_eq!(list_rpc.as_array().unwrap().len(), 1);
        assert_eq!(list_rpc[0]["name"], "file.test");
        assert_eq!(list_rpc[0]["serial"], 12);

        let show_rpc = crate::control::call(&sock_path, "zones.show", json!({"name": "file.test"}))
            .await
            .unwrap();
        assert_eq!(show_rpc["serial"], 12);

        let export_rpc =
            crate::control::call(&sock_path, "zones.export", json!({"name": "file.test"}))
                .await
                .unwrap();
        assert!(
            export_rpc["bind"]
                .as_str()
                .unwrap()
                .contains("$ORIGIN file.test.")
        );

        let dnssec_rpc = crate::control::call(
            &sock_path,
            "zones.dnssec.status",
            json!({"name": "file.test"}),
        )
        .await
        .unwrap();
        assert_eq!(dnssec_rpc["enabled"], true);
        assert_eq!(dnssec_rpc["ds_records"].as_array().unwrap().len(), 2);

        let sign_rpc = crate::control::call(
            &sock_path,
            "zones.dnssec.sign",
            json!({"name": "file.test"}),
        )
        .await
        .unwrap();
        assert!(sign_rpc["sig_expiration"].as_u64().is_some());

        let roll_rpc = crate::control::call(
            &sock_path,
            "zones.dnssec.rollover",
            json!({"name": "file.test", "kind": "zsk"}),
        )
        .await
        .unwrap();
        assert!(
            roll_rpc["keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["role"] == "zsk" && k["state"] == "published")
        );

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aname_records_add_list_delete_config_and_file_backed() {
        let (dir, server, state) = start_zones_server("").await;

        // 1. Create config-backed primary zone with an inline ANAME record.
        let (st, body) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "aname.test",
                    "kind": "primary",
                    "default_ttl": 300,
                    "records": [
                        {"name": "@", "rtype": "ANAME", "ttl": 120, "value": "cdn.provider.test."},
                        {"name": "www", "rtype": "A", "value": "192.0.2.10"}
                    ]
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        let live = body["live_records"].as_array().unwrap();
        assert!(
            live.iter().any(|r| {
                r["name"] == "@"
                    && r["rtype"] == "ANAME"
                    && r["ttl"] == 120
                    && r["value"] == "cdn.provider.test."
            }),
            "expected apex ANAME in live_records: {live:?}"
        );

        // 2. Add a second ALIAS record via POST /zones/:name/records.
        let (st, body) = req(
            &state,
            "POST",
            "/zones/aname.test/records",
            ADMIN,
            Some(json!({
                "record": {"name": "app", "rtype": "ALIAS", "ttl": 60, "value": "edge.provider.test."}
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        let live = body["live_records"].as_array().unwrap();
        assert!(
            live.iter().any(|r| {
                r["name"] == "app"
                    && r["rtype"] == "ANAME"
                    && r["ttl"] == 60
                    && r["value"] == "edge.provider.test."
            }),
            "expected app ANAME in live_records: {live:?}"
        );

        // 3. Delete apex ANAME via DELETE /zones/:name/records.
        let (st, body) = req(
            &state,
            "DELETE",
            "/zones/aname.test/records",
            ADMIN,
            Some(json!({
                "name": "@",
                "rtype": "ANAME",
                "value": "cdn.provider.test."
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        let live = body["live_records"].as_array().unwrap();
        assert!(
            !live
                .iter()
                .any(|r| r["name"] == "@" && r["rtype"] == "ANAME"),
            "apex ANAME should be removed: {live:?}"
        );
        assert!(
            live.iter()
                .any(|r| r["name"] == "app" && r["rtype"] == "ANAME"),
            "app ANAME should remain: {live:?}"
        );

        // 4. File-backed zone ANAME add + persist + delete.
        let zfile = dir.join("file-aname.zone");
        std::fs::write(
            &zfile,
            "$ORIGIN fileaname.test.\n@ 300 IN SOA ns1.fileaname.test. hostmaster.fileaname.test. 5 3600 600 604800 300\n",
        )
        .unwrap();
        let (st, body) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "fileaname.test",
                    "kind": "primary",
                    "file": zfile.to_string_lossy()
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");

        let (st, body) = req(
            &state,
            "POST",
            "/zones/fileaname.test/records",
            ADMIN,
            Some(json!({
                "record": {"name": "@", "rtype": "ANAME", "ttl": 90, "value": "lb.cloud.test."}
            })),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 6);
        let on_disk = std::fs::read_to_string(&zfile).unwrap();
        assert!(on_disk.contains("ANAME\tlb.cloud.test."), "{on_disk}");

        let (st, body) = req(
            &state,
            "DELETE",
            "/zones/fileaname.test/records",
            ADMIN,
            Some(json!({"name": "@", "rtype": "ANAME", "value": "lb.cloud.test."})),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["serial"], 7);
        let on_disk = std::fs::read_to_string(&zfile).unwrap();
        assert!(!on_disk.contains("lb.cloud.test."), "{on_disk}");

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn multi_view_scoped_zones_crud_and_key_lookup() {
        let (dir, server, state) =
            start_zones_server(r#""views": [{"name": "internal", "clients": ["10.0.0.0/8"]}]"#)
                .await;

        // 1. Create unscoped default zone + view-scoped variant + client-scoped variant for same apex.
        let (st, def_z) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "split.test",
                    "kind": "primary",
                    "records": [{"name": "www", "rtype": "A", "value": "203.0.113.10"}]
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{def_z}");

        let (st, int_z) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "split.test",
                    "kind": "primary",
                    "views": ["internal"],
                    "records": [{"name": "www", "rtype": "A", "value": "10.0.0.10"}]
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{int_z}");
        assert_eq!(int_z["config"]["views"], json!(["internal"]));

        let (st, cli_z) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "split.test",
                    "kind": "primary",
                    "clients": ["192.168.50.0/24"],
                    "records": [{"name": "www", "rtype": "A", "value": "192.168.50.10"}]
                }
            })),
        )
        .await;
        assert_eq!(st, 200, "{cli_z}");
        assert_eq!(cli_z["config"]["clients"], json!(["192.168.50.0/24"]));

        // Duplicate scoped variant must return 409 Conflict.
        let (st, _) = req(
            &state,
            "POST",
            "/zones",
            ADMIN,
            Some(json!({
                "zone": {
                    "name": "split.test",
                    "kind": "primary",
                    "views": ["internal"]
                }
            })),
        )
        .await;
        assert_eq!(st, 409);

        // GET /zones exposes views and clients on ZoneSummary.
        let (st, list_body) = req(&state, "GET", "/zones", READER, None).await;
        assert_eq!(st, 200, "{list_body}");
        let zs = list_body["zones"].as_array().unwrap();
        assert_eq!(zs.len(), 3, "{zs:?}");
        assert!(zs.iter().any(|z| z["views"] == json!(["internal"])));
        assert!(
            zs.iter()
                .any(|z| z["clients"] == json!(["192.168.50.0/24"]))
        );

        // Lookup by ?key=<zone_key> and by pipe selector `split.test|internal`.
        let int_key = "split.test.[views=internal;clients=]";
        let encoded_key: String = form_urlencoded::byte_serialize(int_key.as_bytes()).collect();
        let (st, by_key) = req(
            &state,
            "GET",
            &format!("/zones/split.test?key={encoded_key}"),
            READER,
            None,
        )
        .await;
        assert_eq!(st, 200, "{by_key}");
        assert!(
            by_key["live_records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["value"] == "10.0.0.10")
        );

        let (st, by_pipe) = req(&state, "GET", "/zones/split.test%7Cinternal", READER, None).await;
        assert_eq!(st, 200, "{by_pipe}");
        assert_eq!(by_pipe["config"]["views"], json!(["internal"]));

        // Add record to internal variant only; default variant stays untouched.
        let (st, added) = req(
            &state,
            "POST",
            &format!("/zones/split.test/records?key={encoded_key}"),
            ADMIN,
            Some(json!({"record": {"name": "db", "rtype": "A", "value": "10.0.0.99"}})),
        )
        .await;
        assert_eq!(st, 200, "{added}");
        assert!(
            added["live_records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == "db.split.test." && r["value"] == "10.0.0.99")
        );
        let (st, def_after) = req(&state, "GET", "/zones/split.test", READER, None).await;
        assert_eq!(st, 200);
        assert!(
            !def_after["live_records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["name"] == "db.split.test.")
        );

        // PUT updates only the targeted scoped variant.
        let mut upd_int = added["config"].clone();
        upd_int["default_ttl"] = json!(600);
        let (st, updated) = req(
            &state,
            "PUT",
            &format!("/zones/split.test?key={encoded_key}"),
            ADMIN,
            Some(json!({"zone": upd_int})),
        )
        .await;
        assert_eq!(st, 200, "{updated}");
        assert_eq!(updated["config"]["default_ttl"], 600);

        // DELETE removes only the targeted scoped variant.
        let (st, del) = req(
            &state,
            "DELETE",
            &format!("/zones/split.test?key={encoded_key}"),
            ADMIN,
            None,
        )
        .await;
        assert_eq!(st, 200, "{del}");
        let (st, list_after) = req(&state, "GET", "/zones", READER, None).await;
        assert_eq!(st, 200);
        let zs_after = list_after["zones"].as_array().unwrap();
        assert_eq!(zs_after.len(), 2, "{zs_after:?}");
        assert!(!zs_after.iter().any(|z| z["views"] == json!(["internal"])));

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recursor_api_forward_and_recursive_modes() {
        // 1. Forward mode (default).
        let (dir_fwd, server_fwd, state_fwd) = start_zones_server("").await;
        let unauth = handle(&state_fwd, ApiRequest::new("GET", "/api/v1/recursor")).await;
        assert_eq!(unauth.status, 401);

        let (st, fwd_body) = req(&state_fwd, "GET", "/recursor", READER, None).await;
        assert_eq!(st, 200, "{fwd_body}");
        assert_eq!(fwd_body["enabled"], false);
        assert_eq!(fwd_body["mode"], "forward");
        assert!(fwd_body["snapshot"].is_null());
        assert!(fwd_body["cache_hit_ratio"].is_null());
        server_fwd.shutdown().await;
        let _ = std::fs::remove_dir_all(dir_fwd);

        // 2. Recursive mode.
        let dir_rec = std::env::temp_dir().join(format!(
            "warren-api-recursor-{}-{}",
            std::process::id(),
            warren_plugins::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir_rec);
        std::fs::create_dir_all(&dir_rec).unwrap();
        std::fs::write(dir_rec.join("read.tok"), format!("{READER}\n")).unwrap();
        let cfg_path = dir_rec.join("config.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"mode": "recursive", "recursor": {{"prime": false, "dnssec": true}}, "dnssec_check": {{"enabled": false}}}},
  "api": {{"tokens": [{{"name": "reader", "role": "read", "secret": {{"file": "read.tok"}}}}]}}
}}"#,
                state = json!(dir_rec.join("state")),
                sock = json!(dir_rec.join("control.sock")),
            ),
        )
        .unwrap();
        let server_rec =
            crate::start_server(Config::load(&cfg_path).unwrap(), Some(cfg_path), None)
                .await
                .unwrap();
        let state_rec = AppState::new(server_rec.clone());

        let (st, rec_body) = req(&state_rec, "GET", "/recursor", READER, None).await;
        assert_eq!(st, 200, "{rec_body}");
        assert_eq!(rec_body["enabled"], true);
        assert_eq!(rec_body["mode"], "recursive");
        assert_eq!(rec_body["snapshot"]["dnssec"], true);
        assert!(rec_body["snapshot"]["roots"].as_u64().unwrap() > 0);

        server_rec.shutdown().await;
        let _ = std::fs::remove_dir_all(dir_rec);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn replicate_peer_and_sync_dnssec_mode_toggle() {
        let base = std::env::temp_dir().join(format!(
            "warren-api-repl-peer-{}-{}",
            std::process::id(),
            warren_plugins::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let peer_dir = base.join("peer");
        let pri_dir = base.join("primary");
        std::fs::create_dir_all(&peer_dir).unwrap();
        std::fs::create_dir_all(&pri_dir).unwrap();

        let shared_tok = "ha-shared-admin-secret";
        std::fs::write(peer_dir.join("admin.tok"), format!("{shared_tok}\n")).unwrap();
        std::fs::write(pri_dir.join("admin.tok"), format!("{shared_tok}\n")).unwrap();

        // Start peer server with HTTP API bound on 127.0.0.1:0.
        let peer_cfg_path = peer_dir.join("config.jsonc");
        std::fs::write(
            &peer_cfg_path,
            format!(
                r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "api": {{"tokens": [{{"name": "admin", "role": "admin", "secret": {{"file": "admin.tok"}}}}]}}
}}"#,
                state = json!(peer_dir.join("state")),
                sock = json!(peer_dir.join("control.sock")),
            ),
        )
        .unwrap();
        let peer_server = crate::start_server(
            Config::load(&peer_cfg_path).unwrap(),
            Some(peer_cfg_path),
            None,
        )
        .await
        .unwrap();
        let peer_http = peer_server.http_addr.expect("peer HTTP bound");
        let peer_url = format!("http://{peer_http}");

        // Start primary server with cluster.peers + cluster.peer_token_file + a Primary zone.
        let pri_cfg_path = pri_dir.join("config.jsonc");
        std::fs::write(
            &pri_cfg_path,
            format!(
                r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "cluster": {{"peers": [{peer}], "peer_token_file": "admin.tok"}},
  "api": {{"tokens": [{{"name": "admin", "role": "admin", "secret": {{"file": "admin.tok"}}}}]}},
  "zones": [{{
    "name": "ha.test",
    "kind": "primary",
    "records": [{{"name": "www", "rtype": "A", "value": "192.0.2.80"}}]
  }}]
}}"#,
                state = json!(pri_dir.join("state")),
                sock = json!(pri_dir.join("control.sock")),
                peer = json!(&peer_url),
            ),
        )
        .unwrap();
        let pri_server = crate::start_server(
            Config::load(&pri_cfg_path).unwrap(),
            Some(pri_cfg_path),
            None,
        )
        .await
        .unwrap();
        let pri_state = AppState::new(pri_server.clone());
        let pri_dns = pri_server.dns_addrs[0];

        // 1. Toggle sync_dnssec_keys via PUT /sync/mode and read via GET /sync/status.
        let (st, s0) = req(&pri_state, "GET", "/sync/status", shared_tok, None).await;
        assert_eq!(st, 200, "{s0}");
        assert_eq!(s0["sync_dnssec_keys"], false);

        let (st, s1) = req(
            &pri_state,
            "PUT",
            "/sync/mode",
            shared_tok,
            Some(json!({"sync_dnssec_keys": true})),
        )
        .await;
        assert_eq!(st, 200, "{s1}");
        assert_eq!(s1["sync_dnssec_keys"], true);

        // 2. First replicate-peer call provisions TSIG key, allow_transfer, also_notify, and peer Secondary.
        let (st, r1) = req(
            &pri_state,
            "POST",
            "/zones/ha.test/replicate-peer",
            shared_tok,
            Some(json!({"primary_addr": pri_dns.to_string()})),
        )
        .await;
        assert_eq!(st, 200, "{r1}");
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["peer"], peer_url);
        assert_eq!(r1["tsig_key"], "ha-zone-sync");
        assert_eq!(r1["primary_addr"], pri_dns.to_string());
        assert_eq!(r1["secondary_created"], true);

        assert!(pri_server.resolver.tsig().get("ha-zone-sync").is_some());
        assert!(peer_server.resolver.tsig().get("ha-zone-sync").is_some());
        let peer_zone = peer_server
            .resolver
            .zones()
            .get_zone("ha.test")
            .expect("secondary zone created on peer");
        assert_eq!(peer_zone.kind, ZoneKind::Secondary);
        assert_eq!(peer_zone.config.primaries, vec![pri_dns.to_string()]);
        assert_eq!(
            peer_zone.config.primary_tsig.as_deref(),
            Some("ha-zone-sync")
        );

        // 3. Second replicate-peer call is idempotent (updates existing secondary, no duplicate ACL/notify).
        // Trailing slash on a configured peer URL normalizes to the configured peer.
        let (st, r2) = req(
            &pri_state,
            "POST",
            "/zones/ha.test/replicate-peer",
            shared_tok,
            Some(json!({
                "peer": format!("{peer_url}/"),
                "primary_addr": pri_dns.to_string()
            })),
        )
        .await;
        assert_eq!(st, 200, "{r2}");
        assert_eq!(r2["secondary_created"], false);
        let pri_zone = pri_server.resolver.zones().get_zone("ha.test").unwrap();
        assert_eq!(pri_zone.config.allow_transfer.len(), 1);
        assert_eq!(pri_zone.config.also_notify.len(), 1);

        pri_server.shutdown().await;
        peer_server.shutdown().await;
        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn replicate_peer_rejects_unlisted_peer_without_contacting_it() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let base = std::env::temp_dir().join(format!(
            "warren-api-repl-unlisted-{}-{}",
            std::process::id(),
            warren_plugins::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let shared_tok = "ha-unlisted-admin-secret";
        std::fs::write(base.join("admin.tok"), format!("{shared_tok}\n")).unwrap();

        // Bind a rogue listener that records whether anything ever connects to it.
        let rogue_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let contacted = std::sync::Arc::new(AtomicBool::new(false));
        let contacted_bg = contacted.clone();
        let rogue_task = tokio::spawn(async move {
            if rogue_listener.accept().await.is_ok() {
                contacted_bg.store(true, Ordering::SeqCst);
            }
        });

        let cfg_path = base.join("config.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{"listen": ["127.0.0.1:0"], "http_listen": null, "state_dir": {state}, "control_socket": {sock}}},
  "upstream": {{"servers": ["udp://127.0.0.1:9"], "dnssec_check": {{"enabled": false}}}},
  "cluster": {{"peers": ["http://127.0.0.1:19999"], "peer_token_file": "admin.tok"}},
  "api": {{"tokens": [{{"name": "admin", "role": "admin", "secret": {{"file": "admin.tok"}}}}]}},
  "zones": [{{
    "name": "ha.test",
    "kind": "primary",
    "records": [{{"name": "www", "rtype": "A", "value": "192.0.2.80"}}]
  }}]
}}"#,
                state = json!(base.join("state")),
                sock = json!(base.join("control.sock")),
            ),
        )
        .unwrap();
        let server = crate::start_server(Config::load(&cfg_path).unwrap(), Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());

        let (st, body) = req(
            &state,
            "POST",
            "/zones/ha.test/replicate-peer",
            shared_tok,
            Some(json!({"peer": format!("http://{rogue_addr}")})),
        )
        .await;
        assert_eq!(st, 400, "{body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("cluster.peers"),
            "{body}"
        );
        // Must reject before creating local TSIG key or contacting the unlisted peer.
        assert!(server.resolver.tsig().get("ha-zone-sync").is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !contacted.load(Ordering::SeqCst),
            "unlisted peer URL must never be contacted"
        );

        rogue_task.abort();
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_edit_with_bare_config_path() {
        // Give -c config.jsonc a private working directory without changing the test runner's cwd.
        if std::env::var_os("WARREN_BARE_CONFIG_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("warren-bare-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .current_dir(&dir)
                .env("WARREN_BARE_CONFIG_CHILD", "1")
                .arg("file_backed_edit_with_bare_config_path")
                .status()
                .unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        }
        let path = PathBuf::from("config.jsonc");
        std::fs::write("admin.tok", ADMIN).unwrap();
        std::fs::write("bare.zone", "www 60 IN A 192.0.2.1\n").unwrap();
        std::fs::write(&path, json!({
            "server":{"listen":["127.0.0.1:0"],"http_listen":null,"state_dir":"state","control_socket":"c.sock"},
            "upstream":{"servers":["udp://127.0.0.1:9"]},
            "api":{"tokens":[{"name":"admin","role":"admin","secret":{"file":"admin.tok"}}]},
            "zones":[{"name":"bare.test","file":"bare.zone","dnssec":{"key_dir":"keys"},
                "soa":{"mname":"ns.bare.test.","rname":"admin.bare.test.","serial":7}}]
        }).to_string()).unwrap();
        let server = crate::start_server(Config::load(&path).unwrap(), Some(path.clone()), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        let (status, body) = req(
            &state,
            "DELETE",
            "/zones/bare.test/records",
            ADMIN,
            Some(json!({"name":"www","rtype":"A"})),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.zones[0].soa.as_ref().unwrap().serial, 8);
        assert_eq!(ZoneData::from_config(&cfg.zones[0]).unwrap().serial, 8);
        server.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_edit_compares_effective_zone_but_writes_only_shared_seeds() {
        for directory in [false, true] {
            let dir = write_zones_config(
                r#""zones":[
                {"name":"shared.test","file":"shared.zone","default_ttl":300,
                 "soa":{"mname":"ns.shared.test.","rname":"admin.shared.test.","serial":7}},
                {"name":"other.test"}]"#,
            );
            let shared = dir.join("config.jsonc");
            let path = if directory { &dir } else { &shared };
            let local = dir.join("local.jsonc");
            let file = dir.join("shared.zone");
            let original = "www 60 IN A 192.0.2.1\n";
            std::fs::write(&file, original).unwrap();
            let cfg = std::fs::read_to_string(&shared).unwrap();
            let overlay = |ttl, other| {
                json!({"zones":[{"name":"shared.test","default_ttl":ttl},
                {"name":"other.test","default_ttl":other},{"name":"node.test"}]})
                .to_string()
            };
            std::fs::write(&local, overlay(60, 90)).unwrap();
            let server = crate::start_server(Config::load(path).unwrap(), Some(path.clone()), None)
                .await
                .unwrap();
            let state = AppState::new(server.clone());
            let delete = || {
                req(
                    &state,
                    "DELETE",
                    "/zones/shared.test/records",
                    ADMIN,
                    Some(json!({"name":"www","rtype":"A"})),
                )
            };
            std::fs::write(&local, overlay(61, 90)).unwrap();
            assert_eq!(delete().await.0, 409);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
            assert_eq!(std::fs::read_to_string(&shared).unwrap(), cfg);
            // Only an unrelated zone differs from the running configuration now.
            let changed = overlay(60, 91);
            std::fs::write(&local, &changed).unwrap();
            let (status, body) = delete().await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(std::fs::read_to_string(&local).unwrap(), changed);
            let raw = edit::validate(&edit::read_sources(&shared).unwrap().1).unwrap();
            assert_eq!(raw.zones.len(), 2);
            assert_eq!(raw.zones[0].default_ttl, 300);
            assert_eq!(raw.zones[0].soa.as_ref().unwrap().serial, 8);
            assert_eq!(
                raw.zones[0].file.as_deref(),
                Some(std::path::Path::new("shared.zone"))
            );
            assert_eq!(raw.zones[1].default_ttl, 3600);
            let reloaded = Config::load(path).unwrap();
            let zone = ZoneData::from_config(&reloaded.zones[0]).unwrap();
            assert_eq!(zone.config.default_ttl, 60);
            assert_eq!(zone.serial, 8);
            assert!(
                zone.get_rrset(
                    &canonical_name(&parse_fqdn("www.shared.test.").unwrap()),
                    RecordType::A
                )
                .is_none()
            );
            server.shutdown().await;
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_delete_of_local_seed_survives_reload_without_modifying_jsonc() {
        let dir = write_zones_config(
            r#""zones":[{"name":"mixed.test","file":"mixed.zone",
            "soa":{"mname":"ns.mixed.test.","rname":"admin.mixed.test.","serial":7}}]"#,
        );
        let path = dir.join("config.jsonc");
        let shared = std::fs::read_to_string(&path).unwrap();
        let local = dir.join("local.jsonc");
        let seeds = r#"{"zones":[{"name":"mixed.test","soa":{"serial":40},
            "records":[{"name":"node","rtype":"A","value":"192.0.2.45"}]}]}"#;
        std::fs::write(&local, seeds).unwrap();
        std::fs::write(dir.join("mixed.zone"), "www 60 IN A 192.0.2.1\n").unwrap();
        let server = crate::start_server(Config::load(&path).unwrap(), Some(path.clone()), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        let (status, body) = req(
            &state,
            "DELETE",
            "/zones/mixed.test/records",
            ADMIN,
            Some(json!({"name":"node","rtype":"A"})),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(std::fs::read_to_string(&local).unwrap(), seeds);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), shared);
        let zone = ZoneData::from_config(&Config::load(&path).unwrap().zones[0]).unwrap();
        assert_eq!(zone.serial, 41);
        let node = canonical_name(&parse_fqdn("node.mixed.test.").unwrap());
        assert!(zone.get_rrset(&node, RecordType::A).is_none());
        server.shutdown().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_edits_with_inline_soa_are_transactional() {
        let dir = std::env::temp_dir().join(format!("warren-zone-tx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tx.zone");
        let original = "www 300 IN A 192.0.2.1\n";
        std::fs::write(&file, original).unwrap();
        let sibling = dir.join("sibling.zone");
        std::fs::write(&sibling, original).unwrap();
        std::fs::write(dir.join("admin.tok"), ADMIN).unwrap();
        let keys = dir.join("keys");
        let cfg = json!({
            "server": {"listen":["127.0.0.1:0"], "http_listen":null, "state_dir":dir.join("state"), "control_socket":dir.join("c.sock")},
            "upstream": {"servers":["udp://127.0.0.1:9"]},
            "api": {"tokens":[{"name":"admin", "role":"admin", "secret":{"file":"admin.tok"}}]},
            "zones":[{"name":"tx.test", "file":"tx.zone", "dnssec":{"enabled":true,"key_dir":keys},
                "soa":{"mname":"ns.tx.test.","rname":"admin.tx.test.","serial":41}},
                {"name":"sibling.test", "file":"sibling.zone"}]
        });
        let config = dir.join("config.jsonc");
        std::fs::write(&config, cfg.to_string()).unwrap();
        let fragment = dir.join("other.jsonc");
        std::fs::write(&fragment, r#"{"zones":[{"name":"other.test"}]}"#).unwrap();
        let server = crate::start_server(Config::load(&dir).unwrap(), Some(dir.clone()), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());
        let before = server.resolver.zones().get_zone("tx.test").unwrap();
        let unchanged = || {
            let live = server.resolver.zones().get_zone("tx.test").unwrap();
            assert_eq!(live.serial, 41);
            assert_eq!(live.records, before.records);
            assert_eq!(live.dnssec_records, before.dnssec_records);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
            assert_eq!(std::fs::read_to_string(&config).unwrap(), cfg.to_string());
        };
        let import = json!({"bind":"new 300 IN A 192.0.2.2\n"});
        for (path, body) in [
            ("/zones/tx.test/import", import.clone()),
            (
                "/zones/tx.test/records",
                json!({"record":{"name":"api","rtype":"A","value":"192.0.2.3"}}),
            ),
        ] {
            let (status, err) = req(&state, "POST", path, ADMIN, Some(body)).await;
            assert_eq!(status, 400, "{err}");
            unchanged();
        }
        std::fs::remove_file(fragment).unwrap();
        // The JSONC is editable now, but the signer cannot read its keys.
        let saved = dir.join("saved-keys");
        std::fs::rename(&keys, &saved).unwrap();
        std::fs::write(&keys, "not a directory").unwrap();
        let (status, err) = req(
            &state,
            "POST",
            "/zones/tx.test/import",
            ADMIN,
            Some(import.clone()),
        )
        .await;
        assert_eq!(status, 500, "{err}");
        unchanged();
        std::fs::remove_file(&keys).unwrap();
        std::fs::rename(saved, keys).unwrap();
        // A sibling file is only loaded during the server reload, after both writes.
        std::fs::remove_file(&sibling).unwrap();
        let (status, err) = req(
            &state,
            "POST",
            "/zones/tx.test/import",
            ADMIN,
            Some(import.clone()),
        )
        .await;
        assert_eq!(status, 400, "{err}");
        unchanged();
        std::fs::write(sibling, original).unwrap();
        let (status, body) =
            req(&state, "POST", "/zones/tx.test/import", ADMIN, Some(import)).await;
        assert_eq!(status, 200, "{body}");
        let live = server.resolver.zones().get_zone("tx.test").unwrap();
        assert!(live.is_signed());
        assert_eq!(live.serial, 42);
        let cfg = Config::load(&dir).unwrap();
        assert_eq!(cfg.zones[0].soa.as_ref().unwrap().serial, 42);
        let reopened = ZoneStore::from_config(&cfg)
            .unwrap()
            .get_zone("tx.test")
            .unwrap();
        assert_eq!(reopened.records, live.records);
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn file_backed_zone_mutations_persist_before_publish() {
        let dir = std::env::temp_dir().join(format!(
            "warren-zone-persist-first-{}-{}",
            std::process::id(),
            warren_observability::events::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let zone_dir = dir.join("zones");
        std::fs::create_dir_all(&zone_dir).unwrap();
        let zone_file = zone_dir.join("persist.test.zone");
        std::fs::write(
            &zone_file,
            "$TTL 300\n@ IN SOA ns1.persist.test. admin.persist.test. 10 3600 600 86400 300\n@ IN NS ns1.persist.test.\nwww IN A 192.0.2.10\n@ IN ANAME target.example.\n",
        )
        .unwrap();
        let tok_file = dir.join("admin.token");
        std::fs::write(&tok_file, "zone-admin-tok\n").unwrap();
        let cfg_path = dir.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": {sock}, "state_dir": {state} }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "api": {{ "tokens": [{{ "name": "admin", "role": "admin", "secret": {{ "file": "admin.token" }} }}] }},
  "zones": [{{
    "name": "persist.test",
    "kind": "primary",
    "file": "zones/persist.test.zone"
  }}]
}}"#,
                sock = json!(dir.join("c.sock")),
                state = json!(dir.join("state")),
            ),
        )
        .unwrap();
        let server = crate::start_server(Config::load(&cfg_path).unwrap(), Some(cfg_path), None)
            .await
            .unwrap();
        let state = AppState::new(server.clone());

        let before = server
            .resolver
            .zones()
            .get_zone("persist.test")
            .expect("zone loaded");
        assert_eq!(before.serial, 10);

        // Even a file-only edit must not clobber a manual change pending reload.
        let manual = "manual 60 IN A 192.0.2.100\n";
        std::fs::write(&zone_file, manual).unwrap();
        let (st, body) = req(
            &state,
            "DELETE",
            "/zones/persist.test/records",
            "zone-admin-tok",
            Some(json!({"name":"www", "rtype":"A"})),
        )
        .await;
        assert_eq!(st, 409, "{body}");
        assert_eq!(std::fs::read_to_string(&zone_file).unwrap(), manual);
        assert_eq!(
            server
                .resolver
                .zones()
                .get_zone("persist.test")
                .unwrap()
                .serial,
            10
        );

        // Replace the zone file with a directory so atomic rename onto `zone_file` fails cleanly.
        std::fs::remove_file(&zone_file).unwrap();
        std::fs::create_dir(&zone_file).unwrap();

        // Record add fails and leaves live zone serial & records unchanged.
        let (st, _) = req(
            &state,
            "POST",
            "/zones/persist.test/records",
            "zone-admin-tok",
            Some(json!({"record": {"name": "api", "rtype": "A", "value": "192.0.2.20"}})),
        )
        .await;
        assert_eq!(st, 500);
        let z = server.resolver.zones().get_zone("persist.test").unwrap();
        assert_eq!(z.serial, 10);
        assert!(
            z.get_rrset(
                &canonical_name(&parse_fqdn("api.persist.test.").unwrap()),
                RecordType::A
            )
            .is_none()
        );

        // ANAME add fails and leaves live zone serial & ANAMEs unchanged.
        let (st, _) = req(
            &state,
            "POST",
            "/zones/persist.test/records",
            "zone-admin-tok",
            Some(json!({"record": {"name": "@", "rtype": "ANAME", "value": "other.example."}})),
        )
        .await;
        assert_eq!(st, 500);
        let z = server.resolver.zones().get_zone("persist.test").unwrap();
        assert_eq!(z.serial, 10);
        assert_eq!(z.anames.get(&z.apex_key).map(Vec::len), Some(1));

        // Record delete fails and leaves live zone serial & www record unchanged.
        let (st, _) = req(
            &state,
            "DELETE",
            "/zones/persist.test/records",
            "zone-admin-tok",
            Some(json!({"name": "www", "rtype": "A"})),
        )
        .await;
        assert_eq!(st, 500);
        let z = server.resolver.zones().get_zone("persist.test").unwrap();
        assert_eq!(z.serial, 10);
        assert!(
            z.get_rrset(
                &canonical_name(&parse_fqdn("www.persist.test.").unwrap()),
                RecordType::A
            )
            .is_some()
        );

        // ANAME delete fails and leaves live zone serial & ANAME unchanged.
        let (st, _) = req(
            &state,
            "DELETE",
            "/zones/persist.test/records",
            "zone-admin-tok",
            Some(json!({"name": "@", "rtype": "ANAME"})),
        )
        .await;
        assert_eq!(st, 500);
        let z = server.resolver.zones().get_zone("persist.test").unwrap();
        assert_eq!(z.serial, 10);
        assert_eq!(z.anames.get(&z.apex_key).map(Vec::len), Some(1));

        // Zone import fails and leaves live zone serial & records unchanged.
        let (st, _) = req(
            &state,
            "POST",
            "/zones/persist.test/import",
            "zone-admin-tok",
            Some(json!({"bind": "$TTL 300\n@ IN SOA ns1.persist.test. admin.persist.test. 99 3600 600 86400 300\n@ IN NS ns1.persist.test.\nnew IN A 192.0.2.99\n", "replace": true})),
        )
        .await;
        assert_eq!(st, 500);
        let z = server.resolver.zones().get_zone("persist.test").unwrap();
        assert_eq!(z.serial, 10);
        assert!(
            z.get_rrset(
                &canonical_name(&parse_fqdn("www.persist.test.").unwrap()),
                RecordType::A
            )
            .is_some()
        );

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
