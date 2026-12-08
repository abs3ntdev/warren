//! Authoritative DNS zone and TSIG management endpoints (`/api/v1/zones`, `/api/v1/tsig`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::edit::{self, Sel};
use super::{ApiError, ApiResponse, ApiResult, AppState, files_hash, modify, ok};
use crate::config::{
    TsigAlgorithm, TsigKeyConfig, ZoneConfig, ZoneKind, ZoneRecordConfig, ZoneSoaConfig,
};
use crate::server::Server;
use crate::zones::bind::{
    format_bind_zone, format_owner, format_rdata, parse_bind_zone, parse_record_config,
};
use crate::zones::dnssec::{self, ZoneDnssecStatus};
use crate::zones::tsig::TsigKeyMeta;
use crate::zones::update::write_zone_file_atomic;
use crate::zones::{
    CanonicalName, ZoneData, ZoneEvent, ZoneSyncStatus, canonical_name, next_serial, parse_fqdn,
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
    crate::cluster::config_hash(&server.resolver.config())
}

fn same_dns_name(a: &str, b: &str) -> bool {
    match (parse_fqdn(a), parse_fqdn(b)) {
        (Ok(na), Ok(nb)) => canonical_name(&na) == canonical_name(&nb),
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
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
    zone.all_records()
        .into_iter()
        .filter(|rec| !is_dnssec_overlay(rec.record_type()))
        .map(|rec| ZoneRecordView {
            name: rec.name.to_string(),
            rtype: rec.record_type().to_string(),
            ttl: rec.ttl,
            value: format_rdata(&rec.data),
        })
        .collect()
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
            let sync = sync_map.get(&z.apex_key.to_string());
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
            }
        })
        .collect()
}

/// Build [`ZoneDetailResp`] for one zone (used by REST API and control socket).
pub fn zone_detail_for_server(server: &Server, name: &str) -> ApiResult<ZoneDetailResp> {
    let resolver = &server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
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
    let sync = resolver
        .zone_sync_status(&zone.apex.to_string())
        .or_else(|| {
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
    let zone = server
        .resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let bind = format_bind_zone(&zone.apex, &zone.all_records());
    Ok(ZoneExportResp {
        zone: zone.apex.to_string(),
        serial: zone.serial,
        bind,
    })
}

/// Trigger an immediate AXFR/IXFR transfer for a secondary zone (used by REST API and control socket).
pub async fn transfer_for_server(server: &Server, name: &str) -> ApiResult<ZoneTransferResp> {
    let resolver = &server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Secondary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?}, expected secondary",
            zone.apex, zone.kind
        )));
    }
    let zname = zone.apex.to_string();
    let state_dir = resolver.config().server.state_dir;
    let tsig = resolver.tsig();
    match crate::zones::transfer::pull_zone(resolver.zones(), &tsig, &zname, &state_dir).await {
        Ok(serial) => {
            resolver.record_zone_sync(&zname, Some(now_unix()), None);
            Ok(ZoneTransferResp { ok: true, serial })
        }
        Err(e) => {
            let msg = format!("{e:#}");
            resolver.record_zone_sync(&zname, None, Some(msg.clone()));
            Err(ApiError::new(502, "transfer_failed", msg))
        }
    }
}

/// Send RFC 1996 NOTIFY messages to all `also_notify` targets (used by REST API and control socket).
pub async fn notify_for_server(server: &Server, name: &str) -> ApiResult<ZoneNotifyResp> {
    let resolver = &server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let tsig = resolver.tsig();
    let results = crate::zones::transfer::send_notify(&zone, &tsig).await;
    if !results.is_empty() {
        resolver.record_zone_notify(&zone.apex.to_string(), now_unix());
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
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let state_dir = resolver.config().server.state_dir;
    dnssec::zone_status(&zone, &state_dir, now_unix()).map_err(ApiError::internal)
}

/// Force immediate DNSSEC signing for a primary zone (used by REST API and control socket).
pub fn dnssec_sign_for_server(server: &Server, name: &str) -> ApiResult<ZoneDnssecStatus> {
    let resolver = &server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be locally DNSSEC-signed",
            zone.apex, zone.kind
        )));
    }
    let zname = zone.apex.to_string();
    let state_dir = resolver.config().server.state_dir;
    let status = dnssec::sign_and_apply(resolver.zones(), &zname, &state_dir, now_unix())
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
    Ok(status)
}

/// Advance a DNSSEC ZSK or KSK rollover, re-sign, and notify secondaries (used by REST API and control socket).
pub fn dnssec_rollover_for_server(
    server: &Server,
    name: &str,
    kind: &str,
) -> ApiResult<ZoneDnssecStatus> {
    let resolver = &server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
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
    let zname = zone.apex.to_string();
    let status = dnssec::sign_and_apply(resolver.zones(), &zname, &state_dir, now_unix())
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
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

pub fn get(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(zone_detail_for_server(&state.server, name)?)
}

pub async fn create(state: &AppState, req: ZoneWriteReq) -> ApiResult<ApiResponse> {
    validate_inline_records(&req.zone)?;
    let zone_val = serde_json::to_value(&req.zone).map_err(|e| ApiError::internal(e.into()))?;
    let name = req.zone.name.clone();
    modify(
        state,
        req.hash.as_deref(),
        &format!("api: zone {name} created"),
        |cur, files, _| {
            if cur.zones.iter().any(|z| same_dns_name(&z.name, &name)) {
                return Err(ApiError::conflict(format!("zone `{name}` already exists")));
            }
            edit::append_element(files, &[], "zones", &zone_val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(zone_detail_for_server(&state.server, &name)?)
}

pub async fn update(state: &AppState, name: &str, req: ZoneWriteReq) -> ApiResult<ApiResponse> {
    validate_inline_records(&req.zone)?;
    let new_name = req.zone.name.clone();
    modify(
        state,
        req.hash.as_deref(),
        &format!("api: zone {name} updated"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let pos = zones
                .iter()
                .position(|z| same_dns_name(&z.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
            if !same_dns_name(&new_name, name)
                && zones
                    .iter()
                    .enumerate()
                    .any(|(i, z)| i != pos && same_dns_name(&z.name, &new_name))
            {
                return Err(ApiError::conflict(format!(
                    "zone `{new_name}` already exists"
                )));
            }
            zones[pos] = req.zone.clone();
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    ok(zone_detail_for_server(&state.server, &new_name)?)
}

pub async fn delete(
    state: &AppState,
    name: &str,
    query: &BTreeMap<String, String>,
) -> ApiResult<ApiResponse> {
    let expect_hash = query.get("hash").map(String::as_str);
    modify(
        state,
        expect_hash,
        &format!("api: zone {name} deleted"),
        |cur, files, _| {
            let matched = cur
                .zones
                .iter()
                .find(|z| same_dns_name(&z.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
            if let Ok((out, _)) = edit::remove_element(
                files,
                &[Sel::Key("zones"), Sel::Named("name", &matched.name)],
            ) {
                return Ok(out);
            }
            let remaining: Vec<ZoneConfig> = cur
                .zones
                .iter()
                .filter(|z| !same_dns_name(&z.name, name))
                .cloned()
                .collect();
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

pub async fn add_record(
    state: &AppState,
    name: &str,
    req: ZoneRecordAddReq,
) -> ApiResult<ApiResponse> {
    let resolver = &state.server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be mutated locally",
            zone.apex, zone.kind
        )));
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

    let zname = zone.apex.to_string();
    if let Some(file_path) = zone.config.file.clone() {
        let updated = {
            let _guard = state.server.sync.write_lock.lock().await;
            let updated = resolver
                .zones()
                .add_record(&zname, parsed)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            write_zone_file_atomic(&file_path, &updated.apex, &updated.all_records())
                .map_err(ApiError::internal)?;
            if updated.config.dnssec.enabled {
                let state_dir = resolver.config().server.state_dir;
                dnssec::sign_and_apply(resolver.zones(), &zname, &state_dir, now_unix())
                    .map_err(ApiError::internal)?;
            }
            updated
        };
        if zone.config.soa.is_some() && state.server.config_path.is_some() {
            let new_serial = updated.serial;
            modify(
                state,
                None,
                &format!("api: zone {name} serial bumped to {new_serial}"),
                |cur, files, _| {
                    let mut zones = cur.zones.clone();
                    if let Some(z) = zones.iter_mut().find(|z| same_dns_name(&z.name, name))
                        && let Some(soa) = z.soa.as_mut()
                    {
                        soa.serial = new_serial;
                    }
                    let val =
                        serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
                    edit::set_section(files, &[], "zones", &val)
                        .map_err(|e| ApiError::bad_request(format!("{e:#}")))
                },
            )
            .await?;
        }
        resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
        return ok(zone_detail_for_server(&state.server, name)?);
    }

    let new_serial = next_serial(zone.serial);
    let live_zone = zone.clone();
    let rec = req.record;
    modify(
        state,
        None,
        &format!("api: zone {name} record added"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let z = zones
                .iter_mut()
                .find(|z| same_dns_name(&z.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
            z.records.push(rec.clone());
            bump_config_soa(z, &live_zone, new_serial);
            let val = serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
            edit::set_section(files, &[], "zones", &val)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))
        },
    )
    .await?;
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
    ok(zone_detail_for_server(&state.server, name)?)
}

pub async fn delete_record(
    state: &AppState,
    name: &str,
    req: ZoneRecordDeleteReq,
) -> ApiResult<ApiResponse> {
    let resolver = &state.server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot be mutated locally",
            zone.apex, zone.kind
        )));
    }
    let target_owner = resolve_owner(&zone.apex, &req.name)
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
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

    let zname = zone.apex.to_string();
    if let Some(file_path) = zone.config.file.clone() {
        let to_delete: Vec<Record> = zone
            .get_rrset(&target_owner, target_rtype)
            .map(|rrs| rrs.iter().filter(|r| matches_rec(r)).cloned().collect())
            .unwrap_or_default();
        if to_delete.is_empty() {
            return Err(ApiError::not_found("no matching record found"));
        }
        let updated = {
            let _guard = state.server.sync.write_lock.lock().await;
            let updated = resolver
                .zones()
                .apply_delta(&zname, to_delete, Vec::new())
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            write_zone_file_atomic(&file_path, &updated.apex, &updated.all_records())
                .map_err(ApiError::internal)?;
            if updated.config.dnssec.enabled {
                let state_dir = resolver.config().server.state_dir;
                dnssec::sign_and_apply(resolver.zones(), &zname, &state_dir, now_unix())
                    .map_err(ApiError::internal)?;
            }
            updated
        };
        if state.server.config_path.is_some()
            && (zone.config.soa.is_some() || !zone.config.records.is_empty())
        {
            let new_serial = updated.serial;
            let apex = zone.apex.clone();
            let default_ttl = zone.config.default_ttl;
            modify(
                state,
                None,
                &format!("api: zone {name} record deleted"),
                |cur, files, _| {
                    let mut zones = cur.zones.clone();
                    if let Some(z) = zones.iter_mut().find(|z| same_dns_name(&z.name, name)) {
                        z.records.retain(|rc| {
                            parse_record_config(&apex, default_ttl, rc)
                                .map(|r| !matches_rec(&r))
                                .unwrap_or(true)
                        });
                        if let Some(soa) = z.soa.as_mut() {
                            soa.serial = new_serial;
                        }
                    }
                    let val =
                        serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
                    edit::set_section(files, &[], "zones", &val)
                        .map_err(|e| ApiError::bad_request(format!("{e:#}")))
                },
            )
            .await?;
        }
        resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
        return ok(zone_detail_for_server(&state.server, name)?);
    }

    let new_serial = next_serial(zone.serial);
    let live_zone = zone.clone();
    let apex = zone.apex.clone();
    let default_ttl = zone.config.default_ttl;
    modify(
        state,
        None,
        &format!("api: zone {name} record deleted"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let z = zones
                .iter_mut()
                .find(|z| same_dns_name(&z.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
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
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
    ok(zone_detail_for_server(&state.server, name)?)
}

pub fn export(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(export_for_server(&state.server, name)?)
}

pub async fn import(state: &AppState, name: &str, req: ZoneImportReq) -> ApiResult<ApiResponse> {
    let resolver = &state.server.resolver;
    let zone = resolver
        .zones()
        .get_zone(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    if zone.kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(format!(
            "zone `{}` is {:?} and cannot import BIND records",
            zone.apex, zone.kind
        )));
    }
    let parsed = parse_bind_zone(&req.bind, &zone.apex, zone.config.default_ttl)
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

    let replace = req.replace.unwrap_or(true);
    let zname = zone.apex.to_string();

    if let Some(file_path) = zone.config.file.clone() {
        let mut final_records = Vec::new();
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
        let new_soa_cfg = match &soa_rec.data {
            RData::SOA(s) => Some(soa_to_config(s, Some(soa_rec.ttl), zone.config.default_ttl)),
            _ => None,
        };
        final_records.push(soa_rec);

        let new_data = ZoneData::from_records(
            zone.apex.clone(),
            ZoneKind::Primary,
            zone.config.clone(),
            Vec::new(),
            final_records,
            Some(now_unix()),
        )
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;

        {
            let _guard = state.server.sync.write_lock.lock().await;
            write_zone_file_atomic(&file_path, &new_data.apex, &new_data.all_records())
                .map_err(ApiError::internal)?;
            resolver.zones().put_zone_data(new_data);
            if zone.config.dnssec.enabled {
                let state_dir = resolver.config().server.state_dir;
                dnssec::sign_and_apply(resolver.zones(), &zname, &state_dir, now_unix())
                    .map_err(ApiError::internal)?;
            }
        }

        if zone.config.soa.is_some()
            && state.server.config_path.is_some()
            && let Some(soa_cfg) = new_soa_cfg
        {
            modify(
                state,
                None,
                &format!("api: zone {name} imported"),
                |cur, files, _| {
                    let mut zones = cur.zones.clone();
                    if let Some(z) = zones.iter_mut().find(|z| same_dns_name(&z.name, name)) {
                        z.soa = Some(soa_cfg.clone());
                    }
                    let val =
                        serde_json::to_value(&zones).map_err(|e| ApiError::internal(e.into()))?;
                    edit::set_section(files, &[], "zones", &val)
                        .map_err(|e| ApiError::bad_request(format!("{e:#}")))
                },
            )
            .await?;
        }
        resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
        return ok(zone_detail_for_server(&state.server, name)?);
    }

    // Config-backed primary zone: convert records to ZoneRecordConfig + ZoneSoaConfig.
    let new_record_cfgs: Vec<ZoneRecordConfig> = imported_records
        .iter()
        .map(|rec| ZoneRecordConfig {
            name: format_owner(&rec.name, &zone.apex),
            rtype: rec.record_type().to_string(),
            ttl: (rec.ttl != zone.config.default_ttl).then_some(rec.ttl),
            value: format_rdata(&rec.data),
        })
        .collect();
    let imported_soa_cfg = imported_soa.and_then(|rec| match &rec.data {
        RData::SOA(s) => Some(soa_to_config(s, Some(rec.ttl), zone.config.default_ttl)),
        _ => None,
    });
    let live_zone = zone.clone();
    let bumped_serial = next_serial(zone.serial);

    modify(
        state,
        None,
        &format!("api: zone {name} imported"),
        |cur, files, _| {
            let mut zones = cur.zones.clone();
            let z = zones
                .iter_mut()
                .find(|z| same_dns_name(&z.name, name))
                .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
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
    resolver.emit_zone_event(ZoneEvent::NotifySecondaries(zname));
    ok(zone_detail_for_server(&state.server, name)?)
}

pub async fn transfer(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(transfer_for_server(&state.server, name).await?)
}

pub async fn notify(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(notify_for_server(&state.server, name).await?)
}

pub fn dnssec_status(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(dnssec_status_for_server(&state.server, name)?)
}

pub fn dnssec_sign(state: &AppState, name: &str) -> ApiResult<ApiResponse> {
    ok(dnssec_sign_for_server(&state.server, name)?)
}

pub fn dnssec_rollover(
    state: &AppState,
    name: &str,
    req: DnssecRolloverReq,
) -> ApiResult<ApiResponse> {
    ok(dnssec_rollover_for_server(&state.server, name, &req.kind)?)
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
    use crate::api::{ApiRequest, handle};
    use crate::config::Config;

    const ADMIN: &str = "zones-admin-tok";
    const READER: &str = "zones-read-tok";

    async fn start_zones_server(extra_json: &str) -> (PathBuf, Arc<Server>, Arc<AppState>) {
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
        let cfg = Config::load(&cfg_path).unwrap();
        let server = Server::start(cfg, Some(cfg_path)).await.unwrap();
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
            crate::plugins::bg::now_ms()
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

        let server = Server::start(Config::load(&cfg_path).unwrap(), Some(cfg_path))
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
}
