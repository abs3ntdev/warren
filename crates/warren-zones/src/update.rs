//! RFC 2136 Dynamic DNS UPDATE processing.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::tsig::TsigError;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordData, RecordType, SerialNumber};
use sha2::{Digest as _, Sha256};
use tracing::{debug, error};

use crate::bind::format_bind_zone;
use crate::tsig::{
    TsigStore, TsigVerifyOutcome, VerifiedTsig, acl_allows, attach_tsig_error, sign_response,
    verify_message,
};
use crate::{CanonicalName, ZoneData, ZoneStore, canonical_name};
use warren_config::{ZoneConfig, ZoneKind};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

const PRIMARY_SNAPSHOT: &str =
    "; Warren primary snapshot v1: inline SOA and records already incorporated";
const SEED_HASH: &str = "; Warren inline seed sha256: ";

fn seed_hash(cfg: &ZoneConfig) -> Result<String> {
    let seed = serde_json::to_vec(&(&cfg.soa, &cfg.records))?;
    Ok(hex::encode(Sha256::digest(seed)))
}

/// A snapshot owns even absent records. Detect edits to the seeds rather than
/// silently ignoring them or replaying previously deleted data.
pub(crate) fn is_primary_snapshot(text: &str, cfg: &ZoneConfig) -> Result<bool> {
    let mut lines = text.lines();
    if lines.next() != Some(PRIMARY_SNAPSHOT) {
        return Ok(false);
    }
    if cfg.soa.is_some() || !cfg.records.is_empty() {
        if let Some(hash) = lines.next().and_then(|s| s.strip_prefix(SEED_HASH)) {
            anyhow::ensure!(
                hash == seed_hash(cfg)?,
                "{}: inline SOA or records changed after the primary snapshot; restore or remove the seeds and edit the zone file instead",
                cfg.name
            );
        } else {
            tracing::warn!(zone = %cfg.name, "primary snapshot has no seed hash; ignoring inline SOA and records");
        }
    }
    Ok(true)
}

/// Persist a complete primary snapshot and record the digest of the exact bytes written.
pub fn persist_primary(zone: &mut ZoneData) -> Result<()> {
    let path = zone
        .config
        .file
        .as_deref()
        .context("primary has no zone file")?;
    let mut content =
        crate::bind::format_bind_zone_with_anames(&zone.apex, &zone.all_records(), &zone.anames);
    if zone.config.soa.is_some() || !zone.config.records.is_empty() {
        let hash = seed_hash(&zone.config)?;
        content.insert_str(0, &format!("{PRIMARY_SNAPSHOT}\n{SEED_HASH}{hash}\n"));
    }
    write_zone_file_content_atomic(path, &content)?;
    zone.source_file_hash = Some(Sha256::digest(content.as_bytes()).into());
    Ok(())
}

/// Result of processing an RFC 2136 DNS `UPDATE` request.
#[derive(Debug, Clone)]
pub struct UpdateOutcome {
    /// Wire-encoded DNS response (TSIG-signed when the request carried a verified TSIG).
    pub wire: Vec<u8>,
    /// Canonical zone apex name if the request targeted a known authoritative zone.
    pub zone: Option<String>,
    /// Zone SOA serial after applying the update (present on `NOERROR`).
    pub new_serial: Option<u32>,
    /// DNS response code returned to the client.
    pub rcode: ResponseCode,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Handle an RFC 2136 `OpCode::Update` DNS message against `zones` and `tsig`.
pub fn handle_update(
    zones: &ZoneStore,
    tsig: &TsigStore,
    client: IpAddr,
    raw_wire: &[u8],
    req: &Message,
) -> UpdateOutcome {
    let now = now_unix();

    // 1. Verify TSIG before inspecting authorization or mutating state.
    let verified = match verify_message(tsig, raw_wire, req, now) {
        TsigVerifyOutcome::Unsigned => None,
        TsigVerifyOutcome::Verified(v) => Some(v),
        TsigVerifyOutcome::Invalid {
            rcode,
            tsig_error,
            detail,
        } => {
            debug!(%client, %detail, "UPDATE TSIG verification failed");
            let mut resp = Message::response(req.id, OpCode::Update);
            resp.metadata.response_code = rcode;
            attach_tsig_error(&mut resp, req, tsig_error, now);
            return UpdateOutcome {
                wire: resp.to_vec().unwrap_or_default(),
                zone: None,
                new_serial: None,
                rcode,
            };
        }
    };

    // 1b. Reject replayed TSIG-signed UPDATE packets within the server fudge window.
    if let Some(ref v) = verified
        && !zones
            .update_replay_cache()
            .check_and_record(&v.key_name, &v.request_mac, now)
    {
        debug!(%client, key = %v.key_name, "UPDATE TSIG replay detected");
        let mut resp = Message::response(req.id, OpCode::Update);
        resp.metadata.response_code = ResponseCode::NotAuth;
        attach_tsig_error(&mut resp, req, Some(u16::from(TsigError::BadTime)), now);
        return UpdateOutcome {
            wire: resp.to_vec().unwrap_or_default(),
            zone: None,
            new_serial: None,
            rcode: ResponseCode::NotAuth,
        };
    }

    // 2. Validate Zone section (RFC 2136 §2.3 / §3.1): exactly 1 SOA question.
    if req.queries.len() != 1 || req.queries[0].query_type() != RecordType::SOA {
        return build_outcome(
            req,
            ResponseCode::FormErr,
            None,
            None,
            verified.as_ref(),
            now,
        );
    }
    let zquery = &req.queries[0];
    let zclass = zquery.query_class();

    // 3-8. Hold `ZoneStore::write_lock` across the entire RFC 2136 transaction:
    // read latest zone -> ACL -> prerequisites -> prescan -> apply ops -> bump serial ->
    // atomically persist BIND file (when file-backed) BEFORE publishing into `ZoneStore`.
    enum UpdateTxError {
        Rcode {
            rcode: ResponseCode,
            zone_name: Option<String>,
        },
        PersistFailed {
            zone_name: String,
            path: std::path::PathBuf,
            err: anyhow::Error,
        },
    }

    let tx_res = zones.mutate_zone_by_name_with_persist(
        zquery.name(),
        |maybe_zone| {
            // 3. Look up enabled Primary zone matching the Zone section.
            let Some(zone) = maybe_zone else {
                return Err(UpdateTxError::Rcode {
                    rcode: ResponseCode::NotAuth,
                    zone_name: None,
                });
            };
            if !zone.config.enabled || zone.kind != ZoneKind::Primary || zclass != DNSClass::IN {
                return Err(UpdateTxError::Rcode {
                    rcode: ResponseCode::NotAuth,
                    zone_name: None,
                });
            }
            let zone_name = zone.apex.to_string();

            // 4. Enforce `allow_update` ACL (deny by default).
            if !acl_allows(&zone.config.allow_update, client, verified.as_ref()) {
                return Err(UpdateTxError::Rcode {
                    rcode: ResponseCode::Refused,
                    zone_name: Some(zone_name),
                });
            }

            // 5. Evaluate ALL Prerequisites (`req.answers`) atomically before any mutation.
            if let Err(rcode) = check_prerequisites(zone, zclass, &req.answers) {
                return Err(UpdateTxError::Rcode {
                    rcode,
                    zone_name: Some(zone_name),
                });
            }

            // 6. Prescan ALL Update records (`req.authorities`) before mutating.
            if let Err(rcode) = prescan_updates(zone, zclass, &req.authorities) {
                return Err(UpdateTxError::Rcode {
                    rcode,
                    zone_name: Some(zone_name),
                });
            }

            // 7. Apply mutations atomically to a cloned record set and compute net delta.
            let mut working = zone.records.clone();
            let mut explicit_soa: Option<Record> = None;
            apply_update_ops(
                zone,
                zclass,
                &req.authorities,
                &mut working,
                &mut explicit_soa,
            );

            let (deleted, mut added) = diff_record_maps(&zone.apex_key, &zone.records, &working);
            if let Some(soa_rec) = explicit_soa {
                added.push(soa_rec);
            }

            let mut next_zone = zone.clone();
            let changed = match next_zone.apply_delta_in_place(deleted, added) {
                Ok(c) => c,
                Err(e) => {
                    error!(zone = %zone_name, error = %e, "failed to apply UPDATE delta");
                    return Err(UpdateTxError::Rcode {
                        rcode: ResponseCode::ServFail,
                        zone_name: Some(zone_name),
                    });
                }
            };

            if !changed {
                return Ok((None, (zone_name, zone.serial)));
            }

            if let Some(path) = next_zone.config.file.clone() {
                persist_primary(&mut next_zone).map_err(|err| UpdateTxError::PersistFailed {
                    zone_name: next_zone.apex.to_string(),
                    path,
                    err,
                })?;
            }
            let new_serial = next_zone.serial;
            Ok((Some(next_zone), (zone_name, new_serial)))
        },
        |_| Ok(()),
    );

    match tx_res {
        Ok((_, (zone_name, serial))) => build_outcome(
            req,
            ResponseCode::NoError,
            Some(zone_name),
            Some(serial),
            verified.as_ref(),
            now,
        ),
        Err(UpdateTxError::Rcode { rcode, zone_name }) => {
            build_outcome(req, rcode, zone_name, None, verified.as_ref(), now)
        }
        Err(UpdateTxError::PersistFailed {
            zone_name,
            path,
            err,
        }) => {
            error!(
                zone = %zone_name,
                path = %path.display(),
                error = %err,
                "failed to persist updated BIND zone file"
            );
            build_outcome(
                req,
                ResponseCode::ServFail,
                Some(zone_name),
                None,
                verified.as_ref(),
                now,
            )
        }
    }
}

fn build_outcome(
    req: &Message,
    rcode: ResponseCode,
    zone: Option<String>,
    new_serial: Option<u32>,
    verified: Option<&VerifiedTsig>,
    now: u64,
) -> UpdateOutcome {
    let mut resp = Message::response(req.id, OpCode::Update);
    resp.metadata.response_code = rcode;

    let wire = match verified {
        Some(v) => sign_response(&v.key, &resp, &v.request_mac, now)
            .unwrap_or_else(|_| resp.to_vec().unwrap_or_default()),
        None => resp.to_vec().unwrap_or_default(),
    };

    UpdateOutcome {
        wire,
        zone,
        new_serial,
        rcode,
    }
}

/// RFC 2136 §2.4 & §3.2 prerequisite evaluation.
fn check_prerequisites(
    zone: &ZoneData,
    zclass: DNSClass,
    prereqs: &[Record],
) -> Result<(), ResponseCode> {
    let mut value_dependent: BTreeMap<(CanonicalName, RecordType), Vec<Record>> = BTreeMap::new();

    for pr in prereqs {
        let owner = canonical_name(&pr.name);
        if !zone.apex_key.zone_of(&owner) {
            return Err(ResponseCode::NotZone);
        }

        let rtype = pr.record_type();
        let empty_rdata = pr.data.is_update();

        match pr.dns_class {
            DNSClass::ANY => {
                if !empty_rdata || pr.ttl != 0 {
                    return Err(ResponseCode::FormErr);
                }
                if rtype == RecordType::ANY {
                    // RFC 2136 §2.4.4: Name is in use.
                    if !zone.owner_exists(&owner) {
                        return Err(ResponseCode::NXDomain);
                    }
                } else {
                    // RFC 2136 §2.4.1: RRset exists (value independent).
                    if zone.get_rrset(&owner, rtype).is_none() {
                        return Err(ResponseCode::NXRRSet);
                    }
                }
            }
            DNSClass::NONE => {
                if !empty_rdata || pr.ttl != 0 {
                    return Err(ResponseCode::FormErr);
                }
                if rtype == RecordType::ANY {
                    // RFC 2136 §2.4.5: Name is not in use.
                    if zone.owner_exists(&owner) {
                        return Err(ResponseCode::YXDomain);
                    }
                } else {
                    // RFC 2136 §2.4.3: RRset does not exist.
                    if zone.get_rrset(&owner, rtype).is_some() {
                        return Err(ResponseCode::YXRRSet);
                    }
                }
            }
            cls if cls == zclass => {
                if empty_rdata || rtype == RecordType::ANY || pr.ttl != 0 {
                    return Err(ResponseCode::FormErr);
                }
                // RFC 2136 §2.4.2 & §3.2.5: collect exact RRset match prerequisites.
                let mut normalized = pr.clone();
                normalized.name.set_fqdn(true);
                let set = value_dependent.entry((owner, rtype)).or_default();
                if !set.iter().any(|existing| existing == &normalized) {
                    set.push(normalized);
                }
            }
            _ => return Err(ResponseCode::FormErr),
        }
    }

    // Verify all value-dependent prerequisites match the zone's RRsets exactly.
    for ((owner, rtype), expected) in value_dependent {
        let Some(actual) = zone.get_rrset(&owner, rtype) else {
            return Err(ResponseCode::NXRRSet);
        };
        if actual.len() != expected.len() {
            return Err(ResponseCode::NXRRSet);
        }
        let all_match = expected
            .iter()
            .all(|exp| actual.iter().any(|act| act == exp));
        if !all_match {
            return Err(ResponseCode::NXRRSet);
        }
    }

    Ok(())
}

/// RFC 2136 §3.4.1 update section prescan.
fn prescan_updates(
    zone: &ZoneData,
    zclass: DNSClass,
    updates: &[Record],
) -> Result<(), ResponseCode> {
    for rec in updates {
        let owner = canonical_name(&rec.name);
        if !zone.apex_key.zone_of(&owner) {
            return Err(ResponseCode::NotZone);
        }

        let rtype = rec.record_type();
        let empty_rdata = rec.data.is_update();

        match rec.dns_class {
            cls if cls == zclass => {
                if empty_rdata || is_meta_or_qtype(rtype) {
                    return Err(ResponseCode::FormErr);
                }
            }
            DNSClass::ANY => {
                if !empty_rdata || rec.ttl != 0 {
                    return Err(ResponseCode::FormErr);
                }
                if rtype != RecordType::ANY && is_meta_or_qtype(rtype) {
                    return Err(ResponseCode::FormErr);
                }
            }
            DNSClass::NONE => {
                if empty_rdata || rec.ttl != 0 || is_meta_or_qtype(rtype) {
                    return Err(ResponseCode::FormErr);
                }
            }
            _ => return Err(ResponseCode::FormErr),
        }
    }

    Ok(())
}

fn is_meta_or_qtype(rt: RecordType) -> bool {
    matches!(
        rt,
        RecordType::ANY | RecordType::AXFR | RecordType::IXFR | RecordType::OPT | RecordType::TSIG
    )
}

/// Apply RFC 2136 §3.4.2 update operations to a cloned record map.
fn apply_update_ops(
    zone: &ZoneData,
    zclass: DNSClass,
    updates: &[Record],
    working: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    explicit_soa: &mut Option<Record>,
) {
    let mut current_soa_serial = zone.serial;

    for raw in updates {
        let mut rec = raw.clone();
        rec.name.set_fqdn(true);
        let owner = canonical_name(&rec.name);
        let rtype = rec.record_type();
        let is_apex = owner == zone.apex_key;

        match rec.dns_class {
            // RFC 2136 §3.4.2.2: Add to an RRset.
            cls if cls == zclass => {
                if rtype == RecordType::SOA {
                    // Only apex SOA updates with a strictly higher RFC 1982 serial are applied.
                    if is_apex
                        && let RData::SOA(new_soa) = &rec.data
                        && SerialNumber::from(new_soa.serial)
                            > SerialNumber::from(current_soa_serial)
                    {
                        current_soa_serial = new_soa.serial;
                        *explicit_soa = Some(rec.clone());
                        let rrset = working
                            .entry(owner)
                            .or_default()
                            .entry(RecordType::SOA)
                            .or_default();
                        rrset.clear();
                        rrset.push(rec);
                    }
                    continue;
                }

                if rtype == RecordType::CNAME {
                    // RFC 2136 §3.4.2.2: ignore CNAME add if any non-CNAME RRset exists at owner;
                    // otherwise replace any existing CNAME.
                    if has_non_cname_rrsets(working, &owner) {
                        continue;
                    }
                    let rrset = working
                        .entry(owner)
                        .or_default()
                        .entry(RecordType::CNAME)
                        .or_default();
                    rrset.clear();
                    rrset.push(rec);
                    continue;
                }

                // RFC 2136 §3.4.2.2: ignore non-CNAME add if a CNAME already exists at owner
                // (except DNSSEC metadata types).
                if !matches!(rtype, RecordType::RRSIG | RecordType::NSEC)
                    && has_cname_rrset(working, &owner)
                {
                    continue;
                }

                let rrset = working.entry(owner).or_default().entry(rtype).or_default();
                if let Some(existing) = rrset.iter_mut().find(|r| *r == &rec) {
                    existing.ttl = rec.ttl;
                } else {
                    rrset.push(rec);
                }
            }

            // RFC 2136 §3.4.2.3: Delete all RRsets from a name, or delete an RRset.
            DNSClass::ANY => {
                if rtype == RecordType::ANY {
                    if is_apex {
                        if let Some(by_type) = working.get_mut(&owner) {
                            by_type.retain(|rt, _| matches!(rt, RecordType::SOA | RecordType::NS));
                            if by_type.is_empty() {
                                working.remove(&owner);
                            }
                        }
                    } else {
                        working.remove(&owner);
                    }
                } else {
                    if is_apex && matches!(rtype, RecordType::SOA | RecordType::NS) {
                        // RFC 2136 §3.4.2.3: never delete apex SOA or entire apex NS RRset.
                        continue;
                    }
                    if let Some(by_type) = working.get_mut(&owner) {
                        by_type.remove(&rtype);
                        if by_type.is_empty() {
                            working.remove(&owner);
                        }
                    }
                }
            }

            // RFC 2136 §3.4.2.4: Delete a specific RR from an RRset.
            DNSClass::NONE => {
                if is_apex && rtype == RecordType::SOA {
                    continue;
                }
                if let Some(by_type) = working.get_mut(&owner) {
                    if let Some(rrset) = by_type.get_mut(&rtype) {
                        if is_apex && rtype == RecordType::NS {
                            // Never delete the last apex NS record.
                            if let Some(pos) = rrset.iter().position(|stored| {
                                stored.record_type() == rtype && stored.data == rec.data
                            }) && rrset.len() > 1
                            {
                                rrset.remove(pos);
                            }
                        } else {
                            rrset.retain(|stored| {
                                !(stored.record_type() == rtype && stored.data == rec.data)
                            });
                        }
                        if rrset.is_empty() {
                            by_type.remove(&rtype);
                        }
                    }
                    if by_type.is_empty() {
                        working.remove(&owner);
                    }
                }
            }

            _ => {}
        }
    }
}

fn has_cname_rrset(
    map: &BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: &CanonicalName,
) -> bool {
    map.get(owner)
        .and_then(|by_type| by_type.get(&RecordType::CNAME))
        .is_some_and(|v| !v.is_empty())
}

fn has_non_cname_rrsets(
    map: &BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: &CanonicalName,
) -> bool {
    map.get(owner).is_some_and(|by_type| {
        by_type.iter().any(|(rt, v)| {
            !v.is_empty() && !matches!(rt, RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC)
        })
    })
}

/// Diff two zone record maps (excluding apex SOA, which is handled via `explicit_soa` or
/// auto-increment in `ZoneStore::apply_delta`) into `(deleted, added)`.
fn diff_record_maps(
    apex_key: &CanonicalName,
    old_map: &BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    new_map: &BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
) -> (Vec<Record>, Vec<Record>) {
    let mut deleted = Vec::new();
    let mut added = Vec::new();

    for (owner, old_by_type) in old_map {
        for (rtype, old_rrset) in old_by_type {
            if owner == apex_key && *rtype == RecordType::SOA {
                continue;
            }
            let new_rrset = new_map
                .get(owner)
                .and_then(|m| m.get(rtype))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for old_rec in old_rrset {
                if !new_rrset.iter().any(|nr| nr == old_rec) {
                    deleted.push(old_rec.clone());
                }
            }
        }
    }

    for (owner, new_by_type) in new_map {
        for (rtype, new_rrset) in new_by_type {
            if owner == apex_key && *rtype == RecordType::SOA {
                continue;
            }
            let old_rrset = old_map
                .get(owner)
                .and_then(|m| m.get(rtype))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for new_rec in new_rrset {
                match old_rrset.iter().find(|or| *or == new_rec) {
                    None => added.push(new_rec.clone()),
                    Some(old_rec) if old_rec.ttl != new_rec.ttl => added.push(new_rec.clone()),
                    Some(_) => {}
                }
            }
        }
    }

    (deleted, added)
}

/// Atomically persist `records` in deterministic BIND master zone format to `path` via temp + rename.
pub fn write_zone_file_atomic(path: &Path, apex: &Name, records: &[Record]) -> Result<()> {
    write_zone_file_content_atomic(path, &format_bind_zone(apex, records))
}

/// Atomically persist `records` and `anames` in deterministic BIND master zone format to `path`.
pub fn write_zone_file_with_anames_atomic(
    path: &Path,
    apex: &Name,
    records: &[Record],
    anames: &BTreeMap<CanonicalName, Vec<crate::AnameTarget>>,
) -> Result<()> {
    let content = crate::bind::format_bind_zone_with_anames(apex, records, anames);
    write_zone_file_content_atomic(path, &content)
}

/// Atomically replace a zone file or restore its previous contents.
pub fn write_zone_file_content_atomic(path: &Path, content: &str) -> Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating zone file parent directory {}", parent.display()))?;
    }

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("zone");
    let tmp_name = format!(".{file_name}.{}.{nanos}.{seq}.tmp", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e)
            .with_context(|| format!("writing temporary zone file {}", tmp_path.display()));
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "renaming temporary zone file {} to {}",
                tmp_path.display(),
                path.display()
            )
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::{A, CNAME, NS, SOA, TXT};

    use crate::tsig::{sign_request, verify_chained_message};
    use warren_config::{
        Config, TsigAlgorithm, TsigKeyConfig, ZoneAclEntry, ZoneConfig, ZoneRecordConfig,
        ZoneSoaConfig,
    };

    fn make_zone_store(
        allow_update: Vec<ZoneAclEntry>,
        file: Option<std::path::PathBuf>,
    ) -> ZoneStore {
        let mut cfg = Config::default();
        cfg.zones.push(ZoneConfig {
            name: "example.com.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            default_ttl: 3600,
            file,
            soa: Some(ZoneSoaConfig {
                mname: "ns1.example.com.".into(),
                rname: "hostmaster.example.com.".into(),
                serial: 10,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
                ttl: Some(3600),
            }),
            records: vec![
                ZoneRecordConfig {
                    name: "@".into(),
                    rtype: "NS".into(),
                    ttl: Some(3600),
                    value: "ns1.example.com.".into(),
                },
                ZoneRecordConfig {
                    name: "@".into(),
                    rtype: "NS".into(),
                    ttl: Some(3600),
                    value: "ns2.example.com.".into(),
                },
                ZoneRecordConfig {
                    name: "www".into(),
                    rtype: "A".into(),
                    ttl: Some(300),
                    value: "192.0.2.1".into(),
                },
                ZoneRecordConfig {
                    name: "www".into(),
                    rtype: "A".into(),
                    ttl: Some(300),
                    value: "192.0.2.2".into(),
                },
                ZoneRecordConfig {
                    name: "www".into(),
                    rtype: "TXT".into(),
                    ttl: Some(300),
                    value: "\"hello\"".into(),
                },
                ZoneRecordConfig {
                    name: "alias".into(),
                    rtype: "CNAME".into(),
                    ttl: Some(300),
                    value: "www.example.com.".into(),
                },
            ],
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update,
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        ZoneStore::from_config(&cfg).unwrap()
    }

    fn update_msg(id: u16, zone: &str) -> Message {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Update);
        msg.add_query(Query::query(
            Name::from_ascii(zone).unwrap(),
            RecordType::SOA,
        ));
        msg
    }

    fn prereq_update0(name: &str, class: DNSClass, rtype: RecordType) -> Record {
        let mut r = Record::update0(Name::from_ascii(name).unwrap(), 0, rtype);
        r.dns_class = class;
        r
    }

    fn a_rec(name: &str, ttl: u32, ip: Ipv4Addr) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), ttl, RData::A(A(ip)))
    }

    fn run_unsigned(store: &ZoneStore, client: IpAddr, msg: &Message) -> UpdateOutcome {
        let wire = msg.to_vec().unwrap();
        let parsed = Message::from_vec(&wire).unwrap();
        handle_update(store, &TsigStore::default(), client, &wire, &parsed)
    }

    #[test]
    fn unauthorized_client_is_refused() {
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            None,
        );
        let mut msg = update_msg(1, "example.com.");
        msg.add_authority(a_rec("new.example.com.", 60, Ipv4Addr::new(192, 0, 2, 50)));

        let out = run_unsigned(&store, "198.51.100.9".parse().unwrap(), &msg);
        assert_eq!(out.rcode, ResponseCode::Refused);
        assert_eq!(out.new_serial, None);
        assert_eq!(store.get_zone("example.com.").unwrap().serial, 10);
    }

    #[test]
    fn add_delete_rr_delete_rrset_and_delete_owner_preserving_apex() {
        let client: IpAddr = "192.0.2.10".parse().unwrap();
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            None,
        );

        // 1. Add a new A record -> serial bumps 10 -> 11 and IXFR delta is recorded.
        let mut msg = update_msg(10, "example.com.");
        msg.add_authority(a_rec("api.example.com.", 120, Ipv4Addr::new(192, 0, 2, 42)));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(11));

        let z = store.get_zone("example.com.").unwrap();
        assert_eq!(z.serial, 11);
        assert_eq!(z.journal.len(), 1);
        assert_eq!(z.journal[0].from_serial, 10);
        assert_eq!(z.journal[0].to_serial, 11);
        assert_eq!(z.journal[0].added.len(), 1);
        assert!(z.journal[0].deleted.is_empty());

        // 2. Delete a specific RR (class=NONE) from www A RRset (leaving 192.0.2.2).
        let mut msg = update_msg(11, "example.com.");
        let mut del_one = a_rec("www.example.com.", 0, Ipv4Addr::new(192, 0, 2, 1));
        del_one.dns_class = DNSClass::NONE;
        msg.add_authority(del_one);
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(12));
        let z = store.get_zone("example.com.").unwrap();
        let www_a = z
            .get_rrset(
                &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                RecordType::A,
            )
            .unwrap();
        assert_eq!(www_a.len(), 1);
        assert_eq!(www_a[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 2))));

        // 3. Delete entire RRset (class=ANY, rtype=TXT) at www.
        let mut msg = update_msg(12, "example.com.");
        msg.add_authority(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::TXT,
        ));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        let z = store.get_zone("example.com.").unwrap();
        assert!(
            z.get_rrset(
                &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                RecordType::TXT
            )
            .is_none()
        );
        assert!(
            z.get_rrset(
                &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                RecordType::A
            )
            .is_some()
        );

        // 4. Delete all RRsets at non-apex owner `www` (class=ANY, rtype=ANY).
        let mut msg = update_msg(13, "example.com.");
        msg.add_authority(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::ANY,
        ));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        let z = store.get_zone("example.com.").unwrap();
        assert!(!z.owner_exists(&canonical_name(
            &Name::from_ascii("www.example.com.").unwrap()
        )));

        // 5. Attempt to delete ALL at apex AND delete apex SOA AND delete last apex NS.
        // First add an A record at apex, then delete ANY at apex: A is deleted, SOA & NS preserved.
        let mut msg = update_msg(14, "example.com.");
        msg.add_authority(a_rec("example.com.", 60, Ipv4Addr::new(192, 0, 2, 99)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NoError
        );

        let mut msg = update_msg(15, "example.com.");
        msg.add_authority(prereq_update0(
            "example.com.",
            DNSClass::ANY,
            RecordType::ANY,
        ));
        // Also try deleting both apex NS records individually: ns1 deleted, ns2 preserved as last NS!
        let mut del_ns1 = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            0,
            RData::NS(NS(Name::from_ascii("ns1.example.com.").unwrap())),
        );
        del_ns1.dns_class = DNSClass::NONE;
        let mut del_ns2 = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            0,
            RData::NS(NS(Name::from_ascii("ns2.example.com.").unwrap())),
        );
        del_ns2.dns_class = DNSClass::NONE;
        msg.add_authority(del_ns1);
        msg.add_authority(del_ns2);
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);

        let z = store.get_zone("example.com.").unwrap();
        assert!(z.soa_record().is_some(), "apex SOA must be preserved");
        assert!(z.get_rrset(&z.apex_key, RecordType::A).is_none());
        let apex_ns = z.get_rrset(&z.apex_key, RecordType::NS).unwrap();
        assert_eq!(apex_ns.len(), 1, "last apex NS must be preserved");
        assert_eq!(
            apex_ns[0].data,
            RData::NS(NS(Name::from_ascii("ns2.example.com.").unwrap()))
        );
    }

    #[test]
    fn all_five_rfc2136_prerequisite_checks() {
        let client: IpAddr = "192.0.2.10".parse().unwrap();
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            None,
        );

        // 1. Name in use (ANY/ANY): missing name -> NXDOMAIN.
        let mut msg = update_msg(1, "example.com.");
        msg.add_answer(prereq_update0(
            "ghost.example.com.",
            DNSClass::ANY,
            RecordType::ANY,
        ));
        msg.add_authority(a_rec("ghost.example.com.", 60, Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NXDomain
        );

        // 2. Name not in use (NONE/ANY): existing name -> YXDOMAIN.
        let mut msg = update_msg(2, "example.com.");
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::NONE,
            RecordType::ANY,
        ));
        msg.add_authority(a_rec("www.example.com.", 60, Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::YXDomain
        );

        // 3. RRset exists (ANY/type): missing type -> NXRRSET.
        let mut msg = update_msg(3, "example.com.");
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::AAAA,
        ));
        msg.add_authority(a_rec("new.example.com.", 60, Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NXRRSet
        );

        // 4. RRset does not exist (NONE/type): existing type -> YXRRSET.
        let mut msg = update_msg(4, "example.com.");
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::NONE,
            RecordType::A,
        ));
        msg.add_authority(a_rec("new.example.com.", 60, Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::YXRRSet
        );

        // 5a. Value-dependent exact RRset match: partial RRset fails with NXRRSET.
        let mut msg = update_msg(5, "example.com.");
        msg.add_answer(a_rec("www.example.com.", 0, Ipv4Addr::new(192, 0, 2, 1)));
        msg.add_authority(a_rec("new.example.com.", 60, Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NXRRSet
        );

        // 5b. Value-dependent exact RRset match: complete RRset (any order) succeeds!
        let mut msg = update_msg(6, "example.com.");
        msg.add_answer(a_rec("www.example.com.", 0, Ipv4Addr::new(192, 0, 2, 2)));
        msg.add_answer(a_rec("www.example.com.", 0, Ipv4Addr::new(192, 0, 2, 1)));
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::ANY,
        ));
        msg.add_answer(prereq_update0(
            "new.example.com.",
            DNSClass::NONE,
            RecordType::ANY,
        ));
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::TXT,
        ));
        msg.add_answer(prereq_update0(
            "www.example.com.",
            DNSClass::NONE,
            RecordType::AAAA,
        ));
        msg.add_authority(a_rec("new.example.com.", 60, Ipv4Addr::new(192, 0, 2, 77)));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(11));

        // Verify none of the failed prerequisites mutated the zone prior to #6.
        let z = store.get_zone("example.com.").unwrap();
        assert_eq!(z.journal.len(), 1);
        assert!(
            z.get_rrset(
                &canonical_name(&Name::from_ascii("new.example.com.").unwrap()),
                RecordType::A
            )
            .is_some()
        );
    }

    #[test]
    fn cname_rules_notzone_and_explicit_soa_serial() {
        let client: IpAddr = "192.0.2.10".parse().unwrap();
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            None,
        );

        // Out-of-zone record -> NOTZONE.
        let mut msg = update_msg(20, "example.com.");
        msg.add_authority(a_rec("evil.other.org.", 60, Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NotZone
        );

        // Replacing existing CNAME replaces it; adding CNAME where A exists is ignored.
        let mut msg = update_msg(21, "example.com.");
        msg.add_authority(Record::from_rdata(
            Name::from_ascii("alias.example.com.").unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii("target.example.com.").unwrap())),
        ));
        msg.add_authority(Record::from_rdata(
            Name::from_ascii("www.example.com.").unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii("ignored.example.com.").unwrap())),
        ));
        assert_eq!(
            run_unsigned(&store, client, &msg).rcode,
            ResponseCode::NoError
        );
        let z = store.get_zone("example.com.").unwrap();
        let alias_cname = z
            .get_rrset(
                &canonical_name(&Name::from_ascii("alias.example.com.").unwrap()),
                RecordType::CNAME,
            )
            .unwrap();
        assert_eq!(alias_cname.len(), 1);
        assert_eq!(
            alias_cname[0].data,
            RData::CNAME(CNAME(Name::from_ascii("target.example.com.").unwrap()))
        );
        assert!(
            z.get_rrset(
                &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                RecordType::CNAME
            )
            .is_none()
        );

        // Explicit SOA update with higher serial replaces SOA with exact serial (200);
        // lower serial (50) is ignored.
        let mut msg = update_msg(22, "example.com.");
        msg.add_authority(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            3600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("hostmaster.example.com.").unwrap(),
                200,
                3600,
                600,
                604800,
                300,
            )),
        ));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(200));

        let mut msg = update_msg(23, "example.com.");
        msg.add_authority(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            3600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("hostmaster.example.com.").unwrap(),
                50,
                3600,
                600,
                604800,
                300,
            )),
        ));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(200));
    }

    #[test]
    fn tsig_authenticated_update_signs_response_and_persists_bind_file() {
        let dir = std::env::temp_dir().join(format!(
            "warren-update-test-{}-{}",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_file = dir.join("example.com.zone");
        std::fs::write(
            &zone_file,
            "$ORIGIN example.com.\n@ 3600 IN NS ns1.example.com.\n",
        )
        .unwrap();

        let tsig = TsigStore::from_config(&[TsigKeyConfig {
            name: "ddns.example.com.".into(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: Some(BASE64_STANDARD.encode(b"ddns-shared-secret-key")),
            secret_env: None,
            secret_file: None,
        }])
        .unwrap();
        let key = tsig.get("ddns.example.com.").unwrap();

        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: None,
                tsig_key: Some("ddns.example.com.".into()),
            }],
            Some(zone_file.clone()),
        );

        let now = now_unix();
        let mut msg = update_msg(300, "example.com.");
        msg.add_authority(prereq_update0(
            "www.example.com.",
            DNSClass::ANY,
            RecordType::A,
        ));
        msg.add_authority(Record::from_rdata(
            Name::from_ascii("_acme-challenge.example.com.").unwrap(),
            60,
            RData::TXT(TXT::try_new([b"token-xyz".as_slice()].into_iter()).unwrap()),
        ));
        let (req_wire, req_mac) = sign_request(&key, &msg, now).unwrap();
        let parsed = Message::from_vec(&req_wire).unwrap();

        let out = handle_update(
            &store,
            &tsig,
            "203.0.113.5".parse().unwrap(),
            &req_wire,
            &parsed,
        );
        assert_eq!(out.rcode, ResponseCode::NoError);
        assert_eq!(out.new_serial, Some(11));

        // Verify TSIG signature on the UPDATE response!
        assert!(verify_chained_message(&key, &out.wire, &req_mac, true, now_unix()).is_ok());

        // Reopen with the original inline SOA and records, not the live snapshot.
        let reopened = make_zone_store(Vec::new(), Some(zone_file.clone()));
        let zone = reopened.get_zone("example.com.").unwrap();
        let www = canonical_name(&Name::from_ascii("www.example.com.").unwrap());
        assert_eq!(
            (zone.serial, zone.get_rrset(&www, RecordType::A)),
            (11, None)
        );
        let challenge = canonical_name(&Name::from_ascii("_acme-challenge.example.com.").unwrap());
        assert_eq!(
            zone.get_rrset(&challenge, RecordType::TXT).unwrap()[0].data,
            msg.authorities[1].data
        );

        // Later seed edits must not appear to succeed or resurrect the deleted RR.
        let mut changed = zone.config.clone();
        changed
            .records
            .iter_mut()
            .find(|r| r.rtype == "A")
            .unwrap()
            .value = "192.0.2.99".into();
        let err = crate::ZoneData::from_config(&changed).unwrap_err();
        assert!(err.to_string().contains("snapshot"), "{err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&zone_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "persisted zone file must have 0600 permissions"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_write_failure_returns_servfail_and_leaves_live_zone_unchanged() {
        let dir = std::env::temp_dir().join(format!(
            "warren-update-fail-test-{}-{}",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_file = dir.join("example.com.zone");
        std::fs::write(
            &zone_file,
            "$ORIGIN example.com.\n@ 3600 IN NS ns1.example.com.\n",
        )
        .unwrap();

        let client: IpAddr = "192.0.2.10".parse().unwrap();
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            Some(zone_file.clone()),
        );
        let original_zone = store.get_zone("example.com.").unwrap();
        assert_eq!(original_zone.serial, 10);
        let original_records = original_zone.all_records();

        // Replace target zone file with a directory so atomic rename reliably fails even as root.
        std::fs::remove_file(&zone_file).unwrap();
        std::fs::create_dir(&zone_file).unwrap();

        let mut msg = update_msg(400, "example.com.");
        msg.add_authority(a_rec(
            "should-not-commit.example.com.",
            60,
            Ipv4Addr::new(192, 0, 2, 99),
        ));
        let out = run_unsigned(&store, client, &msg);
        assert_eq!(out.rcode, ResponseCode::ServFail);
        assert_eq!(out.new_serial, None);

        // Live in-memory zone must be completely untouched.
        let after = store.get_zone("example.com.").unwrap();
        assert_eq!(after.serial, 10);
        assert!(after.journal.is_empty());
        assert_eq!(after.all_records(), original_records);
        assert!(
            after
                .get_rrset(
                    &canonical_name(&Name::from_ascii("should-not-commit.example.com.").unwrap()),
                    RecordType::A,
                )
                .is_none()
        );

        // Temporary file must have been cleaned up on failure.
        let remaining: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0], "example.com.zone");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_prerequisite_updates_serialize_per_rfc2136() {
        use std::sync::{Arc, Barrier};

        let dir = std::env::temp_dir().join(format!(
            "warren-update-race-test-{}-{}",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_file = dir.join("example.com.zone");
        std::fs::write(
            &zone_file,
            "$ORIGIN example.com.\n@ 3600 IN NS ns1.example.com.\n",
        )
        .unwrap();

        let client: IpAddr = "192.0.2.10".parse().unwrap();
        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: Some("192.0.2.0/24".into()),
                tsig_key: None,
            }],
            Some(zone_file.clone()),
        );

        // Round 1: 8 concurrent clients all require `claim.example.com.` NOT to exist
        // (RFC 2136 §2.4.5 NONE/ANY) and attempt to insert a distinct A record.
        let workers = 8usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let store = store.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let ip = Ipv4Addr::new(192, 0, 2, 100 + i as u8);
                let mut msg = update_msg(500 + i as u16, "example.com.");
                msg.add_answer(prereq_update0(
                    "claim.example.com.",
                    DNSClass::NONE,
                    RecordType::ANY,
                ));
                msg.add_authority(a_rec("claim.example.com.", 60, ip));
                barrier.wait();
                (ip, run_unsigned(&store, client, &msg))
            }));
        }

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, o)| o.rcode == ResponseCode::NoError)
            .collect();
        let yxdomains = results
            .iter()
            .filter(|(_, o)| o.rcode == ResponseCode::YXDomain)
            .count();

        assert_eq!(winners.len(), 1, "exactly one concurrent UPDATE must win");
        assert_eq!(yxdomains, workers - 1);
        assert_eq!(winners[0].1.new_serial, Some(11));
        let winning_ip = winners[0].0;

        let z = store.get_zone("example.com.").unwrap();
        assert_eq!(z.serial, 11);
        assert_eq!(z.journal.len(), 1);
        let claim_rrset = z
            .get_rrset(
                &canonical_name(&Name::from_ascii("claim.example.com.").unwrap()),
                RecordType::A,
            )
            .unwrap();
        assert_eq!(claim_rrset.len(), 1);
        assert_eq!(claim_rrset[0].data, RData::A(A(winning_ip)));

        // Round 2: 8 concurrent compare-and-swap UPDATEs requiring exact value `winning_ip`
        // and replacing it with a unique new IP.
        let barrier2 = Arc::new(Barrier::new(workers));
        let mut handles2 = Vec::with_capacity(workers);
        for i in 0..workers {
            let store = store.clone();
            let barrier = Arc::clone(&barrier2);
            handles2.push(std::thread::spawn(move || {
                let new_ip = Ipv4Addr::new(192, 0, 2, 200 + i as u8);
                let mut msg = update_msg(600 + i as u16, "example.com.");
                // Value-dependent prerequisite: exact match on `winning_ip`.
                msg.add_answer(a_rec("claim.example.com.", 0, winning_ip));
                // Delete old RRset and add new IP atomically.
                msg.add_authority(prereq_update0(
                    "claim.example.com.",
                    DNSClass::ANY,
                    RecordType::A,
                ));
                msg.add_authority(a_rec("claim.example.com.", 60, new_ip));
                barrier.wait();
                (new_ip, run_unsigned(&store, client, &msg))
            }));
        }

        let results2: Vec<_> = handles2.into_iter().map(|h| h.join().unwrap()).collect();
        let winners2: Vec<_> = results2
            .iter()
            .filter(|(_, o)| o.rcode == ResponseCode::NoError)
            .collect();
        let nxrrsets = results2
            .iter()
            .filter(|(_, o)| o.rcode == ResponseCode::NXRRSet)
            .count();

        assert_eq!(winners2.len(), 1, "exactly one CAS UPDATE must win");
        assert_eq!(nxrrsets, workers - 1);
        assert_eq!(winners2[0].1.new_serial, Some(12));
        let final_ip = winners2[0].0;

        let z2 = store.get_zone("example.com.").unwrap();
        assert_eq!(z2.serial, 12);
        assert_eq!(z2.journal.len(), 2);
        let claim_rrset2 = z2
            .get_rrset(
                &canonical_name(&Name::from_ascii("claim.example.com.").unwrap()),
                RecordType::A,
            )
            .unwrap();
        assert_eq!(claim_rrset2.len(), 1);
        assert_eq!(claim_rrset2[0].data, RData::A(A(final_ip)));

        let saved = std::fs::read_to_string(&zone_file).unwrap();
        assert!(saved.contains(&final_ip.to_string()));
        assert!(saved.contains(" 12 "));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replayed_tsig_update_is_rejected() {
        let tsig = TsigStore::from_config(&[TsigKeyConfig {
            name: "ddns.example.com.".into(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: Some(BASE64_STANDARD.encode(b"replay-protection-secret")),
            secret_env: None,
            secret_file: None,
        }])
        .unwrap();
        let key = tsig.get("ddns.example.com.").unwrap();

        let store = make_zone_store(
            vec![ZoneAclEntry {
                cidr: None,
                tsig_key: Some("ddns.example.com.".into()),
            }],
            None,
        );

        let client: IpAddr = "203.0.113.9".parse().unwrap();
        let now = now_unix();

        // First signed UPDATE adds `replay.example.com.` -> succeeds.
        let mut add_msg = update_msg(700, "example.com.");
        add_msg.add_authority(a_rec(
            "replay.example.com.",
            60,
            Ipv4Addr::new(192, 0, 2, 55),
        ));
        let (add_wire, _) = sign_request(&key, &add_msg, now).unwrap();
        let add_parsed = Message::from_vec(&add_wire).unwrap();

        let first = handle_update(&store, &tsig, client, &add_wire, &add_parsed);
        assert_eq!(first.rcode, ResponseCode::NoError);
        assert_eq!(first.new_serial, Some(11));

        // Immediate replay of the exact same signed packet -> rejected with NOTAUTH + BADTIME.
        let replay = handle_update(&store, &tsig, client, &add_wire, &add_parsed);
        assert_eq!(replay.rcode, ResponseCode::NotAuth);
        assert_eq!(replay.new_serial, None);
        let replay_resp = Message::from_vec(&replay.wire).unwrap();
        assert_eq!(
            replay_resp.signature().and_then(|s| s.data.error),
            Some(TsigError::BadTime)
        );
        assert_eq!(store.get_zone("example.com.").unwrap().serial, 11);

        // Fresh signed UPDATE deleting the record succeeds (distinct ID & MAC).
        let mut del_msg = update_msg(701, "example.com.");
        del_msg.add_authority(prereq_update0(
            "replay.example.com.",
            DNSClass::ANY,
            RecordType::A,
        ));
        let (del_wire, _) = sign_request(&key, &del_msg, now).unwrap();
        let del_parsed = Message::from_vec(&del_wire).unwrap();
        let del_out = handle_update(&store, &tsig, client, &del_wire, &del_parsed);
        assert_eq!(del_out.rcode, ResponseCode::NoError);
        assert_eq!(del_out.new_serial, Some(12));

        // Replaying the captured add packet still fails and cannot resurrect the deleted record.
        let replay2 = handle_update(&store, &tsig, client, &add_wire, &add_parsed);
        assert_eq!(replay2.rcode, ResponseCode::NotAuth);
        let z = store.get_zone("example.com.").unwrap();
        assert_eq!(z.serial, 12);
        assert!(
            z.get_rrset(
                &canonical_name(&Name::from_ascii("replay.example.com.").unwrap()),
                RecordType::A,
            )
            .is_none()
        );
    }
}
