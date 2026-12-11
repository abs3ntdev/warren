//! RFC 5936 AXFR, RFC 1995 IXFR, and RFC 1996 NOTIFY.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures::future::join_all;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use rustls::pki_types::ServerName;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::debug;

use crate::tsig::{
    TsigKey, TsigStore, TsigVerifyOutcome, VerifiedTsig, acl_allows, attach_tsig_error,
    normalize_key_name, sign_request, sign_response, sign_response_with_mac, sign_transfer_chunk,
    verify_chained_message, verify_message,
};
use crate::update::write_zone_file_with_anames_atomic;
use crate::{
    CanonicalName, DEFAULT_MAX_JOURNAL_LEN, ZoneData, ZoneDelta, ZoneStore, canonical_name,
};
use warren_config::{ZoneKind, ZonePrimary, parse_addr_or_ip};

/// Maximum encoded size per AXFR/IXFR DNS response message (leaving ample headroom for TSIG under 65535).
pub const MAX_TRANSFER_MSG_BYTES: usize = 64_000;
/// Maximum cumulative resource records accepted in a single inbound AXFR/IXFR transfer.
pub const MAX_TRANSFER_RECORDS: usize = 500_000;
/// Maximum cumulative wire bytes accepted in a single inbound AXFR/IXFR transfer (128 MiB).
pub const MAX_TRANSFER_BYTES: usize = 128 * 1024 * 1024;
/// Whole-transfer wall-clock deadline enforced across all frame reads.
pub const TRANSFER_TOTAL_DEADLINE: Duration = Duration::from_secs(120);

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(3);

static TX_ID_SEQ: AtomicU16 = AtomicU16::new(1);

fn next_tx_id() -> u16 {
    let id = TX_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        TX_ID_SEQ.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Handle an inbound `AXFR` or `IXFR` transfer request (server side).
///
/// Returns one or more wire-encoded DNS response messages (length-prefixing for TCP is
/// handled by the caller). Every message is TSIG-signed with chained MACs when the request
/// carried a verified TSIG signature.
pub fn handle_transfer(
    zones: &ZoneStore,
    tsig: &TsigStore,
    client: IpAddr,
    raw_wire: &[u8],
    req: &Message,
) -> Vec<Vec<u8>> {
    let now = now_unix();

    // 1. Verify TSIG first.
    let verified = match verify_message(tsig, raw_wire, req, now) {
        TsigVerifyOutcome::Unsigned => None,
        TsigVerifyOutcome::Verified(v) => Some(v),
        TsigVerifyOutcome::Invalid {
            rcode,
            tsig_error,
            detail,
        } => {
            debug!(%client, %detail, "transfer TSIG verification failed");
            let mut resp = Message::response(req.id, OpCode::Query);
            resp.metadata.response_code = rcode;
            if let Some(q) = req.queries.first() {
                resp.add_query(q.clone());
            }
            attach_tsig_error(&mut resp, req, tsig_error, now);
            return vec![resp.to_vec().unwrap_or_default()];
        }
    };

    // 2. Validate question section.
    if req.queries.len() != 1 {
        return vec![single_error_wire(
            req,
            ResponseCode::FormErr,
            verified.as_ref(),
            now,
        )];
    }
    let query = &req.queries[0];
    let qtype = query.query_type();
    if !matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        return vec![single_error_wire(
            req,
            ResponseCode::FormErr,
            verified.as_ref(),
            now,
        )];
    }

    // 3. Look up enabled Primary or Secondary zone.
    let Some(zone) = zones.get_zone_by_name(query.name()) else {
        return vec![single_error_wire(
            req,
            ResponseCode::NotAuth,
            verified.as_ref(),
            now,
        )];
    };
    if !zone.config.enabled || zone.kind == ZoneKind::Stub {
        return vec![single_error_wire(
            req,
            ResponseCode::NotAuth,
            verified.as_ref(),
            now,
        )];
    }

    // 4. Enforce `allow_transfer` ACL (deny by default).
    if !acl_allows(&zone.config.allow_transfer, client, verified.as_ref()) {
        return vec![single_error_wire(
            req,
            ResponseCode::Refused,
            verified.as_ref(),
            now,
        )];
    }

    // 5. Ensure zone has a loaded, unexpired SOA.
    if zone.kind == ZoneKind::Secondary && zone.is_expired(now) {
        return vec![single_error_wire(
            req,
            ResponseCode::ServFail,
            verified.as_ref(),
            now,
        )];
    }
    let Some(current_soa) = zone.soa_record().cloned() else {
        return vec![single_error_wire(
            req,
            ResponseCode::ServFail,
            verified.as_ref(),
            now,
        )];
    };

    // 6. Build transfer record stream (AXFR or IXFR).
    let records = match qtype {
        RecordType::AXFR => build_axfr_sequence(&zone, &current_soa),
        RecordType::IXFR => {
            let Some(client_serial) = extract_client_ixfr_serial(req) else {
                return vec![single_error_wire(
                    req,
                    ResponseCode::FormErr,
                    verified.as_ref(),
                    now,
                )];
            };

            let current_serial = zone.serial;
            if client_serial == current_serial
                || SerialNumber::from(client_serial) > SerialNumber::from(current_serial)
            {
                // RFC 1995 §2: client is already up to date -> single SOA response.
                vec![current_soa]
            } else if let Some(ixfr_seq) =
                build_ixfr_sequence(&zone, &current_soa, client_serial, current_serial)
            {
                ixfr_seq
            } else {
                // Clean fallback to full AXFR when journal cannot cover the requested serial.
                build_axfr_sequence(&zone, &current_soa)
            }
        }
        _ => unreachable!(),
    };

    // 7. Pack records into <= 64,000-byte messages and TSIG-sign with chained MACs.
    match pack_and_sign_transfer(
        req.id,
        query,
        &records,
        verified.as_ref(),
        now,
        MAX_TRANSFER_MSG_BYTES,
    ) {
        Ok(frames) => frames,
        Err(_) => vec![single_error_wire(
            req,
            ResponseCode::ServFail,
            verified.as_ref(),
            now,
        )],
    }
}

fn single_error_wire(
    req: &Message,
    rcode: ResponseCode,
    verified: Option<&VerifiedTsig>,
    now: u64,
) -> Vec<u8> {
    let mut resp = Message::response(req.id, OpCode::Query);
    resp.metadata.response_code = rcode;
    if let Some(q) = req.queries.first() {
        resp.add_query(q.clone());
    }
    match verified {
        Some(v) => sign_response(&v.key, &resp, &v.request_mac, now)
            .unwrap_or_else(|_| resp.to_vec().unwrap_or_default()),
        None => resp.to_vec().unwrap_or_default(),
    }
}

fn build_axfr_sequence(zone: &ZoneData, current_soa: &Record) -> Vec<Record> {
    let all = zone.all_records_with_dnssec();
    let mut out = Vec::with_capacity(all.len() + 2);
    out.push(current_soa.clone());
    for rec in all {
        if rec.record_type() == RecordType::SOA && canonical_name(&rec.name) == zone.apex_key {
            continue;
        }
        out.push(rec);
    }
    out.push(current_soa.clone());
    out
}

fn extract_client_ixfr_serial(req: &Message) -> Option<u32> {
    req.authorities.iter().find_map(|rec| {
        if rec.record_type() == RecordType::SOA
            && let RData::SOA(soa) = &rec.data
        {
            Some(soa.serial)
        } else {
            None
        }
    })
}

fn build_ixfr_sequence(
    zone: &ZoneData,
    current_soa: &Record,
    client_serial: u32,
    current_serial: u32,
) -> Option<Vec<Record>> {
    // Locate contiguous chain of deltas from `client_serial` to `current_serial`.
    let start_idx = zone
        .journal
        .iter()
        .position(|d| d.from_serial == client_serial)?;

    let mut chain: Vec<&ZoneDelta> = Vec::new();
    let mut expected_from = client_serial;
    for delta in zone.journal.iter().skip(start_idx) {
        if delta.from_serial != expected_from {
            return None;
        }
        chain.push(delta);
        expected_from = delta.to_serial;
        if expected_from == current_serial {
            break;
        }
    }
    if expected_from != current_serial || chain.is_empty() {
        return None;
    }

    // If the zone is DNSSEC-signed, only serve incremental IXFR when the deltas themselves
    // carry DNSSEC overlay records; otherwise fall back to full AXFR so RRSIG/NSEC(3) stay valid.
    if zone.is_signed() {
        let deltas_carry_dnssec = chain.iter().any(|d| {
            d.deleted
                .iter()
                .chain(d.added.iter())
                .any(|r| is_dnssec_overlay_type(r.record_type()))
        });
        if !deltas_carry_dnssec {
            return None;
        }
    }

    let mut out = Vec::new();
    out.push(current_soa.clone());
    for delta in chain {
        out.push(soa_with_serial(current_soa, delta.from_serial));
        for rec in &delta.deleted {
            if rec.record_type() == RecordType::SOA && canonical_name(&rec.name) == zone.apex_key {
                continue;
            }
            out.push(rec.clone());
        }
        out.push(soa_with_serial(current_soa, delta.to_serial));
        for rec in &delta.added {
            if rec.record_type() == RecordType::SOA && canonical_name(&rec.name) == zone.apex_key {
                continue;
            }
            out.push(rec.clone());
        }
    }
    out.push(current_soa.clone());
    Some(out)
}

fn soa_with_serial(template: &Record, serial: u32) -> Record {
    let mut rec = template.clone();
    if let RData::SOA(s) = &template.data {
        rec.data = RData::SOA(SOA::new(
            s.mname.clone(),
            s.rname.clone(),
            serial,
            s.refresh,
            s.retry,
            s.expire,
            s.minimum,
        ));
    }
    rec
}

fn pack_and_sign_transfer(
    req_id: u16,
    query: &Query,
    records: &[Record],
    verified: Option<&VerifiedTsig>,
    now: u64,
    max_msg_bytes: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut messages: Vec<Message> = Vec::new();
    let mut cur = new_transfer_msg(req_id, Some(query));
    let mut scratch = Vec::with_capacity(256);

    // Compute exact uncompressed overhead of header + question for our upper-bound tracker.
    let query_overhead = {
        scratch.clear();
        let mut enc = BinEncoder::new(&mut scratch);
        query
            .emit(&mut enc)
            .map_err(|e| anyhow::anyhow!("encoding transfer query: {e}"))?;
        12 + scratch.len()
    };
    let mut upper_bound = query_overhead;

    for rec in records {
        scratch.clear();
        {
            let mut enc = BinEncoder::new(&mut scratch);
            rec.emit(&mut enc)
                .map_err(|e| anyhow::anyhow!("encoding transfer record: {e}"))?;
        }
        let rec_uncompressed = scratch.len();

        if !cur.answers.is_empty() && upper_bound + rec_uncompressed > max_msg_bytes {
            // Re-measure actual compressed size before splitting so packing stays tight.
            let actual_cur_len = cur
                .to_vec()
                .map_err(|e| anyhow::anyhow!("measuring transfer chunk: {e}"))?
                .len();
            if actual_cur_len + rec_uncompressed > max_msg_bytes {
                messages.push(cur);
                cur = new_transfer_msg(req_id, None);
                upper_bound = 12;
            } else {
                upper_bound = actual_cur_len;
            }
        }

        cur.add_answer(rec.clone());
        upper_bound += rec_uncompressed;

        // Safety check: if even after adding this record the encoded size exceeded max_msg_bytes
        // and there is more than one record in `cur`, split off the last record into a new chunk.
        if cur.answers.len() > 1 && upper_bound > max_msg_bytes {
            let encoded_len = cur
                .to_vec()
                .map_err(|e| anyhow::anyhow!("verifying transfer chunk size: {e}"))?
                .len();
            if encoded_len > max_msg_bytes {
                let overflow = cur.answers.pop().unwrap();
                messages.push(cur);
                cur = new_transfer_msg(req_id, None);
                cur.add_answer(overflow);
                upper_bound = 12 + rec_uncompressed;
            } else {
                upper_bound = encoded_len;
            }
        }
    }
    if !cur.answers.is_empty() || messages.is_empty() {
        messages.push(cur);
    }

    let mut frames = Vec::with_capacity(messages.len());
    let mut prev_mac: Option<Vec<u8>> = verified.map(|v| v.request_mac.clone());
    for (idx, msg) in messages.into_iter().enumerate() {
        let wire = match (verified, &prev_mac) {
            (Some(v), Some(pmac)) => {
                let (w, next_mac) = if idx == 0 {
                    sign_response_with_mac(&v.key, &msg, pmac, now)?
                } else {
                    sign_transfer_chunk(&v.key, &msg, pmac, now)?
                };
                prev_mac = Some(next_mac);
                w
            }
            _ => msg
                .to_vec()
                .map_err(|e| anyhow::anyhow!("encoding transfer chunk: {e}"))?,
        };
        frames.push(wire);
    }

    Ok(frames)
}

fn new_transfer_msg(id: u16, query: Option<&Query>) -> Message {
    let mut msg = Message::response(id, OpCode::Query);
    msg.metadata.authoritative = true;
    msg.metadata.response_code = ResponseCode::NoError;
    if let Some(q) = query {
        msg.add_query(q.clone());
    }
    msg
}

fn default_xot_tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            // ring is kept for static musl cross-compilation
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            // RFC 9103 §4: XFR-over-TLS uses ALPN "dot".
            cfg.alpn_protocols = vec![b"dot".to_vec()];
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        })
        .clone()
}

/// Pull a `Secondary` zone from its configured `primaries` via `IXFR` (when warm) or `AXFR`
/// (when cold or on fallback) over plain TCP or RFC 9103 XFR-over-TLS (`tls://`), publish into
/// `zones`, persist a cache file atomically, and return the resulting SOA serial.
/// Pull updates for a configured `Secondary` zone (`zone_name` may be an exact [`crate::zone_key`]
/// or a bare apex name), persisting the updated cache file atomically before publishing.
pub async fn pull_zone(
    zones: &ZoneStore,
    tsig: &TsigStore,
    zone_name: &str,
    state_dir: &Path,
) -> Result<u32> {
    pull_zone_with_tls(zones, tsig, zone_name, state_dir, None, false).await
}

/// Pull updates for a `Secondary` zone resolved strictly by exact [`crate::zone_key`],
/// never falling back to another split-horizon variant of the same apex.
pub async fn pull_zone_by_key(
    zones: &ZoneStore,
    tsig: &TsigStore,
    zone_key: &str,
    state_dir: &Path,
) -> Result<u32> {
    pull_zone_with_tls(zones, tsig, zone_key, state_dir, None, true).await
}

/// Same as [`pull_zone`], using a custom [`rustls::ClientConfig`] for `tls://` primaries
/// (e.g. private CAs or self-signed certificates in tests).
pub async fn pull_zone_with_tls_config(
    zones: &ZoneStore,
    tsig: &TsigStore,
    zone_name: &str,
    state_dir: &Path,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<u32> {
    pull_zone_with_tls(
        zones,
        tsig,
        zone_name,
        state_dir,
        Some(tokio_rustls::TlsConnector::from(tls_config)),
        false,
    )
    .await
}

/// Same as [`pull_zone_by_key`], using a custom [`rustls::ClientConfig`] for `tls://` primaries.
pub async fn pull_zone_by_key_with_tls_config(
    zones: &ZoneStore,
    tsig: &TsigStore,
    zone_key: &str,
    state_dir: &Path,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<u32> {
    pull_zone_with_tls(
        zones,
        tsig,
        zone_key,
        state_dir,
        Some(tokio_rustls::TlsConnector::from(tls_config)),
        true,
    )
    .await
}

// The master-file parser cannot round-trip DNSSEC RDATA. Frame each RR independently
// so a cache isn't subject to the DNS message size limit. ANAME has no wire type.
const SIGNED_CACHE_HEADER: &str = "WARREN-XFR-1\n";

#[derive(serde::Serialize, serde::Deserialize)]
struct SignedCache {
    records: Vec<String>,
    anames: String,
}

fn write_secondary_cache(path: &Path, zone: &ZoneData) -> Result<()> {
    if !zone.is_signed() && zone.get_rrset(&zone.apex_key, RecordType::DNSKEY).is_none() {
        return write_zone_file_with_anames_atomic(
            path,
            &zone.apex,
            &zone.all_records(),
            &zone.anames,
        );
    }
    let records = zone
        .all_records_with_dnssec()
        .into_iter()
        .map(|rr| Ok(BASE64_STANDARD.encode(rr.to_bytes()?)))
        .collect::<Result<_>>()?;
    let cache = SignedCache {
        records,
        anames: crate::bind::format_bind_zone_with_anames(&zone.apex, &[], &zone.anames),
    };
    let content = format!("{SIGNED_CACHE_HEADER}{}", serde_json::to_string(&cache)?);
    crate::update::write_zone_file_content_atomic(path, &content)
}

pub(crate) fn read_secondary_cache(
    path: &Path,
    apex: &Name,
    ttl: u32,
) -> Result<(Vec<Record>, Vec<crate::bind::AnameEntry>)> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading secondary cache {}", path.display()))?;
    let Some(json) = text.strip_prefix(SIGNED_CACHE_HEADER) else {
        return crate::bind::parse_bind_zone_inner(&text, Some(path.to_path_buf()), apex, ttl);
    };
    let cache: SignedCache = serde_json::from_str(json)?;
    let records = cache
        .records
        .into_iter()
        .map(|s| Ok(Record::from_bytes(&BASE64_STANDARD.decode(s)?)?))
        .collect::<Result<_>>()?;
    let (_, anames) = crate::bind::parse_bind_zone_extended(&cache.anames, apex, ttl)?;
    Ok((records, anames))
}

fn touch_or_write_secondary_cache(cache_path: &Path, zone: &ZoneData) -> Result<()> {
    match std::fs::OpenOptions::new().write(true).open(cache_path) {
        Ok(file) => file.set_modified(SystemTime::now()).with_context(|| {
            format!(
                "updating mtime on secondary zone cache {}",
                cache_path.display()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_secondary_cache(cache_path, zone)
        }
        Err(e) => Err(anyhow::Error::new(e).context(format!(
            "opening secondary zone cache {} to refresh mtime",
            cache_path.display()
        ))),
    }
}

async fn pull_zone_with_tls(
    zones: &ZoneStore,
    tsig: &TsigStore,
    zone_selector: &str,
    state_dir: &Path,
    tls_connector: Option<tokio_rustls::TlsConnector>,
    strict_key: bool,
) -> Result<u32> {
    let zone = if strict_key {
        zones.get_zone_by_key(zone_selector)
    } else {
        zones
            .get_zone_by_key(zone_selector)
            .or_else(|| zones.get_zone(zone_selector))
    }
    .with_context(|| format!("unknown zone {zone_selector:?}"))?;
    if zone.kind != ZoneKind::Secondary {
        bail!(
            "zone `{}` has kind {:?}, expected Secondary",
            zone.apex,
            zone.kind
        );
    }
    let target_key = crate::zone_key(&zone.config);
    let cache_path = secondary_cache_path(&zone, state_dir);
    let endpoints: Vec<ZonePrimary> = if !zone.primary_endpoints.is_empty() {
        zone.primary_endpoints.clone()
    } else {
        zone.primaries
            .iter()
            .map(|&addr| ZonePrimary {
                addr,
                tls_sni: None,
            })
            .collect()
    };
    if endpoints.is_empty() {
        bail!("secondary zone `{}` has no configured primaries", zone.apex);
    }

    let tsig_key: Option<Arc<TsigKey>> = match &zone.config.primary_tsig {
        Some(key_name) => {
            let k = tsig.get(key_name).with_context(|| {
                format!(
                    "secondary zone `{}`: unknown primary_tsig key {key_name:?}",
                    zone.apex
                )
            })?;
            Some(k)
        }
        None => None,
    };

    let current_soa = zone.soa_record().cloned();
    let current_serial = zone.serial;
    let try_ixfr = current_soa.is_some() && current_serial > 0;

    let mut last_err: Option<anyhow::Error> = None;
    for ep in &endpoints {
        let primary = ep.addr;
        let transfer_res = if try_ixfr {
            match fetch_transfer(
                ep,
                tls_connector.as_ref(),
                &zone.apex,
                &zone.apex_key,
                RecordType::IXFR,
                current_soa.as_ref(),
                tsig_key.as_deref(),
            )
            .await
            {
                Ok(payload) => Ok(payload),
                Err(ixfr_err) => {
                    debug!(
                        zone = %zone.apex,
                        %primary,
                        xot = ep.tls_sni.is_some(),
                        error = %ixfr_err,
                        "IXFR failed; retrying with full AXFR"
                    );
                    fetch_transfer(
                        ep,
                        tls_connector.as_ref(),
                        &zone.apex,
                        &zone.apex_key,
                        RecordType::AXFR,
                        None,
                        tsig_key.as_deref(),
                    )
                    .await
                }
            }
        } else {
            fetch_transfer(
                ep,
                tls_connector.as_ref(),
                &zone.apex,
                &zone.apex_key,
                RecordType::AXFR,
                None,
                tsig_key.as_deref(),
            )
            .await
        };

        match transfer_res {
            Ok(TransferPayload::UpToDate(serial)) => {
                zones.mutate_zone_by_key_with_persist(
                    &target_key,
                    |cur| -> Result<_> {
                        let Some(cur) = cur else {
                            return Ok((None, ()));
                        };
                        let mut refreshed = cur.clone();
                        refreshed.last_refreshed_unix = Some(now_unix());
                        Ok((Some(refreshed), ()))
                    },
                    |z| touch_or_write_secondary_cache(&cache_path, z),
                )?;
                return Ok(serial);
            }
            Ok(TransferPayload::Full {
                records,
                new_serial,
            }) => {
                let mut new_zone = ZoneData::from_records(
                    zone.apex.clone(),
                    ZoneKind::Secondary,
                    zone.config.clone(),
                    zone.primaries.clone(),
                    records,
                    Some(now_unix()),
                )?;
                new_zone.client_nets = zone.client_nets.clone();
                new_zone.primary_endpoints = zone.primary_endpoints.clone();
                zones.put_zone_data_with_persist(new_zone, |z| {
                    write_secondary_cache(&cache_path, z)
                })?;
                return Ok(new_serial);
            }
            Ok(TransferPayload::Incremental {
                new_soa,
                new_serial,
                deltas,
            }) => {
                let updated = apply_ixfr_deltas(&zone, *new_soa, new_serial, deltas)?;
                zones.put_zone_data_with_persist(updated, |z| {
                    write_secondary_cache(&cache_path, z)
                })?;
                return Ok(new_serial);
            }
            Err(e) => {
                debug!(
                    zone = %zone.apex,
                    %primary,
                    xot = ep.tls_sni.is_some(),
                    error = %e,
                    "zone transfer from primary failed"
                );
                last_err = Some(e);
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("all primaries failed for zone `{}`", zone.apex)))
}

enum TransferPayload {
    UpToDate(u32),
    Full {
        records: Vec<Record>,
        new_serial: u32,
    },
    Incremental {
        new_soa: Box<Record>,
        new_serial: u32,
        deltas: Vec<ZoneDelta>,
    },
}

async fn fetch_transfer(
    primary: &ZonePrimary,
    tls_connector: Option<&tokio_rustls::TlsConnector>,
    apex: &Name,
    apex_key: &CanonicalName,
    qtype: RecordType,
    current_soa: Option<&Record>,
    tsig_key: Option<&TsigKey>,
) -> Result<TransferPayload> {
    let addr = primary.addr;
    let tcp = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .with_context(|| format!("connecting to primary {addr} timed out"))?
        .with_context(|| format!("connecting to primary {addr}"))?;

    if let Some(sni) = primary.tls_sni.as_deref() {
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS SNI {sni:?} for primary {addr}"))?;
        let connector = tls_connector
            .cloned()
            .unwrap_or_else(default_xot_tls_connector);
        let mut tls_stream =
            tokio::time::timeout(TCP_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .with_context(|| format!("TLS handshake with primary {addr} ({sni}) timed out"))?
                .with_context(|| format!("TLS handshake with primary {addr} ({sni})"))?;
        let label = format!("tls://{addr}#{sni}");
        exchange_transfer_over_stream(
            &mut tls_stream,
            &label,
            apex,
            apex_key,
            qtype,
            current_soa,
            tsig_key,
        )
        .await
    } else {
        let mut tcp = tcp;
        let label = addr.to_string();
        exchange_transfer_over_stream(
            &mut tcp,
            &label,
            apex,
            apex_key,
            qtype,
            current_soa,
            tsig_key,
        )
        .await
    }
}

async fn exchange_transfer_over_stream<S>(
    stream: &mut S,
    primary: &str,
    apex: &Name,
    apex_key: &CanonicalName,
    qtype: RecordType,
    current_soa: Option<&Record>,
    tsig_key: Option<&TsigKey>,
) -> Result<TransferPayload>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req_id = next_tx_id();
    let mut req = Message::new(req_id, MessageType::Query, OpCode::Query);
    req.add_query(Query::query(apex.clone(), qtype));
    if qtype == RecordType::IXFR
        && let Some(soa) = current_soa
    {
        req.add_authority(soa.clone());
    }

    let now = now_unix();
    let (req_wire, mut prev_mac) = match tsig_key {
        Some(key) => {
            let (w, mac) = sign_request(key, &req, now)?;
            (w, Some(mac))
        }
        None => (
            req.to_vec()
                .map_err(|e| anyhow::anyhow!("encoding transfer request: {e}"))?,
            None,
        ),
    };

    let deadline = tokio::time::Instant::now() + TRANSFER_TOTAL_DEADLINE;

    let req_len = u16::try_from(req_wire.len())
        .map_err(|_| anyhow::anyhow!("transfer request exceeds TCP DNS frame limit"))?;
    tokio::time::timeout(TCP_IO_TIMEOUT, async {
        stream.write_all(&req_len.to_be_bytes()).await?;
        stream.write_all(&req_wire).await?;
        stream.flush().await
    })
    .await
    .with_context(|| format!("writing transfer request to {primary} timed out"))?
    .with_context(|| format!("writing transfer request to {primary}"))?;

    let current_serial = current_soa.and_then(extract_soa_serial);
    let mut acc = TransferAccumulator::new(apex_key.clone(), qtype, current_serial);
    let mut frame_idx: usize = 0;

    loop {
        let mut len_buf = [0u8; 2];
        read_exact_bounded(
            stream,
            &mut len_buf,
            deadline,
            primary,
            "transfer frame length",
        )
        .await?;
        let frame_len = u16::from_be_bytes(len_buf) as usize;
        if frame_len < 12 {
            bail!("truncated DNS transfer frame ({frame_len} bytes) from {primary}");
        }
        acc.account_wire_bytes(frame_len + 2)?;

        let mut frame = vec![0u8; frame_len];
        read_exact_bounded(stream, &mut frame, deadline, primary, "transfer frame").await?;

        if let Some(key) = tsig_key {
            let pmac = prev_mac
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing previous TSIG MAC"))?;
            let next_mac = verify_chained_message(key, &frame, pmac, frame_idx == 0, now_unix())?;
            prev_mac = Some(next_mac);
        }
        frame_idx += 1;

        let resp = Message::from_vec(&frame)
            .map_err(|e| anyhow::anyhow!("decoding transfer response from {primary}: {e}"))?;
        if resp.id != req_id {
            bail!(
                "transfer response ID mismatch from {primary}: got {}, expected {req_id}",
                resp.id
            );
        }
        if resp.response_code != ResponseCode::NoError {
            bail!(
                "transfer rejected by {primary} with RCODE {}",
                resp.response_code
            );
        }

        if let Some(payload) = acc.push_answers(resp.answers)? {
            return Ok(payload);
        }
    }
}

async fn read_exact_bounded<S>(
    stream: &mut S,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
    primary: &str,
    what: &str,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let now = tokio::time::Instant::now();
    if now >= deadline {
        bail!(
            "transfer from {primary} exceeded total deadline ({}s)",
            TRANSFER_TOTAL_DEADLINE.as_secs()
        );
    }
    let io_timeout = TCP_IO_TIMEOUT.min(deadline - now);
    match tokio::time::timeout(io_timeout, stream.read_exact(buf)).await {
        Ok(res) => res
            .map(|_| ())
            .with_context(|| format!("reading {what} from {primary}")),
        Err(_) => {
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "transfer from {primary} exceeded total deadline ({}s)",
                    TRANSFER_TOTAL_DEADLINE.as_secs()
                );
            }
            bail!("reading {what} from {primary} timed out")
        }
    }
}

/// Incremental state machine for RFC 1995 IXFR responses.
struct IxfrState {
    opening_soa: Box<Record>,
    opening_serial: u32,
    deltas: Vec<ZoneDelta>,
    phase: IxfrPhase,
}

enum IxfrPhase {
    Deleting {
        from_serial: u32,
        deleted: Vec<Record>,
    },
    Adding {
        from_serial: u32,
        to_serial: u32,
        deleted: Vec<Record>,
        added: Vec<Record>,
    },
    Finished,
}

enum TransferState {
    Empty,
    Opened {
        opening_soa: Box<Record>,
        opening_serial: u32,
    },
    Full {
        opening_serial: u32,
        records: Vec<Record>,
        finished: bool,
    },
    Incremental(IxfrState),
}

/// Single-pass O(1)-per-record accumulator for inbound AXFR/IXFR frames with cumulative
/// record and wire-byte safety budgets.
struct TransferAccumulator {
    apex_key: CanonicalName,
    qtype: RecordType,
    current_serial: Option<u32>,
    max_records: usize,
    max_bytes: usize,
    total_records: usize,
    total_bytes: usize,
    state: TransferState,
}

impl TransferAccumulator {
    fn new(apex_key: CanonicalName, qtype: RecordType, current_serial: Option<u32>) -> Self {
        Self::with_limits(
            apex_key,
            qtype,
            current_serial,
            MAX_TRANSFER_RECORDS,
            MAX_TRANSFER_BYTES,
        )
    }

    fn with_limits(
        apex_key: CanonicalName,
        qtype: RecordType,
        current_serial: Option<u32>,
        max_records: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            apex_key,
            qtype,
            current_serial,
            max_records,
            max_bytes,
            total_records: 0,
            total_bytes: 0,
            state: TransferState::Empty,
        }
    }

    fn account_wire_bytes(&mut self, bytes: usize) -> Result<()> {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if self.total_bytes > self.max_bytes {
            bail!(
                "transfer exceeded maximum cumulative byte budget ({} bytes)",
                self.max_bytes
            );
        }
        Ok(())
    }

    fn push_answers(&mut self, answers: Vec<Record>) -> Result<Option<TransferPayload>> {
        if answers.is_empty() {
            bail!("empty transfer frame (expected at least one answer record)");
        }
        for rec in answers {
            self.total_records = self.total_records.saturating_add(1);
            if self.total_records > self.max_records {
                bail!(
                    "transfer exceeded maximum record budget ({} records)",
                    self.max_records
                );
            }
            self.push_record(rec)?;
        }
        self.try_take_finished()
    }

    fn push_record(&mut self, rec: Record) -> Result<()> {
        let soa_serial = is_apex_soa(&self.apex_key, &rec);
        match std::mem::replace(&mut self.state, TransferState::Empty) {
            TransferState::Empty => {
                let Some(opening_serial) = soa_serial else {
                    bail!("transfer response did not begin with apex SOA");
                };
                self.state = TransferState::Opened {
                    opening_soa: Box::new(rec),
                    opening_serial,
                };
            }
            TransferState::Opened {
                opening_soa,
                opening_serial,
            } => {
                // RFC 1995 §2: incremental IXFR always starts with `[SOA(S_new), SOA(S_old != S_new), ...]`.
                if self.qtype == RecordType::IXFR
                    && let Some(from_serial) = soa_serial
                    && from_serial != opening_serial
                {
                    self.state = TransferState::Incremental(IxfrState {
                        opening_soa,
                        opening_serial,
                        deltas: Vec::new(),
                        phase: IxfrPhase::Deleting {
                            from_serial,
                            deleted: Vec::new(),
                        },
                    });
                } else if let Some(last_serial) = soa_serial {
                    if last_serial != opening_serial {
                        bail!(
                            "AXFR closing SOA serial {last_serial} does not match opening {opening_serial}"
                        );
                    }
                    self.state = TransferState::Full {
                        opening_serial,
                        records: vec![*opening_soa],
                        finished: true,
                    };
                } else {
                    self.state = TransferState::Full {
                        opening_serial,
                        records: vec![*opening_soa, rec],
                        finished: false,
                    };
                }
            }
            TransferState::Full {
                opening_serial,
                mut records,
                finished,
            } => {
                if finished {
                    bail!("unexpected trailing records after closing AXFR SOA");
                }
                let now_finished = if let Some(last_serial) = soa_serial {
                    if last_serial != opening_serial {
                        bail!(
                            "AXFR closing SOA serial {last_serial} does not match opening {opening_serial}"
                        );
                    }
                    true
                } else {
                    records.push(rec);
                    false
                };
                self.state = TransferState::Full {
                    opening_serial,
                    records,
                    finished: now_finished,
                };
            }
            TransferState::Incremental(mut ixfr) => {
                match ixfr.phase {
                    IxfrPhase::Finished => {
                        bail!("unexpected trailing records after closing IXFR SOA");
                    }
                    IxfrPhase::Deleting {
                        from_serial,
                        mut deleted,
                    } => {
                        if let Some(to_serial) = soa_serial {
                            ixfr.phase = IxfrPhase::Adding {
                                from_serial,
                                to_serial,
                                deleted,
                                added: Vec::new(),
                            };
                        } else {
                            deleted.push(rec);
                            ixfr.phase = IxfrPhase::Deleting {
                                from_serial,
                                deleted,
                            };
                        }
                    }
                    IxfrPhase::Adding {
                        from_serial,
                        to_serial,
                        deleted,
                        mut added,
                    } => {
                        if let Some(next_serial) = soa_serial {
                            ixfr.deltas.push(ZoneDelta {
                                from_serial,
                                to_serial,
                                deleted,
                                added,
                            });
                            if next_serial == ixfr.opening_serial {
                                ixfr.phase = IxfrPhase::Finished;
                            } else {
                                ixfr.phase = IxfrPhase::Deleting {
                                    from_serial: next_serial,
                                    deleted: Vec::new(),
                                };
                            }
                        } else {
                            added.push(rec);
                            ixfr.phase = IxfrPhase::Adding {
                                from_serial,
                                to_serial,
                                deleted,
                                added,
                            };
                        }
                    }
                }
                self.state = TransferState::Incremental(ixfr);
            }
        }
        Ok(())
    }

    fn try_take_finished(&mut self) -> Result<Option<TransferPayload>> {
        match &self.state {
            TransferState::Opened { opening_serial, .. }
                if self.qtype == RecordType::IXFR
                    && self.current_serial.is_some_and(|cur| {
                        *opening_serial == cur
                            || SerialNumber::from(*opening_serial) < SerialNumber::from(cur)
                    }) =>
            {
                let cur = self.current_serial.unwrap();
                self.state = TransferState::Empty;
                Ok(Some(TransferPayload::UpToDate(cur)))
            }
            TransferState::Full { finished: true, .. } => {
                let TransferState::Full {
                    opening_serial,
                    records,
                    ..
                } = std::mem::replace(&mut self.state, TransferState::Empty)
                else {
                    unreachable!()
                };
                Ok(Some(TransferPayload::Full {
                    records,
                    new_serial: opening_serial,
                }))
            }
            TransferState::Incremental(ixfr) if matches!(ixfr.phase, IxfrPhase::Finished) => {
                let TransferState::Incremental(ixfr) =
                    std::mem::replace(&mut self.state, TransferState::Empty)
                else {
                    unreachable!()
                };
                Ok(Some(TransferPayload::Incremental {
                    new_soa: ixfr.opening_soa,
                    new_serial: ixfr.opening_serial,
                    deltas: ixfr.deltas,
                }))
            }
            _ => Ok(None),
        }
    }
}

fn is_apex_soa(apex_key: &CanonicalName, rec: &Record) -> Option<u32> {
    if rec.record_type() == RecordType::SOA && canonical_name(&rec.name) == *apex_key {
        extract_soa_serial(rec)
    } else {
        None
    }
}

fn extract_soa_serial(rec: &Record) -> Option<u32> {
    match &rec.data {
        RData::SOA(soa) => Some(soa.serial),
        _ => None,
    }
}

fn apply_ixfr_deltas(
    zone: &ZoneData,
    mut new_soa: Record,
    new_serial: u32,
    deltas: Vec<ZoneDelta>,
) -> Result<ZoneData> {
    if deltas.is_empty() {
        bail!("IXFR response contained no deltas");
    }
    if deltas[0].from_serial != zone.serial {
        bail!(
            "IXFR base serial {} does not match local serial {}",
            deltas[0].from_serial,
            zone.serial
        );
    }
    for win in deltas.windows(2) {
        if win[0].to_serial != win[1].from_serial {
            bail!(
                "non-contiguous IXFR delta chain: {} -> {}",
                win[0].to_serial,
                win[1].from_serial
            );
        }
    }
    if deltas.last().unwrap().to_serial != new_serial {
        bail!(
            "IXFR final delta serial {} does not match opening SOA serial {new_serial}",
            deltas.last().unwrap().to_serial
        );
    }

    let mut updated = zone.clone();
    for delta in &deltas {
        for raw_del in &delta.deleted {
            let mut rec = raw_del.clone();
            rec.name.set_fqdn(true);
            let owner = canonical_name(&rec.name);
            if !updated.apex_key.zone_of(&owner) {
                bail!(
                    "IXFR deleted record `{owner}` is outside zone `{}`",
                    updated.apex_key
                );
            }
            let rtype = rec.record_type();
            let target = if is_dnssec_overlay_type(rtype) {
                &mut updated.dnssec_records
            } else {
                &mut updated.records
            };
            remove_matching_record(target, &owner, rtype, &rec);
        }

        for raw_add in &delta.added {
            let mut rec = raw_add.clone();
            rec.name.set_fqdn(true);
            let owner = canonical_name(&rec.name);
            if !updated.apex_key.zone_of(&owner) {
                bail!(
                    "IXFR added record `{owner}` is outside zone `{}`",
                    updated.apex_key
                );
            }
            let rtype = rec.record_type();
            let target = if is_dnssec_overlay_type(rtype) {
                &mut updated.dnssec_records
            } else {
                &mut updated.records
            };
            insert_or_update_record(target, owner, rtype, rec);
        }

        if updated.journal.len() >= DEFAULT_MAX_JOURNAL_LEN {
            updated.journal.pop_front();
        }
        updated.journal.push_back(delta.clone());
    }

    new_soa.name.set_fqdn(true);
    let soa_rrset = updated
        .records
        .entry(updated.apex_key.clone())
        .or_default()
        .entry(RecordType::SOA)
        .or_default();
    soa_rrset.clear();
    soa_rrset.push(new_soa);

    updated.serial = new_serial;
    updated.last_refreshed_unix = Some(now_unix());
    updated.recompute_has_delegations();
    Ok(updated)
}

fn is_dnssec_overlay_type(rt: RecordType) -> bool {
    matches!(
        rt,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
    )
}

fn remove_matching_record(
    map: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: &CanonicalName,
    rtype: RecordType,
    rec: &Record,
) {
    if let Some(by_type) = map.get_mut(owner) {
        if let Some(rrset) = by_type.get_mut(&rtype)
            && let Some(pos) = rrset.iter().position(|r| r == rec)
        {
            rrset.remove(pos);
            if rrset.is_empty() {
                by_type.remove(&rtype);
            }
        }
        if by_type.is_empty() {
            map.remove(owner);
        }
    }
}

fn insert_or_update_record(
    map: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: CanonicalName,
    rtype: RecordType,
    rec: Record,
) {
    let rrset = map.entry(owner).or_default().entry(rtype).or_default();
    if let Some(existing) = rrset.iter_mut().find(|r| *r == &rec) {
        existing.ttl = rec.ttl;
    } else {
        rrset.push(rec);
    }
}

/// Resolve the default on-disk cache file path for a `Secondary` zone key under
/// `<state_dir>/zones/`.
///
/// Unscoped bare apex keys preserve the legacy `<apex>.zone` (or `root.zone`) filename, while
/// split-horizon scoped keys map to `<sanitized_apex>__<short_sha256>.zone` so two views of the
/// same apex never overwrite each other on disk.
pub fn secondary_cache_path_for_key(state_dir: &Path, zone_key: &str) -> PathBuf {
    let trimmed = zone_key.trim();
    let scoped_sep = trimmed.find(['[', '@', '#']);
    let (raw_apex, is_scoped) = match scoped_sep {
        Some(idx) => (&trimmed[..idx], true),
        None => (trimmed, false),
    };
    let clean_apex = raw_apex.trim_end_matches('.').to_ascii_lowercase();
    let stem = if clean_apex.is_empty() {
        "root".to_string()
    } else {
        clean_apex
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let filename = if !is_scoped {
        format!("{stem}.zone")
    } else {
        let digest = Sha256::digest(trimmed.as_bytes());
        let short_hash = hex::encode(&digest[..8]);
        format!("{stem}__{short_hash}.zone")
    };
    state_dir.join("zones").join(filename)
}

/// Resolve the on-disk cache file path for a `Secondary` zone
/// (`zone.config.file` or `<state_dir>/zones/<cache>.zone`).
pub fn secondary_cache_path(zone: &ZoneData, state_dir: &Path) -> PathBuf {
    if let Some(path) = &zone.config.file {
        return path.clone();
    }
    secondary_cache_path_for_key(state_dir, &crate::zone_key(&zone.config))
}

/// Result of processing an inbound RFC 1996 DNS `NOTIFY` message.
#[derive(Debug, Clone)]
pub struct NotifyOutcome {
    /// Wire-encoded DNS NOTIFY response (TSIG-signed when the request carried a verified TSIG).
    pub wire: Vec<u8>,
    /// Canonical apex name of the `Secondary` zone that should be woken up to transfer, if accepted.
    pub wake_zone: Option<String>,
    /// DNS response code returned to the sender.
    pub rcode: ResponseCode,
}

/// Handle an inbound RFC 1996 `OpCode::Notify` message against `zones` and `tsig`.
pub fn handle_notify(
    zones: &ZoneStore,
    tsig: &TsigStore,
    client: IpAddr,
    raw_wire: &[u8],
    req: &Message,
) -> NotifyOutcome {
    let now = now_unix();

    // 1. Verify TSIG first.
    let verified = match verify_message(tsig, raw_wire, req, now) {
        TsigVerifyOutcome::Unsigned => None,
        TsigVerifyOutcome::Verified(v) => Some(v),
        TsigVerifyOutcome::Invalid {
            rcode,
            tsig_error,
            detail,
        } => {
            debug!(%client, %detail, "NOTIFY TSIG verification failed");
            let mut resp = Message::response(req.id, OpCode::Notify);
            resp.metadata.response_code = rcode;
            if let Some(q) = req.queries.first() {
                resp.add_query(q.clone());
            }
            attach_tsig_error(&mut resp, req, tsig_error, now);
            return NotifyOutcome {
                wire: resp.to_vec().unwrap_or_default(),
                wake_zone: None,
                rcode,
            };
        }
    };

    // 2. Validate question section: single SOA query for the notified zone.
    if req.queries.len() != 1 || req.queries[0].query_type() != RecordType::SOA {
        return build_notify_outcome(req, ResponseCode::FormErr, None, verified.as_ref(), now);
    }
    let query = &req.queries[0];

    // 3. Look up enabled Secondary zone variant(s) matching the notified apex.
    let candidates: Vec<_> = zones
        .get_zones_by_name(query.name())
        .into_iter()
        .filter(|z| z.config.enabled && z.kind == ZoneKind::Secondary)
        .collect();
    if candidates.is_empty() {
        return build_notify_outcome(req, ResponseCode::NotAuth, None, verified.as_ref(), now);
    }

    // 4. Confirm sender IP matches one of `zone.primaries`.
    let sender_matches: Vec<_> = candidates
        .into_iter()
        .filter(|z| z.primaries.iter().any(|p| p.ip() == client))
        .collect();
    if sender_matches.is_empty() {
        return build_notify_outcome(req, ResponseCode::Refused, None, verified.as_ref(), now);
    }

    // 5. If `primary_tsig` is configured, require a matching verified TSIG key.
    let matched = sender_matches.into_iter().find(|zone| {
        if let Some(expected_key) = &zone.config.primary_tsig {
            let expected_norm = normalize_key_name(expected_key);
            verified
                .as_ref()
                .is_some_and(|v| normalize_key_name(&v.key_name) == expected_norm)
        } else {
            true
        }
    });
    let Some(zone) = matched else {
        return build_notify_outcome(req, ResponseCode::NotAuth, None, verified.as_ref(), now);
    };

    build_notify_outcome(
        req,
        ResponseCode::NoError,
        Some(crate::zone_key(&zone.config)),
        verified.as_ref(),
        now,
    )
}

fn build_notify_outcome(
    req: &Message,
    rcode: ResponseCode,
    wake_zone: Option<String>,
    verified: Option<&VerifiedTsig>,
    now: u64,
) -> NotifyOutcome {
    let mut resp = Message::response(req.id, OpCode::Notify);
    resp.metadata.authoritative = rcode == ResponseCode::NoError;
    resp.metadata.response_code = rcode;
    if let Some(q) = req.queries.first() {
        resp.add_query(q.clone());
    }

    let wire = match verified {
        Some(v) => sign_response(&v.key, &resp, &v.request_mac, now)
            .unwrap_or_else(|_| resp.to_vec().unwrap_or_default()),
        None => resp.to_vec().unwrap_or_default(),
    };

    NotifyOutcome {
        wire,
        wake_zone,
        rcode,
    }
}

/// Send RFC 1996 UDP `NOTIFY` messages to all targets in `zone.config.also_notify` concurrently.
pub async fn send_notify(zone: &ZoneData, tsig: &TsigStore) -> Vec<(SocketAddr, Result<()>)> {
    let futs = zone.config.also_notify.iter().map(|target| async move {
        let addr = match parse_addr_or_ip(&target.addr) {
            Ok(sa) => sa,
            Err(e) => return (SocketAddr::from(([0, 0, 0, 0], 0)), Err(e)),
        };

        let key = match &target.tsig_key {
            Some(key_name) => match tsig.get(key_name) {
                Some(k) => Some(k),
                None => {
                    return (
                        addr,
                        Err(anyhow::anyhow!(
                            "unknown NOTIFY TSIG key {key_name:?} for {addr}"
                        )),
                    );
                }
            },
            None => None,
        };

        let res = send_single_notify(zone, addr, key.as_deref()).await;
        (addr, res)
    });

    join_all(futs).await
}

async fn send_single_notify(
    zone: &ZoneData,
    addr: SocketAddr,
    tsig_key: Option<&TsigKey>,
) -> Result<()> {
    let tx_id = next_tx_id();
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Notify);
    msg.metadata.authoritative = true;
    msg.add_query(Query::query(zone.apex.clone(), RecordType::SOA));
    if let Some(soa) = zone.soa_record() {
        msg.add_answer(soa.clone());
    }

    let (wire, req_mac) = match tsig_key {
        Some(key) => {
            let (w, mac) = sign_request(key, &msg, now_unix())?;
            (w, Some(mac))
        }
        None => (
            msg.to_vec()
                .map_err(|e| anyhow::anyhow!("encoding NOTIFY message: {e}"))?,
            None,
        ),
    };

    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("binding UDP socket for NOTIFY to {addr}"))?;
    sock.connect(addr)
        .await
        .with_context(|| format!("connecting UDP socket for NOTIFY to {addr}"))?;

    tokio::time::timeout(NOTIFY_TIMEOUT, sock.send(&wire))
        .await
        .with_context(|| format!("sending NOTIFY to {addr} timed out"))?
        .with_context(|| format!("sending NOTIFY to {addr}"))?;

    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(NOTIFY_TIMEOUT, sock.recv(&mut buf))
        .await
        .with_context(|| format!("waiting for NOTIFY response from {addr} timed out"))?
        .with_context(|| format!("reading NOTIFY response from {addr}"))?;

    let resp_bytes = &buf[..n];
    if let (Some(key), Some(mac)) = (tsig_key, req_mac.as_deref()) {
        verify_chained_message(key, resp_bytes, mac, true, now_unix())
            .with_context(|| format!("verifying NOTIFY response TSIG from {addr}"))?;
    }

    let resp = Message::from_vec(resp_bytes)
        .map_err(|e| anyhow::anyhow!("decoding NOTIFY response from {addr}: {e}"))?;
    if resp.id != tx_id {
        bail!(
            "NOTIFY response ID mismatch from {addr}: got {}, expected {tx_id}",
            resp.id
        );
    }
    if resp.response_code != ResponseCode::NoError {
        bail!("NOTIFY to {addr} returned RCODE {}", resp.response_code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use hickory_proto::rr::rdata::{A, TXT};
    use tokio::net::TcpListener;

    use warren_config::{
        Config, TsigAlgorithm, TsigKeyConfig, ZoneAclEntry, ZoneConfig, ZoneNotifyTarget,
        ZoneRecordConfig, ZoneSoaConfig,
    };

    fn make_tsig_store(name: &str, secret: &[u8]) -> TsigStore {
        TsigStore::from_config(&[TsigKeyConfig {
            name: name.into(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: Some(BASE64_STANDARD.encode(secret)),
            secret_env: None,
            secret_file: None,
        }])
        .unwrap()
    }

    fn make_primary_store(
        allow_transfer: Vec<ZoneAclEntry>,
        extra_records: Vec<ZoneRecordConfig>,
        also_notify: Vec<ZoneNotifyTarget>,
    ) -> ZoneStore {
        let mut records = vec![
            ZoneRecordConfig {
                name: "@".into(),
                rtype: "NS".into(),
                ttl: Some(3600),
                value: "ns1.example.com.".into(),
            },
            ZoneRecordConfig {
                name: "www".into(),
                rtype: "A".into(),
                ttl: Some(300),
                value: "192.0.2.1".into(),
            },
        ];
        records.extend(extra_records);

        let mut cfg = Config::default();
        cfg.zones.push(ZoneConfig {
            name: "example.com.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            default_ttl: 3600,
            file: None,
            soa: Some(ZoneSoaConfig {
                mname: "ns1.example.com.".into(),
                rname: "hostmaster.example.com.".into(),
                serial: 100,
                refresh: 3600,
                retry: 600,
                expire: 604800,
                minimum: 300,
                ttl: Some(3600),
            }),
            records,
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer,
            also_notify,
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        ZoneStore::from_config(&cfg).unwrap()
    }

    fn make_secondary_store(primary_addr: SocketAddr, primary_tsig: Option<String>) -> ZoneStore {
        let mut cfg = Config::default();
        cfg.zones.push(ZoneConfig {
            name: "example.com.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            default_ttl: 3600,
            file: None,
            soa: None,
            records: Vec::new(),
            primaries: vec![primary_addr.to_string()],
            primary_tsig,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        ZoneStore::from_config(&cfg).unwrap()
    }

    #[test]
    fn outbound_axfr_single_chunk_and_acl_enforcement() {
        let client_ok: IpAddr = "127.0.0.1".parse().unwrap();
        let client_bad: IpAddr = "198.51.100.5".parse().unwrap();
        let store = make_primary_store(
            vec![ZoneAclEntry {
                cidr: Some("127.0.0.0/8".into()),
                tsig_key: None,
            }],
            Vec::new(),
            Vec::new(),
        );

        let mut req = Message::new(11, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::AXFR,
        ));
        let wire = req.to_vec().unwrap();
        let parsed = Message::from_vec(&wire).unwrap();

        // Unauthorized client -> REFUSED.
        let refused = handle_transfer(&store, &TsigStore::default(), client_bad, &wire, &parsed);
        assert_eq!(refused.len(), 1);
        assert_eq!(
            Message::from_vec(&refused[0]).unwrap().response_code,
            ResponseCode::Refused
        );

        // Authorized client -> [SOA, NS, A, SOA].
        let frames = handle_transfer(&store, &TsigStore::default(), client_ok, &wire, &parsed);
        assert_eq!(frames.len(), 1);
        let resp = Message::from_vec(&frames[0]).unwrap();
        assert_eq!(resp.response_code, ResponseCode::NoError);
        assert!(resp.authoritative);
        assert_eq!(resp.queries.len(), 1);
        assert_eq!(resp.answers.len(), 4);
        assert_eq!(resp.answers.first().unwrap().record_type(), RecordType::SOA);
        assert_eq!(resp.answers.last().unwrap().record_type(), RecordType::SOA);
    }

    #[test]
    fn outbound_axfr_multi_chunk_with_tsig_chaining() {
        let tsig = make_tsig_store("xfer.example.com.", b"multi-chunk-tsig-secret");
        let key = tsig.get("xfer.example.com.").unwrap();

        // Add enough TXT records to easily exceed 64,000 bytes so AXFR splits across >= 2 chunks.
        let payload = "a".repeat(200);
        let extra: Vec<ZoneRecordConfig> = (0..450)
            .map(|i| ZoneRecordConfig {
                name: format!("host-{i:04}"),
                rtype: "TXT".into(),
                ttl: Some(300),
                value: format!("\"{payload}\""),
            })
            .collect();

        let store = make_primary_store(
            vec![ZoneAclEntry {
                cidr: None,
                tsig_key: Some("xfer.example.com.".into()),
            }],
            extra,
            Vec::new(),
        );

        let mut req = Message::new(55, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::AXFR,
        ));
        let now = now_unix();
        let (req_wire, req_mac) = sign_request(&key, &req, now).unwrap();
        let parsed = Message::from_vec(&req_wire).unwrap();

        let frames = handle_transfer(
            &store,
            &tsig,
            "127.0.0.1".parse().unwrap(),
            &req_wire,
            &parsed,
        );
        assert!(
            frames.len() >= 2,
            "expected multi-chunk AXFR (>64KB), got {} frame(s)",
            frames.len()
        );

        let mut prev_mac = req_mac;
        let mut total_answers = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            assert!(
                frame.len() <= u16::MAX as usize,
                "frame {idx} exceeds TCP DNS 64KiB limit: {}",
                frame.len()
            );
            prev_mac = verify_chained_message(&key, frame, &prev_mac, idx == 0, now_unix())
                .unwrap_or_else(|e| panic!("TSIG verify failed on frame {idx}: {e:#}"));
            let msg = Message::from_vec(frame).unwrap();
            assert!(msg.authoritative);
            if idx == 0 {
                assert_eq!(msg.queries.len(), 1);
            } else {
                assert!(msg.queries.is_empty());
            }
            total_answers.extend(msg.answers);
        }

        // Opening SOA + NS + www A + 450 TXT + Closing SOA = 454 records.
        assert_eq!(total_answers.len(), 454);
        assert_eq!(
            total_answers.first().unwrap().record_type(),
            RecordType::SOA
        );
        assert_eq!(total_answers.last().unwrap().record_type(), RecordType::SOA);
    }

    #[test]
    fn outbound_ixfr_up_to_date_incremental_and_fallback_to_axfr() {
        let client: IpAddr = "127.0.0.1".parse().unwrap();
        let store = make_primary_store(
            vec![ZoneAclEntry {
                cidr: Some("127.0.0.1/32".into()),
                tsig_key: None,
            }],
            Vec::new(),
            Vec::new(),
        );

        // Apply 2 deltas so serial advances 100 -> 101 -> 102.
        store
            .add_record(
                "example.com.",
                Record::from_rdata(
                    Name::from_ascii("v1.example.com.").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 101))),
                ),
            )
            .unwrap();
        store
            .add_record(
                "example.com.",
                Record::from_rdata(
                    Name::from_ascii("v2.example.com.").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 102))),
                ),
            )
            .unwrap();

        let zone = store.get_zone("example.com.").unwrap();
        assert_eq!(zone.serial, 102);
        let soa_template = zone.soa_record().unwrap().clone();

        let send_ixfr = |client_serial: u32| -> Vec<Record> {
            let mut req = Message::new(77, MessageType::Query, OpCode::Query);
            req.add_query(Query::query(
                Name::from_ascii("example.com.").unwrap(),
                RecordType::IXFR,
            ));
            req.add_authority(soa_with_serial(&soa_template, client_serial));
            let wire = req.to_vec().unwrap();
            let parsed = Message::from_vec(&wire).unwrap();
            let frames = handle_transfer(&store, &TsigStore::default(), client, &wire, &parsed);
            frames
                .into_iter()
                .flat_map(|f| Message::from_vec(&f).unwrap().answers)
                .collect()
        };

        // 1. Up-to-date (client serial 102 == current 102) -> single SOA(102).
        let up_to_date = send_ixfr(102);
        assert_eq!(up_to_date.len(), 1);
        assert_eq!(extract_soa_serial(&up_to_date[0]), Some(102));

        // 2. Incremental IXFR from serial 100 -> [SOA(102), SOA(100), SOA(101), v1, SOA(101), SOA(102), v2, SOA(102)].
        let inc = send_ixfr(100);
        assert_eq!(inc.len(), 8);
        assert_eq!(extract_soa_serial(&inc[0]), Some(102));
        assert_eq!(extract_soa_serial(&inc[1]), Some(100));
        assert_eq!(extract_soa_serial(&inc[2]), Some(101));
        assert_eq!(inc[3].name, Name::from_ascii("v1.example.com.").unwrap());
        assert_eq!(extract_soa_serial(&inc[4]), Some(101));
        assert_eq!(extract_soa_serial(&inc[5]), Some(102));
        assert_eq!(inc[6].name, Name::from_ascii("v2.example.com.").unwrap());
        assert_eq!(extract_soa_serial(&inc[7]), Some(102));

        // 3. Too-old serial (50, not in journal) -> falls back cleanly to full AXFR!
        let fallback = send_ixfr(50);
        assert_eq!(extract_soa_serial(&fallback[0]), Some(102));
        // Second record is NOT an SOA (AXFR contains NS / A records before closing SOA).
        assert_ne!(fallback[1].record_type(), RecordType::SOA);
        assert_eq!(extract_soa_serial(fallback.last().unwrap()), Some(102));
    }

    async fn spawn_mock_primary(
        primary_zones: ZoneStore,
        tsig: TsigStore,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, peer)) = listener.accept().await else {
                    break;
                };
                let zones = primary_zones.clone();
                let tsig = tsig.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut req_wire = vec![0u8; len];
                    if sock.read_exact(&mut req_wire).await.is_err() {
                        return;
                    }
                    let Ok(req) = Message::from_vec(&req_wire) else {
                        return;
                    };
                    let frames = handle_transfer(&zones, &tsig, peer.ip(), &req_wire, &req);
                    for frame in frames {
                        let flen = (frame.len() as u16).to_be_bytes();
                        if sock.write_all(&flen).await.is_err() {
                            return;
                        }
                        if sock.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                    let _ = sock.flush().await;
                });
            }
        });

        (addr, handle)
    }

    #[tokio::test]
    async fn signed_secondary_answers_after_restart_without_primary() {
        let dir = std::env::temp_dir().join(format!("warren-signed-xfr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let primary = make_primary_store(
            vec![ZoneAclEntry {
                cidr: Some("127.0.0.1/32".into()),
                tsig_key: None,
            }],
            vec![],
            vec![],
        );
        let mut zone = (*primary.get_zone("example.com.").unwrap()).clone();
        zone.config.dnssec.enabled = true;
        primary.put_zone_data(zone);
        crate::dnssec::sign_and_apply_by_key(&primary, "example.com.", &dir, now_unix()).unwrap();
        let tsig = TsigStore::default();
        let (addr, task) = spawn_mock_primary(primary, tsig.clone()).await;
        let mut cfg = Config::default();
        cfg.server.state_dir = dir.clone();
        cfg.zones.push(
            make_secondary_store(addr, None)
                .get_zone("example.com.")
                .unwrap()
                .config
                .clone(),
        );
        let secondary = ZoneStore::from_config(&cfg).unwrap();
        pull_zone(&secondary, &tsig, "example.com.", &dir)
            .await
            .unwrap();
        task.abort();
        let _ = task.await;
        let transferred = secondary.get_zone("example.com.").unwrap();
        assert!(transferred.is_signed());
        let reopened = ZoneStore::from_config(&cfg).unwrap();
        let zone = reopened.get_zone("example.com.").unwrap();
        let resolve = |name, ty| {
            let query = Query::query(Name::from_ascii(name).unwrap(), ty);
            let crate::ZoneResolution::Authoritative { message, .. } = zone.resolve(&query, true)
            else {
                panic!("not authoritative")
            };
            message
        };
        let positive = resolve("www.example.com.", RecordType::A);
        let keys = resolve("example.com.", RecordType::DNSKEY);
        assert!(
            keys.answers
                .iter()
                .any(|r| r.record_type() == RecordType::DNSKEY)
        );
        assert!(
            positive
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::A)
        );
        assert!(
            positive
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::RRSIG)
        );
        let denial = resolve("missing.example.com.", RecordType::A);
        assert_eq!(denial.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            denial
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC3)
        );
        assert!(
            denial
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::RRSIG)
        );
        assert_eq!(zone.dnssec_records, transferred.dnssec_records);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn pull_zone_cold_axfr_then_incremental_ixfr_and_up_to_date_over_loopback() {
        let tsig = make_tsig_store("sync-key.example.com.", b"loopback-sync-secret");
        let primary_store = make_primary_store(
            vec![ZoneAclEntry {
                cidr: Some("127.0.0.1/32".into()),
                tsig_key: Some("sync-key.example.com.".into()),
            }],
            Vec::new(),
            Vec::new(),
        );
        let (primary_addr, server_task) =
            spawn_mock_primary(primary_store.clone(), tsig.clone()).await;

        let secondary_store =
            make_secondary_store(primary_addr, Some("sync-key.example.com.".into()));

        let state_dir =
            std::env::temp_dir().join(format!("warren-transfer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);

        // 1. Cold pull -> AXFR populates serial 100 and writes cache file.
        let serial = pull_zone(&secondary_store, &tsig, "example.com.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial, 100);
        let sec_zone = secondary_store.get_zone("example.com.").unwrap();
        assert_eq!(sec_zone.serial, 100);
        assert!(
            sec_zone
                .get_rrset(
                    &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                    RecordType::A
                )
                .is_some()
        );
        let cache_file = state_dir.join("zones/example.com.zone");
        assert!(cache_file.is_file());

        // 2. Pull again when nothing changed -> IXFR up-to-date returns 100.
        let serial2 = pull_zone(&secondary_store, &tsig, "example.com.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial2, 100);

        // 3. Mutate primary (add `added.example.com.` and remove `www.example.com.`) -> serial 101.
        let www_rec = primary_store
            .get_zone("example.com.")
            .unwrap()
            .get_rrset(
                &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                RecordType::A,
            )
            .unwrap()[0]
            .clone();
        primary_store
            .apply_delta(
                "example.com.",
                vec![www_rec],
                vec![Record::from_rdata(
                    Name::from_ascii("added.example.com.").unwrap(),
                    120,
                    RData::TXT(TXT::try_new([b"ixfr-works".as_slice()].into_iter()).unwrap()),
                )],
            )
            .unwrap();

        // 4. Warm pull -> IXFR applies incremental delta cleanly -> serial 101.
        let serial3 = pull_zone(&secondary_store, &tsig, "example.com.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial3, 101);
        let sec_zone = secondary_store.get_zone("example.com.").unwrap();
        assert_eq!(sec_zone.serial, 101);
        assert!(
            sec_zone
                .get_rrset(
                    &canonical_name(&Name::from_ascii("www.example.com.").unwrap()),
                    RecordType::A
                )
                .is_none()
        );
        assert!(
            sec_zone
                .get_rrset(
                    &canonical_name(&Name::from_ascii("added.example.com.").unwrap()),
                    RecordType::TXT
                )
                .is_some()
        );

        server_task.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn inbound_and_outbound_notify_with_tsig_and_rejection() {
        let tsig = make_tsig_store("notify-key.example.com.", b"notify-secret-key-bytes");

        // Bind a local UDP socket simulating a Secondary listening for NOTIFY.
        let sec_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sec_addr = sec_sock.local_addr().unwrap();

        // Configure secondary expecting NOTIFY from 127.0.0.1 with `notify-key.example.com.`.
        let secondary_store = make_secondary_store(
            "127.0.0.1:5353".parse().unwrap(),
            Some("notify-key.example.com.".into()),
        );

        // Unauthorized IP -> REFUSED.
        let mut bad_notify = Message::new(9, MessageType::Query, OpCode::Notify);
        bad_notify.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::SOA,
        ));
        let bad_wire = bad_notify.to_vec().unwrap();
        let bad_parsed = Message::from_vec(&bad_wire).unwrap();
        let out = handle_notify(
            &secondary_store,
            &tsig,
            "198.51.100.7".parse().unwrap(),
            &bad_wire,
            &bad_parsed,
        );
        assert_eq!(out.rcode, ResponseCode::Refused);
        assert_eq!(out.wake_zone, None);

        // Authorized IP but missing required `primary_tsig` -> NOTAUTH.
        let out = handle_notify(
            &secondary_store,
            &tsig,
            "127.0.0.1".parse().unwrap(),
            &bad_wire,
            &bad_parsed,
        );
        assert_eq!(out.rcode, ResponseCode::NotAuth);
        assert_eq!(out.wake_zone, None);

        // Spawn responder task that handles one inbound NOTIFY via `handle_notify`.
        let sec_store_clone = secondary_store.clone();
        let tsig_clone = tsig.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = sec_sock.recv_from(&mut buf).await.unwrap();
            let parsed = Message::from_vec(&buf[..n]).unwrap();
            let outcome =
                handle_notify(&sec_store_clone, &tsig_clone, peer.ip(), &buf[..n], &parsed);
            sec_sock.send_to(&outcome.wire, peer).await.unwrap();
            outcome
        });

        // Primary sends NOTIFY via `send_notify` with TSIG.
        let primary_store = make_primary_store(
            Vec::new(),
            Vec::new(),
            vec![ZoneNotifyTarget {
                addr: sec_addr.to_string(),
                tsig_key: Some("notify-key.example.com.".into()),
            }],
        );
        let primary_zone = primary_store.get_zone("example.com.").unwrap();
        let results = send_notify(&primary_zone, &tsig).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, sec_addr);
        assert!(
            results[0].1.is_ok(),
            "send_notify failed: {:?}",
            results[0].1
        );

        let notify_outcome = recv_task.await.unwrap();
        assert_eq!(notify_outcome.rcode, ResponseCode::NoError);
        assert_eq!(notify_outcome.wake_zone.as_deref(), Some("example.com."));
    }

    #[test]
    fn incremental_ixfr_accumulator_multiframe_and_budget_limits() {
        let apex = Name::from_ascii("example.com.").unwrap();
        let apex_key = canonical_name(&apex);
        let mk_soa = |serial: u32| {
            Record::from_rdata(
                apex.clone(),
                3600,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns1.example.com.").unwrap(),
                    Name::from_ascii("hostmaster.example.com.").unwrap(),
                    serial,
                    3600,
                    600,
                    604800,
                    300,
                )),
            )
        };
        let mk_a = |owner: &str, ip: Ipv4Addr| {
            Record::from_rdata(Name::from_ascii(owner).unwrap(), 300, RData::A(A(ip)))
        };

        let del1 = mk_a("old1.example.com.", Ipv4Addr::new(192, 0, 2, 1));
        let add1 = mk_a("new1.example.com.", Ipv4Addr::new(192, 0, 2, 2));
        let del2 = mk_a("old2.example.com.", Ipv4Addr::new(192, 0, 2, 3));
        let add2a = mk_a("new2a.example.com.", Ipv4Addr::new(192, 0, 2, 4));
        let add2b = mk_a("new2b.example.com.", Ipv4Addr::new(192, 0, 2, 5));

        // Split a 2-delta IXFR (100 -> 101 -> 102) across 6 awkward frame boundaries
        // (including single-SOA frames and mid-add/mid-delete splits).
        let frames: Vec<Vec<Record>> = vec![
            vec![mk_soa(102)],
            vec![mk_soa(100), del1.clone()],
            vec![mk_soa(101)],
            vec![add1.clone(), mk_soa(101)],
            vec![del2.clone(), mk_soa(102), add2a.clone()],
            vec![add2b.clone(), mk_soa(102)],
        ];

        let mut acc = TransferAccumulator::new(apex_key.clone(), RecordType::IXFR, Some(100));
        let mut finished = None;
        for (i, frame) in frames.into_iter().enumerate() {
            acc.account_wire_bytes(128).unwrap();
            let res = acc.push_answers(frame).unwrap();
            if i < 5 {
                assert!(res.is_none(), "frame {i} should not finish IXFR early");
            } else {
                finished = res;
            }
        }

        match finished.expect("IXFR should complete on closing SOA") {
            TransferPayload::Incremental {
                new_serial, deltas, ..
            } => {
                assert_eq!(new_serial, 102);
                assert_eq!(deltas.len(), 2);
                assert_eq!(deltas[0].from_serial, 100);
                assert_eq!(deltas[0].to_serial, 101);
                assert_eq!(deltas[0].deleted, vec![del1.clone()]);
                assert_eq!(deltas[0].added, vec![add1.clone()]);
                assert_eq!(deltas[1].from_serial, 101);
                assert_eq!(deltas[1].to_serial, 102);
                assert_eq!(deltas[1].deleted, vec![del2.clone()]);
                assert_eq!(deltas[1].added, vec![add2a.clone(), add2b.clone()]);
            }
            _ => panic!("expected Incremental IXFR payload"),
        }

        // Trailing record after closing IXFR SOA must be rejected.
        let mut trailing_acc =
            TransferAccumulator::new(apex_key.clone(), RecordType::IXFR, Some(100));
        let err = trailing_acc
            .push_answers(vec![
                mk_soa(101),
                mk_soa(100),
                del1.clone(),
                mk_soa(101),
                add1.clone(),
                mk_soa(101),
                add2a.clone(),
            ])
            .err()
            .expect("trailing record after closing IXFR SOA should error");
        assert!(err.to_string().contains("trailing records"));

        // Cumulative record budget rejection.
        let mut rec_limited =
            TransferAccumulator::with_limits(apex_key.clone(), RecordType::AXFR, None, 3, 1024);
        assert!(
            rec_limited
                .push_answers(vec![mk_soa(10), del1.clone(), add1.clone()])
                .unwrap()
                .is_none()
        );
        let rec_err = rec_limited
            .push_answers(vec![mk_soa(10)])
            .err()
            .expect("4th record should exceed max_records=3");
        assert!(rec_err.to_string().contains("maximum record budget"));

        // Cumulative byte budget rejection.
        let mut byte_limited =
            TransferAccumulator::with_limits(apex_key, RecordType::AXFR, None, 100, 256);
        byte_limited.account_wire_bytes(200).unwrap();
        let byte_err = byte_limited
            .account_wire_bytes(57)
            .expect_err("257 cumulative bytes should exceed max_bytes=256");
        assert!(
            byte_err
                .to_string()
                .contains("maximum cumulative byte budget")
        );
    }

    #[tokio::test]
    async fn split_horizon_secondaries_preserve_distinct_cache_files_and_variants() {
        let state_dir = std::env::temp_dir().join(format!(
            "warren-split-secondary-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&state_dir);

        // Legacy bare apex keys keep exact `<apex>.zone` / `root.zone` filenames.
        assert_eq!(
            secondary_cache_path_for_key(&state_dir, "example.com."),
            state_dir.join("zones/example.com.zone")
        );
        assert_eq!(
            secondary_cache_path_for_key(&state_dir, "."),
            state_dir.join("zones/root.zone")
        );
        let scoped_a_path =
            secondary_cache_path_for_key(&state_dir, "example.com.[views=lan;clients=10.0.0.0/24]");
        let scoped_b_path = secondary_cache_path_for_key(
            &state_dir,
            "example.com.[views=wan;clients=198.51.100.0/24]",
        );
        assert_ne!(scoped_a_path, state_dir.join("zones/example.com.zone"));
        assert_ne!(scoped_a_path, scoped_b_path);
        let fname_a = scoped_a_path.file_name().unwrap().to_str().unwrap();
        assert!(fname_a.starts_with("example.com__") && fname_a.ends_with(".zone"));
        assert!(!fname_a.contains('/') && !fname_a.contains('['));

        // Two distinct primaries serving different contents for `example.com.`.
        let make_pri = |ip: &str, serial: u32| {
            let mut cfg = Config::default();
            cfg.zones.push(ZoneConfig {
                name: "example.com.".into(),
                kind: ZoneKind::Primary,
                enabled: true,
                default_ttl: 300,
                file: None,
                soa: Some(ZoneSoaConfig {
                    mname: "ns1.example.com.".into(),
                    rname: "hostmaster.example.com.".into(),
                    serial,
                    refresh: 3600,
                    retry: 600,
                    expire: 604800,
                    minimum: 300,
                    ttl: Some(300),
                }),
                records: vec![
                    ZoneRecordConfig {
                        name: "@".into(),
                        rtype: "NS".into(),
                        ttl: Some(300),
                        value: "ns1.example.com.".into(),
                    },
                    ZoneRecordConfig {
                        name: "www".into(),
                        rtype: "A".into(),
                        ttl: Some(300),
                        value: ip.into(),
                    },
                ],
                primaries: Vec::new(),
                primary_tsig: None,
                allow_transfer: vec![ZoneAclEntry {
                    cidr: Some("127.0.0.1/32".into()),
                    tsig_key: None,
                }],
                also_notify: Vec::new(),
                allow_update: Vec::new(),
                dnssec: Default::default(),
                views: Vec::new(),
                clients: Vec::new(),
            });
            ZoneStore::from_config(&cfg).unwrap()
        };

        let pri_default = make_pri("192.0.2.10", 100);
        let pri_lan = make_pri("10.0.0.10", 200);
        let empty_tsig = TsigStore::default();
        let (addr_default, task_default) =
            spawn_mock_primary(pri_default, empty_tsig.clone()).await;
        let (addr_lan, task_lan) = spawn_mock_primary(pri_lan, empty_tsig.clone()).await;

        let mut sec_cfg = Config::default();
        sec_cfg.server.state_dir = state_dir.clone();
        sec_cfg.zones.push(ZoneConfig {
            name: "example.com.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            default_ttl: 300,
            file: None,
            soa: None,
            records: Vec::new(),
            primaries: vec![addr_default.to_string()],
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        sec_cfg.zones.push(ZoneConfig {
            name: "example.com.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            default_ttl: 300,
            file: None,
            soa: None,
            records: Vec::new(),
            primaries: vec![addr_lan.to_string()],
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: vec!["10.0.0.0/24".into()],
        });

        let default_key = crate::zone_key(&sec_cfg.zones[0]);
        let lan_key = crate::zone_key(&sec_cfg.zones[1]);
        assert_eq!(default_key, "example.com.");
        assert_ne!(default_key, lan_key);

        let sec_store = ZoneStore::from_config(&sec_cfg).unwrap();
        let s1 = pull_zone_by_key(&sec_store, &empty_tsig, &default_key, &state_dir)
            .await
            .unwrap();
        let s2 = pull_zone_by_key(&sec_store, &empty_tsig, &lan_key, &state_dir)
            .await
            .unwrap();
        assert_eq!(s1, 100);
        assert_eq!(s2, 200);

        let default_cache = secondary_cache_path_for_key(&state_dir, &default_key);
        let lan_cache = secondary_cache_path_for_key(&state_dir, &lan_key);
        assert_ne!(default_cache, lan_cache);
        assert!(default_cache.is_file());
        assert!(lan_cache.is_file());

        // Both views serve their own distinct records in memory.
        let q = Query::query(Name::from_ascii("www.example.com.").unwrap(), RecordType::A);
        let pub_ip: IpAddr = "198.51.100.5".parse().unwrap();
        let lan_ip: IpAddr = "10.0.0.5".parse().unwrap();
        let answer_ip = |store: &ZoneStore, ip: IpAddr| -> String {
            match store.resolve_for_client(&q, ip, false).unwrap() {
                crate::ZoneResolution::Authoritative { message, .. } => {
                    message.answers[0].data.to_string()
                }
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(answer_ip(&sec_store, pub_ip), "192.0.2.10");
        assert_eq!(answer_ip(&sec_store, lan_ip), "10.0.0.10");

        // Fresh restart from config reloads both distinct cache files into their respective variants.
        let restarted = ZoneStore::from_config(&sec_cfg).unwrap();
        assert_eq!(restarted.get_zone_by_key(&default_key).unwrap().serial, 100);
        assert_eq!(restarted.get_zone_by_key(&lan_key).unwrap().serial, 200);
        assert_eq!(answer_ip(&restarted, pub_ip), "192.0.2.10");
        assert_eq!(answer_ip(&restarted, lan_ip), "10.0.0.10");

        task_default.abort();
        task_lan.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn secondary_up_to_date_refresh_persists_mtime_across_restart() {
        let state_dir = std::env::temp_dir().join(format!(
            "warren-up-to-date-mtime-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&state_dir);

        // Primary with a short SOA expire (60s) so backdating the cache file by 1 hour expires it.
        let mut pri_cfg = Config::default();
        pri_cfg.zones.push(ZoneConfig {
            name: "expire.test.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            default_ttl: 300,
            file: None,
            soa: Some(ZoneSoaConfig {
                mname: "ns1.expire.test.".into(),
                rname: "hostmaster.expire.test.".into(),
                serial: 42,
                refresh: 30,
                retry: 10,
                expire: 60,
                minimum: 30,
                ttl: Some(300),
            }),
            records: vec![
                ZoneRecordConfig {
                    name: "@".into(),
                    rtype: "NS".into(),
                    ttl: Some(300),
                    value: "ns1.expire.test.".into(),
                },
                ZoneRecordConfig {
                    name: "www".into(),
                    rtype: "A".into(),
                    ttl: Some(300),
                    value: "192.0.2.42".into(),
                },
            ],
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer: vec![ZoneAclEntry {
                cidr: Some("127.0.0.1/32".into()),
                tsig_key: None,
            }],
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        let primary_store = ZoneStore::from_config(&pri_cfg).unwrap();
        let tsig = TsigStore::default();
        let (primary_addr, server_task) = spawn_mock_primary(primary_store, tsig.clone()).await;

        let mut sec_cfg = Config::default();
        sec_cfg.server.state_dir = state_dir.clone();
        sec_cfg.zones.push(ZoneConfig {
            name: "expire.test.".into(),
            kind: ZoneKind::Secondary,
            enabled: true,
            default_ttl: 300,
            file: None,
            soa: None,
            records: Vec::new(),
            primaries: vec![primary_addr.to_string()],
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });

        let sec_store = ZoneStore::from_config(&sec_cfg).unwrap();
        let serial = pull_zone(&sec_store, &tsig, "expire.test.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial, 42);

        let cache_file = secondary_cache_path_for_key(&state_dir, "expire.test.");
        assert!(cache_file.is_file());

        // Backdate the cache file's mtime well past SOA EXPIRE (60s).
        let stale_time = SystemTime::now() - Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&cache_file)
            .unwrap()
            .set_modified(stale_time)
            .unwrap();

        // Sanity check: restarting with the stale mtime sees the secondary as expired.
        let stale_restart = ZoneStore::from_config(&sec_cfg).unwrap();
        assert!(
            stale_restart
                .get_zone("expire.test.")
                .unwrap()
                .is_expired(now_unix()),
            "stale cache file mtime should appear expired before UpToDate refresh"
        );

        // Trigger IXFR when primary serial is unchanged -> UpToDate must refresh mtime on disk!
        let serial2 = pull_zone(&sec_store, &tsig, "expire.test.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial2, 42);

        let refreshed_mtime = std::fs::metadata(&cache_file)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            now_unix().saturating_sub(refreshed_mtime) < 10,
            "cache file mtime should be refreshed on UpToDate"
        );

        // Fresh restart from config must now see the secondary as NON-expired!
        let restarted = ZoneStore::from_config(&sec_cfg).unwrap();
        let restarted_zone = restarted.get_zone("expire.test.").unwrap();
        assert_eq!(restarted_zone.serial, 42);
        assert!(
            !restarted_zone.is_expired(now_unix()),
            "secondary should remain non-expired after restart following UpToDate refresh"
        );

        // Also verify UpToDate recreates the cache file if it was missing on disk.
        std::fs::remove_file(&cache_file).unwrap();
        assert!(!cache_file.exists());
        let serial3 = pull_zone(&sec_store, &tsig, "expire.test.", &state_dir)
            .await
            .unwrap();
        assert_eq!(serial3, 42);
        assert!(cache_file.is_file());
        let restarted_after_recreate = ZoneStore::from_config(&sec_cfg).unwrap();
        assert!(
            !restarted_after_recreate
                .get_zone("expire.test.")
                .unwrap()
                .is_expired(now_unix())
        );

        server_task.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
