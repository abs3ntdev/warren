//! Authoritative DNS zone storage, BIND import/export, and RFC 1034 / RFC 4592 resolution.

pub mod bind;
pub mod dnssec;
pub mod transfer;
pub mod tsig;
pub mod update;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use hickory_proto::dnssec::Nsec3HashAlgorithm;
use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
use ipnet::IpNet;
use sha2::{Digest as _, Sha256};

use warren_config::{
    Config, ViewConfig, ZoneConfig, ZoneKind, ZonePrimary, ZoneSoaConfig, parse_zone_primary,
};

pub use warren_config::{CanonicalName, canonical_name, parse_fqdn};

/// Default maximum number of IXFR deltas retained in a zone's change journal.
pub const DEFAULT_MAX_JOURNAL_LEN: usize = 64;

/// Maximum number of in-zone CNAME hops followed during authoritative resolution.
pub const MAX_CNAME_HOPS: usize = 8;

/// Increment a zone SOA serial using RFC 1982 wrapping arithmetic (skipping `0` -> `1`).
pub fn next_serial(current: u32) -> u32 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Record diff between two consecutive SOA serials, used to serve IXFR (RFC 1995).
///
/// `deleted` and `added` record the non-SOA records removed/added during the transition
/// from `from_serial` to `to_serial`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDelta {
    pub from_serial: u32,
    pub to_serial: u32,
    pub deleted: Vec<Record>,
    pub added: Vec<Record>,
}

/// Target entry for an `ANAME` / `ALIAS` apex-flattening record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnameTarget {
    /// Normalized FQDN target to resolve for `A` / `AAAA` queries.
    pub target: Name,
    /// Maximum TTL (seconds) clamped onto flattened answers.
    pub ttl: u32,
}

/// Deterministic canonical key for a [`ZoneConfig`], distinguishing view/client-scoped zones
/// that share the same apex name. Unscoped zones use their canonical apex string (e.g. `example.com.`).
pub fn zone_key(cfg: &ZoneConfig) -> String {
    let apex_str = parse_fqdn(&cfg.name)
        .map(|n| canonical_name(&n).to_string())
        .unwrap_or_else(|_| cfg.name.trim().to_ascii_lowercase());
    if cfg.views.is_empty() && cfg.clients.is_empty() {
        return apex_str;
    }
    let mut views = cfg.views.clone();
    views.sort();
    views.dedup();
    let mut clients: Vec<String> = cfg
        .clients
        .iter()
        .map(|c| {
            c.parse::<IpNet>()
                .map(|n| n.to_string())
                .unwrap_or_else(|_| c.trim().to_string())
        })
        .collect();
    clients.sort();
    clients.dedup();
    format!(
        "{apex_str}[views={};clients={}]",
        views.join(","),
        clients.join(",")
    )
}

/// Immutable snapshot of one loaded authoritative zone.
#[derive(Debug, Clone)]
pub struct ZoneData {
    /// Normalized FQDN apex of the zone (e.g. `example.com.`).
    pub apex: Name,
    /// Precomputed string representation of `apex` (e.g. `example.com.`), matching `apex.to_string()`.
    pub apex_str: Arc<str>,
    /// Lowercase canonical key of the zone apex.
    pub apex_key: CanonicalName,
    /// Whether any non-apex owner in `records` carries a non-empty `NS` RRset (sub-zone delegation).
    pub has_delegations: bool,
    /// Role of the zone (`Primary`, `Secondary`, or `Stub`).
    pub kind: ZoneKind,
    /// Zone configuration.
    pub config: ZoneConfig,
    /// Current SOA serial (`0` when no SOA has been loaded yet, e.g. uninitialized secondary).
    pub serial: u32,
    /// Parsed primary server addresses for `Secondary` and `Stub` zones.
    pub primaries: Vec<SocketAddr>,
    /// Parsed primary server endpoints (including optional XFR-over-TLS SNI) for `Secondary` and `Stub` zones.
    pub primary_endpoints: Vec<ZonePrimary>,
    /// Authoritative zone records indexed by canonical owner name -> record type -> RRset.
    pub records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    /// `ANAME` / `ALIAS` apex-flattening targets indexed by canonical owner name.
    pub anames: BTreeMap<CanonicalName, Vec<AnameTarget>>,
    /// Resolved client networks for view/client-scoped zones (from `config.clients` + referenced `views[].clients`).
    /// Empty for unscoped default zones.
    pub client_nets: Vec<IpNet>,
    /// Optional DNSSEC overlay records (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`),
    /// indexed by canonical owner name -> record type -> RRset.
    pub dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    /// Bounded IXFR change journal (oldest first, newest last).
    pub journal: VecDeque<ZoneDelta>,
    /// Unix timestamp (seconds) of the last successful load or transfer (used for secondary expiry).
    pub last_refreshed_unix: Option<u64>,
    /// SHA-256 digest of the source BIND zone file on disk when this snapshot was loaded from a
    /// file-backed `Primary` zone (used to detect out-of-band zone file edits across reloads).
    pub source_file_hash: Option<[u8; 32]>,
}

fn resolve_zone_client_nets(zc: &ZoneConfig, all_views: &[ViewConfig]) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for c in &zc.clients {
        let net = c
            .parse::<IpNet>()
            .with_context(|| format!("zone {}: invalid client CIDR {c:?}", zc.name))?;
        nets.push(net);
    }
    for vname in &zc.views {
        if let Some(v) = all_views.iter().find(|v| v.name == *vname) {
            if v.clients.is_empty() {
                nets.push("0.0.0.0/0".parse().unwrap());
                nets.push("::/0".parse().unwrap());
            } else {
                nets.extend(v.clients.iter().copied());
            }
        }
    }
    nets.sort_by_key(|n| std::cmp::Reverse(n.prefix_len()));
    nets.dedup();
    Ok(nets)
}

fn build_aname_map(
    apex_key: &CanonicalName,
    raw_anames: Vec<(Name, Name, u32)>,
) -> Result<BTreeMap<CanonicalName, Vec<AnameTarget>>> {
    let mut map: BTreeMap<CanonicalName, Vec<AnameTarget>> = BTreeMap::new();
    for (mut owner, mut target, ttl) in raw_anames {
        owner.set_fqdn(true);
        target.set_fqdn(true);
        let owner_key = canonical_name(&owner);
        if !apex_key.zone_of(&owner_key) {
            bail!("ANAME owner `{owner_key}` is outside zone `{apex_key}`");
        }
        let entry = AnameTarget { target, ttl };
        let list = map.entry(owner_key).or_default();
        if !list.contains(&entry) {
            list.push(entry);
        }
    }
    Ok(map)
}

impl ZoneData {
    /// Deterministic canonical key for this zone variant (distinguishing split-horizon views/clients).
    pub fn zone_key(&self) -> String {
        zone_key(&self.config)
    }

    /// Whether this zone is scoped to specific views or client CIDRs (not the default unscoped zone).
    pub fn is_scoped(&self) -> bool {
        !self.config.views.is_empty()
            || !self.config.clients.is_empty()
            || !self.client_nets.is_empty()
    }

    /// Load a single zone snapshot from its [`ZoneConfig`] (without top-level view resolution).
    pub fn from_config(zc: &ZoneConfig) -> Result<Self> {
        Self::from_config_with_views(zc, &[])
    }

    /// Load a single zone snapshot from its [`ZoneConfig`], resolving any referenced `views[]`
    /// client networks against `all_views`.
    pub fn from_config_with_views(zc: &ZoneConfig, all_views: &[ViewConfig]) -> Result<Self> {
        Self::from_config_with_views_and_state_dir(zc, all_views, None)
    }

    /// Load a single zone snapshot from its [`ZoneConfig`], resolving referenced `views[]`
    /// client networks and (when `state_dir` is provided) preloading any default on-disk cache
    /// file for `Secondary` zones without an explicit `file` path.
    pub(crate) fn from_config_with_views_and_state_dir(
        zc: &ZoneConfig,
        all_views: &[ViewConfig],
        state_dir: Option<&Path>,
    ) -> Result<Self> {
        let apex =
            parse_fqdn(&zc.name).with_context(|| format!("invalid zone name {:?}", zc.name))?;
        let apex_key = canonical_name(&apex);
        let primary_endpoints: Vec<ZonePrimary> = zc
            .primaries
            .iter()
            .map(|p| {
                parse_zone_primary(p)
                    .with_context(|| format!("zone {}: invalid primary {p:?}", zc.name))
            })
            .collect::<Result<_>>()?;
        let primaries: Vec<SocketAddr> = primary_endpoints.iter().map(|ep| ep.addr).collect();
        let client_nets = resolve_zone_client_nets(zc, all_views)?;

        let mut zone = match zc.kind {
            ZoneKind::Stub => Self::from_records(
                apex,
                ZoneKind::Stub,
                zc.clone(),
                primaries,
                Vec::new(),
                None,
            )?,
            ZoneKind::Secondary => {
                // If an on-disk cached zone file already exists for a secondary (either explicit
                // `zc.file` or the default per-zone-key cache under `state_dir/zones/`), load it
                // and derive `last_refreshed_unix` from its mtime; otherwise leave it empty until
                // AXFR populates it via `put_zone_data`.
                let explicit_file = zc.file.clone();
                let default_cache = if explicit_file.is_none() {
                    state_dir.map(|sd| transfer::secondary_cache_path_for_key(sd, &zone_key(zc)))
                } else {
                    None
                };
                if let Some(path) = explicit_file.as_deref()
                    && path.is_file()
                {
                    let (recs, raw_anames) =
                        transfer::read_secondary_cache(path, &apex, zc.default_ttl)?;
                    let mtime = std::fs::metadata(path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or_else(now_unix);
                    let mut z = Self::from_records(
                        apex,
                        ZoneKind::Secondary,
                        zc.clone(),
                        primaries,
                        recs,
                        Some(mtime),
                    )?;
                    z.anames = build_aname_map(&apex_key, raw_anames)?;
                    z
                } else if let Some(path) = default_cache.as_deref()
                    && path.is_file()
                {
                    match transfer::read_secondary_cache(path, &apex, zc.default_ttl) {
                        Ok((recs, raw_anames)) => {
                            let mtime = std::fs::metadata(path)
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or_else(now_unix);
                            match Self::from_records(
                                apex.clone(),
                                ZoneKind::Secondary,
                                zc.clone(),
                                primaries.clone(),
                                recs,
                                Some(mtime),
                            ) {
                                Ok(mut z) => {
                                    z.anames =
                                        build_aname_map(&apex_key, raw_anames).unwrap_or_default();
                                    z
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        zone = %apex,
                                        path = %path.display(),
                                        error = %e,
                                        "failed to load cached secondary zone"
                                    );
                                    Self::from_records(
                                        apex,
                                        ZoneKind::Secondary,
                                        zc.clone(),
                                        primaries,
                                        Vec::new(),
                                        None,
                                    )?
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                zone = %apex,
                                path = %path.display(),
                                error = %e,
                                "failed to parse cached secondary zone file"
                            );
                            Self::from_records(
                                apex,
                                ZoneKind::Secondary,
                                zc.clone(),
                                primaries,
                                Vec::new(),
                                None,
                            )?
                        }
                    }
                } else {
                    Self::from_records(
                        apex,
                        ZoneKind::Secondary,
                        zc.clone(),
                        primaries,
                        Vec::new(),
                        None,
                    )?
                }
            }
            ZoneKind::Primary => {
                let mut all_records = Vec::new();
                let mut raw_anames = Vec::new();
                let mut source_file_hash = None;
                let mut snapshot = false;
                if let Some(path) = &zc.file {
                    let text = std::fs::read_to_string(path)
                        .with_context(|| format!("reading zone file {}", path.display()))?;
                    source_file_hash = Some(Sha256::digest(text.as_bytes()).into());
                    snapshot = update::is_primary_snapshot(&text, zc)?;
                    (all_records, raw_anames) = bind::parse_bind_zone_inner(
                        &text,
                        Some(path.clone()),
                        &apex,
                        zc.default_ttl,
                    )
                    .with_context(|| format!("parsing zone file {}", path.display()))?;
                }
                // Unmarked BIND files still merge with inline configuration. Once written,
                // a complete snapshot owns the SOA and records, including deletions.
                if !snapshot {
                    for rec_cfg in &zc.records {
                        if let Some(aname) =
                            bind::parse_aname_config(&apex, zc.default_ttl, rec_cfg)?
                        {
                            raw_anames.push(aname);
                        } else {
                            let rec = bind::parse_record_config(&apex, zc.default_ttl, rec_cfg)?;
                            all_records.push(rec);
                        }
                    }
                    if let Some(soa_cfg) = &zc.soa {
                        let soa_rec = build_soa_record(&apex, zc.default_ttl, soa_cfg)?;
                        // Explicit `soa` config overrides any SOA from file/records.
                        all_records.retain(|r| {
                            !(r.record_type() == RecordType::SOA
                                && canonical_name(&r.name) == apex_key)
                        });
                        all_records.push(soa_rec);
                    }
                }
                if !all_records.iter().any(|r| {
                    r.record_type() == RecordType::SOA && canonical_name(&r.name) == apex_key
                }) {
                    // Synthesize a sensible default SOA so NXDOMAIN/NODATA always carry a valid RFC 2308 SOA.
                    all_records.push(default_soa_record(&apex, zc.default_ttl)?);
                }
                let mut z = Self::from_records(
                    apex,
                    ZoneKind::Primary,
                    zc.clone(),
                    primaries,
                    all_records,
                    Some(now_unix()),
                )?;
                z.anames = build_aname_map(&apex_key, raw_anames)?;
                z.source_file_hash = source_file_hash;
                z
            }
        };
        zone.primary_endpoints = primary_endpoints;
        zone.client_nets = client_nets;
        Ok(zone)
    }

    /// Construct a [`ZoneData`] snapshot from an explicit list of records.
    pub fn from_records(
        mut apex: Name,
        kind: ZoneKind,
        config: ZoneConfig,
        primaries: Vec<SocketAddr>,
        raw_records: Vec<Record>,
        last_refreshed_unix: Option<u64>,
    ) -> Result<Self> {
        apex.set_fqdn(true);
        let apex_str: Arc<str> = Arc::from(apex.to_string());
        let apex_key = canonical_name(&apex);

        let mut records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>> =
            BTreeMap::new();
        let mut dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>> =
            BTreeMap::new();

        for mut rec in raw_records {
            rec.name.set_fqdn(true);
            let owner = canonical_name(&rec.name);
            if !apex_key.zone_of(&owner) {
                bail!("record owner `{owner}` is outside zone `{apex_key}`");
            }
            let rtype = rec.record_type();
            if is_dnssec_overlay_type(rtype) {
                insert_unique_record(&mut dnssec_records, owner, rtype, rec);
            } else {
                insert_unique_record(&mut records, owner, rtype, rec);
            }
        }

        let serial = records
            .get(&apex_key)
            .and_then(|m| m.get(&RecordType::SOA))
            .and_then(|v| v.first())
            .and_then(|r| match &r.data {
                RData::SOA(soa) => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(0);

        let primary_endpoints = if !config.primaries.is_empty() {
            config
                .primaries
                .iter()
                .map(|p| parse_zone_primary(p))
                .collect::<Result<Vec<_>>>()
                .unwrap_or_else(|_| {
                    primaries
                        .iter()
                        .map(|&addr| ZonePrimary {
                            addr,
                            tls_sni: None,
                        })
                        .collect()
                })
        } else {
            primaries
                .iter()
                .map(|&addr| ZonePrimary {
                    addr,
                    tls_sni: None,
                })
                .collect()
        };

        let mut client_nets: Vec<IpNet> = config
            .clients
            .iter()
            .filter_map(|c| c.parse::<IpNet>().ok())
            .collect();
        client_nets.sort_by_key(|n| std::cmp::Reverse(n.prefix_len()));
        client_nets.dedup();

        let has_delegations = compute_has_delegations(&apex_key, &records);

        Ok(Self {
            apex,
            apex_str,
            apex_key,
            has_delegations,
            kind,
            config,
            serial,
            primaries,
            primary_endpoints,
            records,
            anames: BTreeMap::new(),
            client_nets,
            dnssec_records,
            journal: VecDeque::new(),
            last_refreshed_unix,
            source_file_hash: None,
        })
    }

    /// Recompute [`Self::has_delegations`] from [`Self::records`].
    pub(crate) fn recompute_has_delegations(&mut self) {
        self.has_delegations = compute_has_delegations(&self.apex_key, &self.records);
    }

    /// Increment this primary zone's apex SOA serial per RFC 1982 and refresh its timestamp.
    pub fn bump_serial_in_place(&mut self) -> Result<u32> {
        if self.kind != ZoneKind::Primary {
            bail!(
                "zone `{}` is {:?} and cannot bump SOA serial locally",
                self.apex,
                self.kind
            );
        }
        let new_serial = next_serial(self.serial);
        bump_apex_soa_serial(self, new_serial)?;
        self.serial = new_serial;
        self.last_refreshed_unix = Some(now_unix());
        Ok(new_serial)
    }

    /// Apply a batch of deletions and additions to this primary zone in place, bumping its SOA
    /// serial per RFC 1982 and pushing a [`ZoneDelta`] onto its bounded IXFR journal when any
    /// record or explicit SOA changed.
    ///
    /// Returns `Ok(true)` if the zone state changed, or `Ok(false)` if the delta was a no-op.
    pub fn apply_delta_in_place(
        &mut self,
        deleted: Vec<Record>,
        added: Vec<Record>,
    ) -> Result<bool> {
        if self.kind != ZoneKind::Primary {
            bail!(
                "zone `{}` is {:?} and cannot be mutated locally",
                self.apex,
                self.kind
            );
        }

        let zone_key = self.apex_key.clone();
        let from_serial = self.serial;
        let mut actual_deleted = Vec::new();
        let mut actual_added = Vec::new();
        let mut explicit_soa: Option<Record> = None;

        for mut rec in deleted {
            rec.name.set_fqdn(true);
            let owner = canonical_name(&rec.name);
            if !zone_key.zone_of(&owner) {
                bail!("record owner `{owner}` is outside zone `{zone_key}`");
            }
            let rtype = rec.record_type();
            if rtype == RecordType::SOA && owner == zone_key {
                // Never delete the apex SOA directly; it is updated/bumped below.
                continue;
            }
            let target_map = if is_dnssec_overlay_type(rtype) {
                &mut self.dnssec_records
            } else {
                &mut self.records
            };
            if let Some(by_type) = target_map.get_mut(&owner) {
                if let Some(rrset) = by_type.get_mut(&rtype)
                    && let Some(pos) = rrset.iter().position(|r| r == &rec)
                {
                    let removed = rrset.remove(pos);
                    actual_deleted.push(removed);
                    if rrset.is_empty() {
                        by_type.remove(&rtype);
                    }
                }
                if by_type.is_empty() {
                    target_map.remove(&owner);
                }
            }
        }

        for mut rec in added {
            rec.name.set_fqdn(true);
            let owner = canonical_name(&rec.name);
            if !zone_key.zone_of(&owner) {
                bail!("record owner `{owner}` is outside zone `{zone_key}`");
            }
            let rtype = rec.record_type();
            if rtype == RecordType::SOA && owner == zone_key {
                explicit_soa = Some(rec);
                continue;
            }
            let target_map = if is_dnssec_overlay_type(rtype) {
                &mut self.dnssec_records
            } else {
                &mut self.records
            };
            let rrset = target_map
                .entry(owner)
                .or_default()
                .entry(rtype)
                .or_default();
            if let Some(existing) = rrset.iter_mut().find(|r| *r == &rec) {
                if existing.ttl != rec.ttl {
                    actual_deleted.push(existing.clone());
                    existing.ttl = rec.ttl;
                    actual_added.push(rec);
                }
            } else {
                rrset.push(rec.clone());
                actual_added.push(rec);
            }
        }

        let changed =
            !actual_deleted.is_empty() || !actual_added.is_empty() || explicit_soa.is_some();
        if changed {
            let new_serial = if let Some(mut soa_rec) = explicit_soa {
                let candidate = match &soa_rec.data {
                    RData::SOA(s) => s.serial,
                    _ => next_serial(from_serial),
                };
                let serial = if hickory_proto::rr::SerialNumber::from(candidate)
                    > hickory_proto::rr::SerialNumber::from(from_serial)
                {
                    candidate
                } else {
                    let bumped = next_serial(from_serial);
                    if let RData::SOA(s) = &soa_rec.data {
                        soa_rec.data = RData::SOA(SOA::new(
                            s.mname.clone(),
                            s.rname.clone(),
                            bumped,
                            s.refresh,
                            s.retry,
                            s.expire,
                            s.minimum,
                        ));
                    }
                    bumped
                };
                insert_unique_record(&mut self.records, zone_key, RecordType::SOA, soa_rec);
                serial
            } else {
                let bumped = next_serial(from_serial);
                bump_apex_soa_serial(self, bumped)?;
                bumped
            };

            self.serial = new_serial;
            self.last_refreshed_unix = Some(now_unix());
            self.recompute_has_delegations();

            if self.journal.len() >= DEFAULT_MAX_JOURNAL_LEN {
                self.journal.pop_front();
            }
            self.journal.push_back(ZoneDelta {
                from_serial,
                to_serial: new_serial,
                deleted: actual_deleted,
                added: actual_added,
            });
        }

        Ok(changed)
    }

    /// Resolve a DNS [`Query`] against this zone snapshot per RFC 1034 and RFC 4592.
    pub fn resolve(&self, query: &Query, dnssec_ok: bool) -> ZoneResolution {
        resolve_with_zone(self, query, None, dnssec_ok)
    }

    /// Resolve a DNS [`Query`] against this zone snapshot using an already-canonicalized
    /// query owner name to avoid redundant [`CanonicalName`] construction.
    pub fn resolve_canonical(
        &self,
        query: &Query,
        qname_canon: CanonicalName,
        dnssec_ok: bool,
    ) -> ZoneResolution {
        resolve_with_zone(self, query, Some(qname_canon), dnssec_ok)
    }

    /// Return the apex `SOA` record if present.
    pub fn soa_record(&self) -> Option<&Record> {
        self.records
            .get(&self.apex_key)
            .and_then(|m| m.get(&RecordType::SOA))
            .and_then(|v| v.first())
    }

    /// Return the parsed apex [`SOA`] RDATA if present.
    pub fn soa(&self) -> Option<&SOA> {
        self.soa_record().and_then(|r| match &r.data {
            RData::SOA(soa) => Some(soa),
            _ => None,
        })
    }

    /// Whether a `Secondary` zone has never been transferred or has exceeded its SOA `expire` timer.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        if self.kind != ZoneKind::Secondary {
            return false;
        }
        let (Some(soa), Some(ts)) = (self.soa(), self.last_refreshed_unix) else {
            return true;
        };
        let expire_secs = u64::try_from(soa.expire).unwrap_or(0);
        if expire_secs == 0 {
            return false;
        }
        now_unix.saturating_sub(ts) >= expire_secs
    }

    /// Whether the zone currently carries any DNSSEC overlay records (`RRSIG`, `NSEC`, `NSEC3`, `DNSKEY`).
    pub fn is_signed(&self) -> bool {
        !self.dnssec_records.is_empty()
    }

    /// Total number of non-DNSSEC authoritative records stored in this zone.
    pub fn record_count(&self) -> usize {
        self.records
            .values()
            .flat_map(|by_type| by_type.values())
            .map(Vec::len)
            .sum()
    }

    /// Collect all non-DNSSEC authoritative records in deterministic canonical order.
    pub fn all_records(&self) -> Vec<Record> {
        self.records
            .values()
            .flat_map(|by_type| by_type.values())
            .flat_map(|rrset| rrset.iter().cloned())
            .collect()
    }

    /// Collect all records (both authoritative and DNSSEC overlay) in deterministic order.
    pub fn all_records_with_dnssec(&self) -> Vec<Record> {
        let mut out = self.all_records();
        out.extend(
            self.dnssec_records
                .values()
                .flat_map(|by_type| by_type.values())
                .flat_map(|rrset| rrset.iter().cloned()),
        );
        out
    }

    /// Look up an exact RRset at `(owner, rtype)` across authoritative and DNSSEC records.
    pub fn get_rrset(&self, owner: &CanonicalName, rtype: RecordType) -> Option<&[Record]> {
        if let Some(rrs) = self
            .records
            .get(owner)
            .and_then(|m| m.get(&rtype))
            .filter(|v| !v.is_empty())
        {
            return Some(rrs.as_slice());
        }
        if self.dnssec_records.is_empty() {
            return None;
        }
        self.dnssec_records
            .get(owner)
            .and_then(|m| m.get(&rtype))
            .filter(|v| !v.is_empty())
            .map(Vec::as_slice)
    }

    /// Look up all `RRSIG` records at `owner` covering `covered`.
    pub fn get_rrsigs(&self, owner: &CanonicalName, covered: RecordType) -> Vec<Record> {
        let mut sigs = Vec::new();
        for map in [&self.records, &self.dnssec_records] {
            if let Some(rrs) = map.get(owner).and_then(|m| m.get(&RecordType::RRSIG)) {
                for r in rrs {
                    if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data
                        && sig.input().type_covered == covered
                    {
                        sigs.push(r.clone());
                    }
                }
            }
        }
        sigs
    }

    /// Whether `owner` exists as an authoritative owner name in the zone (excluding NSEC3 hashes).
    pub fn owner_exists(&self, owner: &CanonicalName) -> bool {
        if self
            .records
            .get(owner)
            .is_some_and(|m| m.values().any(|v| !v.is_empty()))
        {
            return true;
        }
        if self.anames.get(owner).is_some_and(|v| !v.is_empty()) {
            return true;
        }
        // Apex DNSKEY/NSEC3PARAM also exist at apex (apex normally has SOA too).
        if owner == &self.apex_key
            && self
                .dnssec_records
                .get(owner)
                .is_some_and(|m| m.values().any(|v| !v.is_empty()))
        {
            return true;
        }
        false
    }

    /// Whether `owner` is an Empty Non-Terminal (ENT): no direct RRsets at `owner`,
    /// but at least one strict descendant exists in `self.records` or `self.anames`.
    ///
    /// Runs in O(log N) by exploiting RFC 4034 §6.1 canonical DNS name order on `CanonicalName`.
    pub fn is_empty_non_terminal(&self, owner: &CanonicalName) -> bool {
        if self.owner_exists(owner) {
            return false;
        }
        let has_record_child = self
            .records
            .range((Bound::Excluded(owner), Bound::Unbounded))
            .next()
            .is_some_and(|(next_owner, by_type)| {
                owner.zone_of(next_owner) && by_type.values().any(|v| !v.is_empty())
            });
        if has_record_child {
            return true;
        }
        self.anames
            .range((Bound::Excluded(owner), Bound::Unbounded))
            .next()
            .is_some_and(|(next_owner, targets)| owner.zone_of(next_owner) && !targets.is_empty())
    }

    /// Collect all NSEC records in the zone sorted by owner name.
    fn collect_nsec_owners(&self) -> Vec<CanonicalName> {
        let mut owners = Vec::new();
        for (owner, by_type) in &self.dnssec_records {
            if by_type
                .get(&RecordType::NSEC)
                .is_some_and(|v| !v.is_empty())
            {
                owners.push(owner.clone());
            }
        }
        owners
    }

    /// Collect all NSEC3 records in the zone sorted by owner name.
    fn collect_nsec3_owners(&self) -> Vec<CanonicalName> {
        let mut owners = Vec::new();
        for (owner, by_type) in &self.dnssec_records {
            if by_type
                .get(&RecordType::NSEC3)
                .is_some_and(|v| !v.is_empty())
            {
                owners.push(owner.clone());
            }
        }
        owners
    }

    /// Return `(hash_algorithm, iterations, salt)` for NSEC3 if the zone uses NSEC3.
    fn nsec3_params(&self) -> Option<(Nsec3HashAlgorithm, u16, Vec<u8>)> {
        if let Some(rrs) = self.get_rrset(&self.apex_key, RecordType::NSEC3PARAM)
            && let Some(rec) = rrs.first()
            && let RData::DNSSEC(DNSSECRData::NSEC3PARAM(p)) = &rec.data
        {
            return Some((p.hash_algorithm(), p.iterations(), p.salt().to_vec()));
        }
        for by_type in self.dnssec_records.values() {
            if let Some(rrs) = by_type.get(&RecordType::NSEC3)
                && let Some(rec) = rrs.first()
                && let RData::DNSSEC(DNSSECRData::NSEC3(n3)) = &rec.data
            {
                return Some((n3.hash_algorithm(), n3.iterations(), n3.salt().to_vec()));
            }
        }
        None
    }
}

fn compute_has_delegations(
    apex_key: &CanonicalName,
    records: &BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
) -> bool {
    records.iter().any(|(owner, by_type)| {
        owner != apex_key && by_type.get(&RecordType::NS).is_some_and(|v| !v.is_empty())
    })
}

#[inline]
fn fast_canonical_name(name: &Name) -> CanonicalName {
    if name.is_fqdn() {
        LowerName::new(name)
    } else {
        canonical_name(name)
    }
}

fn normalized_apex_str(apex: &Name) -> Box<str> {
    warren_config::normalize(&apex.to_ascii()).into_boxed_str()
}

/// Format a standard ASCII [`Name`] into a stack buffer as a normalized lowercase
/// domain without a trailing dot (matching [`warren_config::normalize`]).
/// Returns `None` if any label contains non-ASCII/escaped characters or exceeds 256 bytes.
fn name_to_norm_stack<'a>(name: &Name, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let mut len = 0usize;
    for (i, label) in name.iter().enumerate() {
        if i > 0 {
            if len >= buf.len() {
                return None;
            }
            buf[len] = b'.';
            len += 1;
        }
        if len + label.len() > buf.len() {
            return None;
        }
        for &b in label {
            if !b.is_ascii_graphic() || b == b'.' || b == b'\\' {
                return None;
            }
            buf[len] = b.to_ascii_lowercase();
            len += 1;
        }
    }
    std::str::from_utf8(&buf[..len]).ok()
}

fn is_dnssec_overlay_type(rt: RecordType) -> bool {
    matches!(
        rt,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
    )
}

fn insert_unique_record(
    map: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: CanonicalName,
    rtype: RecordType,
    rec: Record,
) {
    let rrset = map.entry(owner).or_default().entry(rtype).or_default();
    if rtype == RecordType::SOA {
        rrset.clear();
        rrset.push(rec);
        return;
    }
    if let Some(existing) = rrset.iter_mut().find(|r| *r == &rec) {
        existing.ttl = rec.ttl;
    } else {
        rrset.push(rec);
    }
}

fn build_soa_record(apex: &Name, default_ttl: u32, cfg: &ZoneSoaConfig) -> Result<Record> {
    let mut mname = Name::parse(cfg.mname.trim(), Some(apex))
        .with_context(|| format!("invalid SOA mname {:?}", cfg.mname))?;
    mname.set_fqdn(true);
    let mut rname = Name::parse(cfg.rname.trim(), Some(apex))
        .with_context(|| format!("invalid SOA rname {:?}", cfg.rname))?;
    rname.set_fqdn(true);
    let soa = SOA::new(
        mname,
        rname,
        cfg.serial,
        i32::try_from(cfg.refresh).unwrap_or(i32::MAX),
        i32::try_from(cfg.retry).unwrap_or(i32::MAX),
        i32::try_from(cfg.expire).unwrap_or(i32::MAX),
        cfg.minimum,
    );
    let mut rec = Record::from_rdata(
        apex.clone(),
        cfg.ttl.unwrap_or(default_ttl),
        RData::SOA(soa),
    );
    rec.dns_class = DNSClass::IN;
    Ok(rec)
}

fn default_soa_record(apex: &Name, default_ttl: u32) -> Result<Record> {
    let mut mname = Name::parse("ns1", Some(apex))?;
    mname.set_fqdn(true);
    let mut rname = Name::parse("hostmaster", Some(apex))?;
    rname.set_fqdn(true);
    let soa = SOA::new(mname, rname, 1, 3600, 600, 604800, 300);
    let mut rec = Record::from_rdata(apex.clone(), default_ttl, RData::SOA(soa));
    rec.dns_class = DNSClass::IN;
    Ok(rec)
}

/// Events emitted by authoritative DNS handlers to wake the background zone daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneEvent {
    /// Send RFC 1996 `NOTIFY` to configured secondaries for this zone apex.
    NotifySecondaries(String),
    /// Immediately pull this secondary zone via IXFR/AXFR from its configured primaries.
    PullSecondary(String),
}

/// Runtime sync and notify status for an authoritative zone.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct ZoneSyncStatus {
    /// Unix timestamp (seconds) of the last successful secondary transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_unix: Option<u64>,
    /// Error message from the most recent failed secondary transfer (cleared on success).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Unix timestamp (seconds) of the last NOTIFY sent or received for this zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_notify_unix: Option<u64>,
}

/// Result of looking up a query in [`ZoneStore`].
#[derive(Debug, Clone)]
pub enum ZoneResolution {
    /// Complete DNS response produced authoritatively (or referral / SERVFAIL for expired secondary).
    Authoritative {
        /// Canonical zone apex name (e.g. `example.com.`).
        zone: Arc<str>,
        /// DNS response message.
        message: Message,
    },
    /// Query matched an enabled `Stub` zone and should be forwarded to its configured primary servers.
    StubForward {
        /// Canonical zone apex name (e.g. `example.com.`).
        zone: Arc<str>,
        /// Primary server addresses for the stub zone.
        servers: Vec<SocketAddr>,
    },
    /// Query matched an `ANAME`/`ALIAS` record for `A` or `AAAA` and must be flattened by the pipeline.
    AnameFlatten {
        /// Canonical zone apex name (e.g. `example.com.`).
        zone: Arc<str>,
        /// Owner name to stamp onto the flattened `A`/`AAAA` answers.
        owner: Name,
        /// Target FQDN to resolve.
        target: Name,
        /// Maximum TTL (seconds) clamped onto flattened answers.
        ttl: u32,
        /// Requested address record type (`A` or `AAAA`).
        qtype: RecordType,
    },
}

#[derive(Debug, Default, Clone)]
struct ZoneIndex {
    /// Enabled zones indexed by canonical apex name.
    /// Scoped zones (sorted by longest `client_nets` prefix descending) precede the unscoped default zone.
    enabled: BTreeMap<CanonicalName, Vec<Arc<ZoneData>>>,
    /// Secondary lookup index for enabled zones keyed by normalized apex string
    /// (lowercase, no trailing dot; `""` for the root zone `.`).
    enabled_by_str: HashMap<Box<str>, Vec<Arc<ZoneData>>>,
    /// Whether an enabled root zone (`""`) exists in `enabled_by_str`.
    has_root: bool,
    /// All configured zones (enabled and disabled) indexed by canonical apex name.
    all: BTreeMap<CanonicalName, Vec<Arc<ZoneData>>>,
    /// Top-level views from the last reload (used to resolve `client_nets` on `put_zone_data`).
    views: Vec<ViewConfig>,
}

impl ZoneIndex {
    fn upsert_enabled(&mut self, apex_key: CanonicalName, arc: Arc<ZoneData>) {
        let str_key = normalized_apex_str(&arc.apex);
        upsert_variant(&mut self.enabled, apex_key.clone(), arc);
        if let Some(variants) = self.enabled.get(&apex_key) {
            self.enabled_by_str.insert(str_key, variants.clone());
        }
        self.has_root = self.enabled_by_str.contains_key("");
    }

    fn remove_enabled(&mut self, apex_key: &CanonicalName, apex: &Name, target_key: &str) {
        remove_variant(&mut self.enabled, apex_key, target_key);
        let str_key = normalized_apex_str(apex);
        if let Some(variants) = self.enabled.get(apex_key) {
            self.enabled_by_str.insert(str_key, variants.clone());
        } else {
            self.enabled_by_str.remove(&str_key);
        }
        self.has_root = self.enabled_by_str.contains_key("");
    }
}

fn sort_zone_variants(variants: &mut [Arc<ZoneData>]) {
    variants.sort_by(|a, b| {
        let a_scoped = a.is_scoped();
        let b_scoped = b.is_scoped();
        b_scoped.cmp(&a_scoped).then_with(|| {
            let a_max = a
                .client_nets
                .iter()
                .map(IpNet::prefix_len)
                .max()
                .unwrap_or(0);
            let b_max = b
                .client_nets
                .iter()
                .map(IpNet::prefix_len)
                .max()
                .unwrap_or(0);
            b_max.cmp(&a_max)
        })
    });
}

fn upsert_variant(
    map: &mut BTreeMap<CanonicalName, Vec<Arc<ZoneData>>>,
    apex_key: CanonicalName,
    arc: Arc<ZoneData>,
) {
    let target_key = zone_key(&arc.config);
    let variants = map.entry(apex_key).or_default();
    if let Some(pos) = variants
        .iter()
        .position(|z| zone_key(&z.config) == target_key)
    {
        variants[pos] = arc;
    } else {
        variants.push(arc);
    }
    sort_zone_variants(variants);
}

fn remove_variant(
    map: &mut BTreeMap<CanonicalName, Vec<Arc<ZoneData>>>,
    apex_key: &CanonicalName,
    target_key: &str,
) {
    if let Some(variants) = map.get_mut(apex_key) {
        variants.retain(|z| zone_key(&z.config) != target_key);
        if variants.is_empty() {
            map.remove(apex_key);
        }
    }
}

fn select_variant_for_client(
    variants: &[Arc<ZoneData>],
    client: IpAddr,
    view: Option<&str>,
) -> Option<Arc<ZoneData>> {
    let client = match client {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
        c => c,
    };
    let mut best_scoped: Option<(u8, &Arc<ZoneData>)> = None;
    let mut unscoped: Option<&Arc<ZoneData>> = None;
    for z in variants {
        if !z.is_scoped() {
            if unscoped.is_none() {
                unscoped = Some(z);
            }
        } else {
            let mut matched_prefix = z
                .client_nets
                .iter()
                .filter(|n| n.contains(&client))
                .map(IpNet::prefix_len)
                .max();
            if matched_prefix.is_none()
                && let Some(v) = view
                && z.config.views.iter().any(|zv| zv == v)
            {
                matched_prefix = Some(0);
            }
            if let Some(prefix) = matched_prefix
                && best_scoped.is_none_or(|(best_p, _)| prefix > best_p)
            {
                best_scoped = Some((prefix, z));
            }
        }
    }
    if let Some((_, z)) = best_scoped {
        return Some(Arc::clone(z));
    }
    unscoped.cloned()
}

fn find_in_index_str(
    idx: &ZoneIndex,
    qname_norm: &str,
    select: impl Fn(&[Arc<ZoneData>]) -> Option<Arc<ZoneData>>,
) -> Option<Arc<ZoneData>> {
    for suffix in warren_config::suffixes(qname_norm) {
        if let Some(variants) = idx.enabled_by_str.get(suffix)
            && let Some(zone) = select(variants)
        {
            return Some(zone);
        }
    }
    if idx.has_root
        && !qname_norm.is_empty()
        && let Some(variants) = idx.enabled_by_str.get("")
        && let Some(zone) = select(variants)
    {
        return Some(zone);
    }
    None
}

fn select_unscoped_variant(variants: &[Arc<ZoneData>]) -> Option<Arc<ZoneData>> {
    variants.iter().find(|z| !z.is_scoped()).cloned()
}

fn find_variant_by_exact_key<'a>(
    idx: &'a ZoneIndex,
    target_key: &str,
) -> Option<(&'a CanonicalName, &'a Arc<ZoneData>)> {
    for (apex_key, variants) in &idx.all {
        if let Some(z) = variants.iter().find(|z| zone_key(&z.config) == target_key) {
            return Some((apex_key, z));
        }
    }
    None
}

fn find_variant_by_name_or_key<'a>(
    idx: &'a ZoneIndex,
    name: &str,
) -> Option<(&'a CanonicalName, &'a Arc<ZoneData>)> {
    // 1. Exact `zone_key` match (supports targeting a specific scoped zone).
    if let Some(found) = find_variant_by_exact_key(idx, name) {
        return Some(found);
    }
    // 2. Canonical apex lookup (preferring unscoped default, else first configured variant).
    let fqdn = parse_fqdn(name).ok()?;
    let apex_key = canonical_name(&fqdn);
    let variants = idx.all.get(&apex_key)?;
    let chosen = variants
        .iter()
        .find(|z| !z.is_scoped())
        .or_else(|| variants.first())?;
    Some((&chosen.apex_key, chosen))
}

/// Lock-free authoritative zone store backed by [`ArcSwap`].
///
/// Checking [`ZoneStore::is_active`] when no zones are enabled costs a single
/// `AtomicBool::load(Ordering::Relaxed)`.
#[derive(Clone)]
pub struct ZoneStore {
    index: Arc<ArcSwap<ZoneIndex>>,
    active: Arc<AtomicBool>,
    write_lock: Arc<Mutex<()>>,
    update_replay_cache: Arc<tsig::TsigReplayCache>,
}

impl Default for ZoneStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ZoneStore {
    /// Create an empty, inactive [`ZoneStore`].
    pub fn new() -> Self {
        Self {
            index: Arc::new(ArcSwap::from_pointee(ZoneIndex::default())),
            active: Arc::new(AtomicBool::new(false)),
            write_lock: Arc::new(Mutex::new(())),
            update_replay_cache: Arc::new(tsig::TsigReplayCache::default()),
        }
    }

    pub(crate) fn update_replay_cache(&self) -> &tsig::TsigReplayCache {
        &self.update_replay_cache
    }

    /// Build a [`ZoneStore`] from all zones in `cfg`.
    pub fn from_config(cfg: &Config) -> Result<Self> {
        let store = Self::new();
        store.reload(cfg)?;
        Ok(store)
    }

    /// Reload all zones from `cfg`, atomically swapping the active index.
    ///
    /// Existing in-memory transferred data for `Secondary` zones is preserved across reloads
    /// while updating config metadata (`primaries`, ACLs, etc.).
    pub fn reload(&self, cfg: &Config) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let mut next = ZoneIndex {
            views: cfg.views.clone(),
            ..ZoneIndex::default()
        };

        for zc in &cfg.zones {
            let mut data = ZoneData::from_config_with_views_and_state_dir(
                zc,
                &cfg.views,
                Some(&cfg.server.state_dir),
            )?;
            let target_key = zone_key(&data.config);
            // Preserve live secondary zone data across config reloads so we don't drop into SERVFAIL.
            if data.kind == ZoneKind::Secondary
                && let Some(old_variants) = prev.all.get(&data.apex_key)
                && let Some(old) = old_variants
                    .iter()
                    .find(|z| zone_key(&z.config) == target_key)
                && old.kind == ZoneKind::Secondary
                && old.last_refreshed_unix.is_some()
            {
                data.records = old.records.clone();
                data.anames = old.anames.clone();
                data.dnssec_records = old.dnssec_records.clone();
                data.serial = old.serial;
                data.journal = old.journal.clone();
                data.last_refreshed_unix = old.last_refreshed_unix;
                data.recompute_has_delegations();
            }
            let key = data.apex_key.clone();
            let enabled = data.config.enabled;
            let arc = Arc::new(data);
            if enabled {
                next.upsert_enabled(key.clone(), Arc::clone(&arc));
            }
            upsert_variant(&mut next.all, key, arc);
        }

        let is_active = !next.enabled.is_empty();
        self.index.store(Arc::new(next));
        self.active.store(is_active, Ordering::Release);
        Ok(())
    }

    /// Return `true` if any enabled file-backed `Primary` zone in `cfg_zones` has changed on disk
    /// since it was loaded into this store (content SHA-256 differs, zone/file newly appeared, or
    /// the configured file disappeared / became unreadable so a reload can parse, validate, and
    /// fail cleanly).
    pub fn primary_files_changed(&self, cfg_zones: &[ZoneConfig]) -> bool {
        let idx = self.index.load();
        for zc in cfg_zones {
            if !zc.enabled || zc.kind != ZoneKind::Primary {
                continue;
            }
            let Some(path) = &zc.file else {
                continue;
            };
            let target_key = zone_key(zc);
            let Some((_, loaded)) = find_variant_by_exact_key(&idx, &target_key) else {
                return true;
            };
            if loaded.config.file.as_deref() != Some(path.as_path()) {
                return true;
            }
            let Some(stored_hash) = loaded.source_file_hash else {
                return true;
            };
            let Ok(bytes) = std::fs::read(path) else {
                return true;
            };
            let current_hash: [u8; 32] = Sha256::digest(&bytes).into();
            if current_hash != stored_hash {
                return true;
            }
        }
        false
    }

    /// Fast O(1) check whether at least one authoritative zone is enabled.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// List all configured zones (enabled and disabled, including view/client-scoped variants)
    /// in canonical apex order.
    pub fn list_zones(&self) -> Vec<Arc<ZoneData>> {
        let idx = self.index.load();
        idx.all
            .values()
            .flat_map(|variants| variants.iter().cloned())
            .collect()
    }

    /// Look up a configured zone by exact [`zone_key`] (strictly matching a single split-horizon
    /// variant without falling back to another view or unscoped default).
    pub fn get_zone_by_key(&self, zone_key: &str) -> Option<Arc<ZoneData>> {
        let idx = self.index.load();
        find_variant_by_exact_key(&idx, zone_key).map(|(_, z)| Arc::clone(z))
    }

    /// Look up a configured zone by exact [`zone_key`] or apex name string (case-insensitive,
    /// trailing dot optional; prefers the unscoped default zone when multiple scopes exist).
    pub fn get_zone(&self, name: &str) -> Option<Arc<ZoneData>> {
        let idx = self.index.load();
        find_variant_by_name_or_key(&idx, name).map(|(_, z)| Arc::clone(z))
    }

    /// Look up a configured zone by exact apex [`Name`] (prefers unscoped default when multiple scopes exist).
    pub fn get_zone_by_name(&self, name: &Name) -> Option<Arc<ZoneData>> {
        let key = canonical_name(name);
        let idx = self.index.load();
        let variants = idx.all.get(&key)?;
        variants
            .iter()
            .find(|z| !z.is_scoped())
            .or_else(|| variants.first())
            .cloned()
    }

    /// List all configured zone variants (scoped and unscoped) sharing exact apex [`Name`].
    pub fn get_zones_by_name(&self, name: &Name) -> Vec<Arc<ZoneData>> {
        let key = canonical_name(name);
        let idx = self.index.load();
        idx.all.get(&key).cloned().unwrap_or_default()
    }

    /// Find the longest-matching enabled unscoped zone whose apex is an ancestor of (or equal to) `qname`.
    pub fn find_zone(&self, qname: &Name) -> Option<Arc<ZoneData>> {
        if !self.is_active() {
            return None;
        }
        let idx = self.index.load();
        let mut buf = [0u8; 256];
        if let Some(norm) = name_to_norm_stack(qname, &mut buf) {
            return find_in_index_str(&idx, norm, select_unscoped_variant);
        }
        let mut cur = fast_canonical_name(qname);
        loop {
            if let Some(variants) = idx.enabled.get(&cur)
                && let Some(zone) = select_unscoped_variant(variants)
            {
                return Some(zone);
            }
            if cur.is_root() {
                return None;
            }
            cur = cur.base_name();
        }
    }

    /// Find the longest-matching enabled zone for `client` (preferring the matching scoped zone
    /// with the longest CIDR prefix over the unscoped default at each label).
    pub fn find_zone_for_client(&self, qname: &Name, client: IpAddr) -> Option<Arc<ZoneData>> {
        self.find_zone_for_client_inner(qname, client, None)
            .map(|(zone, _)| zone)
    }

    /// Zero-allocation longest-suffix lookup for an already-normalized query name
    /// (lowercase, no trailing dot — matching [`warren_config::normalize`]).
    ///
    /// Selects the most specific matching view/client-scoped zone at each label before
    /// falling back to the unscoped default zone.
    pub fn find_zone_for_client_str(
        &self,
        qname_norm: &str,
        client_ip: IpAddr,
        view: Option<&str>,
    ) -> Option<Arc<ZoneData>> {
        if !self.is_active() {
            return None;
        }
        let idx = self.index.load();
        let qname_norm = qname_norm.trim_end_matches('.');
        find_in_index_str(&idx, qname_norm, |variants| {
            select_variant_for_client(variants, client_ip, view)
        })
    }

    /// Query-aware lookup for the pipeline's normalized-name path.
    pub fn find_zone_for_query_str(
        &self,
        qname_norm: &str,
        query: &Query,
        client: IpAddr,
        view: Option<&str>,
    ) -> Option<Arc<ZoneData>> {
        if query.query_type == RecordType::DS {
            return self.find_ds_zone(query.name(), |variants| {
                select_variant_for_client(variants, client, view)
            });
        }
        self.find_zone_for_client_str(qname_norm, client, view)
    }

    /// RFC 4035 §3.1.4.1: DS belongs to the parent at an actual delegation.
    /// Select both sides of the cut from one snapshot and the same client view.
    fn find_ds_zone(
        &self,
        name: &Name,
        select: impl Fn(&[Arc<ZoneData>]) -> Option<Arc<ZoneData>>,
    ) -> Option<Arc<ZoneData>> {
        let idx = self.index.load();
        let owner = fast_canonical_name(name);
        let lookup = |key: &CanonicalName| idx.enabled.get(key).and_then(|v| select(v));
        let child = lookup(&owner);
        let mut ancestor = owner.clone();
        while !ancestor.is_root() {
            ancestor = ancestor.base_name();
            if let Some(parent) = lookup(&ancestor) {
                if child.is_none()
                    || (parent.kind != ZoneKind::Stub
                        && find_zone_cut(&parent, &owner).as_ref() == Some(&owner))
                {
                    return Some(parent);
                }
                break;
            }
        }
        child
    }

    fn find_zone_for_client_inner(
        &self,
        qname: &Name,
        client: IpAddr,
        view: Option<&str>,
    ) -> Option<(Arc<ZoneData>, Option<CanonicalName>)> {
        if !self.is_active() {
            return None;
        }
        let idx = self.index.load();
        let mut buf = [0u8; 256];
        if let Some(norm) = name_to_norm_stack(qname, &mut buf) {
            return find_in_index_str(&idx, norm, |variants| {
                select_variant_for_client(variants, client, view)
            })
            .map(|zone| (zone, None));
        }
        let orig = fast_canonical_name(qname);
        let mut cur = orig.clone();
        loop {
            if let Some(variants) = idx.enabled.get(&cur)
                && let Some(zone) = select_variant_for_client(variants, client, view)
            {
                return Some((zone, Some(orig)));
            }
            if cur.is_root() {
                return None;
            }
            cur = cur.base_name();
        }
    }

    fn prepare_zone_for_publish(data: &mut ZoneData, views: &[ViewConfig]) {
        if data.client_nets.is_empty()
            && !data.config.views.is_empty()
            && let Ok(nets) = resolve_zone_client_nets(&data.config, views)
        {
            data.client_nets = nets;
        }
        data.recompute_has_delegations();
    }

    fn publish_zone_locked(&self, prev: &ZoneIndex, data: ZoneData) -> Arc<ZoneData> {
        let mut next = prev.clone();
        let key = data.apex_key.clone();
        let target_key = zone_key(&data.config);
        let enabled = data.config.enabled;
        let arc = Arc::new(data);
        if enabled {
            next.upsert_enabled(key.clone(), Arc::clone(&arc));
        } else {
            next.remove_enabled(&key, &arc.apex, &target_key);
        }
        upsert_variant(&mut next.all, key, Arc::clone(&arc));
        let is_active = !next.enabled.is_empty();
        self.index.store(Arc::new(next));
        self.active.store(is_active, Ordering::Release);
        arc
    }

    /// Atomically insert or replace a zone snapshot (used by AXFR/IXFR, DNSSEC signing, tests).
    pub fn put_zone_data(&self, data: ZoneData) {
        let _ = self.put_zone_data_with_persist(data, |_| Ok(()));
    }

    /// Atomically persist and insert or replace a zone snapshot while holding the store's write lock.
    ///
    /// Runs `persist(&data)` before publishing into the live index. If `persist` returns an error,
    /// the live store is left completely unchanged.
    pub fn put_zone_data_with_persist(
        &self,
        mut data: ZoneData,
        persist: impl FnOnce(&ZoneData) -> Result<()>,
    ) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        Self::prepare_zone_for_publish(&mut data, &prev.views);
        persist(&data)?;
        self.publish_zone_locked(&prev, data);
        Ok(())
    }

    /// Atomically inspect, transform, persist, and publish a zone (by exact [`zone_key`] or
    /// canonical apex name) under the store's write lock.
    ///
    /// `mutate` receives the latest [`ZoneData`] snapshot (`None` if no matching zone exists) and
    /// returns `(Some(next_zone), value)` when a new snapshot should be persisted and published,
    /// or `(None, value)` when no state change is needed. When `Some(next_zone)` is returned,
    /// `persist(&next_zone)` runs **before** publishing into the live index; if either `mutate`
    /// or `persist` returns `Err`, the live store is left completely unchanged.
    pub fn mutate_zone_with_persist<T, E>(
        &self,
        zone_name: &str,
        mutate: impl FnOnce(Option<&ZoneData>) -> std::result::Result<(Option<ZoneData>, T), E>,
        persist: impl FnOnce(&ZoneData) -> std::result::Result<(), E>,
    ) -> std::result::Result<(Option<Arc<ZoneData>>, T), E> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let current = find_variant_by_name_or_key(&prev, zone_name).map(|(_, z)| Arc::clone(z));
        let (maybe_next, val) = mutate(current.as_deref())?;
        if let Some(mut next_zone) = maybe_next {
            Self::prepare_zone_for_publish(&mut next_zone, &prev.views);
            persist(&next_zone)?;
            let arc = self.publish_zone_locked(&prev, next_zone);
            Ok((Some(arc), val))
        } else {
            Ok((current, val))
        }
    }

    /// Same as [`Self::mutate_zone_with_persist`], resolving the zone strictly by exact [`zone_key`]
    /// without falling back to another split-horizon variant or unscoped default.
    pub fn mutate_zone_by_key_with_persist<T, E>(
        &self,
        target_key: &str,
        mutate: impl FnOnce(Option<&ZoneData>) -> std::result::Result<(Option<ZoneData>, T), E>,
        persist: impl FnOnce(&ZoneData) -> std::result::Result<(), E>,
    ) -> std::result::Result<(Option<Arc<ZoneData>>, T), E> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let current = find_variant_by_exact_key(&prev, target_key).map(|(_, z)| Arc::clone(z));
        let (maybe_next, val) = mutate(current.as_deref())?;
        if let Some(mut next_zone) = maybe_next {
            Self::prepare_zone_for_publish(&mut next_zone, &prev.views);
            persist(&next_zone)?;
            let arc = self.publish_zone_locked(&prev, next_zone);
            Ok((Some(arc), val))
        } else {
            Ok((current, val))
        }
    }

    /// Same as [`Self::mutate_zone_with_persist`], resolving the zone by exact apex [`Name`]
    /// (preferring the unscoped default variant when multiple scopes exist).
    pub fn mutate_zone_by_name_with_persist<T, E>(
        &self,
        name: &Name,
        mutate: impl FnOnce(Option<&ZoneData>) -> std::result::Result<(Option<ZoneData>, T), E>,
        persist: impl FnOnce(&ZoneData) -> std::result::Result<(), E>,
    ) -> std::result::Result<(Option<Arc<ZoneData>>, T), E> {
        let key = canonical_name(name);
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let current = prev.all.get(&key).and_then(|variants| {
            variants
                .iter()
                .find(|z| !z.is_scoped())
                .or_else(|| variants.first())
                .cloned()
        });
        let (maybe_next, val) = mutate(current.as_deref())?;
        if let Some(mut next_zone) = maybe_next {
            Self::prepare_zone_for_publish(&mut next_zone, &prev.views);
            persist(&next_zone)?;
            let arc = self.publish_zone_locked(&prev, next_zone);
            Ok((Some(arc), val))
        } else {
            Ok((current, val))
        }
    }

    /// Increment the apex SOA serial of a primary zone per RFC 1982 (e.g. before periodic DNSSEC re-signing).
    pub fn bump_serial(&self, zone_name: &str) -> Result<Arc<ZoneData>> {
        let (arc, ()) = self.mutate_zone_with_persist(
            zone_name,
            |maybe_old| -> Result<_> {
                let old = maybe_old.with_context(|| format!("unknown zone {zone_name:?}"))?;
                let mut updated = old.clone();
                updated.bump_serial_in_place()?;
                Ok((Some(updated), ()))
            },
            |_| Ok(()),
        )?;
        arc.with_context(|| format!("unknown zone {zone_name:?}"))
    }

    /// Increment the apex SOA serial of a primary zone resolved strictly by exact [`zone_key`].
    pub fn bump_serial_by_key(&self, target_key: &str) -> Result<Arc<ZoneData>> {
        let (arc, ()) = self.mutate_zone_by_key_with_persist(
            target_key,
            |maybe_old| -> Result<_> {
                let old = maybe_old.with_context(|| format!("unknown zone {target_key:?}"))?;
                let mut updated = old.clone();
                updated.bump_serial_in_place()?;
                Ok((Some(updated), ()))
            },
            |_| Ok(()),
        )?;
        arc.with_context(|| format!("unknown zone {target_key:?}"))
    }

    /// Replace the DNSSEC overlay records (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`)
    /// for an existing zone atomically without altering its authoritative records or SOA serial.
    pub fn set_dnssec_records(
        &self,
        zone_name: &str,
        dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    ) -> Result<Arc<ZoneData>> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let (apex_key, old) = find_variant_by_name_or_key(&prev, zone_name)
            .with_context(|| format!("unknown zone {zone_name:?}"))?;
        let apex_key = apex_key.clone();
        let mut updated = (**old).clone();
        updated.dnssec_records = dnssec_records;
        let arc = Arc::new(updated);
        let mut next = (**prev).clone();
        if arc.config.enabled {
            next.upsert_enabled(apex_key.clone(), Arc::clone(&arc));
        }
        upsert_variant(&mut next.all, apex_key, Arc::clone(&arc));
        self.index.store(Arc::new(next));
        Ok(arc)
    }

    /// Replace the DNSSEC overlay records (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`)
    /// strictly for the zone variant matching exact [`zone_key`], without altering its
    /// authoritative records, SOA serial, or any other split-horizon variant of the same apex.
    pub fn set_dnssec_records_by_key(
        &self,
        target_key: &str,
        dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    ) -> Result<Arc<ZoneData>> {
        let _guard = self.write_lock.lock().unwrap();
        let prev = self.index.load();
        let (apex_key, old) = find_variant_by_exact_key(&prev, target_key)
            .with_context(|| format!("unknown zone {target_key:?}"))?;
        let apex_key = apex_key.clone();
        let mut updated = (**old).clone();
        updated.dnssec_records = dnssec_records;
        let arc = Arc::new(updated);
        let mut next = (**prev).clone();
        if arc.config.enabled {
            next.upsert_enabled(apex_key.clone(), Arc::clone(&arc));
        }
        upsert_variant(&mut next.all, apex_key, Arc::clone(&arc));
        self.index.store(Arc::new(next));
        Ok(arc)
    }

    /// Add a single record to a primary zone, incrementing its SOA serial and recording an IXFR delta.
    pub fn add_record(&self, zone_name: &str, record: Record) -> Result<Arc<ZoneData>> {
        self.apply_delta(zone_name, Vec::new(), vec![record])
    }

    /// Remove a single matching record (RFC 2136 equality: owner, class, type, RDATA) from a
    /// primary zone, incrementing its SOA serial and recording an IXFR delta if present.
    pub fn remove_record(&self, zone_name: &str, record: &Record) -> Result<Arc<ZoneData>> {
        self.apply_delta(zone_name, vec![record.clone()], Vec::new())
    }

    /// Replace the entire RRset at `(owner, rtype)` in a primary zone, incrementing its SOA serial
    /// and recording an IXFR delta. Passing an empty `records` vec deletes the RRset.
    pub fn replace_records(
        &self,
        zone_name: &str,
        owner: &Name,
        rtype: RecordType,
        records: Vec<Record>,
    ) -> Result<Arc<ZoneData>> {
        let apex = parse_fqdn(zone_name)?;
        let zone_key = canonical_name(&apex);
        let owner_key = canonical_name(owner);

        if !zone_key.zone_of(&owner_key) {
            bail!("owner `{owner_key}` is outside zone `{zone_key}`");
        }
        for r in &records {
            if canonical_name(&r.name) != owner_key {
                bail!(
                    "replacement record owner `{}` does not match `{owner_key}`",
                    r.name
                );
            }
            if r.record_type() != rtype {
                bail!(
                    "replacement record type {} does not match {rtype}",
                    r.record_type()
                );
            }
        }

        let (arc, ()) = self.mutate_zone_with_persist(
            zone_name,
            |maybe_old| -> Result<_> {
                let old = maybe_old.with_context(|| format!("unknown zone {zone_name:?}"))?;
                let existing = old
                    .get_rrset(&owner_key, rtype)
                    .map(|s| s.to_vec())
                    .unwrap_or_default();
                let mut updated = old.clone();
                let changed = updated.apply_delta_in_place(existing, records)?;
                if changed {
                    Ok((Some(updated), ()))
                } else {
                    Ok((None, ()))
                }
            },
            |_| Ok(()),
        )?;
        arc.with_context(|| format!("unknown zone {zone_name:?}"))
    }

    /// Atomically apply a batch of deletions and additions to a primary zone, bump its SOA serial
    /// per RFC 1982, and push a [`ZoneDelta`] onto the bounded IXFR journal.
    pub fn apply_delta(
        &self,
        zone_name: &str,
        deleted: Vec<Record>,
        added: Vec<Record>,
    ) -> Result<Arc<ZoneData>> {
        self.apply_delta_with_persist(zone_name, deleted, added, |_| Ok(()))
    }

    /// Atomically apply a batch of deletions and additions to a primary zone under the store's
    /// write lock, invoking `persist` on the candidate snapshot before publishing.
    ///
    /// If the delta produces no changes, `persist` is not invoked and the current snapshot is
    /// returned unchanged. If `persist` returns an error, the live store is left unchanged.
    pub fn apply_delta_with_persist(
        &self,
        zone_name: &str,
        deleted: Vec<Record>,
        added: Vec<Record>,
        persist: impl FnOnce(&ZoneData) -> Result<()>,
    ) -> Result<Arc<ZoneData>> {
        let (arc, ()) = self.mutate_zone_with_persist(
            zone_name,
            |maybe_old| {
                let old = maybe_old.with_context(|| format!("unknown zone {zone_name:?}"))?;
                let mut updated = old.clone();
                let changed = updated.apply_delta_in_place(deleted, added)?;
                if changed {
                    Ok((Some(updated), ()))
                } else {
                    Ok((None, ()))
                }
            },
            persist,
        )?;
        arc.with_context(|| format!("unknown zone {zone_name:?}"))
    }

    /// Resolve a DNS [`Query`] against enabled unscoped authoritative zones per RFC 1034 and RFC 4592.
    ///
    /// Returns `None` if no enabled unscoped zone covers `query.name()`.
    pub fn resolve(&self, query: &Query, dnssec_ok: bool) -> Option<ZoneResolution> {
        let zone = if query.query_type == RecordType::DS {
            self.find_ds_zone(query.name(), select_unscoped_variant)
        } else {
            self.find_zone(query.name())
        }?;
        Some(resolve_with_zone(&zone, query, None, dnssec_ok))
    }

    /// Resolve a DNS [`Query`] for `client` against enabled authoritative zones, selecting
    /// the most specific matching view/client-scoped zone at each label before falling back
    /// to the unscoped default zone.
    pub fn resolve_for_client(
        &self,
        query: &Query,
        client: IpAddr,
        dnssec_ok: bool,
    ) -> Option<ZoneResolution> {
        if query.query_type == RecordType::DS {
            let zone = self.find_ds_zone(query.name(), |variants| {
                select_variant_for_client(variants, client, None)
            })?;
            return Some(zone.resolve(query, dnssec_ok));
        }
        let (zone, canon) = self.find_zone_for_client_inner(query.name(), client, None)?;
        Some(resolve_with_zone(&zone, query, canon, dnssec_ok))
    }

    /// Resolve a DNS [`Query`] for `client_ip` using an already-normalized query name
    /// (lowercase, no trailing dot) and optional resolved view name.
    pub fn resolve_for_client_str(
        &self,
        qname_norm: &str,
        query: &Query,
        client_ip: IpAddr,
        view: Option<&str>,
        dnssec_ok: bool,
    ) -> Option<ZoneResolution> {
        let zone = self.find_zone_for_query_str(qname_norm, query, client_ip, view)?;
        Some(resolve_with_zone(&zone, query, None, dnssec_ok))
    }
}

fn resolve_with_zone(
    zone: &ZoneData,
    query: &Query,
    qname_canon: Option<CanonicalName>,
    dnssec_ok: bool,
) -> ZoneResolution {
    if zone.kind == ZoneKind::Stub {
        return ZoneResolution::StubForward {
            zone: Arc::clone(&zone.apex_str),
            servers: zone.primaries.clone(),
        };
    }

    if zone.kind == ZoneKind::Secondary && zone.is_expired(now_unix()) {
        let mut msg = base_response(query);
        msg.metadata.authoritative = false;
        msg.metadata.response_code = ResponseCode::ServFail;
        return ZoneResolution::Authoritative {
            zone: Arc::clone(&zone.apex_str),
            message: msg,
        };
    }

    resolve_in_zone(zone, query, qname_canon, dnssec_ok)
}

fn bump_apex_soa_serial(zone: &mut ZoneData, new_serial: u32) -> Result<()> {
    let soa_rec = if let Some(existing) = zone.soa_record().cloned() {
        let mut updated = existing;
        if let RData::SOA(s) = &updated.data {
            updated.data = RData::SOA(SOA::new(
                s.mname.clone(),
                s.rname.clone(),
                new_serial,
                s.refresh,
                s.retry,
                s.expire,
                s.minimum,
            ));
        }
        updated
    } else {
        let mut rec = default_soa_record(&zone.apex, zone.config.default_ttl)?;
        if let RData::SOA(s) = &rec.data {
            rec.data = RData::SOA(SOA::new(
                s.mname.clone(),
                s.rname.clone(),
                new_serial,
                s.refresh,
                s.retry,
                s.expire,
                s.minimum,
            ));
        }
        rec
    };
    insert_unique_record(
        &mut zone.records,
        zone.apex_key.clone(),
        RecordType::SOA,
        soa_rec,
    );
    Ok(())
}

fn base_response(query: &Query) -> Message {
    let mut msg = Message::response(0, OpCode::Query);
    msg.add_query(query.clone());
    msg
}

fn resolve_in_zone(
    zone: &ZoneData,
    query: &Query,
    qname_canon: Option<CanonicalName>,
    dnssec_ok: bool,
) -> ZoneResolution {
    let wrap_auth = |message: Message| ZoneResolution::Authoritative {
        zone: Arc::clone(&zone.apex_str),
        message,
    };
    let mut msg = base_response(query);
    let qtype = query.query_type();
    let mut cur_name = qname_canon.unwrap_or_else(|| fast_canonical_name(query.name()));
    let mut visited: [Option<CanonicalName>; MAX_CNAME_HOPS] = [const { None }; MAX_CNAME_HOPS];
    let mut visited_len: usize = 0;

    for hop in 0..=MAX_CNAME_HOPS {
        // 1. Walk down from apex to `cur_name` to detect sub-zone delegation cuts (`NS` below apex).
        if zone.has_delegations
            && let Some(cut) = find_zone_cut(zone, &cur_name)
        {
            if hop == 0 && cut == cur_name && qtype == RecordType::DS {
                // RFC 4035 §3.1.4.1: parent zone is authoritative for DS at a delegation point.
                msg.metadata.authoritative = true;
                msg.metadata.response_code = ResponseCode::NoError;
                if let Some(ds_rrs) = zone.get_rrset(&cut, RecordType::DS) {
                    msg.answers.reserve(ds_rrs.len());
                    for r in ds_rrs {
                        msg.add_answer(r.clone());
                    }
                    if dnssec_ok {
                        append_rrsigs_to_answers(zone, &mut msg, &cut, RecordType::DS, None);
                    }
                } else {
                    add_soa_authority(zone, &mut msg, dnssec_ok);
                    if dnssec_ok {
                        add_nodata_denial(zone, &mut msg, &cut, false);
                    }
                }
                strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
                return wrap_auth(msg);
            }

            // Referral (AA=0 if initial query hit cut; AA=1 if we already answered an in-zone CNAME).
            msg.metadata.authoritative = hop > 0;
            msg.metadata.response_code = ResponseCode::NoError;
            add_delegation_referral(zone, &mut msg, &cut, dnssec_ok);
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 2. Check exact owner match.
        if append_exact_rrset(zone, &mut msg, &cur_name, qtype, dnssec_ok, None) {
            msg.metadata.authoritative = true;
            msg.metadata.response_code = ResponseCode::NoError;
            if dnssec_ok && qtype != RecordType::RRSIG && qtype != RecordType::ANY {
                append_rrsigs_to_answers(zone, &mut msg, &cur_name, qtype, None);
            }
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 2a. Check ANAME / ALIAS apex flattening for A / AAAA when no exact RRset exists.
        if hop == 0
            && matches!(qtype, RecordType::A | RecordType::AAAA)
            && let Some(aname) = zone.anames.get(&cur_name).and_then(|v| v.first())
        {
            return ZoneResolution::AnameFlatten {
                zone: Arc::clone(&zone.apex_str),
                owner: Name::from(cur_name),
                target: aname.target.clone(),
                ttl: aname.ttl,
                qtype,
            };
        }

        // 2b. Check CNAME at exact owner (when not querying CNAME/RRSIG/NSEC directly).
        if qtype != RecordType::CNAME
            && qtype != RecordType::RRSIG
            && qtype != RecordType::NSEC
            && let Some(cname_rrs) = zone.get_rrset(&cur_name, RecordType::CNAME)
        {
            msg.metadata.authoritative = true;
            msg.metadata.response_code = ResponseCode::NoError;
            msg.answers.reserve(cname_rrs.len());
            for r in cname_rrs {
                msg.add_answer(r.clone());
            }
            if dnssec_ok {
                append_rrsigs_to_answers(zone, &mut msg, &cur_name, RecordType::CNAME, None);
            }
            if let Some(target) = extract_cname_target(cname_rrs)
                && zone.apex_key.zone_of(&target)
                && try_advance_cname(&mut cur_name, target, &mut visited, &mut visited_len, hop)
            {
                continue;
            }
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 2c. Owner exists with other types -> NODATA.
        if zone.owner_exists(&cur_name) {
            msg.metadata.authoritative = true;
            msg.metadata.response_code = ResponseCode::NoError;
            add_soa_authority(zone, &mut msg, dnssec_ok);
            if dnssec_ok {
                add_nodata_denial(zone, &mut msg, &cur_name, false);
            }
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 3. Empty Non-Terminal (ENT) -> NODATA.
        if zone.is_empty_non_terminal(&cur_name) {
            msg.metadata.authoritative = true;
            msg.metadata.response_code = ResponseCode::NoError;
            add_soa_authority(zone, &mut msg, dnssec_ok);
            if dnssec_ok {
                add_nodata_denial(zone, &mut msg, &cur_name, true);
            }
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 4. Wildcard synthesis (RFC 4592 §3.3).
        // Find the closest encloser (first existing owner or ENT ancestor walking up to apex).
        let (closest_encloser, next_closer) = find_closest_encloser(zone, &cur_name);
        if let Some(wildcard) = wildcard_for(&closest_encloser)
            && (zone.owner_exists(&wildcard) || zone.is_empty_non_terminal(&wildcard))
        {
            msg.metadata.authoritative = true;
            msg.metadata.response_code = ResponseCode::NoError;

            // 4a. Wildcard has matching qtype.
            if append_exact_rrset(zone, &mut msg, &wildcard, qtype, dnssec_ok, Some(&cur_name)) {
                if dnssec_ok && qtype != RecordType::RRSIG && qtype != RecordType::ANY {
                    let synth_owner = Name::from(cur_name.clone());
                    append_rrsigs_to_answers(zone, &mut msg, &wildcard, qtype, Some(&synth_owner));
                    add_wildcard_answer_proof(zone, &mut msg, &cur_name, &next_closer);
                }
                strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
                return wrap_auth(msg);
            }

            // 4a-bis. Wildcard has ANAME / ALIAS for A / AAAA.
            if hop == 0
                && matches!(qtype, RecordType::A | RecordType::AAAA)
                && let Some(aname) = zone.anames.get(&wildcard).and_then(|v| v.first())
            {
                return ZoneResolution::AnameFlatten {
                    zone: Arc::clone(&zone.apex_str),
                    owner: Name::from(cur_name),
                    target: aname.target.clone(),
                    ttl: aname.ttl,
                    qtype,
                };
            }

            // 4b. Wildcard has CNAME (and qtype != CNAME/RRSIG/NSEC).
            if qtype != RecordType::CNAME
                && qtype != RecordType::RRSIG
                && qtype != RecordType::NSEC
                && let Some(cname_rrs) = zone.get_rrset(&wildcard, RecordType::CNAME)
            {
                let synth_owner = Name::from(cur_name.clone());
                msg.answers.reserve(cname_rrs.len());
                for r in cname_rrs {
                    msg.add_answer(clone_with_owner(r, Some(&synth_owner)));
                }
                if dnssec_ok {
                    append_rrsigs_to_answers(
                        zone,
                        &mut msg,
                        &wildcard,
                        RecordType::CNAME,
                        Some(&synth_owner),
                    );
                    add_wildcard_answer_proof(zone, &mut msg, &cur_name, &next_closer);
                }
                if let Some(target) = extract_cname_target(cname_rrs)
                    && zone.apex_key.zone_of(&target)
                    && try_advance_cname(&mut cur_name, target, &mut visited, &mut visited_len, hop)
                {
                    continue;
                }
                strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
                return wrap_auth(msg);
            }

            // 4c. Wildcard exists (or is ENT) without matching type -> Wildcard NODATA.
            add_soa_authority(zone, &mut msg, dnssec_ok);
            if dnssec_ok {
                add_wildcard_nodata_denial(
                    zone,
                    &mut msg,
                    &cur_name,
                    &closest_encloser,
                    &next_closer,
                    &wildcard,
                );
            }
            strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
            return wrap_auth(msg);
        }

        // 5. NXDOMAIN.
        msg.metadata.authoritative = true;
        msg.metadata.response_code = ResponseCode::NXDomain;
        add_soa_authority(zone, &mut msg, dnssec_ok);
        if dnssec_ok {
            add_nxdomain_denial(zone, &mut msg, &cur_name, &closest_encloser, &next_closer);
        }
        strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
        return wrap_auth(msg);
    }

    // Reached MAX_CNAME_HOPS without terminating.
    msg.metadata.authoritative = true;
    msg.metadata.response_code = ResponseCode::NoError;
    strip_dnssec_if_needed(&mut msg, qtype, dnssec_ok);
    wrap_auth(msg)
}

#[inline]
fn try_advance_cname(
    cur_name: &mut CanonicalName,
    target: CanonicalName,
    visited: &mut [Option<CanonicalName>; MAX_CNAME_HOPS],
    visited_len: &mut usize,
    hop: usize,
) -> bool {
    if hop >= MAX_CNAME_HOPS
        || target == *cur_name
        || visited[..*visited_len]
            .iter()
            .any(|seen| seen.as_ref() == Some(&target))
    {
        return false;
    }
    visited[*visited_len] = Some(std::mem::replace(cur_name, target));
    *visited_len += 1;
    true
}

/// Walk down from `zone.apex_key` to `target` (strictly below apex) and return the highest
/// delegation point (an owner having an `NS` RRset in `zone.records`).
fn find_zone_cut(zone: &ZoneData, target: &CanonicalName) -> Option<CanonicalName> {
    if !zone.has_delegations || target == &zone.apex_key {
        return None;
    }
    let mut chain = Vec::new();
    let mut cur = target.clone();
    while cur != zone.apex_key {
        chain.push(cur.clone());
        if cur.is_root() {
            break;
        }
        cur = cur.base_name();
    }
    // Walk top-down (closest to apex first) so occluded records below a cut never bypass the cut.
    chain.into_iter().rev().find(|node| {
        zone.records
            .get(node)
            .and_then(|m| m.get(&RecordType::NS))
            .is_some_and(|v| !v.is_empty())
    })
}

/// Append all records matching `(owner, qtype)` into `msg.answers`, optionally rewriting
/// each record's owner name to `rewrite_to` (for RFC 4592 wildcard synthesis).
///
/// Returns `true` if at least one record was added. Avoids intermediate `Vec<Record>` allocations.
fn append_exact_rrset(
    zone: &ZoneData,
    msg: &mut Message,
    owner: &CanonicalName,
    qtype: RecordType,
    dnssec_ok: bool,
    rewrite_to: Option<&CanonicalName>,
) -> bool {
    if qtype == RecordType::ANY {
        let mut found = false;
        let mut rewrite_name: Option<Name> = None;
        if let Some(by_type) = zone.records.get(owner) {
            for rrs in by_type.values() {
                for r in rrs {
                    found = true;
                    let target = rewrite_to
                        .map(|n| &*rewrite_name.get_or_insert_with(|| Name::from(n.clone())));
                    msg.add_answer(clone_with_owner(r, target));
                }
            }
        }
        if dnssec_ok && let Some(by_type) = zone.dnssec_records.get(owner) {
            for rrs in by_type.values() {
                for r in rrs {
                    found = true;
                    let target = rewrite_to
                        .map(|n| &*rewrite_name.get_or_insert_with(|| Name::from(n.clone())));
                    msg.add_answer(clone_with_owner(r, target));
                }
            }
        }
        return found;
    }

    let Some(rrs) = zone.get_rrset(owner, qtype) else {
        return false;
    };
    let rewrite_name = rewrite_to.map(|n| Name::from(n.clone()));
    msg.answers.reserve(rrs.len());
    for r in rrs {
        msg.add_answer(clone_with_owner(r, rewrite_name.as_ref()));
    }
    true
}

fn append_rrsigs_to_answers(
    zone: &ZoneData,
    msg: &mut Message,
    owner: &CanonicalName,
    covered: RecordType,
    rewrite_to: Option<&Name>,
) {
    for map in [&zone.records, &zone.dnssec_records] {
        if map.is_empty() {
            continue;
        }
        if let Some(rrs) = map.get(owner).and_then(|m| m.get(&RecordType::RRSIG)) {
            for r in rrs {
                if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data
                    && sig.input().type_covered == covered
                {
                    msg.add_answer(clone_with_owner(r, rewrite_to));
                }
            }
        }
    }
}

#[inline]
fn clone_with_owner(rec: &Record, rewrite_to: Option<&Name>) -> Record {
    let mut cloned = rec.clone();
    if let Some(name) = rewrite_to {
        cloned.name = name.clone();
    }
    cloned
}

fn extract_cname_target(cname_rrs: &[Record]) -> Option<CanonicalName> {
    cname_rrs.first().and_then(|r| match &r.data {
        RData::CNAME(c) => Some(fast_canonical_name(&c.0)),
        _ => None,
    })
}

/// Walk up strict ancestors of `name` to `zone.apex_key`, returning `(closest_encloser, next_closer)`.
fn find_closest_encloser(zone: &ZoneData, name: &CanonicalName) -> (CanonicalName, CanonicalName) {
    let mut next_closer = name.clone();
    let mut cur = name.base_name();
    while cur != zone.apex_key && !cur.is_root() {
        if zone.owner_exists(&cur) || zone.is_empty_non_terminal(&cur) {
            return (cur, next_closer);
        }
        next_closer = cur.clone();
        cur = cur.base_name();
    }
    (zone.apex_key.clone(), next_closer)
}

fn wildcard_for(encloser: &CanonicalName) -> Option<CanonicalName> {
    let star = Name::from_ascii("*").ok()?;
    let mut full = star.append_domain(encloser).ok()?;
    full.set_fqdn(true);
    Some(LowerName::new(&full))
}

fn add_soa_authority(zone: &ZoneData, msg: &mut Message, dnssec_ok: bool) {
    if let Some(soa_rec) = zone.soa_record() {
        let mut neg_soa = soa_rec.clone();
        if let RData::SOA(soa) = &soa_rec.data {
            // RFC 2308 §3: negative caching TTL is min(SOA RR TTL, SOA MINIMUM).
            neg_soa.ttl = soa_rec.ttl.min(soa.minimum);
        }
        add_authority_unique(msg, neg_soa);
        if dnssec_ok {
            for sig in zone.get_rrsigs(&zone.apex_key, RecordType::SOA) {
                add_authority_unique(msg, sig);
            }
        }
    }
}

fn add_delegation_referral(
    zone: &ZoneData,
    msg: &mut Message,
    cut: &CanonicalName,
    dnssec_ok: bool,
) {
    let Some(ns_rrs) = zone
        .records
        .get(cut)
        .and_then(|m| m.get(&RecordType::NS))
        .filter(|v| !v.is_empty())
    else {
        return;
    };

    for ns in ns_rrs {
        add_authority_unique(msg, ns.clone());
    }

    if dnssec_ok {
        if let Some(ds_rrs) = zone.get_rrset(cut, RecordType::DS) {
            for ds in ds_rrs {
                add_authority_unique(msg, ds.clone());
            }
            for sig in zone.get_rrsigs(cut, RecordType::DS) {
                add_authority_unique(msg, sig);
            }
        } else {
            add_delegation_ds_denial(zone, msg, cut);
        }
    }

    // In-bailiwick glue (A / AAAA) for delegation NS targets inside this zone.
    for ns in ns_rrs {
        if let RData::NS(target) = &ns.data {
            let target_key = canonical_name(&target.0);
            if zone.apex_key.zone_of(&target_key) {
                for rtype in [RecordType::A, RecordType::AAAA] {
                    if let Some(glue_rrs) =
                        zone.records.get(&target_key).and_then(|m| m.get(&rtype))
                    {
                        for g in glue_rrs {
                            add_additional_unique(msg, g.clone());
                        }
                    }
                }
            }
        }
    }
}

fn add_authority_unique(msg: &mut Message, rec: Record) {
    if !msg.authorities.iter().any(|existing| existing == &rec) {
        msg.add_authority(rec);
    }
}

fn add_additional_unique(msg: &mut Message, rec: Record) {
    if !msg.additionals.iter().any(|existing| existing == &rec) {
        msg.add_additional(rec);
    }
}

fn add_nsec_at(zone: &ZoneData, msg: &mut Message, owner: &CanonicalName) {
    if let Some(rrs) = zone.get_rrset(owner, RecordType::NSEC) {
        for r in rrs {
            add_authority_unique(msg, r.clone());
        }
        for sig in zone.get_rrsigs(owner, RecordType::NSEC) {
            add_authority_unique(msg, sig);
        }
    }
}

fn add_nsec_covering(zone: &ZoneData, msg: &mut Message, target: &CanonicalName) {
    let owners = zone.collect_nsec_owners();
    if owners.is_empty() {
        return;
    }
    let idx = match owners.binary_search(target) {
        Ok(i) => i,
        Err(0) => owners.len() - 1,
        Err(i) => i - 1,
    };
    add_nsec_at(zone, msg, &owners[idx]);
}

fn add_nsec3_for_name(zone: &ZoneData, msg: &mut Message, name: &CanonicalName) {
    let Some((alg, iterations, salt)) = zone.nsec3_params() else {
        return;
    };
    let owners = zone.collect_nsec3_owners();
    if owners.is_empty() {
        return;
    }
    let Ok(digest) = alg.hash(&salt, name, iterations) else {
        return;
    };
    let hash_label = base32hex_lower(digest.as_ref());
    let Ok(mut hashed_owner) = Name::parse(&hash_label, Some(&zone.apex)) else {
        return;
    };
    hashed_owner.set_fqdn(true);
    let hashed_key = LowerName::new(&hashed_owner);

    let idx = match owners.binary_search(&hashed_key) {
        Ok(i) => i,
        Err(0) => owners.len() - 1,
        Err(i) => i - 1,
    };
    let nsec3_owner = &owners[idx];
    if let Some(rrs) = zone.get_rrset(nsec3_owner, RecordType::NSEC3) {
        for r in rrs {
            add_authority_unique(msg, r.clone());
        }
        for sig in zone.get_rrsigs(nsec3_owner, RecordType::NSEC3) {
            add_authority_unique(msg, sig);
        }
    }
}

fn add_nodata_denial(zone: &ZoneData, msg: &mut Message, owner: &CanonicalName, is_ent: bool) {
    if !zone.is_signed() {
        return;
    }
    if zone.nsec3_params().is_some() {
        add_nsec3_for_name(zone, msg, owner);
    } else if is_ent {
        add_nsec_covering(zone, msg, owner);
    } else {
        add_nsec_at(zone, msg, owner);
    }
}

fn add_delegation_ds_denial(zone: &ZoneData, msg: &mut Message, cut: &CanonicalName) {
    if !zone.is_signed() {
        return;
    }
    if zone.nsec3_params().is_some() {
        add_nsec3_for_name(zone, msg, cut);
    } else {
        add_nsec_at(zone, msg, cut);
    }
}

fn add_wildcard_answer_proof(
    zone: &ZoneData,
    msg: &mut Message,
    qname: &CanonicalName,
    next_closer: &CanonicalName,
) {
    if !zone.is_signed() {
        return;
    }
    if zone.nsec3_params().is_some() {
        add_nsec3_for_name(zone, msg, next_closer);
    } else {
        add_nsec_covering(zone, msg, qname);
    }
}

fn add_wildcard_nodata_denial(
    zone: &ZoneData,
    msg: &mut Message,
    qname: &CanonicalName,
    closest_encloser: &CanonicalName,
    next_closer: &CanonicalName,
    wildcard: &CanonicalName,
) {
    if !zone.is_signed() {
        return;
    }
    if zone.nsec3_params().is_some() {
        add_nsec3_for_name(zone, msg, closest_encloser);
        add_nsec3_for_name(zone, msg, next_closer);
        add_nsec3_for_name(zone, msg, wildcard);
    } else {
        add_nsec_at(zone, msg, wildcard);
        add_nsec_covering(zone, msg, qname);
    }
}

fn add_nxdomain_denial(
    zone: &ZoneData,
    msg: &mut Message,
    qname: &CanonicalName,
    closest_encloser: &CanonicalName,
    next_closer: &CanonicalName,
) {
    if !zone.is_signed() {
        return;
    }
    if zone.nsec3_params().is_some() {
        add_nsec3_for_name(zone, msg, closest_encloser);
        add_nsec3_for_name(zone, msg, next_closer);
        if let Some(wc) = wildcard_for(closest_encloser) {
            add_nsec3_for_name(zone, msg, &wc);
        }
    } else {
        add_nsec_covering(zone, msg, qname);
        if let Some(wc) = wildcard_for(closest_encloser) {
            add_nsec_covering(zone, msg, &wc);
        }
    }
}

/// Strip `RRSIG` / `NSEC` / `NSEC3` records when `!dnssec_ok`, unless explicitly queried.
fn strip_dnssec_if_needed(msg: &mut Message, qtype: RecordType, dnssec_ok: bool) {
    if dnssec_ok {
        return;
    }
    let keep = |r: &Record| {
        let rt = r.record_type();
        !matches!(rt, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3) || rt == qtype
    };
    msg.answers.retain(keep);
    msg.authorities.retain(keep);
    msg.additionals.retain(keep);
}

/// RFC 4648 §7 base32hex encoding (lowercase, unpadded) used for NSEC3 owner labels (RFC 5155).
fn base32hex_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS};

    fn make_query(name: &str, rtype: RecordType) -> Query {
        Query::query(Name::from_ascii(name).unwrap(), rtype)
    }

    fn build_test_store() -> ZoneStore {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "example.com",
                  "kind": "primary",
                  "default_ttl": 3600,
                  "soa": {
                    "mname": "ns1.example.com.",
                    "rname": "hostmaster.example.com.",
                    "serial": 100,
                    "refresh": 3600,
                    "retry": 600,
                    "expire": 604800,
                    "minimum": 300
                  },
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.example.com." },
                    { "name": "@", "rtype": "A", "value": "192.0.2.1" },
                    { "name": "ns1", "rtype": "A", "value": "192.0.2.10" },
                    { "name": "www", "rtype": "A", "value": "192.0.2.2" },
                    { "name": "www", "rtype": "AAAA", "value": "2001:db8::2" },
                    { "name": "alias", "rtype": "CNAME", "value": "www.example.com." },
                    { "name": "chain1", "rtype": "CNAME", "value": "chain2.example.com." },
                    { "name": "chain2", "rtype": "CNAME", "value": "www.example.com." },
                    { "name": "dangling", "rtype": "CNAME", "value": "missing.example.com." },
                    { "name": "ext", "rtype": "CNAME", "value": "target.other.net." },
                    { "name": "a.b.c", "rtype": "A", "value": "192.0.2.33" },
                    { "name": "*", "rtype": "A", "ttl": 600, "value": "192.0.2.99" },
                    { "name": "*.wc", "rtype": "CNAME", "value": "www.example.com." },
                    { "name": "sub", "rtype": "NS", "value": "ns1.sub.example.com." },
                    { "name": "ns1.sub", "rtype": "A", "value": "192.0.2.50" },
                    { "name": "ns1.sub", "rtype": "AAAA", "value": "2001:db8::50" },
                    { "name": "sub", "rtype": "DS", "value": "60485 13 2 2BB183AF5F22588179A53B0A98631FAD1A2921182BB183AF5F22588179A53B0A" }
                  ]
                },
                {
                  "name": "corp.internal",
                  "kind": "stub",
                  "primaries": ["10.0.0.53", "10.0.0.54:5353"]
                },
                {
                  "name": "sec.example.org",
                  "kind": "secondary",
                  "primaries": ["192.0.2.200"]
                }
              ]
            }"#,
            "test.jsonc",
        )
        .unwrap();
        ZoneStore::from_config(&cfg).unwrap()
    }

    #[test]
    fn empty_store_is_inactive() {
        let store = ZoneStore::new();
        assert!(!store.is_active());
        assert!(
            store
                .resolve(&make_query("www.example.com.", RecordType::A), false)
                .is_none()
        );
    }

    #[test]
    fn exact_match_and_case_insensitivity() {
        let store = build_test_store();
        assert!(store.is_active());

        let Some(ZoneResolution::Authoritative { zone, message }) =
            store.resolve(&make_query("WWW.Example.COM.", RecordType::A), false)
        else {
            panic!("expected authoritative response");
        };
        assert_eq!(zone.as_ref(), "example.com.");
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
        );
    }

    #[test]
    fn cname_in_zone_chase_out_of_zone_and_dangling() {
        let store = build_test_store();

        // Multi-hop in-zone CNAME chase: chain1 -> chain2 -> www -> A
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("chain1.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 3);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.answers[1].record_type(), RecordType::CNAME);
        assert_eq!(
            message.answers[2].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
        );

        // Direct CNAME query does not chase.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("alias.example.com.", RecordType::CNAME), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].data,
            RData::CNAME(CNAME(Name::from_ascii("www.example.com.").unwrap()))
        );

        // Out-of-zone CNAME returns NoError with just the CNAME.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("ext.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].data,
            RData::CNAME(CNAME(Name::from_ascii("target.other.net.").unwrap()))
        );

        // In-zone CNAME pointing to a name caught by wildcard `*.example.com.`
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("dangling.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 2);
        assert_eq!(
            message.answers[1].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 99)))
        );

        // In-zone CNAME pointing to a genuinely non-existent name (blocked from wildcard by ENT `b.c`) -> NXDOMAIN!
        store
            .add_record(
                "example.com",
                Record::from_rdata(
                    Name::from_ascii("dead.example.com.").unwrap(),
                    300,
                    RData::CNAME(CNAME(Name::from_ascii("nope.b.c.example.com.").unwrap())),
                ),
            )
            .unwrap();
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("dead.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);
    }

    #[test]
    fn nodata_ent_nodata_and_nxdomain_with_soa() {
        let store = build_test_store();

        // NODATA at existing owner (`www` has A & AAAA, no TXT).
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("www.example.com.", RecordType::TXT), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);
        assert_eq!(message.authorities[0].ttl, 300); // RFC 2308 min(3600, 300)

        // Empty Non-Terminal (`b.c.example.com.` and `c.example.com.` exist above `a.b.c.example.com.`).
        // Must return NODATA (NoError + SOA), NOT wildcard `*.example.com.` and NOT NXDOMAIN!
        for ent in ["b.c.example.com.", "c.example.com."] {
            let Some(ZoneResolution::Authoritative { message, .. }) =
                store.resolve(&make_query(ent, RecordType::A), false)
            else {
                panic!("expected authoritative for ENT {ent}");
            };
            assert!(message.metadata.authoritative, "{ent}");
            assert_eq!(
                message.metadata.response_code,
                ResponseCode::NoError,
                "{ent}"
            );
            assert!(message.answers.is_empty(), "{ent} must not match wildcard");
            assert_eq!(message.authorities.len(), 1, "{ent}");
            assert_eq!(message.authorities[0].record_type(), RecordType::SOA);
        }

        // RFC 4592 §3.3.2: `x.b.c.example.com.` has closest encloser `b.c.example.com.` (ENT),
        // which has NO `*.b.c.example.com.`, so `*.example.com.` MUST NOT match -> NXDOMAIN!
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("x.b.c.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);
    }

    #[test]
    fn rfc4592_wildcard_synthesis_cname_and_wildcard_nodata() {
        let store = build_test_store();

        // Wildcard A synthesis (`foo.example.com.` and multi-label `x.y.example.com.`).
        for name in ["foo.example.com.", "x.y.example.com."] {
            let Some(ZoneResolution::Authoritative { message, .. }) =
                store.resolve(&make_query(name, RecordType::A), false)
            else {
                panic!("expected authoritative");
            };
            assert!(message.metadata.authoritative);
            assert_eq!(message.metadata.response_code, ResponseCode::NoError);
            assert_eq!(message.answers.len(), 1);
            assert_eq!(message.answers[0].name.to_string(), name);
            assert_eq!(
                message.answers[0].data,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 99)))
            );
        }

        // Wildcard NODATA (`foo.example.com. AAAA` -> `*.example.com.` exists with only A).
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("foo.example.com.", RecordType::AAAA), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);

        // Wildcard CNAME synthesis + in-zone chase (`app.wc.example.com.` -> `*.wc.example.com.` CNAME -> `www`).
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("app.wc.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.answers[0].name.to_string(), "app.wc.example.com.");
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(
            message.answers[1].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
        );
    }

    #[test]
    fn delegation_referral_glue_and_parent_authoritative_ds() {
        let store = build_test_store();

        // Query below delegation cut -> referral (AA=0, NoError, NS in authority, glue A+AAAA in additional).
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("host.sub.example.com.", RecordType::A), false)
        else {
            panic!("expected referral");
        };
        assert!(!message.metadata.authoritative, "referral must have AA=0");
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(
            message.authorities[0].data,
            RData::NS(NS(Name::from_ascii("ns1.sub.example.com.").unwrap()))
        );
        assert_eq!(message.additionals.len(), 2);
        assert!(
            message
                .additionals
                .iter()
                .any(|r| r.data == RData::A(A(Ipv4Addr::new(192, 0, 2, 50))))
        );
        assert!(
            message
                .additionals
                .iter()
                .any(|r| r.data == RData::AAAA(AAAA("2001:db8::50".parse::<Ipv6Addr>().unwrap())))
        );

        // Query directly for glue name `ns1.sub.example.com.` must ALSO return referral, not AA=1.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("ns1.sub.example.com.", RecordType::A), false)
        else {
            panic!("expected referral");
        };
        assert!(!message.metadata.authoritative);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);

        // Query with DO=1 includes DS in referral authorities.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("host.sub.example.com.", RecordType::A), true)
        else {
            panic!("expected referral");
        };
        assert!(
            message
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::DS)
        );

        // Query for DS at the exact delegation owner `sub.example.com.` -> authoritative (AA=1) from parent!
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("sub.example.com.", RecordType::DS), false)
        else {
            panic!("expected authoritative DS");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::DS);
    }

    #[test]
    fn stub_zone_and_unloaded_or_expired_secondary() {
        let store = build_test_store();

        // Stub zone routes to primaries.
        let Some(ZoneResolution::StubForward { zone, servers }) =
            store.resolve(&make_query("db.corp.internal.", RecordType::A), false)
        else {
            panic!("expected StubForward");
        };
        assert_eq!(zone.as_ref(), "corp.internal.");
        assert_eq!(
            servers,
            vec![
                "10.0.0.53:53".parse().unwrap(),
                "10.0.0.54:5353".parse().unwrap()
            ]
        );

        // Unloaded secondary returns SERVFAIL with AA=0.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("www.sec.example.org.", RecordType::A), false)
        else {
            panic!("expected SERVFAIL");
        };
        assert!(!message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);

        // Populate secondary via `put_zone_data` with fresh timestamp -> answers AA=1.
        let old = store.get_zone("sec.example.org").unwrap();
        let apex = Name::from_ascii("sec.example.org.").unwrap();
        let recs = bind::parse_bind_zone(
            "@ 3600 IN SOA ns1.sec.example.org. hostmaster.sec.example.org. 5 3600 600 120 300\nwww 300 IN A 198.51.100.7\n",
            &apex,
            3600,
        )
        .unwrap();
        let fresh = ZoneData::from_records(
            apex.clone(),
            ZoneKind::Secondary,
            old.config.clone(),
            old.primaries.clone(),
            recs.clone(),
            Some(now_unix()),
        )
        .unwrap();
        store.put_zone_data(fresh);

        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("www.sec.example.org.", RecordType::A), false)
        else {
            panic!("expected authoritative secondary answer");
        };
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // Expired secondary (last_refreshed older than SOA expire=120) -> SERVFAIL AA=0.
        let expired = ZoneData::from_records(
            apex,
            ZoneKind::Secondary,
            old.config.clone(),
            old.primaries.clone(),
            recs,
            Some(now_unix().saturating_sub(600)),
        )
        .unwrap();
        store.put_zone_data(expired);
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("www.sec.example.org.", RecordType::A), false)
        else {
            panic!("expected expired secondary SERVFAIL");
        };
        assert!(!message.metadata.authoritative);
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
    }

    #[test]
    fn primary_zone_mutations_bump_serial_and_record_journal() {
        let store = build_test_store();
        assert_eq!(store.get_zone("example.com").unwrap().serial, 100);

        let new_rec = Record::from_rdata(
            Name::from_ascii("api.example.com.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
        );
        let after_add = store.add_record("example.com", new_rec.clone()).unwrap();
        assert_eq!(after_add.serial, 101);
        assert_eq!(after_add.journal.len(), 1);
        assert_eq!(after_add.journal[0].from_serial, 100);
        assert_eq!(after_add.journal[0].to_serial, 101);
        assert_eq!(after_add.journal[0].added.len(), 1);
        assert!(after_add.journal[0].deleted.is_empty());

        // Resolve newly added record.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("api.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 77)))
        );

        // Remove the record -> bumps serial to 102 and logs deletion.
        let after_del = store.remove_record("example.com", &new_rec).unwrap();
        assert_eq!(after_del.serial, 102);
        assert_eq!(after_del.journal.len(), 2);
        assert_eq!(after_del.journal[1].from_serial, 101);
        assert_eq!(after_del.journal[1].to_serial, 102);
        assert_eq!(after_del.journal[1].deleted.len(), 1);
        assert!(after_del.journal[1].added.is_empty());

        // RFC 1982 wrap test.
        assert_eq!(next_serial(u32::MAX), 1);
    }

    #[test]
    fn longest_matching_zone_wins_over_parent_zone() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "example.com",
                  "records": [{ "name": "host.child", "rtype": "A", "value": "192.0.2.1" }]
                },
                {
                  "name": "child.example.com",
                  "records": [{ "name": "host", "rtype": "A", "value": "192.0.2.2" }]
                }
              ]
            }"#,
            "t.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();
        let Some(ZoneResolution::Authoritative { zone, message }) =
            store.resolve(&make_query("host.child.example.com.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(zone.as_ref(), "child.example.com.");
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
        );
    }

    #[test]
    fn strip_dnssec_records_when_do_bit_is_clear() {
        use hickory_proto::dnssec::rdata::NSEC;

        let store = build_test_store();
        let mut dnssec_overlay: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>> =
            BTreeMap::new();
        let apex = canonical_name(&Name::from_ascii("example.com.").unwrap());
        let nsec = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("www.example.com.").unwrap(),
                [
                    RecordType::A,
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::NSEC,
                ],
            ))),
        );
        dnssec_overlay
            .entry(apex)
            .or_default()
            .entry(RecordType::NSEC)
            .or_default()
            .push(nsec);
        store
            .set_dnssec_records("example.com", dnssec_overlay)
            .unwrap();

        // NODATA at apex with DO=0 -> NO NSEC in authorities.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("example.com.", RecordType::TXT), false)
        else {
            panic!("expected authoritative");
        };
        assert!(
            message
                .authorities
                .iter()
                .all(|r| r.record_type() != RecordType::NSEC)
        );

        // NODATA at apex with DO=1 -> NSEC included in authorities.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("example.com.", RecordType::TXT), true)
        else {
            panic!("expected authoritative");
        };
        assert!(
            message
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC)
        );

        // Explicit NSEC query with DO=0 -> kept because qtype == NSEC!
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("example.com.", RecordType::NSEC), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::NSEC);
    }

    #[test]
    fn view_and_client_scoped_zones_select_most_specific_match() {
        let cfg = Config::from_jsonc(
            r#"{
              "views": [
                { "name": "lan", "clients": ["192.168.0.0/16"] }
              ],
              "zones": [
                {
                  "name": "example.com",
                  "views": ["lan"],
                  "records": [{ "name": "app", "rtype": "A", "value": "192.168.1.50" }]
                },
                {
                  "name": "example.com",
                  "clients": ["192.168.10.0/24"],
                  "records": [{ "name": "app", "rtype": "A", "value": "192.168.10.50" }]
                },
                {
                  "name": "example.com",
                  "records": [{ "name": "app", "rtype": "A", "value": "198.51.100.10" }]
                },
                {
                  "name": "internal.only",
                  "views": ["lan"],
                  "records": [{ "name": "db", "rtype": "A", "value": "192.168.1.99" }]
                }
              ]
            }"#,
            "views.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();

        // All 4 configured zones (including 3 variants for `example.com.`) are visible in `list_zones()`.
        assert_eq!(store.list_zones().len(), 4);

        let q = make_query("app.example.com.", RecordType::A);

        // /24 client-scoped zone beats /16 view-scoped zone.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client(&q, "192.168.10.5".parse().unwrap(), false)
        else {
            panic!("expected /24 scoped zone");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 10, 50)))
        );

        // /16 LAN view-scoped zone matches other 192.168.x.x clients.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client(&q, "192.168.2.5".parse().unwrap(), false)
        else {
            panic!("expected LAN view zone");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 50)))
        );

        // Public client falls back to the unscoped default zone.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client(&q, "203.0.113.7".parse().unwrap(), false)
        else {
            panic!("expected default unscoped zone");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 10)))
        );

        // Unscoped `resolve()` matches the default unscoped zone.
        let Some(ZoneResolution::Authoritative { message, .. }) = store.resolve(&q, false) else {
            panic!("expected default unscoped zone");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 10)))
        );

        // Scoped-only zone with no default returns None for non-matching clients.
        let q_int = make_query("db.internal.only.", RecordType::A);
        assert!(
            store
                .resolve_for_client(&q_int, "203.0.113.7".parse().unwrap(), false)
                .is_none()
        );
        assert!(
            store
                .resolve_for_client(&q_int, "192.168.1.5".parse().unwrap(), false)
                .is_some()
        );
    }

    #[test]
    fn aname_flattening_resolution_preserves_non_address_apex_records() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "example.com",
                  "default_ttl": 3600,
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.example.com." },
                    { "name": "@", "rtype": "TXT", "value": "\"v=spf1 -all\"" },
                    { "name": "@", "rtype": "ANAME", "ttl": 120, "value": "edge.cdn.net." },
                    { "name": "app", "rtype": "ALIAS", "value": "lb.cdn.net." },
                    { "name": "*.dyn", "rtype": "ANAME", "ttl": 60, "value": "pool.cdn.net." }
                  ]
                }
              ]
            }"#,
            "aname.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();

        // Apex A & AAAA trigger AnameFlatten.
        for qt in [RecordType::A, RecordType::AAAA] {
            match store.resolve(&make_query("example.com.", qt), false) {
                Some(ZoneResolution::AnameFlatten {
                    zone,
                    owner,
                    target,
                    ttl,
                    qtype,
                }) => {
                    assert_eq!(zone.as_ref(), "example.com.");
                    assert_eq!(owner, Name::from_ascii("example.com.").unwrap());
                    assert_eq!(target, Name::from_ascii("edge.cdn.net.").unwrap());
                    assert_eq!(ttl, 120);
                    assert_eq!(qtype, qt);
                }
                other => panic!("expected AnameFlatten for {qt}, got {other:?}"),
            }
        }

        // Apex SOA, NS, TXT still answer normally!
        for qt in [RecordType::SOA, RecordType::NS, RecordType::TXT] {
            let Some(ZoneResolution::Authoritative { message, .. }) =
                store.resolve(&make_query("example.com.", qt), false)
            else {
                panic!("expected authoritative answer for apex {qt}");
            };
            assert!(message.metadata.authoritative);
            assert_eq!(message.metadata.response_code, ResponseCode::NoError);
            assert!(!message.answers.is_empty(), "missing answer for apex {qt}");
        }

        // ANAME-only owner returns NODATA (not NXDOMAIN) for TXT queries.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("app.example.com.", RecordType::TXT), false)
        else {
            panic!("expected NODATA for ANAME-only owner");
        };
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities[0].record_type(), RecordType::SOA);

        // Wildcard ANAME synthesizes owner name.
        match store.resolve(&make_query("foo.dyn.example.com.", RecordType::A), false) {
            Some(ZoneResolution::AnameFlatten {
                owner, target, ttl, ..
            }) => {
                assert_eq!(owner, Name::from_ascii("foo.dyn.example.com.").unwrap());
                assert_eq!(target, Name::from_ascii("pool.cdn.net.").unwrap());
                assert_eq!(ttl, 60);
            }
            other => panic!("expected wildcard AnameFlatten, got {other:?}"),
        }
    }

    #[test]
    fn precomputed_apex_str_and_has_delegations_stay_in_sync() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "nodeleg.example",
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.nodeleg.example." },
                    { "name": "www", "rtype": "A", "value": "192.0.2.10" }
                  ]
                },
                {
                  "name": "deleg.example",
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.deleg.example." },
                    { "name": "sub", "rtype": "NS", "value": "ns1.sub.deleg.example." }
                  ]
                }
              ]
            }"#,
            "meta.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();

        let no_deleg = store.get_zone("nodeleg.example").unwrap();
        assert_eq!(no_deleg.apex_str.as_ref(), "nodeleg.example.");
        assert!(!no_deleg.has_delegations);

        let deleg = store.get_zone("deleg.example").unwrap();
        assert_eq!(deleg.apex_str.as_ref(), "deleg.example.");
        assert!(deleg.has_delegations);

        // Adding a non-apex NS record dynamically flips `has_delegations` to true and triggers referrals.
        let sub_ns = Record::from_rdata(
            Name::from_ascii("child.nodeleg.example.").unwrap(),
            300,
            RData::NS(NS(Name::from_ascii("ns1.child.nodeleg.example.").unwrap())),
        );
        let after_add = store.add_record("nodeleg.example", sub_ns.clone()).unwrap();
        assert!(after_add.has_delegations);
        let Some(ZoneResolution::Authoritative { message, .. }) = store.resolve(
            &make_query("host.child.nodeleg.example.", RecordType::A),
            false,
        ) else {
            panic!("expected referral after dynamic delegation");
        };
        assert!(!message.metadata.authoritative);
        assert_eq!(message.authorities.len(), 1);

        // Removing the delegation flips `has_delegations` back to false.
        let after_del = store.remove_record("nodeleg.example", &sub_ns).unwrap();
        assert!(!after_del.has_delegations);
    }

    #[test]
    fn find_zone_for_client_str_suffixes_views_root_and_disable() {
        let cfg = Config::from_jsonc(
            r#"{
              "views": [
                { "name": "lan", "clients": ["192.168.0.0/16"] }
              ],
              "zones": [
                {
                  "name": "example.com",
                  "views": ["lan"],
                  "records": [{ "name": "app", "rtype": "A", "value": "192.168.1.1" }]
                },
                {
                  "name": "example.com",
                  "clients": ["192.168.10.0/24"],
                  "records": [{ "name": "app", "rtype": "A", "value": "192.168.10.1" }]
                },
                {
                  "name": "example.com",
                  "records": [{ "name": "app", "rtype": "A", "value": "198.51.100.1" }]
                },
                {
                  "name": "child.example.com",
                  "records": [{ "name": "app", "rtype": "A", "value": "198.51.100.2" }]
                }
              ]
            }"#,
            "str_idx.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();
        let pub_ip: IpAddr = "203.0.113.9".parse().unwrap();
        let lan_ip: IpAddr = "192.168.2.5".parse().unwrap();
        let sub_ip: IpAddr = "192.168.10.5".parse().unwrap();

        // Miss returns None.
        assert!(
            store
                .find_zone_for_client_str("nope.other.org", pub_ip, None)
                .is_none()
        );

        // Longest suffix match: child.example.com beats example.com.
        let z = store
            .find_zone_for_client_str("app.child.example.com", pub_ip, None)
            .unwrap();
        assert_eq!(z.apex_str.as_ref(), "child.example.com.");

        // Trailing dot is also tolerated.
        let z_dot = store
            .find_zone_for_client_str("app.child.example.com.", pub_ip, None)
            .unwrap();
        assert_eq!(z_dot.apex_str.as_ref(), "child.example.com.");

        // Split-horizon CIDR vs view vs default.
        let q = make_query("app.example.com.", RecordType::A);
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client_str("app.example.com", &q, sub_ip, Some("lan"), false)
        else {
            panic!("expected /24 hit");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 10, 1)))
        );

        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client_str("app.example.com", &q, lan_ip, Some("lan"), false)
        else {
            panic!("expected lan view hit");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 1)))
        );

        // Explicit view name matches even if client IP is outside the view's CIDR.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client_str("app.example.com", &q, pub_ip, Some("lan"), false)
        else {
            panic!("expected explicit view fallback hit");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 1)))
        );

        // Without view, public IP gets unscoped default.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve_for_client_str("app.example.com", &q, pub_ip, None, false)
        else {
            panic!("expected default unscoped hit");
        };
        assert_eq!(
            message.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 1)))
        );

        // Disabling a zone via put_zone_data removes it from the str suffix index too.
        let mut child_disabled = (*z).clone();
        child_disabled.config.enabled = false;
        store.put_zone_data(child_disabled);
        let fallback = store
            .find_zone_for_client_str("app.child.example.com", pub_ip, None)
            .unwrap();
        assert_eq!(fallback.apex_str.as_ref(), "example.com.");

        // Root zone `.` matches both root and arbitrary descendants.
        let root_cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": ".",
                  "records": [{ "name": "test", "rtype": "A", "value": "192.0.2.55" }]
                }
              ]
            }"#,
            "root.jsonc",
        )
        .unwrap();
        let root_store = ZoneStore::from_config(&root_cfg).unwrap();
        assert_eq!(
            root_store
                .find_zone_for_client_str("", pub_ip, None)
                .unwrap()
                .apex_str
                .as_ref(),
            "."
        );
        assert_eq!(
            root_store
                .find_zone_for_client_str("deep.sub.test", pub_ip, None)
                .unwrap()
                .apex_str
                .as_ref(),
            "."
        );
    }

    #[test]
    fn cname_cycle_detection_and_canonical_resolution() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "loop.example",
                  "records": [
                    { "name": "self", "rtype": "CNAME", "value": "self.loop.example." },
                    { "name": "a", "rtype": "CNAME", "value": "b.loop.example." },
                    { "name": "b", "rtype": "CNAME", "value": "a.loop.example." },
                    { "name": "host", "rtype": "A", "value": "192.0.2.88" },
                    { "name": "host", "rtype": "TXT", "value": "\"hello\"" }
                  ]
                }
              ]
            }"#,
            "loop.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();

        // Self-loop stops after 1 CNAME.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("self.loop.example.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);

        // 2-hop loop stops after 2 CNAMEs.
        let Some(ZoneResolution::Authoritative { message, .. }) =
            store.resolve(&make_query("a.loop.example.", RecordType::A), false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(message.answers[1].record_type(), RecordType::CNAME);

        // ZoneData::resolve_canonical works with pre-canonicalized LowerName and ANY queries.
        let zone = store.get_zone("loop.example").unwrap();
        let q = make_query("HOST.LOOP.EXAMPLE.", RecordType::ANY);
        let canon = canonical_name(q.name());
        let ZoneResolution::Authoritative {
            zone: zname,
            message,
        } = zone.resolve_canonical(&q, canon, false)
        else {
            panic!("expected authoritative");
        };
        assert_eq!(zname.as_ref(), "loop.example.");
        assert_eq!(message.answers.len(), 2);
    }

    #[test]
    fn primary_files_changed_and_atomic_reload_on_file_edits() {
        let dir = std::env::temp_dir().join(format!(
            "warren-zones-primary-file-hash-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let file_one = dir.join("one.example.zone");
        let file_two = dir.join("two.example.zone");
        std::fs::write(
            &file_one,
            "$ORIGIN one.example.\n$TTL 300\n@ IN SOA ns1.one.example. hostmaster.one.example. 1 3600 600 604800 300\n@ IN NS ns1.one.example.\nwww IN A 192.0.2.1\n",
        )
        .unwrap();
        std::fs::write(
            &file_two,
            "$ORIGIN two.example.\n$TTL 300\n@ IN SOA ns1.two.example. hostmaster.two.example. 1 3600 600 604800 300\n@ IN NS ns1.two.example.\nwww IN A 198.51.100.1\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.server.state_dir = dir.join("state");
        cfg.zones.push(ZoneConfig {
            name: "one.example.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            default_ttl: 300,
            file: Some(file_one.clone()),
            soa: None,
            records: Vec::new(),
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });
        cfg.zones.push(ZoneConfig {
            name: "two.example.".into(),
            kind: ZoneKind::Primary,
            enabled: true,
            default_ttl: 300,
            file: Some(file_two.clone()),
            soa: None,
            records: Vec::new(),
            primaries: Vec::new(),
            primary_tsig: None,
            allow_transfer: Vec::new(),
            also_notify: Vec::new(),
            allow_update: Vec::new(),
            dnssec: Default::default(),
            views: Vec::new(),
            clients: Vec::new(),
        });

        let store = ZoneStore::from_config(&cfg).unwrap();
        let initial_hash = store
            .get_zone("one.example.")
            .unwrap()
            .source_file_hash
            .expect("source_file_hash should be recorded on file-backed primary");
        assert!(!store.primary_files_changed(&cfg.zones));

        // 1. Edit file_one on disk -> primary_files_changed detects edit, reload applies it.
        std::fs::write(
            &file_one,
            "$ORIGIN one.example.\n$TTL 300\n@ IN SOA ns1.one.example. hostmaster.one.example. 2 3600 600 604800 300\n@ IN NS ns1.one.example.\nwww IN A 192.0.2.2\n",
        )
        .unwrap();
        assert!(store.primary_files_changed(&cfg.zones));
        store.reload(&cfg).unwrap();
        assert!(!store.primary_files_changed(&cfg.zones));
        let updated_hash = store
            .get_zone("one.example.")
            .unwrap()
            .source_file_hash
            .unwrap();
        assert_ne!(initial_hash, updated_hash);

        let resolve_a = |qname: &str| -> String {
            let Some(ZoneResolution::Authoritative { message, .. }) =
                store.resolve(&make_query(qname, RecordType::A), false)
            else {
                panic!("expected authoritative answer for {qname}");
            };
            message.answers[0].data.to_string()
        };
        assert_eq!(resolve_a("www.one.example."), "192.0.2.2");
        assert_eq!(resolve_a("www.two.example."), "198.51.100.1");

        // 2. Edit file_one validly AND corrupt file_two -> primary_files_changed returns true,
        //    reload fails cleanly without publishing partial changes to file_one!
        std::fs::write(
            &file_one,
            "$ORIGIN one.example.\n$TTL 300\n@ IN SOA ns1.one.example. hostmaster.one.example. 3 3600 600 604800 300\n@ IN NS ns1.one.example.\nwww IN A 192.0.2.3\n",
        )
        .unwrap();
        std::fs::write(&file_two, "www IN A not-an-ip-address\n").unwrap();
        assert!(store.primary_files_changed(&cfg.zones));
        assert!(store.reload(&cfg).is_err());
        assert_eq!(resolve_a("www.one.example."), "192.0.2.2");
        assert_eq!(resolve_a("www.two.example."), "198.51.100.1");

        // 3. Remove file_two completely -> primary_files_changed returns true, reload fails cleanly.
        std::fs::remove_file(&file_two).unwrap();
        assert!(store.primary_files_changed(&cfg.zones));
        assert!(store.reload(&cfg).is_err());
        assert_eq!(resolve_a("www.one.example."), "192.0.2.2");
        assert_eq!(resolve_a("www.two.example."), "198.51.100.1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_horizon_by_key_lookups_and_mutations() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "split.test",
                  "soa": { "mname": "ns1.split.test.", "rname": "hostmaster.split.test.", "serial": 10 },
                  "records": [
                    { "name": "www", "rtype": "A", "value": "192.0.2.10" }
                  ]
                },
                {
                  "name": "split.test",
                  "clients": ["10.0.0.0/24"],
                  "soa": { "mname": "ns1.split.test.", "rname": "hostmaster.split.test.", "serial": 50 },
                  "records": [
                    { "name": "www", "rtype": "A", "value": "10.0.0.10" }
                  ]
                }
              ]
            }"#,
            "split-by-key.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();

        let default_key = zone_key(&cfg.zones[0]);
        let lan_key = zone_key(&cfg.zones[1]);
        assert_ne!(default_key, lan_key);

        assert_eq!(store.get_zone_by_key(&default_key).unwrap().serial, 10);
        assert_eq!(store.get_zone_by_key(&lan_key).unwrap().serial, 50);
        assert!(
            store
                .get_zone_by_key("split.test.[views=missing;clients=]")
                .is_none()
        );
        // Bare apex without trailing dot does not match exact `zone_key` ("split.test.").
        assert!(store.get_zone_by_key("split.test").is_none());

        // Bumping serial strictly on the LAN variant leaves default variant untouched.
        let bumped = store.bump_serial_by_key(&lan_key).unwrap();
        assert_eq!(bumped.serial, 51);
        assert_eq!(store.get_zone_by_key(&lan_key).unwrap().serial, 51);
        assert_eq!(store.get_zone_by_key(&default_key).unwrap().serial, 10);

        // Missing key errors rather than falling back.
        assert!(
            store
                .bump_serial_by_key("split.test.[views=nope;clients=]")
                .is_err()
        );
        assert!(
            store
                .set_dnssec_records_by_key("split.test.[views=nope;clients=]", BTreeMap::new())
                .is_err()
        );
    }
}
