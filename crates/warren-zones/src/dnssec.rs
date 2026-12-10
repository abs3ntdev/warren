//! Authoritative DNSSEC key management, NSEC/NSEC3 chain construction, and RRSIG signing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput};
use hickory_proto::dnssec::{
    Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm, PublicKey, SigningKey, TBS,
};
use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType, SerialNumber};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{CanonicalName, ZoneData, ZoneStore, canonical_name, parse_fqdn};
use warren_config::{DnssecAlgorithm, ZoneDnssecConfig, ZoneKind};

/// RFC 4034 DNSKEY flags for a Key Signing Key (Zone Key + SEP).
pub const DNSKEY_FLAGS_KSK: u16 = 257;
/// RFC 4034 DNSKEY flags for a Zone Signing Key (Zone Key only).
pub const DNSKEY_FLAGS_ZSK: u16 = 256;

/// Clock-skew buffer subtracted from `now_unix` when setting RRSIG inception (1 hour).
const RRSIG_INCEPTION_SKEW_SECS: u64 = 3600;
const SECS_PER_DAY: u64 = 86_400;
const KEYS_FILE_VERSION: u32 = 1;
const KEYS_METADATA_FILENAME: &str = "keys.json";

/// Role of a DNSSEC zone key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum KeyRole {
    /// Key Signing Key (flags `257`, SEP=1); signs the apex `DNSKEY` RRset and publishes `DS` records.
    Ksk,
    /// Zone Signing Key (flags `256`); signs authoritative zone RRsets and denial-of-existence records.
    Zsk,
}

impl KeyRole {
    /// DNSKEY flags value (`257` for KSK, `256` for ZSK).
    pub const fn flags(self) -> u16 {
        match self {
            Self::Ksk => DNSKEY_FLAGS_KSK,
            Self::Zsk => DNSKEY_FLAGS_ZSK,
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::Ksk => "ksk",
            Self::Zsk => "zsk",
        }
    }
}

/// Lifecycle state of a DNSSEC zone key during normal operation and key rollovers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    /// Published in `DNSKEY` and actively generating `RRSIG` signatures.
    Active,
    /// Published in `DNSKEY` (pre-published for rollover), not yet generating signatures.
    Published,
    /// Still published in `DNSKEY` to validate cached signatures, no longer generating new signatures.
    Retiring,
}

/// Public metadata for one DNSSEC key (never contains private key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DnssecKeyInfo {
    pub key_tag: u16,
    pub role: KeyRole,
    pub state: KeyState,
    pub algorithm: DnssecAlgorithm,
    pub flags: u16,
    pub created_at_unix: u64,
    pub dnskey_rdata: String,
}

/// Public Delegation Signer (`DS`) record export for parent zone submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DsRecordInfo {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest_hex: String,
    pub bind_record: String,
}

/// Public DNSSEC status summary for a zone (never contains private key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ZoneDnssecStatus {
    pub enabled: bool,
    pub algorithm: DnssecAlgorithm,
    pub nsec3: bool,
    pub keys: Vec<DnssecKeyInfo>,
    pub ds_records: Vec<DsRecordInfo>,
    pub sig_inception: Option<u32>,
    pub sig_expiration: Option<u32>,
    pub needs_resign: bool,
}

/// Output of [`sign_zone`]: DNSSEC overlay records ready for [`ZoneStore::set_dnssec_records`] plus status.
#[derive(Debug, Clone)]
pub struct SignedZoneBundle {
    pub dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    pub status: ZoneDnssecStatus,
}

/// A single DNSSEC key pair (KSK or ZSK) holding its public `DNSKEY` and private PKCS#8 DER bytes.
#[derive(Clone)]
pub struct ZoneKeyPair {
    pub id: String,
    pub role: KeyRole,
    pub state: KeyState,
    pub algorithm: DnssecAlgorithm,
    pub key_tag: u16,
    pub created_at_unix: u64,
    pub flags: u16,
    pub dnskey: DNSKEY,
    pkcs8_der: Vec<u8>,
}

impl fmt::Debug for ZoneKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneKeyPair")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("state", &self.state)
            .field("algorithm", &self.algorithm)
            .field("key_tag", &self.key_tag)
            .field("created_at_unix", &self.created_at_unix)
            .field("flags", &self.flags)
            .field("pkcs8_der", &"<redacted>")
            .finish()
    }
}

impl ZoneKeyPair {
    /// Generate a fresh cryptographic key pair for `role` and `algorithm`.
    pub fn generate(
        role: KeyRole,
        state: KeyState,
        algorithm: DnssecAlgorithm,
        created_at_unix: u64,
    ) -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8_der = match algorithm {
            DnssecAlgorithm::EcdsaP256Sha256 => {
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow::anyhow!("failed to generate ECDSA P-256 key pair"))?
                    .as_ref()
                    .to_vec()
            }
            DnssecAlgorithm::EcdsaP384Sha384 => {
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow::anyhow!("failed to generate ECDSA P-384 key pair"))?
                    .as_ref()
                    .to_vec()
            }
            DnssecAlgorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| anyhow::anyhow!("failed to generate Ed25519 key pair"))?
                .as_ref()
                .to_vec(),
        };

        let signing_key = signing_key_from_pkcs8(algorithm, &pkcs8_der)?;
        let pub_key = signing_key
            .to_public_key()
            .map_err(|e| anyhow::anyhow!("extracting DNSSEC public key: {e}"))?;
        let flags = role.flags();
        let dnskey = DNSKEY::new(true, role == KeyRole::Ksk, false, pub_key);
        let key_tag = dnskey
            .calculate_key_tag()
            .map_err(|e| anyhow::anyhow!("calculating DNSKEY key tag: {e}"))?;

        let mut suffix = [0u8; 4];
        rng.fill(&mut suffix)
            .map_err(|_| anyhow::anyhow!("failed to draw random bytes for key id"))?;
        let id = format!(
            "{}-{key_tag:05}-{created_at_unix}-{}",
            role.prefix(),
            hex::encode(suffix)
        );

        Ok(Self {
            id,
            role,
            state,
            algorithm,
            key_tag,
            created_at_unix,
            flags,
            dnskey,
            pkcs8_der,
        })
    }

    /// Reconstruct a [`ZoneKeyPair`] from stored metadata and raw PKCS#8 DER private key bytes.
    pub fn from_pkcs8(
        id: String,
        role: KeyRole,
        state: KeyState,
        algorithm: DnssecAlgorithm,
        created_at_unix: u64,
        pkcs8_der: Vec<u8>,
    ) -> Result<Self> {
        validate_key_id(&id)?;
        let signing_key = signing_key_from_pkcs8(algorithm, &pkcs8_der)?;
        let pub_key = signing_key
            .to_public_key()
            .map_err(|e| anyhow::anyhow!("extracting DNSSEC public key for {id}: {e}"))?;
        let flags = role.flags();
        let dnskey = DNSKEY::new(true, role == KeyRole::Ksk, false, pub_key);
        let key_tag = dnskey
            .calculate_key_tag()
            .map_err(|e| anyhow::anyhow!("calculating DNSKEY key tag for {id}: {e}"))?;

        Ok(Self {
            id,
            role,
            state,
            algorithm,
            key_tag,
            created_at_unix,
            flags,
            dnskey,
            pkcs8_der,
        })
    }

    /// Build a [`DnssecSigner`] backed by this key pair for signing RRsets.
    pub fn to_signer(&self, mut signer_name: Name, sig_duration: Duration) -> Result<DnssecSigner> {
        signer_name.set_fqdn(true);
        let signing_key = signing_key_from_pkcs8(self.algorithm, &self.pkcs8_der)?;
        Ok(DnssecSigner::new(
            self.dnskey.clone(),
            signing_key,
            signer_name.to_lowercase(),
            sig_duration,
        ))
    }

    /// Return public status metadata for this key (excludes private material).
    pub fn info(&self) -> DnssecKeyInfo {
        DnssecKeyInfo {
            key_tag: self.key_tag,
            role: self.role,
            state: self.state,
            algorithm: self.algorithm,
            flags: self.flags,
            created_at_unix: self.created_at_unix,
            dnskey_rdata: self.dnskey.to_string(),
        }
    }

    /// Compute SHA-256 (digest type 2) and SHA-384 (digest type 4) `DS` records per RFC 4034 §5.1.4.
    pub fn ds_records(&self, zone_apex: &Name) -> Result<Vec<DsRecordInfo>> {
        let mut fqdn = zone_apex.clone();
        fqdn.set_fqdn(true);
        let fqdn = fqdn.to_lowercase();
        let alg_num = u8::from(to_hickory_algorithm(self.algorithm));

        let mut out = Vec::with_capacity(2);
        for digest_type in [DigestType::SHA256, DigestType::SHA384] {
            let digest = self
                .dnskey
                .to_digest(&fqdn, digest_type)
                .map_err(|e| anyhow::anyhow!("computing DS digest for {}: {e}", self.id))?;
            let digest_type_num = u8::from(digest_type);
            let digest_hex = hex::encode_upper(digest.as_ref());
            let bind_record = format!(
                "{fqdn} IN DS {} {alg_num} {digest_type_num} {digest_hex}",
                self.key_tag
            );
            out.push(DsRecordInfo {
                key_tag: self.key_tag,
                algorithm: alg_num,
                digest_type: digest_type_num,
                digest_hex,
                bind_record,
            });
        }
        Ok(out)
    }

    fn to_stored_metadata(&self) -> StoredKeyMetadata {
        StoredKeyMetadata {
            id: self.id.clone(),
            role: self.role,
            state: self.state,
            algorithm: self.algorithm,
            key_tag: self.key_tag,
            created_at_unix: self.created_at_unix,
            flags: self.flags,
            public_key_b64: BASE64_STANDARD.encode(self.dnskey.public_key().public_bytes()),
        }
    }
}

/// Complete set of DNSSEC keys (and optional persisted NSEC3 salt) for one zone.
#[derive(Debug, Clone)]
pub struct ZoneKeySet {
    pub zone: Name,
    pub algorithm: DnssecAlgorithm,
    pub keys: Vec<ZoneKeyPair>,
    pub nsec3_salt: Vec<u8>,
}

impl ZoneKeySet {
    /// Iterator over all `Active` KSKs.
    pub fn active_ksks(&self) -> impl Iterator<Item = &ZoneKeyPair> {
        self.keys
            .iter()
            .filter(|k| k.role == KeyRole::Ksk && k.state == KeyState::Active)
    }

    /// Iterator over all `Active` ZSKs.
    pub fn active_zsks(&self) -> impl Iterator<Item = &ZoneKeyPair> {
        self.keys
            .iter()
            .filter(|k| k.role == KeyRole::Zsk && k.state == KeyState::Active)
    }

    /// Public metadata for all keys in the set.
    pub fn key_infos(&self) -> Vec<DnssecKeyInfo> {
        self.keys.iter().map(ZoneKeyPair::info).collect()
    }

    /// SHA-256 and SHA-384 `DS` records for every `Active` or `Published` KSK.
    pub fn ds_records(&self) -> Result<Vec<DsRecordInfo>> {
        let mut out = Vec::new();
        for key in &self.keys {
            if key.role == KeyRole::Ksk
                && matches!(key.state, KeyState::Active | KeyState::Published)
            {
                out.extend(key.ds_records(&self.zone)?);
            }
        }
        Ok(out)
    }

    /// Build a public [`ZoneDnssecStatus`] snapshot for this key set.
    pub fn status(
        &self,
        cfg: &ZoneDnssecConfig,
        sig_inception: Option<u32>,
        sig_expiration: Option<u32>,
        needs_resign: bool,
    ) -> Result<ZoneDnssecStatus> {
        Ok(ZoneDnssecStatus {
            enabled: cfg.enabled,
            algorithm: self.algorithm,
            nsec3: cfg.nsec3,
            keys: self.key_infos(),
            ds_records: self.ds_records()?,
            sig_inception,
            sig_expiration,
            needs_resign,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredKeysFile {
    version: u32,
    zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nsec3_salt_hex: Option<String>,
    keys: Vec<StoredKeyMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredKeyMetadata {
    id: String,
    role: KeyRole,
    state: KeyState,
    algorithm: DnssecAlgorithm,
    key_tag: u16,
    created_at_unix: u64,
    flags: u16,
    public_key_b64: String,
}

/// Convert [`DnssecAlgorithm`] to [`hickory_proto::dnssec::Algorithm`].
pub const fn to_hickory_algorithm(alg: DnssecAlgorithm) -> Algorithm {
    match alg {
        DnssecAlgorithm::EcdsaP256Sha256 => Algorithm::ECDSAP256SHA256,
        DnssecAlgorithm::EcdsaP384Sha384 => Algorithm::ECDSAP384SHA384,
        DnssecAlgorithm::Ed25519 => Algorithm::ED25519,
    }
}

/// Resolve the on-disk key directory for `zone` (`cfg.key_dir` or `<state_dir>/dnssec/<zone>/`).
pub fn resolve_key_dir(zone: &Name, cfg: &ZoneDnssecConfig, state_dir: &Path) -> PathBuf {
    if let Some(dir) = &cfg.key_dir {
        return dir.clone();
    }
    let key = canonical_name(zone);
    let label = key.to_string();
    let trimmed = label.trim_end_matches('.');
    let dir_name = if trimmed.is_empty() { "root" } else { trimmed };
    state_dir.join("dnssec").join(dir_name)
}

/// Load existing DNSSEC keys for `zone` from disk, or generate an initial active KSK + ZSK on first run.
pub fn load_or_generate_keys(
    zone: &Name,
    cfg: &ZoneDnssecConfig,
    state_dir: &Path,
) -> Result<ZoneKeySet> {
    let mut apex = zone.clone();
    apex.set_fqdn(true);
    let apex = apex.to_lowercase();
    let key_dir = resolve_key_dir(&apex, cfg, state_dir);
    let meta_path = key_dir.join(KEYS_METADATA_FILENAME);

    if meta_path.is_file() {
        let mut key_set = load_key_set_from_dir(&apex, cfg, &key_dir)?;
        let mut dirty = false;

        if key_set.active_ksks().next().is_none() {
            let now = now_unix();
            key_set.keys.push(ZoneKeyPair::generate(
                KeyRole::Ksk,
                KeyState::Active,
                cfg.algorithm,
                now,
            )?);
            dirty = true;
        }
        if key_set.active_zsks().next().is_none() {
            let now = now_unix();
            key_set.keys.push(ZoneKeyPair::generate(
                KeyRole::Zsk,
                KeyState::Active,
                cfg.algorithm,
                now,
            )?);
            dirty = true;
        }
        if key_set.nsec3_salt.len() != usize::from(cfg.nsec3_salt_len) {
            key_set.nsec3_salt = random_salt(cfg.nsec3_salt_len)?;
            dirty = true;
        }
        if dirty {
            persist_key_set(&key_set, &key_dir)?;
        }
        return Ok(key_set);
    }

    let now = now_unix();
    let ksk = ZoneKeyPair::generate(KeyRole::Ksk, KeyState::Active, cfg.algorithm, now)?;
    let zsk = ZoneKeyPair::generate(KeyRole::Zsk, KeyState::Active, cfg.algorithm, now)?;
    let nsec3_salt = random_salt(cfg.nsec3_salt_len)?;

    let key_set = ZoneKeySet {
        zone: apex,
        algorithm: cfg.algorithm,
        keys: vec![ksk, zsk],
        nsec3_salt,
    };
    persist_key_set(&key_set, &key_dir)?;
    Ok(key_set)
}

/// Perform one step of a safe 2-step pre-publish ZSK rollover (RFC 6781 §4.1.1).
///
/// - **Step 1** (no `Published` ZSK exists): prunes any previously `Retiring` ZSK and generates a
///   new ZSK in `Published` state so resolvers cache the new `DNSKEY` before signatures switch.
/// - **Step 2** (a `Published` ZSK exists): prunes any prior `Retiring` ZSK, moves current `Active`
///   ZSK(s) to `Retiring`, and promotes the `Published` ZSK to `Active`.
pub fn rollover_zsk(zone: &Name, cfg: &ZoneDnssecConfig, state_dir: &Path) -> Result<ZoneKeySet> {
    let mut apex = zone.clone();
    apex.set_fqdn(true);
    let apex = apex.to_lowercase();
    let key_dir = resolve_key_dir(&apex, cfg, state_dir);
    let mut key_set = load_or_generate_keys(&apex, cfg, state_dir)?;

    let has_published_zsk = key_set
        .keys
        .iter()
        .any(|k| k.role == KeyRole::Zsk && k.state == KeyState::Published);

    let mut pruned_ids = Vec::new();
    key_set.keys.retain(|k| {
        if k.role == KeyRole::Zsk && k.state == KeyState::Retiring {
            pruned_ids.push(k.id.clone());
            false
        } else {
            true
        }
    });

    if has_published_zsk {
        for k in &mut key_set.keys {
            if k.role == KeyRole::Zsk {
                match k.state {
                    KeyState::Active => k.state = KeyState::Retiring,
                    KeyState::Published => k.state = KeyState::Active,
                    KeyState::Retiring => {}
                }
            }
        }
    } else {
        let now = now_unix();
        let new_zsk = ZoneKeyPair::generate(KeyRole::Zsk, KeyState::Published, cfg.algorithm, now)?;
        key_set.keys.push(new_zsk);
    }

    key_set.algorithm = cfg.algorithm;
    persist_key_set(&key_set, &key_dir)?;
    remove_pruned_key_files(&key_dir, &pruned_ids);
    Ok(key_set)
}

/// Perform one step of a safe double-KSK rollover (RFC 6781 §4.1.2).
///
/// - **Step 1** (single `Active` KSK): prunes any previously `Retiring` KSK and adds a second
///   `Active` KSK alongside the current one so both `DS` records validate during parent propagation.
/// - **Step 2** (multiple `Active` KSKs, called after parent `DS` swap): keeps the newest `Active`
///   KSK and transitions older `Active` KSK(s) to `Retiring`.
pub fn rollover_ksk(zone: &Name, cfg: &ZoneDnssecConfig, state_dir: &Path) -> Result<ZoneKeySet> {
    let mut apex = zone.clone();
    apex.set_fqdn(true);
    let apex = apex.to_lowercase();
    let key_dir = resolve_key_dir(&apex, cfg, state_dir);
    let mut key_set = load_or_generate_keys(&apex, cfg, state_dir)?;

    let active_ksk_indices: Vec<usize> = key_set
        .keys
        .iter()
        .enumerate()
        .filter_map(|(idx, k)| {
            if k.role == KeyRole::Ksk && k.state == KeyState::Active {
                Some(idx)
            } else {
                None
            }
        })
        .collect();

    let mut pruned_ids = Vec::new();
    if active_ksk_indices.len() > 1 {
        // Keep the newest active KSK (highest created_at_unix, breaking ties by later insertion index).
        let keep_idx = active_ksk_indices
            .iter()
            .copied()
            .max_by_key(|&idx| (key_set.keys[idx].created_at_unix, idx))
            .expect("active_ksk_indices is non-empty");
        let keep_id = key_set.keys[keep_idx].id.clone();

        key_set.keys.retain(|k| {
            if k.role == KeyRole::Ksk && k.state == KeyState::Retiring {
                pruned_ids.push(k.id.clone());
                false
            } else {
                true
            }
        });

        for k in &mut key_set.keys {
            if k.role == KeyRole::Ksk && k.state == KeyState::Active && k.id != keep_id {
                k.state = KeyState::Retiring;
            }
        }
    } else {
        key_set.keys.retain(|k| {
            if k.role == KeyRole::Ksk && k.state == KeyState::Retiring {
                pruned_ids.push(k.id.clone());
                false
            } else {
                true
            }
        });

        let now = now_unix();
        let new_ksk = ZoneKeyPair::generate(KeyRole::Ksk, KeyState::Active, cfg.algorithm, now)?;
        key_set.keys.push(new_ksk);
    }

    key_set.algorithm = cfg.algorithm;
    persist_key_set(&key_set, &key_dir)?;
    remove_pruned_key_files(&key_dir, &pruned_ids);
    Ok(key_set)
}

/// Sign an entire authoritative zone using `keys` at wall-clock timestamp `now_unix`.
///
/// Does not mutate `zone.records`; returns a complete DNSSEC overlay map (`DNSKEY`, `NSEC` or
/// `NSEC3` + `NSEC3PARAM`, and `RRSIG`s) ready for [`ZoneStore::set_dnssec_records`].
pub fn sign_zone(zone: &ZoneData, keys: &ZoneKeySet, now_unix: u64) -> Result<SignedZoneBundle> {
    let key_zone = canonical_name(&keys.zone);
    if key_zone != zone.apex_key {
        bail!(
            "DNSSEC key set is for zone `{key_zone}`, expected `{}`",
            zone.apex_key
        );
    }

    let validity_secs = u64::from(zone.config.dnssec.sig_validity_days) * SECS_PER_DAY;
    let inception_u64 = now_unix.saturating_sub(RRSIG_INCEPTION_SKEW_SECS);
    let expiration_u64 = now_unix.saturating_add(validity_secs);
    let inception = (inception_u64 & u64::from(u32::MAX)) as u32;
    let expiration = (expiration_u64 & u64::from(u32::MAX)) as u32;
    let sig_duration = Duration::from_secs(expiration_u64.saturating_sub(inception_u64));

    let apex_name = Name::from(zone.apex_key.clone());

    let active_ksk_signers: Vec<DnssecSigner> = keys
        .active_ksks()
        .map(|k| k.to_signer(apex_name.clone(), sig_duration))
        .collect::<Result<_>>()?;
    if active_ksk_signers.is_empty() {
        bail!("zone `{}` has no active KSK", zone.apex_key);
    }

    let active_zsk_signers: Vec<DnssecSigner> = keys
        .active_zsks()
        .map(|k| k.to_signer(apex_name.clone(), sig_duration))
        .collect::<Result<_>>()?;
    if active_zsk_signers.is_empty() {
        bail!("zone `{}` has no active ZSK", zone.apex_key);
    }

    let dnskey_ttl = zone
        .soa_record()
        .map(|r| r.ttl)
        .unwrap_or(zone.config.default_ttl);
    let nsec_ttl = zone
        .soa()
        .map(|s| s.minimum)
        .unwrap_or(zone.config.default_ttl);

    let mut dnssec_records: BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>> =
        BTreeMap::new();

    // 1. Emit apex DNSKEY RRset (all Active, Published, and Retiring keys).
    let dnskey_rrset: Vec<Record> = keys
        .keys
        .iter()
        .map(|k| {
            let mut rec = Record::from_rdata(
                apex_name.clone(),
                dnskey_ttl,
                RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey.clone())),
            );
            rec.dns_class = DNSClass::IN;
            rec
        })
        .collect();
    dnssec_records
        .entry(zone.apex_key.clone())
        .or_default()
        .insert(RecordType::DNSKEY, dnskey_rrset.clone());

    // 2. Partition zone owners into authoritative owners vs delegation cuts, excluding glue below cuts.
    let mut auth_owners: BTreeMap<CanonicalName, BTreeSet<RecordType>> = BTreeMap::new();
    let mut delegation_cuts: BTreeMap<CanonicalName, bool> = BTreeMap::new();

    // Ensure apex is always present even if zone.records is minimal.
    auth_owners.entry(zone.apex_key.clone()).or_default();

    for (owner, by_type) in &zone.records {
        let non_empty_types: Vec<RecordType> = by_type
            .iter()
            .filter_map(|(&rt, rrs)| {
                if !rrs.is_empty() && !is_managed_dnssec_type(rt) {
                    Some(rt)
                } else {
                    None
                }
            })
            .collect();
        if non_empty_types.is_empty() {
            continue;
        }

        match top_delegation_cut(zone, owner) {
            None => {
                let entry = auth_owners.entry(owner.clone()).or_default();
                entry.extend(non_empty_types);
            }
            Some(cut) if cut == *owner => {
                let has_ds = by_type.get(&RecordType::DS).is_some_and(|v| !v.is_empty());
                delegation_cuts.insert(owner.clone(), has_ds);
            }
            Some(_) => {
                // Occluded / glue record strictly below a delegation cut: never sign or chain.
            }
        }
    }

    // 3. Build authenticated denial-of-existence chain (NSEC or NSEC3 + NSEC3PARAM).
    if zone.config.dnssec.nsec3 {
        build_nsec3_chain(
            zone,
            keys,
            nsec_ttl,
            &auth_owners,
            &delegation_cuts,
            &mut dnssec_records,
        )?;
    } else {
        build_nsec_chain(
            zone,
            nsec_ttl,
            &auth_owners,
            &delegation_cuts,
            &mut dnssec_records,
        );
    }

    // 4. Generate RRSIGs.
    let ksk_and_zsk_refs: Vec<&DnssecSigner> = active_ksk_signers
        .iter()
        .chain(active_zsk_signers.iter())
        .collect();
    let zsk_refs: Vec<&DnssecSigner> = active_zsk_signers.iter().collect();

    // 4a. Sign apex DNSKEY RRset with every Active KSK and every Active ZSK.
    let dnskey_sigs = sign_rrset(
        &zone.apex_key,
        RecordType::DNSKEY,
        &dnskey_rrset,
        &ksk_and_zsk_refs,
        inception,
        expiration,
    )?;
    push_rrsigs(&mut dnssec_records, &zone.apex_key, dnskey_sigs);

    // 4b. Sign every authoritative RRset in zone.records (excluding delegations and occluded glue).
    for (owner, types) in &auth_owners {
        let Some(by_type) = zone.records.get(owner) else {
            continue;
        };
        for &rtype in types {
            let Some(rrset) = by_type.get(&rtype).filter(|v| !v.is_empty()) else {
                continue;
            };
            let sigs = sign_rrset(owner, rtype, rrset, &zsk_refs, inception, expiration)?;
            push_rrsigs(&mut dnssec_records, owner, sigs);
        }
    }

    // 4c. Sign DS RRsets at delegation cuts (NEVER sign non-apex NS RRsets per RFC 4035 §2.2).
    for (cut, &has_ds) in &delegation_cuts {
        if has_ds
            && let Some(ds_rrset) = zone
                .records
                .get(cut)
                .and_then(|m| m.get(&RecordType::DS))
                .filter(|v| !v.is_empty())
        {
            let sigs = sign_rrset(
                cut,
                RecordType::DS,
                ds_rrset,
                &zsk_refs,
                inception,
                expiration,
            )?;
            push_rrsigs(&mut dnssec_records, cut, sigs);
        }
    }

    // 4d. Sign NSEC3PARAM, NSEC, and NSEC3 RRsets generated in step 3.
    let overlay_to_sign: Vec<(CanonicalName, RecordType, Vec<Record>)> = dnssec_records
        .iter()
        .flat_map(|(owner, by_type)| {
            by_type.iter().filter_map(move |(&rt, rrs)| {
                if matches!(
                    rt,
                    RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
                ) && !rrs.is_empty()
                {
                    Some((owner.clone(), rt, rrs.clone()))
                } else {
                    None
                }
            })
        })
        .collect();

    for (owner, rtype, rrset) in overlay_to_sign {
        let sigs = sign_rrset(&owner, rtype, &rrset, &zsk_refs, inception, expiration)?;
        push_rrsigs(&mut dnssec_records, &owner, sigs);
    }

    let resign_threshold =
        now_unix.saturating_add(u64::from(zone.config.dnssec.resign_before_days) * SECS_PER_DAY);
    let zone_needs_resign = zone.config.dnssec.enabled && u64::from(expiration) <= resign_threshold;
    let status = keys.status(
        &zone.config.dnssec,
        Some(inception),
        Some(expiration),
        zone_needs_resign,
    )?;

    Ok(SignedZoneBundle {
        dnssec_records,
        status,
    })
}

/// Inspect the earliest `RRSIG` expiration in `zone.dnssec_records` against the configured resign window.
///
/// Returns `true` if `zone.config.dnssec.enabled` is set and either the zone has no `RRSIG`s or
/// any signature expires at or before `now_unix + resign_before_days * 86400`.
pub fn needs_resign(zone: &ZoneData, now_unix: u64) -> bool {
    if !zone.config.dnssec.enabled {
        return false;
    }
    let Some((_, earliest_expiration)) = signature_window(zone) else {
        return true;
    };
    let threshold =
        now_unix.saturating_add(u64::from(zone.config.dnssec.resign_before_days) * SECS_PER_DAY);
    u64::from(earliest_expiration) <= threshold
}

/// Return `(earliest_inception, earliest_expiration)` across all `RRSIG` records in `zone.dnssec_records`.
pub fn signature_window(zone: &ZoneData) -> Option<(u32, u32)> {
    let mut earliest_inception: Option<u32> = None;
    let mut earliest_expiration: Option<u32> = None;

    for by_type in zone.dnssec_records.values() {
        if let Some(rrsigs) = by_type.get(&RecordType::RRSIG) {
            for rec in rrsigs {
                if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rec.data {
                    let inc = sig.input().sig_inception.get();
                    let exp = sig.input().sig_expiration.get();
                    earliest_inception = Some(earliest_inception.map_or(inc, |cur| cur.min(inc)));
                    earliest_expiration = Some(earliest_expiration.map_or(exp, |cur| cur.min(exp)));
                }
            }
        }
    }

    Some((earliest_inception?, earliest_expiration?))
}

/// Whether a DNSSEC key metadata file already exists on disk for `zone`.
pub fn has_stored_keys(zone: &ZoneData, state_dir: &Path) -> bool {
    let mut apex = zone.apex.clone();
    apex.set_fqdn(true);
    let apex = apex.to_lowercase();
    resolve_key_dir(&apex, &zone.config.dnssec, state_dir)
        .join(KEYS_METADATA_FILENAME)
        .is_file()
}

/// Read-only DNSSEC status for `zone` without generating new keys or mutating disk.
pub fn zone_status(zone: &ZoneData, state_dir: &Path, now_unix: u64) -> Result<ZoneDnssecStatus> {
    let window = signature_window(zone);
    let sig_inception = window.map(|(inc, _)| inc);
    let sig_expiration = window.map(|(_, exp)| exp);
    let resign = needs_resign(zone, now_unix);

    if zone.kind == ZoneKind::Primary {
        let mut apex = zone.apex.clone();
        apex.set_fqdn(true);
        let apex = apex.to_lowercase();
        let key_dir = resolve_key_dir(&apex, &zone.config.dnssec, state_dir);
        let meta_path = key_dir.join(KEYS_METADATA_FILENAME);
        if meta_path.is_file() {
            let key_set = load_key_set_from_dir(&apex, &zone.config.dnssec, &key_dir)?;
            return key_set.status(&zone.config.dnssec, sig_inception, sig_expiration, resign);
        }
    }

    Ok(ZoneDnssecStatus {
        enabled: zone.config.dnssec.enabled,
        algorithm: zone.config.dnssec.algorithm,
        nsec3: zone.config.dnssec.nsec3,
        keys: Vec::new(),
        ds_records: Vec::new(),
        sig_inception,
        sig_expiration,
        needs_resign: resign,
    })
}

/// Convenience helper: load or generate apex keys for the zone matching exact [`crate::zone_key`],
/// sign that specific split-horizon variant's RRsets, and atomically install the resulting DNSSEC
/// overlay records strictly onto that variant in `zones`.
///
/// Split-horizon views of the same apex share the apex DNSSEC key pair (since the parent zone
/// publishes a single `DS` record per apex), while each variant signs and stores its own distinct
/// `RRSIG` and `NSEC`/`NSEC3` records independently.
pub fn sign_and_apply_by_key(
    zones: &ZoneStore,
    zone_key: &str,
    state_dir: &Path,
    now_unix: u64,
) -> Result<ZoneDnssecStatus> {
    let zone = zones
        .get_zone_by_key(zone_key)
        .with_context(|| format!("unknown zone {zone_key:?}"))?;
    if zone.kind != ZoneKind::Primary {
        bail!(
            "zone `{}` is {:?} and cannot be locally DNSSEC-signed",
            zone.apex,
            zone.kind
        );
    }

    let keys = load_or_generate_keys(&zone.apex, &zone.config.dnssec, state_dir)?;
    let bundle = sign_zone(&zone, &keys, now_unix)?;
    zones.set_dnssec_records_by_key(zone_key, bundle.dnssec_records)?;
    Ok(bundle.status)
}

/// Convenience helper: load or generate keys for `zone_name` (accepting either an exact
/// [`crate::zone_key`] or a bare apex name), sign the resolved zone variant, and atomically
/// install the resulting DNSSEC records into `zones`.
pub fn sign_and_apply(
    zones: &ZoneStore,
    zone_name: &str,
    state_dir: &Path,
    now_unix: u64,
) -> Result<ZoneDnssecStatus> {
    let zone = zones
        .get_zone_by_key(zone_name)
        .or_else(|| zones.get_zone(zone_name))
        .with_context(|| format!("unknown zone {zone_name:?}"))?;
    let target_key = crate::zone_key(&zone.config);
    sign_and_apply_by_key(zones, &target_key, state_dir, now_unix)
}

fn build_nsec_chain(
    zone: &ZoneData,
    nsec_ttl: u32,
    auth_owners: &BTreeMap<CanonicalName, BTreeSet<RecordType>>,
    delegation_cuts: &BTreeMap<CanonicalName, bool>,
    dnssec_records: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
) {
    let mut chain_map: BTreeMap<CanonicalName, BTreeSet<RecordType>> = BTreeMap::new();

    for (owner, types) in auth_owners {
        let mut bitmap = types.clone();
        if owner == &zone.apex_key {
            bitmap.insert(RecordType::DNSKEY);
        }
        bitmap.insert(RecordType::NSEC);
        bitmap.insert(RecordType::RRSIG);
        chain_map.insert(owner.clone(), bitmap);
    }

    for (cut, &has_ds) in delegation_cuts {
        let mut bitmap = BTreeSet::new();
        bitmap.insert(RecordType::NS);
        if has_ds {
            bitmap.insert(RecordType::DS);
        }
        bitmap.insert(RecordType::NSEC);
        bitmap.insert(RecordType::RRSIG);
        chain_map.insert(cut.clone(), bitmap);
    }

    // BTreeMap<CanonicalName, _> is already sorted in RFC 4034 §6.1 canonical order.
    let ordered: Vec<(CanonicalName, BTreeSet<RecordType>)> = chain_map.into_iter().collect();
    if ordered.is_empty() {
        return;
    }

    for (i, (owner, types)) in ordered.iter().enumerate() {
        let next_owner = Name::from(ordered[(i + 1) % ordered.len()].0.clone());
        let nsec = NSEC::new(next_owner, types.iter().copied());
        let mut rec = Record::from_rdata(
            Name::from(owner.clone()),
            nsec_ttl,
            RData::DNSSEC(DNSSECRData::NSEC(nsec)),
        );
        rec.dns_class = DNSClass::IN;
        dnssec_records
            .entry(owner.clone())
            .or_default()
            .insert(RecordType::NSEC, vec![rec]);
    }
}

fn build_nsec3_chain(
    zone: &ZoneData,
    keys: &ZoneKeySet,
    nsec_ttl: u32,
    auth_owners: &BTreeMap<CanonicalName, BTreeSet<RecordType>>,
    delegation_cuts: &BTreeMap<CanonicalName, bool>,
    dnssec_records: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
) -> Result<()> {
    let apex_name = Name::from(zone.apex_key.clone());
    let iterations = zone.config.dnssec.nsec3_iterations;
    let salt = resolve_nsec3_salt(zone, keys);

    // Emit apex NSEC3PARAM (RFC 5155 §4: flags MUST be 0).
    let param = NSEC3PARAM::try_new(Nsec3HashAlgorithm::SHA1, false, iterations, salt.clone())
        .map_err(|e| anyhow::anyhow!("constructing NSEC3PARAM: {e}"))?;
    let mut param_rec = Record::from_rdata(
        apex_name.clone(),
        nsec_ttl,
        RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)),
    );
    param_rec.dns_class = DNSClass::IN;
    dnssec_records
        .entry(zone.apex_key.clone())
        .or_default()
        .insert(RecordType::NSEC3PARAM, vec![param_rec]);

    // Collect every authoritative owner and delegation cut with its exact type bitmap.
    let mut nsec3_owners: BTreeMap<CanonicalName, BTreeSet<RecordType>> = BTreeMap::new();

    for (owner, types) in auth_owners {
        let mut bitmap = types.clone();
        if owner == &zone.apex_key {
            bitmap.insert(RecordType::DNSKEY);
            bitmap.insert(RecordType::NSEC3PARAM);
        }
        bitmap.insert(RecordType::RRSIG);
        nsec3_owners.insert(owner.clone(), bitmap);
    }

    for (cut, &has_ds) in delegation_cuts {
        let mut bitmap = BTreeSet::new();
        bitmap.insert(RecordType::NS);
        if has_ds {
            bitmap.insert(RecordType::DS);
            bitmap.insert(RecordType::RRSIG);
        }
        nsec3_owners.insert(cut.clone(), bitmap);
    }

    // RFC 5155 §7.1: add every Empty Non-Terminal (ENT) between apex and each authoritative owner
    // or delegation cut, with an empty type bitmap.
    let existing_names: Vec<CanonicalName> = nsec3_owners.keys().cloned().collect();
    for owner in existing_names {
        let mut cur = owner.base_name();
        while cur != zone.apex_key && !cur.is_root() && zone.apex_key.zone_of(&cur) {
            nsec3_owners.entry(cur.clone()).or_default();
            cur = cur.base_name();
        }
    }

    struct HashedEntry {
        raw_hash: Vec<u8>,
        hashed_key: CanonicalName,
        types: BTreeSet<RecordType>,
    }

    let mut hashed: Vec<HashedEntry> = Vec::with_capacity(nsec3_owners.len());
    for (owner, types) in nsec3_owners {
        let digest = Nsec3HashAlgorithm::SHA1
            .hash(&salt, &owner, iterations)
            .map_err(|e| anyhow::anyhow!("hashing NSEC3 owner `{owner}`: {e}"))?;
        let raw_hash = digest.as_ref().to_vec();
        let hash_label = base32hex_lower(&raw_hash);
        let mut hashed_name = Name::parse(&hash_label, Some(&apex_name))
            .with_context(|| format!("constructing NSEC3 owner name `{hash_label}.{apex_name}`"))?;
        hashed_name.set_fqdn(true);
        let hashed_key = LowerName::new(&hashed_name);
        hashed.push(HashedEntry {
            raw_hash,
            hashed_key,
            types,
        });
    }

    // Sort in canonical hash order (matches base32hex lexicographical order).
    hashed.sort_by(|a, b| a.raw_hash.cmp(&b.raw_hash));
    hashed.dedup_by(|a, b| a.raw_hash == b.raw_hash);

    if hashed.is_empty() {
        return Ok(());
    }

    for (i, entry) in hashed.iter().enumerate() {
        let next_hash = hashed[(i + 1) % hashed.len()].raw_hash.clone();
        let nsec3 = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            false,
            iterations,
            salt.clone(),
            next_hash,
            entry.types.iter().copied(),
        )
        .map_err(|e| anyhow::anyhow!("constructing NSEC3 record: {e}"))?;
        let mut rec = Record::from_rdata(
            Name::from(entry.hashed_key.clone()),
            nsec_ttl,
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
        );
        rec.dns_class = DNSClass::IN;
        dnssec_records
            .entry(entry.hashed_key.clone())
            .or_default()
            .insert(RecordType::NSEC3, vec![rec]);
    }

    Ok(())
}

fn resolve_nsec3_salt(zone: &ZoneData, keys: &ZoneKeySet) -> Vec<u8> {
    let want_len = usize::from(zone.config.dnssec.nsec3_salt_len);
    if want_len == 0 {
        return Vec::new();
    }
    if keys.nsec3_salt.len() == want_len {
        return keys.nsec3_salt.clone();
    }
    // Deterministic fallback if a caller constructed ZoneKeySet in memory without a matching salt.
    let mut hasher = Sha256::new();
    hasher.update(zone.apex_key.to_string().as_bytes());
    if let Some(k) = keys.active_ksks().next() {
        hasher.update(k.dnskey.public_key().public_bytes());
    }
    let digest = hasher.finalize();
    digest[..want_len.min(digest.len())].to_vec()
}

fn sign_rrset(
    owner: &CanonicalName,
    rtype: RecordType,
    rrset: &[Record],
    signers: &[&DnssecSigner],
    inception: u32,
    expiration: u32,
) -> Result<Vec<Record>> {
    if rrset.is_empty() {
        return Ok(Vec::new());
    }

    let owner_name = Name::from(owner.clone());
    let dns_class = rrset[0].dns_class;
    let original_ttl = rrset.iter().map(|r| r.ttl).min().unwrap_or(0);
    let num_labels = owner_name.num_labels();

    let mut out = Vec::with_capacity(signers.len());
    for signer in signers {
        let key_tag = signer
            .calculate_key_tag()
            .map_err(|e| anyhow::anyhow!("calculating key tag for `{owner_name}` {rtype}: {e}"))?;
        let input = SigInput {
            type_covered: rtype,
            algorithm: signer.key().algorithm(),
            num_labels,
            original_ttl,
            sig_expiration: SerialNumber::new(expiration),
            sig_inception: SerialNumber::new(inception),
            key_tag,
            signer_name: signer.signer_name().clone(),
        };
        let tbs = TBS::from_input(&owner_name, dns_class, &input, rrset.iter())
            .map_err(|e| anyhow::anyhow!("building TBS for `{owner_name}` {rtype}: {e}"))?;
        let sig_bytes = signer
            .sign(&tbs)
            .map_err(|e| anyhow::anyhow!("signing `{owner_name}` {rtype}: {e}"))?;
        let rrsig = RRSIG::from_sig(input, sig_bytes);
        let mut rec = Record::from_rdata(
            owner_name.clone(),
            original_ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );
        rec.dns_class = dns_class;
        out.push(rec);
    }

    Ok(out)
}

fn push_rrsigs(
    dnssec_records: &mut BTreeMap<CanonicalName, BTreeMap<RecordType, Vec<Record>>>,
    owner: &CanonicalName,
    sigs: Vec<Record>,
) {
    if sigs.is_empty() {
        return;
    }
    dnssec_records
        .entry(owner.clone())
        .or_default()
        .entry(RecordType::RRSIG)
        .or_default()
        .extend(sigs);
}

fn top_delegation_cut(zone: &ZoneData, target: &CanonicalName) -> Option<CanonicalName> {
    if target == &zone.apex_key {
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
    chain.into_iter().rev().find(|node| {
        zone.records
            .get(node)
            .and_then(|m| m.get(&RecordType::NS))
            .is_some_and(|v| !v.is_empty())
    })
}

fn is_managed_dnssec_type(rt: RecordType) -> bool {
    matches!(
        rt,
        RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
    )
}

fn signing_key_from_pkcs8(
    algorithm: DnssecAlgorithm,
    pkcs8_der: &[u8],
) -> Result<Box<dyn SigningKey>> {
    match algorithm {
        DnssecAlgorithm::EcdsaP256Sha256 => {
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
                .map_err(|e| anyhow::anyhow!("invalid ECDSA P-256 PKCS#8 private key: {e}"))?;
            Ok(Box::new(EcdsaSigningKey::from_ecdsa(
                kp,
                Algorithm::ECDSAP256SHA256,
            )))
        }
        DnssecAlgorithm::EcdsaP384Sha384 => {
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8_der, &rng)
                .map_err(|e| anyhow::anyhow!("invalid ECDSA P-384 PKCS#8 private key: {e}"))?;
            Ok(Box::new(EcdsaSigningKey::from_ecdsa(
                kp,
                Algorithm::ECDSAP384SHA384,
            )))
        }
        DnssecAlgorithm::Ed25519 => {
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
                .map_err(|e| anyhow::anyhow!("invalid Ed25519 PKCS#8 private key: {e}"))?;
            Ok(Box::new(Ed25519SigningKey::from_ed25519(kp)))
        }
    }
}

fn load_key_set_from_dir(
    apex: &Name,
    cfg: &ZoneDnssecConfig,
    key_dir: &Path,
) -> Result<ZoneKeySet> {
    let meta_path = key_dir.join(KEYS_METADATA_FILENAME);
    let raw = std::fs::read_to_string(&meta_path)
        .with_context(|| format!("reading DNSSEC key metadata {}", meta_path.display()))?;
    let stored: StoredKeysFile = serde_json::from_str(&raw)
        .with_context(|| format!("parsing DNSSEC key metadata {}", meta_path.display()))?;

    if stored.version != KEYS_FILE_VERSION {
        bail!(
            "unsupported DNSSEC keys file version {} in {}",
            stored.version,
            meta_path.display()
        );
    }

    let stored_zone = parse_fqdn(&stored.zone).with_context(|| {
        format!(
            "invalid zone name {:?} in {}",
            stored.zone,
            meta_path.display()
        )
    })?;
    if canonical_name(&stored_zone) != canonical_name(apex) {
        bail!(
            "DNSSEC key directory {} belongs to zone `{}`, expected `{}`",
            key_dir.display(),
            canonical_name(&stored_zone),
            canonical_name(apex)
        );
    }

    let nsec3_salt = match stored.nsec3_salt_hex {
        Some(ref hex_str) if !hex_str.is_empty() => hex::decode(hex_str)
            .with_context(|| format!("invalid nsec3_salt_hex in {}", meta_path.display()))?,
        _ => Vec::new(),
    };

    let mut keys = Vec::with_capacity(stored.keys.len());
    for entry in stored.keys {
        validate_key_id(&entry.id)?;
        let pkcs8_path = key_dir.join(format!("{}.pkcs8", entry.id));
        let pkcs8_der = std::fs::read(&pkcs8_path)
            .with_context(|| format!("reading DNSSEC private key {}", pkcs8_path.display()))?;
        let pair = ZoneKeyPair::from_pkcs8(
            entry.id.clone(),
            entry.role,
            entry.state,
            entry.algorithm,
            entry.created_at_unix,
            pkcs8_der,
        )?;
        let actual_pub_b64 = BASE64_STANDARD.encode(pair.dnskey.public_key().public_bytes());
        if actual_pub_b64 != entry.public_key_b64 || pair.key_tag != entry.key_tag {
            bail!(
                "DNSSEC private key {} does not match metadata in {}",
                pkcs8_path.display(),
                meta_path.display()
            );
        }
        if pair.flags != entry.flags {
            bail!(
                "DNSSEC key {} flags mismatch (expected {}, got {})",
                entry.id,
                pair.flags,
                entry.flags
            );
        }
        keys.push(pair);
    }

    Ok(ZoneKeySet {
        zone: apex.clone(),
        algorithm: cfg.algorithm,
        keys,
        nsec3_salt,
    })
}

fn persist_key_set(key_set: &ZoneKeySet, key_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(key_dir)
        .with_context(|| format!("creating DNSSEC key directory {}", key_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 permissions on {}", key_dir.display()))?;
    }

    for key in &key_set.keys {
        validate_key_id(&key.id)?;
        let pkcs8_path = key_dir.join(format!("{}.pkcs8", key.id));
        write_private_file(&pkcs8_path, &key.pkcs8_der)?;
    }

    let stored = StoredKeysFile {
        version: KEYS_FILE_VERSION,
        zone: key_set.zone.to_string(),
        nsec3_salt_hex: if key_set.nsec3_salt.is_empty() {
            None
        } else {
            Some(hex::encode(&key_set.nsec3_salt))
        },
        keys: key_set
            .keys
            .iter()
            .map(ZoneKeyPair::to_stored_metadata)
            .collect(),
    };
    let mut json = serde_json::to_string_pretty(&stored)?;
    json.push('\n');

    let meta_path = key_dir.join(KEYS_METADATA_FILENAME);
    write_atomic_file(&meta_path, json.as_bytes())?;
    Ok(())
}

fn remove_pruned_key_files(key_dir: &Path, ids: &[String]) {
    for id in ids {
        if validate_key_id(id).is_ok() {
            let path = key_dir.join(format!("{id}.pkcs8"));
            let _ = std::fs::remove_file(path);
        }
    }
}

fn validate_key_id(id: &str) -> Result<()> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid DNSSEC key id {id:?}");
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let tmp = path.with_extension("pkcs8.tmp");
    let _ = std::fs::remove_file(&tmp);

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating temp private key file {}", tmp.display()))?
    };

    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("creating temp private key file {}", tmp.display()))?;

    file.write_all(bytes)
        .with_context(|| format!("writing temp private key file {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing temp private key file {}", tmp.display()))?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", tmp.display()))?;
    }

    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing temp file {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing temp file {}", tmp.display()))?;
    drop(file);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

fn random_salt(len: u8) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut salt = vec![0u8; usize::from(len)];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("failed to generate random NSEC3 salt"))?;
    Ok(salt)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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

    use std::sync::atomic::{AtomicU64, Ordering};

    use hickory_proto::dnssec::Verifier;
    use hickory_proto::dnssec::rdata::DS;
    use hickory_proto::op::{Query, ResponseCode};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
    use sha2::Sha384;

    use crate::ZoneResolution;
    use warren_config::Config;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "warren-dnssec-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_rich_zone_store(algorithm: &str, nsec3: bool, salt_len: u8) -> ZoneStore {
        let cfg_str = format!(
            r#"{{
              "zones": [
                {{
                  "name": "example.com",
                  "kind": "primary",
                  "default_ttl": 3600,
                  "soa": {{
                    "mname": "ns1.example.com.",
                    "rname": "hostmaster.example.com.",
                    "serial": 2026120801,
                    "refresh": 3600,
                    "retry": 600,
                    "expire": 604800,
                    "minimum": 300
                  }},
                  "dnssec": {{
                    "enabled": true,
                    "algorithm": "{algorithm}",
                    "nsec3": {nsec3},
                    "nsec3_iterations": 0,
                    "nsec3_salt_len": {salt_len},
                    "sig_validity_days": 14,
                    "resign_before_days": 3
                  }},
                  "records": [
                    {{ "name": "@", "rtype": "NS", "value": "ns1.example.com." }},
                    {{ "name": "@", "rtype": "A", "value": "192.0.2.1" }},
                    {{ "name": "ns1", "rtype": "A", "value": "192.0.2.10" }},
                    {{ "name": "www", "rtype": "A", "value": "192.0.2.2" }},
                    {{ "name": "www", "rtype": "AAAA", "value": "2001:db8::2" }},
                    {{ "name": "www", "rtype": "TXT", "value": "\"hello dnssec\"" }},
                    {{ "name": "*.app", "rtype": "A", "ttl": 600, "value": "192.0.2.99" }},
                    {{ "name": "a.b", "rtype": "A", "value": "192.0.2.33" }},
                    {{ "name": "sub", "rtype": "NS", "value": "ns1.sub.example.com." }},
                    {{ "name": "ns1.sub", "rtype": "A", "value": "192.0.2.50" }},
                    {{ "name": "ns1.sub", "rtype": "AAAA", "value": "2001:db8::50" }},
                    {{ "name": "sub", "rtype": "DS", "value": "60485 13 2 2BB183AF5F22588179A53B0A98631FAD1A2921182BB183AF5F22588179A53B0A" }},
                    {{ "name": "unsigned-sub", "rtype": "NS", "value": "ns1.unsigned-sub.example.com." }},
                    {{ "name": "ns1.unsigned-sub", "rtype": "A", "value": "192.0.2.60" }}
                  ]
                }}
              ]
            }}"#
        );
        let cfg = Config::from_jsonc(&cfg_str, "dnssec-test.jsonc").unwrap();
        ZoneStore::from_config(&cfg).unwrap()
    }

    fn query_auth(
        store: &ZoneStore,
        name: &str,
        rtype: RecordType,
        dnssec_ok: bool,
    ) -> hickory_proto::op::Message {
        let q = Query::query(Name::from_ascii(name).unwrap(), rtype);
        match store.resolve(&q, dnssec_ok).expect("zone should match") {
            ZoneResolution::Authoritative { message, .. } => message,
            ZoneResolution::StubForward { .. } => panic!("unexpected stub forward"),
            ZoneResolution::AnameFlatten { .. } => panic!("unexpected aname flatten"),
        }
    }

    /// Cryptographically verify every RRSIG in `section` against the provided zone `dnskeys`
    /// using both `Verifier::verify_rrsig` and raw `PublicKey::verify` + `TBS::from_input`.
    fn verify_section_rrsigs(section: &[Record], dnskeys: &[DNSKEY]) -> usize {
        let mut verified = 0usize;
        for rec in section {
            let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rec.data else {
                continue;
            };
            let input = sig.input();
            let covered: Vec<&Record> = section
                .iter()
                .filter(|r| {
                    r.record_type() == input.type_covered
                        && r.name == rec.name
                        && r.dns_class == rec.dns_class
                })
                .collect();
            assert!(
                !covered.is_empty(),
                "RRSIG for {} {} has no matching covered RRset in section",
                rec.name,
                input.type_covered
            );

            let matching_key = dnskeys
                .iter()
                .find(|k| {
                    k.calculate_key_tag().unwrap() == input.key_tag
                        && k.public_key().algorithm() == input.algorithm
                })
                .unwrap_or_else(|| {
                    panic!(
                        "no DNSKEY matching key_tag={} alg={:?}",
                        input.key_tag, input.algorithm
                    )
                });

            // 1. Verify via hickory Verifier::verify_rrsig.
            matching_key
                .verify_rrsig(&rec.name, rec.dns_class, sig, covered.iter().copied())
                .unwrap_or_else(|e| {
                    panic!(
                        "DNSKEY::verify_rrsig failed for {} {} (tag {}): {e}",
                        rec.name, input.type_covered, input.key_tag
                    )
                });

            // 2. Also verify directly via PublicKey::verify + TBS::from_input.
            let tbs = TBS::from_input(&rec.name, rec.dns_class, input, covered.iter().copied())
                .expect("TBS construction failed");
            matching_key
                .public_key()
                .verify(tbs.as_ref(), sig.sig())
                .unwrap_or_else(|e| {
                    panic!(
                        "PublicKey::verify failed for {} {} (tag {}): {e}",
                        rec.name, input.type_covered, input.key_tag
                    )
                });

            verified += 1;
        }
        verified
    }

    #[test]
    fn key_generation_persistence_permissions_and_ds_all_algorithms() {
        let zone = Name::from_ascii("example.com.").unwrap();
        let algorithms = [
            (DnssecAlgorithm::EcdsaP256Sha256, 13u8, 64usize),
            (DnssecAlgorithm::EcdsaP384Sha384, 14u8, 96usize),
            (DnssecAlgorithm::Ed25519, 15u8, 32usize),
        ];

        for (alg, expected_alg_num, expected_pubkey_len) in algorithms {
            let state_dir = temp_dir(&format!("alg-{expected_alg_num}"));
            let cfg = ZoneDnssecConfig {
                enabled: true,
                algorithm: alg,
                nsec3: true,
                nsec3_iterations: 0,
                nsec3_salt_len: 8,
                sig_validity_days: 14,
                resign_before_days: 3,
                key_dir: None,
            };

            let created = load_or_generate_keys(&zone, &cfg, &state_dir).unwrap();
            assert_eq!(created.keys.len(), 2);
            assert_eq!(created.active_ksks().count(), 1);
            assert_eq!(created.active_zsks().count(), 1);
            assert_eq!(created.nsec3_salt.len(), 8);

            let key_dir = resolve_key_dir(&zone, &cfg, &state_dir);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dir_mode = std::fs::metadata(&key_dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(dir_mode, 0o700, "key_dir must be 0700");

                for k in &created.keys {
                    let pkcs8_path = key_dir.join(format!("{}.pkcs8", k.id));
                    assert!(pkcs8_path.is_file());
                    let file_mode =
                        std::fs::metadata(&pkcs8_path).unwrap().permissions().mode() & 0o777;
                    assert_eq!(file_mode, 0o600, "private key file must be 0600");
                }
            }

            // Ensure keys.json never contains private key bytes.
            let keys_json = std::fs::read_to_string(key_dir.join(KEYS_METADATA_FILENAME)).unwrap();
            assert!(!keys_json.contains("pkcs8"));
            let debug_str = format!("{:?}", created.keys[0]);
            assert!(debug_str.contains("<redacted>"));

            // Reload from disk and verify exact round-trip.
            let reloaded = load_or_generate_keys(&zone, &cfg, &state_dir).unwrap();
            assert_eq!(reloaded.keys.len(), created.keys.len());
            assert_eq!(reloaded.nsec3_salt, created.nsec3_salt);
            for (a, b) in created.keys.iter().zip(reloaded.keys.iter()) {
                assert_eq!(a.id, b.id);
                assert_eq!(a.role, b.role);
                assert_eq!(a.state, b.state);
                assert_eq!(a.algorithm, b.algorithm);
                assert_eq!(a.key_tag, b.key_tag);
                assert_eq!(a.flags, b.flags);
                assert_eq!(a.dnskey, b.dnskey);
                assert_eq!(
                    a.dnskey.public_key().public_bytes().len(),
                    expected_pubkey_len
                );
            }

            // Verify RFC 4034 §5.1.4 DS SHA-256 and SHA-384 digests independently.
            let ksk = reloaded.active_ksks().next().unwrap();
            assert_eq!(ksk.flags, 257);
            let ds_list = reloaded.ds_records().unwrap();
            assert_eq!(ds_list.len(), 2);
            assert_eq!(ds_list[0].digest_type, 2);
            assert_eq!(ds_list[1].digest_type, 4);
            assert_eq!(ds_list[0].algorithm, expected_alg_num);
            assert_eq!(ds_list[0].key_tag, ksk.key_tag);

            // Manually build RFC 4034 §5.1.4 input: canonical wire owner || DNSKEY RDATA.
            let mut wire = Vec::new();
            {
                let mut enc = BinEncoder::new(&mut wire);
                enc.set_name_encoding(NameEncoding::UncompressedLowercase);
                zone.to_lowercase().emit(&mut enc).unwrap();
                enc.emit_u16(257).unwrap();
                enc.emit(3).unwrap();
                enc.emit(expected_alg_num).unwrap();
                enc.emit_vec(ksk.dnskey.public_key().public_bytes())
                    .unwrap();
            }
            let expected_sha256 = hex::encode_upper(Sha256::digest(&wire));
            let expected_sha384 = hex::encode_upper(Sha384::digest(&wire));
            assert_eq!(ds_list[0].digest_hex, expected_sha256);
            assert_eq!(ds_list[1].digest_hex, expected_sha384);
            assert!(ds_list[0].bind_record.contains(&expected_sha256));
            assert!(ds_list[1].bind_record.contains(&expected_sha384));

            // Also cross-check with hickory DS::covers.
            let ds_rr = DS::new(
                ds_list[0].key_tag,
                to_hickory_algorithm(alg),
                DigestType::SHA256,
                hex::decode(&ds_list[0].digest_hex).unwrap(),
            );
            assert!(ds_rr.covers(&zone, &ksk.dnskey).unwrap());

            let _ = std::fs::remove_dir_all(&state_dir);
        }
    }

    #[test]
    fn sign_and_verify_nsec_mode_all_algorithms() {
        let now = 1_770_000_000u64;
        for alg_str in ["ecdsa-p256-sha256", "ecdsa-p384-sha384", "ed25519"] {
            let state_dir = temp_dir(&format!("nsec-{alg_str}"));
            let store = build_rich_zone_store(alg_str, false, 0);

            let status = sign_and_apply(&store, "example.com", &state_dir, now).unwrap();
            assert!(status.enabled);
            assert!(!status.nsec3);
            assert!(!status.needs_resign);
            assert_eq!(status.sig_inception, Some((now - 3600) as u32));
            assert_eq!(status.sig_expiration, Some((now + 14 * 86400) as u32));
            assert_eq!(status.keys.len(), 2);
            assert_eq!(status.ds_records.len(), 2);

            // Fetch apex DNSKEY RRset via ZoneStore::resolve and verify KSK + ZSK RRSIGs.
            let dnskey_msg = query_auth(&store, "example.com.", RecordType::DNSKEY, true);
            assert_eq!(dnskey_msg.metadata.response_code, ResponseCode::NoError);
            let dnskeys: Vec<DNSKEY> = dnskey_msg
                .answers
                .iter()
                .filter_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(dnskeys.len(), 2);
            // Both Active KSK and Active ZSK sign DNSKEY.
            assert_eq!(verify_section_rrsigs(&dnskey_msg.answers, &dnskeys), 2);

            // Verify positive answers: SOA, apex NS, A, AAAA, TXT.
            for (qname, qtype) in [
                ("example.com.", RecordType::SOA),
                ("example.com.", RecordType::NS),
                ("example.com.", RecordType::A),
                ("www.example.com.", RecordType::A),
                ("www.example.com.", RecordType::AAAA),
                ("www.example.com.", RecordType::TXT),
            ] {
                let msg = query_auth(&store, qname, qtype, true);
                assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
                assert_eq!(verify_section_rrsigs(&msg.answers, &dnskeys), 1);
            }

            // Verify wildcard synthesis (`foo.app.example.com.` -> `*.app.example.com.`).
            let wc_msg = query_auth(&store, "foo.app.example.com.", RecordType::A, true);
            assert_eq!(wc_msg.metadata.response_code, ResponseCode::NoError);
            assert_eq!(verify_section_rrsigs(&wc_msg.answers, &dnskeys), 1);
            // Covering NSEC in authority proving no closer match than wildcard.
            assert!(
                wc_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NSEC)
            );
            assert!(verify_section_rrsigs(&wc_msg.authorities, &dnskeys) >= 1);

            // Verify signed delegation (`www.sub.example.com.`):
            // NS MUST NOT be signed; DS MUST be signed; glue MUST NOT be signed.
            let del_msg = query_auth(&store, "www.sub.example.com.", RecordType::A, true);
            assert_eq!(del_msg.metadata.response_code, ResponseCode::NoError);
            assert!(!del_msg.metadata.authoritative);
            assert!(
                del_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NS)
            );
            assert!(
                del_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::DS)
            );
            assert!(
                !del_msg.authorities.iter().any(|r| matches!(
                    &r.data,
                    RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == RecordType::NS
                )),
                "delegation NS MUST NOT be signed"
            );
            assert_eq!(verify_section_rrsigs(&del_msg.authorities, &dnskeys), 1);
            assert!(
                del_msg
                    .additionals
                    .iter()
                    .any(|r| r.record_type() == RecordType::A)
            );
            assert!(
                !del_msg
                    .additionals
                    .iter()
                    .any(|r| r.record_type() == RecordType::RRSIG),
                "glue records MUST NOT be signed"
            );

            // Verify unsigned delegation (`www.unsigned-sub.example.com.`): NSEC proves no DS.
            let udel_msg = query_auth(&store, "www.unsigned-sub.example.com.", RecordType::A, true);
            assert!(
                udel_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NSEC)
            );
            assert_eq!(verify_section_rrsigs(&udel_msg.authorities, &dnskeys), 1);

            // Verify NXDOMAIN denial (SOA + NSEC(s) + RRSIGs).
            let nxd_msg = query_auth(&store, "doesnotexist.example.com.", RecordType::A, true);
            assert_eq!(nxd_msg.metadata.response_code, ResponseCode::NXDomain);
            assert!(
                nxd_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NSEC)
            );
            assert!(verify_section_rrsigs(&nxd_msg.authorities, &dnskeys) >= 2);

            // Verify ENT NODATA (`b.example.com.` when `a.b.example.com.` exists) + NSEC skips ENTs.
            let ent_msg = query_auth(&store, "b.example.com.", RecordType::A, true);
            assert_eq!(ent_msg.metadata.response_code, ResponseCode::NoError);
            assert!(ent_msg.answers.is_empty());
            assert!(verify_section_rrsigs(&ent_msg.authorities, &dnskeys) >= 2);

            let zone = store.get_zone("example.com").unwrap();
            let b_key = canonical_name(&Name::from_ascii("b.example.com.").unwrap());
            assert!(
                zone.get_rrset(&b_key, RecordType::NSEC).is_none(),
                "NSEC chain must skip ENTs"
            );
            let glue_key = canonical_name(&Name::from_ascii("ns1.sub.example.com.").unwrap());
            assert!(
                zone.get_rrset(&glue_key, RecordType::NSEC).is_none(),
                "NSEC chain must exclude glue below delegations"
            );
            assert!(
                zone.get_rrsigs(&glue_key, RecordType::A).is_empty(),
                "glue A records must not have RRSIGs"
            );

            // Verify DO=0 strips RRSIG and NSEC records.
            let plain_msg = query_auth(&store, "www.example.com.", RecordType::A, false);
            assert!(
                !plain_msg
                    .answers
                    .iter()
                    .any(|r| r.record_type() == RecordType::RRSIG)
            );

            let _ = std::fs::remove_dir_all(&state_dir);
        }
    }

    #[test]
    fn sign_and_verify_nsec3_mode_with_ent_wildcard_and_salt() {
        let now = 1_770_000_000u64;
        for salt_len in [0u8, 8u8] {
            let state_dir = temp_dir(&format!("nsec3-salt-{salt_len}"));
            let store = build_rich_zone_store("ecdsa-p256-sha256", true, salt_len);

            let status = sign_and_apply(&store, "example.com", &state_dir, now).unwrap();
            assert!(status.enabled);
            assert!(status.nsec3);
            assert!(!status.needs_resign);

            // Verify apex DNSKEY + NSEC3PARAM.
            let dnskey_msg = query_auth(&store, "example.com.", RecordType::DNSKEY, true);
            let dnskeys: Vec<DNSKEY> = dnskey_msg
                .answers
                .iter()
                .filter_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(verify_section_rrsigs(&dnskey_msg.answers, &dnskeys), 2);

            let param_msg = query_auth(&store, "example.com.", RecordType::NSEC3PARAM, true);
            assert_eq!(param_msg.answers.len(), 2); // NSEC3PARAM + RRSIG
            let param = match &param_msg.answers[0].data {
                RData::DNSSEC(DNSSECRData::NSEC3PARAM(p)) => p,
                other => panic!("expected NSEC3PARAM, got {other:?}"),
            };
            assert_eq!(param.salt().len(), usize::from(salt_len));
            assert_eq!(param.iterations(), 0);
            assert!(!param.opt_out());
            assert_eq!(verify_section_rrsigs(&param_msg.answers, &dnskeys), 1);

            // Verify wildcard response + NSEC3 next-closer proof.
            let wc_msg = query_auth(&store, "foo.app.example.com.", RecordType::A, true);
            assert_eq!(verify_section_rrsigs(&wc_msg.answers, &dnskeys), 1);
            assert!(
                wc_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NSEC3)
            );
            assert!(verify_section_rrsigs(&wc_msg.authorities, &dnskeys) >= 1);

            // Verify ENT (`b.example.com.`) has an exact NSEC3 record with EMPTY type bitmap!
            let ent_msg = query_auth(&store, "b.example.com.", RecordType::A, true);
            assert_eq!(ent_msg.metadata.response_code, ResponseCode::NoError);
            assert!(ent_msg.answers.is_empty());
            let ent_nsec3 = ent_msg
                .authorities
                .iter()
                .find_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::NSEC3(n3)) => Some(n3),
                    _ => None,
                })
                .expect("ENT NODATA must return matching NSEC3");
            assert_eq!(
                ent_nsec3.type_bit_maps().count(),
                0,
                "ENT NSEC3 record must have an empty type bitmap per RFC 5155 §7.1"
            );
            assert!(verify_section_rrsigs(&ent_msg.authorities, &dnskeys) >= 2);

            // Verify unsigned delegation NSEC3 bitmap has ONLY NS (no RRSIG).
            let udel_msg = query_auth(&store, "www.unsigned-sub.example.com.", RecordType::A, true);
            let udel_nsec3 = udel_msg
                .authorities
                .iter()
                .find_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::NSEC3(n3)) => Some(n3),
                    _ => None,
                })
                .expect("unsigned delegation must include NSEC3 proving no DS");
            let udel_types: Vec<RecordType> = udel_nsec3.type_bit_maps().collect();
            assert_eq!(udel_types, vec![RecordType::NS]);
            assert_eq!(verify_section_rrsigs(&udel_msg.authorities, &dnskeys), 1);

            // Verify NXDOMAIN denial returns signed NSEC3 records.
            let nxd_msg = query_auth(&store, "missing.example.com.", RecordType::A, true);
            assert_eq!(nxd_msg.metadata.response_code, ResponseCode::NXDomain);
            assert!(
                nxd_msg
                    .authorities
                    .iter()
                    .any(|r| r.record_type() == RecordType::NSEC3)
            );
            assert!(verify_section_rrsigs(&nxd_msg.authorities, &dnskeys) >= 2);

            // Verify no NSEC records exist in NSEC3 mode and glue is excluded from NSEC3 chain.
            let zone = store.get_zone("example.com").unwrap();
            assert!(
                zone.dnssec_records
                    .values()
                    .all(|m| !m.contains_key(&RecordType::NSEC))
            );
            let glue_name = canonical_name(&Name::from_ascii("ns1.sub.example.com.").unwrap());
            let glue_hash = Nsec3HashAlgorithm::SHA1
                .hash(param.salt(), &glue_name, param.iterations())
                .unwrap();
            let glue_label = base32hex_lower(glue_hash.as_ref());
            let mut glue_hashed_owner = Name::parse(&glue_label, Some(&zone.apex)).unwrap();
            glue_hashed_owner.set_fqdn(true);
            assert!(
                zone.get_rrset(&canonical_name(&glue_hashed_owner), RecordType::NSEC3)
                    .is_none(),
                "glue below delegation must not have an NSEC3 record"
            );

            let _ = std::fs::remove_dir_all(&state_dir);
        }
    }

    #[test]
    fn zsk_and_ksk_rollover_and_needs_resign() {
        let state_dir = temp_dir("rollover");
        let store = build_rich_zone_store("ed25519", true, 0);
        let zone_data = store.get_zone("example.com").unwrap();
        let cfg = &zone_data.config.dnssec;
        let apex = &zone_data.apex;

        // Before signing: enabled zone with no RRSIGs needs resign.
        let now = 1_770_000_000u64;
        assert!(needs_resign(&zone_data, now));

        // Initial sign.
        let status = sign_and_apply(&store, "example.com", &state_dir, now).unwrap();
        assert!(!status.needs_resign);
        let signed_zone = store.get_zone("example.com").unwrap();
        assert!(!needs_resign(&signed_zone, now));
        // 10 days later: 4 days remain (> resign_before_days=3) -> still fine.
        assert!(!needs_resign(&signed_zone, now + 10 * 86_400));
        // 11 days later: 3 days remain (<= resign_before_days=3) -> needs resign!
        assert!(needs_resign(&signed_zone, now + 11 * 86_400));

        // --- ZSK 2-step pre-publish rollover ---
        let initial_keys = load_or_generate_keys(apex, cfg, &state_dir).unwrap();
        let zsk1_id = initial_keys.active_zsks().next().unwrap().id.clone();

        // Step 1: pre-publish ZSK2 alongside Active ZSK1.
        let step1 = rollover_zsk(apex, cfg, &state_dir).unwrap();
        let zsks1: Vec<_> = step1
            .keys
            .iter()
            .filter(|k| k.role == KeyRole::Zsk)
            .collect();
        assert_eq!(zsks1.len(), 2);
        assert_eq!(step1.active_zsks().count(), 1);
        assert_eq!(step1.active_zsks().next().unwrap().id, zsk1_id);
        let zsk2_id = zsks1
            .iter()
            .find(|k| k.state == KeyState::Published)
            .expect("should have Published ZSK2")
            .id
            .clone();

        // Re-sign: DNSKEY has 3 keys (KSK1 + ZSK1 + ZSK2), data RRsets still signed by ZSK1.
        let bundle1 = sign_zone(&signed_zone, &step1, now + 100).unwrap();
        assert_eq!(
            bundle1.dnssec_records[&signed_zone.apex_key][&RecordType::DNSKEY].len(),
            3
        );
        let zsk1_tag = step1.active_zsks().next().unwrap().key_tag;
        let www_key = canonical_name(&Name::from_ascii("www.example.com.").unwrap());
        let www_sigs = &bundle1.dnssec_records[&www_key][&RecordType::RRSIG];
        assert!(www_sigs.iter().all(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => s.input().key_tag == zsk1_tag,
            _ => false,
        }));

        // Step 2: promote ZSK2 to Active, demote ZSK1 to Retiring.
        let step2 = rollover_zsk(apex, cfg, &state_dir).unwrap();
        assert_eq!(step2.active_zsks().count(), 1);
        assert_eq!(step2.active_zsks().next().unwrap().id, zsk2_id);
        assert!(
            step2
                .keys
                .iter()
                .any(|k| k.id == zsk1_id && k.state == KeyState::Retiring)
        );

        // Step 3 (next rollover): prunes Retiring ZSK1 (including .pkcs8 file) and pre-publishes ZSK3.
        let step3 = rollover_zsk(apex, cfg, &state_dir).unwrap();
        assert!(!step3.keys.iter().any(|k| k.id == zsk1_id));
        let key_dir = resolve_key_dir(apex, cfg, &state_dir);
        assert!(!key_dir.join(format!("{zsk1_id}.pkcs8")).exists());
        assert!(
            step3
                .keys
                .iter()
                .any(|k| k.role == KeyRole::Zsk && k.state == KeyState::Published)
        );

        // --- KSK double-KSK rollover ---
        let ksk1_id = step3.active_ksks().next().unwrap().id.clone();

        // Step 1: add second Active KSK -> both KSKs active, DS records exported for both.
        let ksk_step1 = rollover_ksk(apex, cfg, &state_dir).unwrap();
        assert_eq!(ksk_step1.active_ksks().count(), 2);
        assert_eq!(ksk_step1.ds_records().unwrap().len(), 4); // 2 KSKs * (SHA-256 + SHA-384)
        let ksk2_id = ksk_step1
            .active_ksks()
            .find(|k| k.id != ksk1_id)
            .unwrap()
            .id
            .clone();

        // Re-sign: apex DNSKEY signed by both KSKs + Active ZSK (= 3 RRSIGs over DNSKEY).
        let ksk_bundle = sign_zone(&signed_zone, &ksk_step1, now + 200).unwrap();
        let dnskey_sig_count = ksk_bundle.dnssec_records[&signed_zone.apex_key][&RecordType::RRSIG]
            .iter()
            .filter(|r| {
                matches!(
                    &r.data,
                    RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == RecordType::DNSKEY
                )
            })
            .count();
        assert_eq!(dnskey_sig_count, 3);

        // Step 2 (after parent DS swap): retires KSK1, keeps KSK2 Active.
        let ksk_step2 = rollover_ksk(apex, cfg, &state_dir).unwrap();
        assert_eq!(ksk_step2.active_ksks().count(), 1);
        assert_eq!(ksk_step2.active_ksks().next().unwrap().id, ksk2_id);
        assert!(
            ksk_step2
                .keys
                .iter()
                .any(|k| k.id == ksk1_id && k.state == KeyState::Retiring)
        );
        // Retiring KSK is excluded from exported DS records.
        let ds_after = ksk_step2.ds_records().unwrap();
        assert_eq!(ds_after.len(), 2);
        let ksk2_tag = ksk_step2.active_ksks().next().unwrap().key_tag;
        assert!(ds_after.iter().all(|d| d.key_tag == ksk2_tag));

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn split_horizon_views_sign_independently_with_shared_apex_keys() {
        let cfg = Config::from_jsonc(
            r#"{
              "zones": [
                {
                  "name": "example.test",
                  "dnssec": {
                    "enabled": true,
                    "algorithm": "ecdsa-p256-sha256",
                    "nsec3": false
                  },
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.example.test." },
                    { "name": "ns1", "rtype": "A", "value": "192.0.2.1" },
                    { "name": "www", "rtype": "A", "value": "192.0.2.10" },
                    { "name": "public-only", "rtype": "A", "value": "192.0.2.20" }
                  ]
                },
                {
                  "name": "example.test",
                  "clients": ["10.0.0.0/24"],
                  "dnssec": {
                    "enabled": true,
                    "algorithm": "ecdsa-p256-sha256",
                    "nsec3": false
                  },
                  "records": [
                    { "name": "@", "rtype": "NS", "value": "ns1.example.test." },
                    { "name": "ns1", "rtype": "A", "value": "10.0.0.1" },
                    { "name": "www", "rtype": "A", "value": "10.0.0.10" },
                    { "name": "lan-only", "rtype": "A", "value": "10.0.0.20" }
                  ]
                }
              ]
            }"#,
            "split-dnssec.jsonc",
        )
        .unwrap();
        let store = ZoneStore::from_config(&cfg).unwrap();
        let state_dir = temp_dir("split-horizon-dnssec");
        let now = 1_770_000_000u64;

        let default_key = crate::zone_key(&cfg.zones[0]);
        let lan_key = crate::zone_key(&cfg.zones[1]);
        assert_ne!(default_key, lan_key);

        let default_status = sign_and_apply_by_key(&store, &default_key, &state_dir, now).unwrap();
        let lan_status = sign_and_apply_by_key(&store, &lan_key, &state_dir, now).unwrap();

        // Both split-horizon variants share the exact same apex keypair & DS records.
        assert_eq!(default_status.ds_records, lan_status.ds_records);
        assert_eq!(default_status.keys, lan_status.keys);

        let default_zone = store.get_zone_by_key(&default_key).unwrap();
        let lan_zone = store.get_zone_by_key(&lan_key).unwrap();
        assert!(default_zone.is_signed());
        assert!(lan_zone.is_signed());

        let extract_dnskeys = |z: &ZoneData| -> Vec<DNSKEY> {
            z.dnssec_records[&z.apex_key][&RecordType::DNSKEY]
                .iter()
                .filter_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
                    _ => None,
                })
                .collect()
        };
        let default_dnskeys = extract_dnskeys(&default_zone);
        let lan_dnskeys = extract_dnskeys(&lan_zone);
        assert_eq!(default_dnskeys, lan_dnskeys);

        let pub_ip: std::net::IpAddr = "198.51.100.5".parse().unwrap();
        let lan_ip: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let resolve_for = |qname: &str, rtype: RecordType, ip: std::net::IpAddr| {
            let q = Query::query(Name::from_ascii(qname).unwrap(), rtype);
            match store
                .resolve_for_client(&q, ip, true)
                .expect("zone should match")
            {
                ZoneResolution::Authoritative { message, .. } => message,
                other => panic!("expected authoritative resolution, got {other:?}"),
            }
        };

        // Public client gets public A record + valid RRSIG over public RRset.
        let pub_msg = resolve_for("www.example.test.", RecordType::A, pub_ip);
        assert_eq!(pub_msg.response_code, ResponseCode::NoError);
        assert!(
            pub_msg
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::A && r.data.to_string() == "192.0.2.10")
        );
        assert!(verify_section_rrsigs(&pub_msg.answers, &default_dnskeys) >= 1);

        // LAN client gets LAN A record + valid RRSIG over LAN RRset.
        let lan_msg = resolve_for("www.example.test.", RecordType::A, lan_ip);
        assert_eq!(lan_msg.response_code, ResponseCode::NoError);
        assert!(
            lan_msg
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::A && r.data.to_string() == "10.0.0.10")
        );
        assert!(verify_section_rrsigs(&lan_msg.answers, &lan_dnskeys) >= 1);

        // Names unique to the other view return NXDOMAIN with valid signed NSEC proofs.
        let pub_nx = resolve_for("lan-only.example.test.", RecordType::A, pub_ip);
        assert_eq!(pub_nx.response_code, ResponseCode::NXDomain);
        assert!(verify_section_rrsigs(&pub_nx.authorities, &default_dnskeys) >= 2);

        let lan_nx = resolve_for("public-only.example.test.", RecordType::A, lan_ip);
        assert_eq!(lan_nx.response_code, ResponseCode::NXDomain);
        assert!(verify_section_rrsigs(&lan_nx.authorities, &lan_dnskeys) >= 2);

        // `sign_and_apply` also accepts a scoped `zone_key` directly and resigns only that variant.
        let lan_status2 = sign_and_apply(&store, &lan_key, &state_dir, now + 60).unwrap();
        assert_eq!(lan_status2.sig_inception, Some((now + 60 - 3600) as u32));
        let default_window = signature_window(&store.get_zone_by_key(&default_key).unwrap());
        assert_eq!(default_window.unwrap().0, (now - 3600) as u32);

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
