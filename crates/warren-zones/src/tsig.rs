//! RFC 8945 TSIG authentication and message signing.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::tsig::{
    TSIG, TsigAlgorithm as ProtoTsigAlgorithm, TsigError, make_tsig_record, message_tbs,
    signed_bitmessage_to_buf,
};
use hickory_proto::rr::{LowerName, Name, TSigner};
use hickory_proto::serialize::binary::BinEncoder;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::{canonical_name, parse_fqdn};
use warren_config::{TsigAlgorithm, TsigKeyConfig, ZoneAclEntry};

/// Default TSIG fudge window in seconds (RFC 8945 §10 recommends 300 seconds).
pub const DEFAULT_TSIG_FUDGE: u16 = 300;

/// Maximum server-accepted TSIG fudge window in seconds (RFC 8945 §5.2.3).
///
/// Prevents a client from specifying `fudge = 65535` (~18 hours) to extend the replay window.
pub const MAX_SERVER_FUDGE_SECS: u64 = 300;

/// Default maximum number of TSIG MAC entries retained in a [`TsigReplayCache`].
pub const DEFAULT_REPLAY_CACHE_CAP: usize = 4096;

type ReplayKey = (String, Vec<u8>);

#[derive(Debug, Default)]
struct ReplayCacheInner {
    /// Maps `(canonical_key_name, mac)` to expiration Unix timestamp (seconds).
    seen: HashMap<ReplayKey, u64>,
    /// Insertion-ordered `(expiration_unix, key)` queue for pruning and bounded eviction.
    order: VecDeque<(u64, ReplayKey)>,
}

/// Lightweight bounded replay cache tracking recently accepted TSIG `(key_name, mac)` pairs.
///
/// Entries expire after [`MAX_SERVER_FUDGE_SECS`] and total cardinality is capped at
/// `max_entries` (default [`DEFAULT_REPLAY_CACHE_CAP`]).
#[derive(Debug)]
pub struct TsigReplayCache {
    max_entries: usize,
    inner: Mutex<ReplayCacheInner>,
}

impl Default for TsigReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CACHE_CAP)
    }
}

impl TsigReplayCache {
    /// Create a replay cache retaining at most `max_entries` entries.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            inner: Mutex::new(ReplayCacheInner::default()),
        }
    }

    /// Check whether `(key_name, mac)` has already been seen within the active replay window,
    /// recording it if fresh.
    ///
    /// Returns `true` when the entry is fresh (recorded) and `false` when it is a replay.
    pub fn check_and_record(&self, key_name: &str, mac: &[u8], now_unix: u64) -> bool {
        if self.max_entries == 0 {
            return true;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

        // Prune expired entries past MAX_SERVER_FUDGE_SECS.
        while let Some((exp, _)) = inner.order.front() {
            if *exp < now_unix {
                if let Some((exp, old_key)) = inner.order.pop_front()
                    && inner.seen.get(&old_key) == Some(&exp)
                {
                    inner.seen.remove(&old_key);
                }
            } else {
                break;
            }
        }

        let key = (normalize_key_name(key_name), mac.to_vec());
        if let Some(&exp) = inner.seen.get(&key)
            && exp >= now_unix
        {
            return false;
        }

        // Enforce bounded capacity by evicting oldest entries first.
        while inner.seen.len() >= self.max_entries {
            let Some((old_exp, old_key)) = inner.order.pop_front() else {
                inner.seen.clear();
                break;
            };
            if inner.seen.get(&old_key) == Some(&old_exp) {
                inner.seen.remove(&old_key);
            }
        }

        let expires_at = now_unix.saturating_add(MAX_SERVER_FUDGE_SECS);
        inner.seen.insert(key.clone(), expires_at);
        inner.order.push_back((expires_at, key));
        true
    }
}

/// Loaded TSIG shared-secret key.
///
/// The raw secret bytes are never exposed via `Debug` or metadata APIs.
#[derive(Clone)]
pub struct TsigKey {
    /// Normalized FQDN key name.
    pub name: Name,
    /// Configured HMAC algorithm.
    pub algorithm: TsigAlgorithm,
    secret: Vec<u8>,
    /// Human-readable origin of the secret (`inline`, `env:VAR`, or `file:PATH`).
    pub source: String,
}

impl fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

impl TsigKey {
    /// Construct a [`TsigKey`] from already-decoded secret bytes.
    pub fn new(
        mut name: Name,
        algorithm: TsigAlgorithm,
        secret: Vec<u8>,
        source: impl Into<String>,
    ) -> Result<Self> {
        if secret.is_empty() {
            bail!("TSIG key `{name}` secret must not be empty");
        }
        name.set_fqdn(true);
        Ok(Self {
            name,
            algorithm,
            secret,
            source: source.into(),
        })
    }

    /// Build a `hickory_proto` [`TSigner`] matching this key and fudge window.
    pub fn to_signer(&self, fudge: u16) -> Result<TSigner> {
        TSigner::new(
            self.secret.clone(),
            to_proto_algorithm(self.algorithm),
            self.name.clone(),
            fudge,
        )
        .map_err(|e| anyhow::anyhow!("constructing TSIG signer for `{}`: {e}", self.name))
    }

    /// Canonical lowercase FQDN name string for comparisons and ACL checks.
    pub fn canonical_name_str(&self) -> String {
        canonical_name(&self.name).to_string()
    }

    /// Base64-encoded shared secret bytes (internal HA replication only; never expose via public APIs).
    pub fn secret_base64(&self) -> String {
        BASE64_STANDARD.encode(&self.secret)
    }
}

/// Safe public metadata for a configured TSIG key (never includes secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TsigKeyMeta {
    pub name: String,
    pub algorithm: TsigAlgorithm,
    pub source: String,
}

/// In-memory store of configured TSIG keys indexed by canonical lowercase FQDN.
#[derive(Debug, Clone, Default)]
pub struct TsigStore {
    keys: HashMap<LowerName, Arc<TsigKey>>,
}

impl TsigStore {
    /// Load all configured TSIG keys from `cfgs`, decoding base64 secrets from inline text,
    /// environment variables, or files.
    pub fn from_config(cfgs: &[TsigKeyConfig]) -> Result<Self> {
        let mut keys = HashMap::with_capacity(cfgs.len());
        for cfg in cfgs {
            let name = parse_fqdn(&cfg.name)
                .with_context(|| format!("invalid TSIG key name {:?}", cfg.name))?;
            let key_id = canonical_name(&name);
            if keys.contains_key(&key_id) {
                bail!("duplicate TSIG key name `{key_id}`");
            }

            let sources_set = usize::from(cfg.secret.is_some())
                + usize::from(cfg.secret_env.is_some())
                + usize::from(cfg.secret_file.is_some());
            if sources_set != 1 {
                bail!(
                    "TSIG key `{key_id}` must specify exactly one of `secret`, `secret_env`, or `secret_file`"
                );
            }

            let (raw_b64, source) = if let Some(inline) = &cfg.secret {
                (inline.clone(), "inline".to_string())
            } else if let Some(var) = &cfg.secret_env {
                let val = std::env::var(var).with_context(|| {
                    format!("TSIG key `{key_id}`: missing environment variable `{var}`")
                })?;
                (val, format!("env:{var}"))
            } else if let Some(path) = &cfg.secret_file {
                let val = std::fs::read_to_string(path).with_context(|| {
                    format!(
                        "TSIG key `{key_id}`: reading secret file {}",
                        path.display()
                    )
                })?;
                (val, format!("file:{}", path.display()))
            } else {
                unreachable!("validated sources_set == 1");
            };

            let trimmed = raw_b64.trim();
            if trimmed.is_empty() {
                bail!("TSIG key `{key_id}` secret is empty");
            }
            let secret = BASE64_STANDARD
                .decode(trimmed)
                .with_context(|| format!("TSIG key `{key_id}`: invalid base64 secret"))?;
            if secret.is_empty() {
                bail!("TSIG key `{key_id}` decoded secret must not be empty");
            }

            let tsig_key = TsigKey::new(name, cfg.algorithm, secret, source)?;
            keys.insert(key_id, Arc::new(tsig_key));
        }

        Ok(Self { keys })
    }

    /// Look up a key by name (case-insensitive, trailing dot optional).
    pub fn get(&self, name: &str) -> Option<Arc<TsigKey>> {
        let fqdn = parse_fqdn(name).ok()?;
        self.get_by_name(&fqdn)
    }

    /// Look up a key by DNS [`Name`].
    pub fn get_by_name(&self, name: &Name) -> Option<Arc<TsigKey>> {
        let key_id = canonical_name(name);
        self.keys.get(&key_id).cloned()
    }

    /// Whether the store contains no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Number of keys in the store.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// List safe metadata for all configured TSIG keys in deterministic name order.
    pub fn list(&self) -> Vec<TsigKeyMeta> {
        let mut out: Vec<TsigKeyMeta> = self
            .keys
            .values()
            .map(|k| TsigKeyMeta {
                name: k.name.to_string(),
                algorithm: k.algorithm,
                source: k.source.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

/// Metadata extracted from a successfully verified incoming TSIG signature.
#[derive(Debug, Clone)]
pub struct VerifiedTsig {
    /// Canonical lowercase FQDN name of the verified key.
    pub key_name: String,
    /// Shared-secret key used to authenticate the message.
    pub key: Arc<TsigKey>,
    /// Raw MAC bytes from the request TSIG RR (chained into response MACs).
    pub request_mac: Vec<u8>,
    /// Fudge window (seconds) carried in the request TSIG RR.
    pub fudge: u16,
    /// 48-bit Unix timestamp carried in the request TSIG RR.
    pub time_signed: u64,
}

/// Outcome of verifying an incoming DNS message's TSIG record.
#[derive(Debug, Clone)]
pub enum TsigVerifyOutcome {
    /// Message carried no TSIG record.
    Unsigned,
    /// Message carried a valid TSIG signature within the allowed fudge window.
    Verified(VerifiedTsig),
    /// Message carried a TSIG record that failed key lookup, MAC verification, or time window checks.
    Invalid {
        rcode: ResponseCode,
        tsig_error: Option<u16>,
        detail: String,
    },
}

/// Convert warren's [`TsigAlgorithm`] to `hickory_proto`'s [`ProtoTsigAlgorithm`].
pub fn to_proto_algorithm(alg: TsigAlgorithm) -> ProtoTsigAlgorithm {
    match alg {
        TsigAlgorithm::HmacSha256 => ProtoTsigAlgorithm::HmacSha256,
        TsigAlgorithm::HmacSha384 => ProtoTsigAlgorithm::HmacSha384,
        TsigAlgorithm::HmacSha512 => ProtoTsigAlgorithm::HmacSha512,
    }
}

/// Verify an incoming DNS request message against `store` per RFC 8945 §5.2.
///
/// Uses `hickory_proto::rr::tsig::TSigner::verify_message_byte` (and its underlying
/// `signed_bitmessage_to_buf` when `time < fudge` to avoid unsigned underflow) for
/// byte-for-byte interoperability with `dig -y`, `nsupdate -y`, BIND, and `hickory-proto`.
pub fn verify_message(
    store: &TsigStore,
    raw_wire: &[u8],
    msg: &Message,
    now_unix: u64,
) -> TsigVerifyOutcome {
    let Some(sig_rr) = msg.signature() else {
        return TsigVerifyOutcome::Unsigned;
    };

    let Some(key) = store.get_by_name(&sig_rr.name) else {
        return TsigVerifyOutcome::Invalid {
            rcode: ResponseCode::NotAuth,
            tsig_error: Some(u16::from(TsigError::BadKey)),
            detail: format!("unknown TSIG key `{}`", sig_rr.name),
        };
    };

    let expected_alg = to_proto_algorithm(key.algorithm);
    if sig_rr.data.algorithm != expected_alg {
        return TsigVerifyOutcome::Invalid {
            rcode: ResponseCode::NotAuth,
            tsig_error: Some(u16::from(TsigError::BadKey)),
            detail: format!(
                "TSIG algorithm mismatch for `{}`: got {}, expected {}",
                key.name, sig_rr.data.algorithm, expected_alg
            ),
        };
    }

    let signer = match key.to_signer(sig_rr.data.fudge) {
        Ok(s) => s,
        Err(e) => {
            return TsigVerifyOutcome::Invalid {
                rcode: ResponseCode::NotAuth,
                tsig_error: Some(u16::from(TsigError::BadKey)),
                detail: e.to_string(),
            };
        }
    };

    let (mac, time_signed, fudge) = match verify_wire_mac(&signer, raw_wire, None, true) {
        Ok(v) => v,
        Err(e) => {
            return TsigVerifyOutcome::Invalid {
                rcode: ResponseCode::NotAuth,
                tsig_error: Some(u16::from(TsigError::BadSig)),
                detail: format!("TSIG MAC verification failed for `{}`: {e}", key.name),
            };
        }
    };

    let effective_fudge = u64::from(fudge).min(MAX_SERVER_FUDGE_SECS);
    if now_unix.abs_diff(time_signed) > effective_fudge {
        return TsigVerifyOutcome::Invalid {
            rcode: ResponseCode::NotAuth,
            tsig_error: Some(u16::from(TsigError::BadTime)),
            detail: format!(
                "TSIG time out of window for `{}`: signed={time_signed}, now={now_unix}, fudge={fudge}, effective_fudge={effective_fudge}",
                key.name
            ),
        };
    }

    TsigVerifyOutcome::Verified(VerifiedTsig {
        key_name: key.canonical_name_str(),
        key,
        request_mac: mac,
        fudge,
        time_signed,
    })
}

/// Verify a TSIG-signed response or transfer chunk chained from `prev_mac` per RFC 8945 §5.3.
///
/// Pass `first_message = true` for the first response message (full TSIG variables in digest)
/// and `first_message = false` for subsequent transfer chunks (timers-only digest).
/// Returns the verified message's MAC bytes for chaining into subsequent chunks.
pub fn verify_chained_message(
    key: &TsigKey,
    raw_wire: &[u8],
    prev_mac: &[u8],
    first_message: bool,
    now_unix: u64,
) -> Result<Vec<u8>> {
    let signer = key.to_signer(DEFAULT_TSIG_FUDGE)?;
    let (mac, time_signed, fudge) =
        verify_wire_mac(&signer, raw_wire, Some(prev_mac), first_message)
            .with_context(|| format!("TSIG verification failed for `{}`", key.name))?;

    let effective_fudge = u64::from(fudge).min(MAX_SERVER_FUDGE_SECS);
    if now_unix.abs_diff(time_signed) > effective_fudge {
        bail!(
            "TSIG response time out of window for `{}`: signed={time_signed}, now={now_unix}, fudge={fudge}, effective_fudge={effective_fudge}",
            key.name
        );
    }

    Ok(mac)
}

fn verify_wire_mac(
    signer: &TSigner,
    raw_wire: &[u8],
    previous_mac: Option<&[u8]>,
    first_message: bool,
) -> Result<(Vec<u8>, u64, u16)> {
    // Parse TSIG header first to inspect time/fudge before calling `verify_message_byte`,
    // because hickory-proto 0.26 computes `tsig.time - tsig.fudge as u64` without saturating.
    let (tbv, record) = signed_bitmessage_to_buf(raw_wire, previous_mac, first_message)
        .map_err(|e| anyhow::anyhow!("malformed TSIG message: {e}"))?;
    let tsig = &record.data;
    let fudge = tsig.fudge;
    let time_signed = tsig.time;

    if time_signed >= u64::from(fudge) {
        let (mac, rt, _range) = signer
            .verify_message_byte(raw_wire, previous_mac, first_message)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((mac, rt, fudge))
    } else {
        if canonical_name(&record.name) != canonical_name(signer.signer_name())
            || &tsig.algorithm != signer.algorithm()
        {
            bail!("wrong TSIG key or algorithm");
        }
        let expected_len = expected_mac_len(&tsig.algorithm)?;
        if tsig.mac.len() < expected_len {
            bail!("truncated TSIG MAC is not supported");
        }
        signer
            .verify(&tbv, &tsig.mac)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((tsig.mac.clone(), time_signed, fudge))
    }
}

fn expected_mac_len(alg: &ProtoTsigAlgorithm) -> Result<usize> {
    match alg {
        ProtoTsigAlgorithm::HmacSha256 => Ok(32),
        ProtoTsigAlgorithm::HmacSha384 => Ok(48),
        ProtoTsigAlgorithm::HmacSha512 => Ok(64),
        other => bail!("unsupported TSIG algorithm `{other}`"),
    }
}

/// Sign an outgoing DNS request with `key`, returning `(signed_wire_bytes, mac)`.
pub fn sign_request(key: &TsigKey, msg: &Message, now_unix: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut unsigned = msg.clone();
    unsigned.take_signature();

    let signer = key.to_signer(DEFAULT_TSIG_FUDGE)?;
    let stub = TSIG::new(
        to_proto_algorithm(key.algorithm),
        now_unix,
        DEFAULT_TSIG_FUDGE,
        Vec::new(),
        unsigned.id,
        None,
        Vec::new(),
    );
    let tbs = message_tbs(&unsigned, &stub, &key.name)
        .map_err(|e| anyhow::anyhow!("encoding TSIG request TBS: {e}"))?;
    let mac = signer
        .sign(&tbs)
        .map_err(|e| anyhow::anyhow!("signing TSIG request: {e}"))?;

    let tsig_rr = make_tsig_record(key.name.clone(), stub.set_mac(mac.clone()));
    unsigned.set_signature(Box::new(tsig_rr));
    let wire = unsigned
        .to_vec()
        .map_err(|e| anyhow::anyhow!("encoding signed TSIG request: {e}"))?;
    Ok((wire, mac))
}

/// Sign a single DNS response (or first response chunk) chaining `request_mac` per RFC 8945 §4.2.
pub fn sign_response(
    key: &TsigKey,
    resp: &Message,
    request_mac: &[u8],
    now_unix: u64,
) -> Result<Vec<u8>> {
    let (wire, _mac) = sign_response_with_mac(key, resp, request_mac, now_unix)?;
    Ok(wire)
}

/// Sign the first DNS response message chaining `request_mac` per RFC 8945 §4.2 / §5.3.1,
/// returning `(signed_wire_bytes, mac)` so callers can chain subsequent transfer chunks.
pub fn sign_response_with_mac(
    key: &TsigKey,
    resp: &Message,
    request_mac: &[u8],
    now_unix: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    sign_chained(key, resp, request_mac, now_unix, true)
}

/// Sign a subsequent multi-message AXFR/IXFR transfer chunk chaining `prev_mac` per RFC 8945 §5.3.1
/// (timers-only TSIG digest).
///
/// For the very first chunk of a transfer (chaining from the client's request MAC), use
/// [`sign_response_with_mac`] so the full TSIG variables are included in the first digest;
/// then pass the returned MAC into `sign_transfer_chunk` for chunks 2..N.
pub fn sign_transfer_chunk(
    key: &TsigKey,
    msg: &Message,
    prev_mac: &[u8],
    now_unix: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    sign_chained(key, msg, prev_mac, now_unix, false)
}

fn sign_chained(
    key: &TsigKey,
    msg: &Message,
    prev_mac: &[u8],
    now_unix: u64,
    first_message: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut unsigned = msg.clone();
    unsigned.take_signature();

    let unsigned_wire = unsigned
        .to_vec()
        .map_err(|e| anyhow::anyhow!("encoding unsigned TSIG response: {e}"))?;
    let signer = key.to_signer(DEFAULT_TSIG_FUDGE)?;
    let stub = TSIG::new(
        to_proto_algorithm(key.algorithm),
        now_unix,
        DEFAULT_TSIG_FUDGE,
        Vec::new(),
        unsigned.id,
        None,
        Vec::new(),
    );

    let tbs = if first_message {
        signer
            .encode_response_tbs(prev_mac, &unsigned_wire, &stub)
            .map_err(|e| anyhow::anyhow!("encoding TSIG response TBS: {e}"))?
    } else {
        let mut buf = Vec::with_capacity(prev_mac.len() + 2 + unsigned_wire.len() + 8);
        let mut encoder = BinEncoder::new(&mut buf);
        let mac_len = u16::try_from(prev_mac.len())
            .map_err(|_| anyhow::anyhow!("previous TSIG MAC exceeds u16 length"))?;
        encoder
            .emit_u16(mac_len)
            .map_err(|e| anyhow::anyhow!("encoding prior MAC length: {e}"))?;
        encoder
            .emit_vec(prev_mac)
            .map_err(|e| anyhow::anyhow!("encoding prior MAC: {e}"))?;
        encoder
            .emit_vec(&unsigned_wire)
            .map_err(|e| anyhow::anyhow!("encoding transfer chunk wire: {e}"))?;
        encoder
            .emit_u16((now_unix >> 32) as u16)
            .map_err(|e| anyhow::anyhow!("encoding TSIG time high: {e}"))?;
        encoder
            .emit_u32(now_unix as u32)
            .map_err(|e| anyhow::anyhow!("encoding TSIG time low: {e}"))?;
        encoder
            .emit_u16(DEFAULT_TSIG_FUDGE)
            .map_err(|e| anyhow::anyhow!("encoding TSIG fudge: {e}"))?;
        buf
    };

    let mac = signer
        .sign(&tbs)
        .map_err(|e| anyhow::anyhow!("signing TSIG response: {e}"))?;
    let tsig_rr = make_tsig_record(key.name.clone(), stub.set_mac(mac.clone()));
    unsigned.set_signature(Box::new(tsig_rr));
    let wire = unsigned
        .to_vec()
        .map_err(|e| anyhow::anyhow!("encoding signed TSIG response: {e}"))?;
    Ok((wire, mac))
}

/// Attach an RFC 8945 §5.2 TSIG error record (e.g., `BADKEY`, `BADSIG`, `BADTIME`) onto an
/// error response when the incoming request carried a TSIG record.
pub fn attach_tsig_error(
    resp: &mut Message,
    req: &Message,
    tsig_error: Option<u16>,
    now_unix: u64,
) {
    let (Some(req_sig), Some(err_code)) = (req.signature(), tsig_error) else {
        return;
    };
    let err = TsigError::from(err_code);
    let (time, other) = if err == TsigError::BadTime {
        // RFC 8945 §5.2.3: BADTIME carries client time in Time Signed and server 48-bit time in Other Data.
        let mut server_time = Vec::with_capacity(6);
        server_time.extend_from_slice(&((now_unix >> 32) as u16).to_be_bytes());
        server_time.extend_from_slice(&(now_unix as u32).to_be_bytes());
        (req_sig.data.time, server_time)
    } else {
        (now_unix, Vec::new())
    };
    let alg = if req_sig.data.algorithm.supported() {
        req_sig.data.algorithm.clone()
    } else {
        ProtoTsigAlgorithm::HmacSha256
    };
    let tsig = TSIG::new(
        alg,
        time,
        DEFAULT_TSIG_FUDGE,
        Vec::new(),
        req.id,
        Some(err),
        other,
    );
    resp.set_signature(Box::new(make_tsig_record(req_sig.name.clone(), tsig)));
}

/// Evaluate a zone ACL (`allow_transfer` or `allow_update`) for `client` and optional verified TSIG.
///
/// Empty ACLs deny by default. An entry matches iff BOTH its `cidr` (if `Some`) contains `client`
/// AND its `tsig_key` (if `Some`) matches `verified.key_name` (case-insensitive FQDN normalized).
pub fn acl_allows(
    entries: &[ZoneAclEntry],
    client: IpAddr,
    verified: Option<&VerifiedTsig>,
) -> bool {
    if entries.is_empty() {
        return false;
    }

    let verified_key = verified.map(|v| normalize_key_name(&v.key_name));

    for entry in entries {
        if entry.cidr.is_none() && entry.tsig_key.is_none() {
            // Defensively ignore empty ACL entries so misconfiguration never widens access.
            continue;
        }

        let cidr_ok = match &entry.cidr {
            None => true,
            Some(raw_cidr) => parse_cidr_or_ip(raw_cidr).is_some_and(|net| net.contains(&client)),
        };

        let key_ok = match &entry.tsig_key {
            None => true,
            Some(expected_key) => {
                let expected_norm = normalize_key_name(expected_key);
                verified_key
                    .as_deref()
                    .is_some_and(|actual| actual == expected_norm)
            }
        };

        if cidr_ok && key_ok {
            return true;
        }
    }

    false
}

fn parse_cidr_or_ip(raw: &str) -> Option<IpNet> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(net);
    }
    trimmed.parse::<IpAddr>().ok().map(IpNet::from)
}

pub(crate) fn normalize_key_name(raw: &str) -> String {
    parse_fqdn(raw)
        .map(|n| canonical_name(&n).to_string())
        .unwrap_or_else(|_| raw.trim().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{RecordType, TSigner};

    fn b64(bytes: &[u8]) -> String {
        BASE64_STANDARD.encode(bytes)
    }

    fn key_cfg(name: &str, alg: TsigAlgorithm, secret: &[u8]) -> TsigKeyConfig {
        TsigKeyConfig {
            name: name.to_string(),
            algorithm: alg,
            secret: Some(b64(secret)),
            secret_env: None,
            secret_file: None,
        }
    }

    fn sample_query(id: u16, name: &str, qtype: RecordType) -> Message {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        msg
    }

    #[test]
    fn debug_redacts_secret_and_list_omits_secret() {
        let secret = b"super-secret-tsig-material-12345";
        let store = TsigStore::from_config(&[key_cfg(
            "xfer.example.com",
            TsigAlgorithm::HmacSha256,
            secret,
        )])
        .unwrap();

        let key = store.get("XFER.EXAMPLE.COM.").unwrap();
        let dbg = format!("{key:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("super-secret"));
        assert!(!dbg.contains(&b64(secret)));

        let meta = store.list();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].name, "xfer.example.com.");
        assert_eq!(meta[0].algorithm, TsigAlgorithm::HmacSha256);
        assert_eq!(meta[0].source, "inline");
    }

    #[test]
    fn from_config_loads_file_and_rejects_empty_secret() {
        let dir = std::env::temp_dir().join(format!("warren-tsig-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("key.b64");
        std::fs::write(&secret_path, format!("  {}\n", b64(b"file-secret-bytes"))).unwrap();

        let store = TsigStore::from_config(&[TsigKeyConfig {
            name: "filekey.example.com.".into(),
            algorithm: TsigAlgorithm::HmacSha384,
            secret: None,
            secret_env: None,
            secret_file: Some(secret_path.clone()),
        }])
        .unwrap();
        assert!(store.get("filekey.example.com").is_some());

        // Empty decoded secret must fail.
        assert!(
            TsigStore::from_config(&[TsigKeyConfig {
                name: "empty.example.com.".into(),
                algorithm: TsigAlgorithm::HmacSha256,
                secret: Some("   ".into()),
                secret_env: None,
                secret_file: None,
            }])
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_and_verify_roundtrip_all_algorithms_and_hickory_interop() {
        let now = 1_700_000_000u64;
        for alg in [
            TsigAlgorithm::HmacSha256,
            TsigAlgorithm::HmacSha384,
            TsigAlgorithm::HmacSha512,
        ] {
            let secret = b"0123456789abcdef0123456789abcdef";
            let store =
                TsigStore::from_config(&[key_cfg("test-key.example.com.", alg, secret)]).unwrap();
            let key = store.get("test-key.example.com").unwrap();

            let req = sample_query(4242, "example.com.", RecordType::AXFR);
            let (wire, req_mac) = sign_request(&key, &req, now).unwrap();
            let parsed = Message::from_vec(&wire).unwrap();

            // Verify with our `verify_message`.
            let verified = match verify_message(&store, &wire, &parsed, now + 10) {
                TsigVerifyOutcome::Verified(v) => v,
                other => panic!("expected Verified for {alg:?}, got {other:?}"),
            };
            assert_eq!(verified.key_name, "test-key.example.com.");
            assert_eq!(verified.request_mac, req_mac);
            assert_eq!(verified.time_signed, now);

            // Cross-check directly with hickory_proto::rr::tsig::TSigner::verify_message_byte.
            let hickory_signer = TSigner::new(
                secret.to_vec(),
                to_proto_algorithm(alg),
                Name::from_ascii("test-key.example.com.").unwrap(),
                DEFAULT_TSIG_FUDGE,
            )
            .unwrap();
            let (h_mac, h_time, h_range) = hickory_signer
                .verify_message_byte(&wire, None, true)
                .unwrap();
            assert_eq!(h_mac, req_mac);
            assert_eq!(h_time, now);
            assert!(h_range.contains(&(now + 10)));

            // Sign response chaining request MAC and verify with hickory's `verify_message_byte`.
            let mut resp = Message::response(req.id, OpCode::Query);
            resp.add_query(req.queries[0].clone());
            let resp_wire = sign_response(&key, &resp, &req_mac, now + 1).unwrap();
            let (r_mac, r_time, _) = hickory_signer
                .verify_message_byte(&resp_wire, Some(&req_mac), true)
                .unwrap();
            assert_eq!(r_time, now + 1);
            assert!(!r_mac.is_empty());

            // Also verify a request finalized directly by `hickory_proto::Message::finalize`.
            let mut hickory_req = sample_query(999, "example.com.", RecordType::SOA);
            let _verifier = hickory_req.finalize(&hickory_signer, now).unwrap();
            let h_wire = hickory_req.to_vec().unwrap();
            let h_parsed = Message::from_vec(&h_wire).unwrap();
            assert!(matches!(
                verify_message(&store, &h_wire, &h_parsed, now),
                TsigVerifyOutcome::Verified(_)
            ));
        }
    }

    #[test]
    fn verify_rejects_tampered_mac_wrong_key_and_expired_fudge() {
        let now = 1_700_000_000u64;
        let store = TsigStore::from_config(&[key_cfg(
            "k1.example.com.",
            TsigAlgorithm::HmacSha256,
            b"secret-one",
        )])
        .unwrap();
        let key = store.get("k1.example.com.").unwrap();

        // Unsigned message -> Unsigned.
        let unsigned = sample_query(1, "example.com.", RecordType::SOA);
        let unsigned_wire = unsigned.to_vec().unwrap();
        assert!(matches!(
            verify_message(&store, &unsigned_wire, &unsigned, now),
            TsigVerifyOutcome::Unsigned
        ));

        // Tampered MAC -> Invalid (BADSIG).
        let (wire, _) = sign_request(&key, &unsigned, now).unwrap();
        let mut tampered_msg = Message::from_vec(&wire).unwrap();
        let mut sig = tampered_msg.take_signature().unwrap();
        sig.data.mac[0] ^= 0xff;
        tampered_msg.set_signature(sig);
        let tampered_wire = tampered_msg.to_vec().unwrap();
        let tampered_parsed = Message::from_vec(&tampered_wire).unwrap();
        match verify_message(&store, &tampered_wire, &tampered_parsed, now) {
            TsigVerifyOutcome::Invalid {
                rcode, tsig_error, ..
            } => {
                assert_eq!(rcode, ResponseCode::NotAuth);
                assert_eq!(tsig_error, Some(u16::from(TsigError::BadSig)));
            }
            other => panic!("expected Invalid BADSIG, got {other:?}"),
        }

        // Tampered header flags -> Invalid (BADSIG).
        let (mut flag_wire, _) = sign_request(&key, &unsigned, now).unwrap();
        flag_wire[2] ^= 0x01; // flip RD bit
        let flag_parsed = Message::from_vec(&flag_wire).unwrap();
        match verify_message(&store, &flag_wire, &flag_parsed, now) {
            TsigVerifyOutcome::Invalid {
                rcode, tsig_error, ..
            } => {
                assert_eq!(rcode, ResponseCode::NotAuth);
                assert_eq!(tsig_error, Some(u16::from(TsigError::BadSig)));
            }
            other => panic!("expected Invalid BADSIG on flag tamper, got {other:?}"),
        }

        // Unknown key -> Invalid (BADKEY).
        let other_key = TsigKey::new(
            Name::from_ascii("unknown.example.com.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"other-secret".to_vec(),
            "inline",
        )
        .unwrap();
        let (other_wire, _) = sign_request(&other_key, &unsigned, now).unwrap();
        let other_parsed = Message::from_vec(&other_wire).unwrap();
        match verify_message(&store, &other_wire, &other_parsed, now) {
            TsigVerifyOutcome::Invalid {
                rcode, tsig_error, ..
            } => {
                assert_eq!(rcode, ResponseCode::NotAuth);
                assert_eq!(tsig_error, Some(u16::from(TsigError::BadKey)));
            }
            other => panic!("expected Invalid BADKEY, got {other:?}"),
        }

        // Expired fudge window -> Invalid (BADTIME).
        let (valid_wire, _) = sign_request(&key, &unsigned, now).unwrap();
        let valid_parsed = Message::from_vec(&valid_wire).unwrap();
        match verify_message(
            &store,
            &valid_wire,
            &valid_parsed,
            now + u64::from(DEFAULT_TSIG_FUDGE) + 1,
        ) {
            TsigVerifyOutcome::Invalid {
                rcode, tsig_error, ..
            } => {
                assert_eq!(rcode, ResponseCode::NotAuth);
                assert_eq!(tsig_error, Some(u16::from(TsigError::BadTime)));
            }
            other => panic!("expected Invalid BADTIME, got {other:?}"),
        }
    }

    #[test]
    fn multi_chunk_transfer_mac_chaining_verified_by_hickory_verifier() {
        let now = 1_700_000_000u64;
        let secret = b"transfer-chain-secret-key";
        let store = TsigStore::from_config(&[key_cfg(
            "axfr.example.com.",
            TsigAlgorithm::HmacSha256,
            secret,
        )])
        .unwrap();
        let key = store.get("axfr.example.com.").unwrap();
        let hickory_signer = key.to_signer(DEFAULT_TSIG_FUDGE).unwrap();

        // Client finalizes AXFR request with hickory's `TSigner` and gets a `TSigVerifier`.
        let mut req = sample_query(77, "example.com.", RecordType::AXFR);
        let mut verifier = req.finalize(&hickory_signer, now).unwrap().unwrap();
        let req_wire = req.to_vec().unwrap();
        let req_parsed = Message::from_vec(&req_wire).unwrap();

        let verified = match verify_message(&store, &req_wire, &req_parsed, now) {
            TsigVerifyOutcome::Verified(v) => v,
            other => panic!("expected Verified, got {other:?}"),
        };

        // Server signs 3 chained transfer frames: frame 0 with `sign_response_with_mac`,
        // frames 1 & 2 with `sign_transfer_chunk`.
        let mut msg0 = Message::response(req.id, OpCode::Query);
        msg0.add_query(req.queries[0].clone());
        let (wire0, mac0) =
            sign_response_with_mac(&key, &msg0, &verified.request_mac, now).unwrap();

        let msg1 = Message::response(req.id, OpCode::Query);
        let (wire1, mac1) = sign_transfer_chunk(&key, &msg1, &mac0, now).unwrap();

        let msg2 = Message::response(req.id, OpCode::Query);
        let (wire2, mac2) = sign_transfer_chunk(&key, &msg2, &mac1, now).unwrap();

        // Both hickory's `TSigVerifier` AND our `verify_chained_message` must accept all 3 frames!
        assert!(verifier.verify(&wire0).is_ok());
        assert!(verifier.verify(&wire1).is_ok());
        assert!(verifier.verify(&wire2).is_ok());

        let v_mac0 =
            verify_chained_message(&key, &wire0, &verified.request_mac, true, now).unwrap();
        assert_eq!(v_mac0, mac0);
        let v_mac1 = verify_chained_message(&key, &wire1, &v_mac0, false, now).unwrap();
        assert_eq!(v_mac1, mac1);
        let v_mac2 = verify_chained_message(&key, &wire2, &v_mac1, false, now).unwrap();
        assert_eq!(v_mac2, mac2);

        // Out-of-order frame (wrong previous MAC) must be rejected.
        assert!(verify_chained_message(&key, &wire2, &v_mac0, false, now).is_err());
    }

    #[test]
    fn acl_combinations_and_default_deny() {
        let client_ok: IpAddr = "192.0.2.10".parse().unwrap();
        let client_other: IpAddr = "198.51.100.5".parse().unwrap();
        let key = Arc::new(
            TsigKey::new(
                Name::from_ascii("ops-key.example.com.").unwrap(),
                TsigAlgorithm::HmacSha256,
                b"secret".to_vec(),
                "inline",
            )
            .unwrap(),
        );
        let verified = VerifiedTsig {
            key_name: "ops-key.example.com.".into(),
            key,
            request_mac: vec![1, 2, 3],
            fudge: 300,
            time_signed: 1_700_000_000,
        };

        // Empty ACL denies by default.
        assert!(!acl_allows(&[], client_ok, Some(&verified)));
        assert!(!acl_allows(&[], client_ok, None));

        // CIDR-only entry.
        let cidr_only = vec![ZoneAclEntry {
            cidr: Some("192.0.2.0/24".into()),
            tsig_key: None,
        }];
        assert!(acl_allows(&cidr_only, client_ok, None));
        assert!(acl_allows(&cidr_only, client_ok, Some(&verified)));
        assert!(!acl_allows(&cidr_only, client_other, Some(&verified)));

        // Key-only entry (case-insensitive & trailing dot insensitive).
        let key_only = vec![ZoneAclEntry {
            cidr: None,
            tsig_key: Some("OPS-KEY.EXAMPLE.COM".into()),
        }];
        assert!(!acl_allows(&key_only, client_ok, None));
        assert!(acl_allows(&key_only, client_other, Some(&verified)));

        // Both CIDR and TSIG required on same entry (logical AND).
        let both = vec![ZoneAclEntry {
            cidr: Some("192.0.2.0/24".into()),
            tsig_key: Some("ops-key.example.com.".into()),
        }];
        assert!(acl_allows(&both, client_ok, Some(&verified)));
        assert!(!acl_allows(&both, client_ok, None));
        assert!(!acl_allows(&both, client_other, Some(&verified)));

        // Misconfigured empty entry does not match.
        let empty_entry = vec![ZoneAclEntry {
            cidr: None,
            tsig_key: None,
        }];
        assert!(!acl_allows(&empty_entry, client_ok, Some(&verified)));
    }

    #[test]
    fn verify_caps_client_fudge_at_max_server_fudge_secs() {
        let now = 1_700_000_000u64;
        let store = TsigStore::from_config(&[key_cfg(
            "cap.example.com.",
            TsigAlgorithm::HmacSha256,
            b"server-fudge-cap-secret",
        )])
        .unwrap();
        let key = store.get("cap.example.com.").unwrap();

        // Client sets maximum possible fudge (65535s ~= 18.2 hours).
        let mut msg = sample_query(1234, "example.com.", RecordType::SOA);
        let signer = key.to_signer(u16::MAX).unwrap();
        let stub = TSIG::new(
            to_proto_algorithm(key.algorithm),
            now,
            u16::MAX,
            Vec::new(),
            msg.id,
            None,
            Vec::new(),
        );
        let tbs = message_tbs(&msg, &stub, &key.name).unwrap();
        let mac = signer.sign(&tbs).unwrap();
        msg.set_signature(Box::new(make_tsig_record(
            key.name.clone(),
            stub.set_mac(mac),
        )));
        let wire = msg.to_vec().unwrap();
        let parsed = Message::from_vec(&wire).unwrap();

        // Within MAX_SERVER_FUDGE_SECS (300s) -> accepted.
        assert!(matches!(
            verify_message(&store, &wire, &parsed, now + MAX_SERVER_FUDGE_SECS),
            TsigVerifyOutcome::Verified(_)
        ));

        // Beyond MAX_SERVER_FUDGE_SECS (diff = 400s) -> rejected with BADTIME despite fudge = 65535.
        for check_now in [now + 400, now - 400] {
            match verify_message(&store, &wire, &parsed, check_now) {
                TsigVerifyOutcome::Invalid {
                    rcode, tsig_error, ..
                } => {
                    assert_eq!(rcode, ResponseCode::NotAuth);
                    assert_eq!(tsig_error, Some(u16::from(TsigError::BadTime)));
                }
                other => panic!("expected Invalid BADTIME at {check_now}, got {other:?}"),
            }
        }
    }

    #[test]
    fn replay_cache_rejects_duplicates_prunes_expired_and_enforces_cap() {
        let cache = TsigReplayCache::new(2);
        let t0 = 1_700_000_000u64;

        // Fresh entry is accepted; duplicate (even with different key casing) within window is rejected.
        assert!(cache.check_and_record("ddns.example.com.", b"mac-1", t0));
        assert!(!cache.check_and_record("DDNS.EXAMPLE.COM", b"mac-1", t0 + 10));
        assert!(!cache.check_and_record("ddns.example.com.", b"mac-1", t0 + MAX_SERVER_FUDGE_SECS));

        // Once expired past MAX_SERVER_FUDGE_SECS, the entry is pruned and accepted again.
        let t1 = t0 + MAX_SERVER_FUDGE_SECS + 1;
        assert!(cache.check_and_record("ddns.example.com.", b"mac-1", t1));

        // Capacity bound (2 entries): inserting a 3rd evicts the oldest entry (`mac-1`).
        assert!(cache.check_and_record("ddns.example.com.", b"mac-2", t1 + 1));
        assert!(cache.check_and_record("ddns.example.com.", b"mac-3", t1 + 2));
        assert!(!cache.check_and_record("ddns.example.com.", b"mac-2", t1 + 3));
        assert!(!cache.check_and_record("ddns.example.com.", b"mac-3", t1 + 3));
        assert!(cache.check_and_record("ddns.example.com.", b"mac-1", t1 + 3));
    }
}
