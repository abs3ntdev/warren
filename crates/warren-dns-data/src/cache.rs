//! Response cache with serve-stale (RFC 8767), prefetch signalling and disk persistence.

pub mod management;
pub mod predict;

use std::fmt::Write as _;
use std::io::{BufWriter, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use ipnet::IpNet;
use serde::Serialize;

use warren_config::CacheConfig;

static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);
static MONO_BASE: LazyLock<(Instant, u64)> = LazyLock::new(|| (Instant::now(), unix_now()));

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Monotonic clock anchored to Unix seconds at process start (immune to NTP jumps,
/// never panics on pre-1970 RTC).
pub(super) fn now() -> u64 {
    let (t0, base) = *MONO_BASE;
    base.saturating_add(t0.elapsed().as_secs())
}

/// Names and addresses in an answer that group blocking re-checks (CNAME uncloaking,
/// answer-IP blocking). Extracted once per upstream response.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct AnswerInfo {
    /// CNAME targets in answer order (normalized, no trailing dot).
    pub targets: Box<[Box<str>]>,
    /// A/AAAA addresses.
    pub ips: Box<[std::net::IpAddr]>,
}

impl AnswerInfo {
    pub fn from_message(m: &Message) -> Self {
        let mut targets = Vec::new();
        let mut ips = Vec::new();
        for r in &m.answers {
            match &r.data {
                RData::CNAME(n) => {
                    targets.push(crate::rewrite::normalize(&n.0.to_ascii()).into_boxed_str());
                }
                RData::SVCB(s) => collect_svcb(s, &mut targets, &mut ips),
                RData::HTTPS(h) => collect_svcb(&h.0, &mut targets, &mut ips),
                RData::Unknown { code, rdata } if *code == RecordType::DNAME => {
                    let mut dec = BinDecoder::new(&rdata.anything);
                    if let Ok(name) = Name::read(&mut dec)
                        && !name.is_root()
                    {
                        targets.push(crate::rewrite::normalize(&name.to_ascii()).into_boxed_str());
                    }
                }
                d => ips.extend(d.ip_addr()),
            }
        }
        Self {
            targets: targets.into(),
            ips: ips.into(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty() && self.ips.is_empty()
    }
}

fn collect_svcb(
    s: &hickory_proto::rr::rdata::SVCB,
    targets: &mut Vec<Box<str>>,
    ips: &mut Vec<std::net::IpAddr>,
) {
    if !s.target_name.is_root() {
        let t = crate::rewrite::normalize(&s.target_name.to_ascii());
        if !t.is_empty() {
            targets.push(t.into_boxed_str());
        }
    }
    for (_, val) in &s.svc_params {
        match val {
            SvcParamValue::Ipv4Hint(h) => {
                ips.extend(h.0.iter().map(|a| std::net::IpAddr::V4(a.0)));
            }
            SvcParamValue::Ipv6Hint(h) => {
                ips.extend(h.0.iter().map(|a| std::net::IpAddr::V6(a.0)));
            }
            _ => {}
        }
    }
}

/// Normalize an upstream response before storing in cache: clear AA/CD, set RA, strip upstream
/// EDNS0 (so cookies/padding/NSID/EDE/ECS never leak; clean OPT is synthesized per client).
fn normalize_for_cache(m: &mut Message) {
    m.metadata.authoritative = false;
    m.metadata.recursion_available = true;
    m.metadata.checking_disabled = false;
    m.edns = None;
}

#[derive(Clone)]
struct Entry {
    /// Decoded normalized response, shared (not cloned) with hits for logging/plugins/explain.
    message: Arc<Message>,
    /// Wire form plus byte offsets of every RR TTL field (OPT excluded), so the
    /// server path can answer by copying and patching instead of encoding.
    wire: Arc<Wire>,
    /// Monotonic timestamp (in `now()` seconds).
    stored_at: u64,
    ttl: u32,
    info: Arc<AnswerInfo>,
    /// Insert-time blocking verdict `(blocker generation, per-group blocked bits)`.
    verdict: Option<(u64, u64)>,
    /// Inserted by a predictive prefetch (for hit attribution).
    predicted: bool,
}

/// Pre-encoded DNS wire response with cached RR TTL byte offsets so answers can be
/// emitted by copying and patching in place (zero `Message::clone()`, zero `BinEncoder`).
pub struct Wire {
    bytes: Box<[u8]>,
    ttl_offsets: Box<[u32]>,
}

impl Wire {
    fn new(bytes: Vec<u8>) -> Option<Self> {
        let ttl_offsets = ttl_offsets(&bytes)?.into_boxed_slice();
        Some(Self {
            bytes: bytes.into_boxed_slice(),
            ttl_offsets,
        })
    }

    /// Raw cached wire bytes (normalized, no EDNS0 OPT record).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Copy and patch cached wire bytes for a client request with optional EDNS0 OPT record
    /// carrying RFC 5001 NSID (option 3) and/or RFC 7873 DNS Cookie (option 10).
    #[allow(clippy::too_many_arguments)]
    pub fn to_wire_for_with_options(
        &self,
        id: u16,
        rd: bool,
        cd: bool,
        allow_ad: bool,
        want_edns: bool,
        want_do: bool,
        nsid: Option<&[u8]>,
        cookie: Option<&[u8]>,
        stale_ttl: Option<u32>,
        age: u32,
    ) -> Vec<u8> {
        let (opt_nsid, opt_cookie, rdlen) = if want_edns {
            let mut rdlen = 0usize;
            let n = nsid.filter(|bytes| {
                if let Some(next) = 4usize
                    .checked_add(bytes.len())
                    .and_then(|x| rdlen.checked_add(x))
                    && next <= u16::MAX as usize
                {
                    rdlen = next;
                    true
                } else {
                    false
                }
            });
            let c = cookie.filter(|bytes| {
                if let Some(next) = 4usize
                    .checked_add(bytes.len())
                    .and_then(|x| rdlen.checked_add(x))
                    && next <= u16::MAX as usize
                {
                    rdlen = next;
                    true
                } else {
                    false
                }
            });
            (n, c, rdlen)
        } else {
            (None, None, 0)
        };

        let opt_len = if want_edns { 11 + rdlen } else { 0 };
        let mut b = Vec::with_capacity(self.bytes.len() + opt_len);
        b.extend_from_slice(&self.bytes);
        b[0..2].copy_from_slice(&id.to_be_bytes());
        // Clear AA (bit 2) and set RD (bit 0).
        b[2] = (b[2] & !0x05) | rd as u8;
        // Ensure RA (bit 7), set CD (bit 4), clear AD (bit 5) unless client requested DO or AD.
        let mut f = (b[3] | 0x80) & !0x10;
        if cd {
            f |= 0x10;
        }
        if !allow_ad {
            f &= !0x20;
        }
        b[3] = f;
        if stale_ttl.is_some() || age != 0 {
            for &o in self.ttl_offsets.iter() {
                let o = o as usize;
                let next = if let Some(stale) = stale_ttl {
                    stale
                } else {
                    let t = u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
                    t.saturating_sub(age)
                };
                b[o..o + 4].copy_from_slice(&next.to_be_bytes());
            }
        }
        if want_edns {
            let ar = u16::from_be_bytes([b[10], b[11]]).saturating_add(1);
            b[10..12].copy_from_slice(&ar.to_be_bytes());
            // Clean OPT RR (RFC 6891): root name (0), TYPE=41, CLASS=1232 (0x04d0),
            // ext_rcode=0, version=0, DO bit, Z=0, RDLENGTH.
            let do_byte = if want_do { 0x80 } else { 0x00 };
            let [rdlen_hi, rdlen_lo] = (rdlen as u16).to_be_bytes();
            b.extend_from_slice(&[
                0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, do_byte, 0x00, rdlen_hi, rdlen_lo,
            ]);
            if let Some(bytes) = opt_nsid {
                b.extend_from_slice(&3u16.to_be_bytes());
                b.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                b.extend_from_slice(bytes);
            }
            if let Some(bytes) = opt_cookie {
                b.extend_from_slice(&10u16.to_be_bytes());
                b.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                b.extend_from_slice(bytes);
            }
        }
        b
    }
}

/// Skip an encoded (possibly compressed) name starting at `i`; returns the index after it.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *b.get(i)? as usize;
        match l & 0xC0 {
            0x00 if l == 0 => return Some(i + 1),
            0x00 => i += 1 + l,
            0xC0 => return Some(i + 2),
            _ => return None,
        }
    }
}

/// Offsets of the TTL field of every answer/authority/additional RR, skipping OPT
/// (whose "TTL" carries EDNS flags). `None` if the message is malformed.
fn ttl_offsets(b: &[u8]) -> Option<Vec<u32>> {
    let c = |o: usize| Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize);
    let (qd, rr) = (c(4)?, c(6)? + c(8)? + c(10)?);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)? + 4;
    }
    let mut out = Vec::with_capacity(rr);
    for _ in 0..rr {
        i = skip_name(b, i)?;
        let rtype = c(i)?;
        let rdlen = c(i + 8)?;
        if rtype != 41 {
            out.push(i as u32 + 4);
        }
        i += 10 + rdlen;
    }
    (i <= b.len()).then_some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Freshness {
    Fresh,
    /// Fresh, but close enough to expiry that a background refresh should run.
    Prefetch,
    Stale,
}

#[derive(Clone)]
pub struct CacheHit {
    pub freshness: Freshness,
    /// Minimum remaining TTL of the served answer (or `stale_answer_ttl` when stale).
    pub remaining: u32,
    /// Elapsed seconds since insertion (subtracted from stored RR TTLs when fresh/prefetch).
    pub age: u32,
    /// Seconds beyond the original TTL, not the replacement answer TTL.
    pub stale_age_secs: u64,
    stored: Arc<Message>,
    wire: Arc<Wire>,
    pub info: Arc<AnswerInfo>,
    pub verdict: Option<(u64, u64)>,
    /// Entry came from a predictive prefetch.
    pub predicted: bool,
}

impl CacheHit {
    /// Stored response with normalized/clamped insert-time TTLs. Fine for rcode/rdata inspection.
    pub fn stored(&self) -> &Message {
        &self.stored
    }

    /// Pre-encoded wire template backing this cache entry.
    pub fn wire(&self) -> &Arc<Wire> {
        &self.wire
    }

    /// Owned response with TTLs decremented by `age` (or set to `stale_answer_ttl` when stale).
    pub fn message(&self) -> Message {
        let mut m = Message::clone(&self.stored);
        for r in m
            .answers
            .iter_mut()
            .chain(m.authorities.iter_mut())
            .chain(m.additionals.iter_mut())
        {
            r.ttl = if self.freshness == Freshness::Stale {
                self.remaining
            } else {
                r.ttl.saturating_sub(self.age)
            };
        }
        m
    }

    /// Wire response for a request with `id`/`rd`: one copy, TTLs and header patched in place.
    pub fn to_wire(&self, id: u16, rd: bool) -> Vec<u8> {
        self.to_wire_for(id, rd, false, true, false, false)
    }

    /// Wire response with per-client header flags (`id`, `rd`, `cd`, `allow_ad`) and optional
    /// clean EDNS0 OPT record (no upstream options leaked).
    pub fn to_wire_for(
        &self,
        id: u16,
        rd: bool,
        cd: bool,
        allow_ad: bool,
        edns: bool,
        dnssec_ok: bool,
    ) -> Vec<u8> {
        self.to_wire_for_with_options(id, rd, cd, allow_ad, edns, dnssec_ok, None, None)
    }

    /// Wire response with per-client header flags (`id`, `rd`, `cd`, `allow_ad`) and optional
    /// clean EDNS0 OPT record carrying optional RFC 5001 NSID (option 3) and RFC 7873 DNS Cookie
    /// (option 10). Appends the OPT RR directly onto the patched wire bytes (zero `Message::clone`,
    /// zero `BinEncoder`).
    #[allow(clippy::too_many_arguments)]
    pub fn to_wire_for_with_options(
        &self,
        id: u16,
        rd: bool,
        cd: bool,
        allow_ad: bool,
        want_edns: bool,
        want_do: bool,
        nsid: Option<&[u8]>,
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        self.wire.to_wire_for_with_options(
            id,
            rd,
            cd,
            allow_ad,
            want_edns,
            want_do,
            nsid,
            cookie,
            (self.freshness == Freshness::Stale).then_some(self.remaining),
            self.age,
        )
    }
}

#[derive(Debug, Default, Serialize)]
pub struct CacheStats {
    pub entries: u64,
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
}

pub struct Cache {
    cfg: CacheConfig,
    inner: quick_cache::sync::Cache<String, Entry>,
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    pub predictions: predict::Feedback,
    save_lock: Mutex<()>,
}

pub fn key(name: &str, qtype: impl std::fmt::Display) -> String {
    format!("{name}|{qtype}")
}

/// Stack buffer size for zero-allocation cache key formatting (`253` max DNS name + type + flags
/// + pool + ECS CIDR fits comfortably under 384 bytes).
const STACK_KEY_CAP: usize = 384;

/// Borrowed cache key components for zero-allocation lookups via [`Cache::get_parts`].
///
/// Formats identically to the canonical string cache key:
/// `name|qtype[|CLASS][|do][|cd][|pool=name][|ecs=net][|stub=zone_key]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheKeyParts<'a> {
    pub name: &'a str,
    pub qtype: RecordType,
    pub qclass: DNSClass,
    pub dnssec: bool,
    pub cd: bool,
    pub pool: Option<&'a str>,
    pub ecs: Option<IpNet>,
    pub stub: Option<&'a str>,
}

struct StackWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> StackWriter<'a> {
    #[inline]
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            overflow: false,
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        let b = s.as_bytes();
        let end = self.len.saturating_add(b.len());
        if end <= self.buf.len() {
            self.buf[self.len..end].copy_from_slice(b);
            self.len = end;
        } else {
            self.overflow = true;
        }
    }

    #[inline]
    fn push_byte(&mut self, byte: u8) {
        if self.len < self.buf.len() {
            self.buf[self.len] = byte;
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }
}

impl std::fmt::Write for StackWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s);
        if self.overflow {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

#[inline]
fn fast_record_type_str(rt: RecordType) -> Option<&'static str> {
    Some(match rt {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::CNAME => "CNAME",
        RecordType::HTTPS => "HTTPS",
        RecordType::SVCB => "SVCB",
        RecordType::TXT => "TXT",
        RecordType::MX => "MX",
        RecordType::NS => "NS",
        RecordType::PTR => "PTR",
        RecordType::SOA => "SOA",
        RecordType::SRV => "SRV",
        RecordType::CAA => "CAA",
        RecordType::DS => "DS",
        RecordType::DNSKEY => "DNSKEY",
        RecordType::RRSIG => "RRSIG",
        RecordType::NSEC => "NSEC",
        RecordType::NSEC3 => "NSEC3",
        RecordType::NAPTR => "NAPTR",
        RecordType::TLSA => "TLSA",
        RecordType::SSHFP => "SSHFP",
        RecordType::ANY => "ANY",
        _ => return None,
    })
}

impl<'a> CacheKeyParts<'a> {
    /// Basic `IN`-class key for `(name, qtype)` with no DO/CD/pool/ECS qualifiers.
    #[inline]
    pub const fn new(name: &'a str, qtype: RecordType) -> Self {
        Self {
            name,
            qtype,
            qclass: DNSClass::IN,
            dnssec: false,
            cd: false,
            pool: None,
            ecs: None,
            stub: None,
        }
    }

    #[inline]
    fn write_to(&self, w: &mut StackWriter<'_>) -> bool {
        w.push_str(self.name);
        w.push_byte(b'|');
        if let Some(rt) = fast_record_type_str(self.qtype) {
            w.push_str(rt);
        } else if write!(w, "{}", self.qtype).is_err() {
            return false;
        }
        if self.qclass != DNSClass::IN {
            w.push_byte(b'|');
            if write!(w, "{}", self.qclass).is_err() {
                return false;
            }
        }
        if self.dnssec {
            w.push_str("|do");
        }
        if self.cd {
            w.push_str("|cd");
        }
        if let Some(p) = self.pool {
            w.push_str("|pool=");
            w.push_str(p);
        }
        if let Some(net) = self.ecs {
            w.push_str("|ecs=");
            if write!(w, "{net}").is_err() {
                return false;
            }
        }
        if let Some(stub) = self.stub {
            w.push_str("|stub=");
            w.push_str(stub);
        }
        !w.overflow
    }

    #[cold]
    #[inline(never)]
    fn to_key_string_slow(self) -> String {
        let mut k = key(self.name, self.qtype);
        if self.qclass != DNSClass::IN {
            let _ = write!(k, "|{}", self.qclass);
        }
        if self.dnssec {
            k.push_str("|do");
        }
        if self.cd {
            k.push_str("|cd");
        }
        if let Some(p) = self.pool {
            k.push_str("|pool=");
            k.push_str(p);
        }
        if let Some(net) = self.ecs {
            let _ = write!(k, "|ecs={net}");
        }
        if let Some(stub) = self.stub {
            k.push_str("|stub=");
            k.push_str(stub);
        }
        k
    }

    /// Format into a stack buffer (zero heap allocation for keys <= 384 bytes) and pass `&str`
    /// to `f`, falling back to a heap `String` only on oversized keys.
    #[inline]
    pub fn with_str<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        let mut buf = [0u8; STACK_KEY_CAP];
        let mut w = StackWriter::new(&mut buf);
        if self.write_to(&mut w) {
            let len = w.len;
            let s = std::str::from_utf8(&buf[..len]).expect("cache key is valid utf-8");
            f(s)
        } else {
            let owned = self.to_key_string_slow();
            f(&owned)
        }
    }

    /// Materialize the canonical `String` key (single exact-size allocation on the common path).
    pub fn to_key_string(self) -> String {
        self.with_str(str::to_owned)
    }
}

impl Cache {
    pub fn new(cfg: &CacheConfig) -> Self {
        Self {
            cfg: cfg.clone(),
            inner: quick_cache::sync::Cache::new(cfg.max_entries.max(1) as usize),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            predictions: Default::default(),
            save_lock: Mutex::new(()),
        }
    }

    /// Whether existing entries have the requested lookup policy and capacity.
    /// Persistence scheduling and predictive prefetch do not change cached entries.
    pub fn matches_policy(&self, cfg: &CacheConfig) -> bool {
        let old = &self.cfg;
        (
            old.enabled,
            old.max_entries,
            old.min_ttl,
            old.max_ttl,
            old.negative_ttl,
            old.serve_stale_secs,
            old.stale_answer_ttl,
            old.prefetch_secs,
        ) == (
            cfg.enabled,
            cfg.max_entries,
            cfg.min_ttl,
            cfg.max_ttl,
            cfg.negative_ttl,
            cfg.serve_stale_secs,
            cfg.stale_answer_ttl,
            cfg.prefetch_secs,
        )
    }

    /// Effective upper TTL bound (`max_ttl == 0` means unlimited).
    fn effective_max_ttl(&self) -> u32 {
        if self.cfg.max_ttl == 0 {
            u32::MAX
        } else {
            self.cfg.max_ttl
        }
    }

    /// Clamp `ttl` within `[min(min_ttl, max), max]` so misconfigured or unlimited bounds never panic.
    fn clamp_ttl(&self, ttl: u32, min_ttl: u32) -> u32 {
        let max = self.effective_max_ttl();
        let min = min_ttl.min(max);
        ttl.clamp(min, max)
    }

    fn ttl_of(&self, m: &Message) -> u32 {
        let ttl = if m.answers.is_empty() {
            // Negative answer: SOA minimum (RFC 2308), else min authority/additional TTL,
            // else configured default.
            m.authorities
                .iter()
                .find_map(|r| match &r.data {
                    RData::SOA(soa) => Some(soa.minimum.min(r.ttl)),
                    _ => None,
                })
                .or_else(|| {
                    m.authorities
                        .iter()
                        .chain(m.additionals.iter())
                        .map(|r| r.ttl)
                        .min()
                })
                .unwrap_or(self.cfg.negative_ttl)
        } else {
            m.answers
                .iter()
                .chain(m.authorities.iter())
                .chain(m.additionals.iter())
                .map(|r| match &r.data {
                    RData::SOA(soa) => soa.minimum.min(r.ttl),
                    _ => r.ttl,
                })
                .min()
                .unwrap_or(0)
        };
        self.clamp_ttl(ttl, self.cfg.min_ttl)
    }

    fn can_cache(&self, m: &Message) -> bool {
        self.cfg.enabled
            && matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            && !m.metadata.truncation
    }

    pub fn insert(&self, key: String, m: &Message) {
        self.insert_with(key, m, Arc::new(AnswerInfo::from_message(m)), None);
    }

    /// Insert using structured [`CacheKeyParts`] (produces the same canonical key as [`Self::insert`]).
    pub fn insert_parts(&self, key: &CacheKeyParts<'_>, m: &Message) {
        self.insert(key.to_key_string(), m);
    }

    /// Insert with a precomputed [`AnswerInfo`] and blocking verdict.
    pub fn insert_with(
        &self,
        key: String,
        m: &Message,
        info: Arc<AnswerInfo>,
        verdict: Option<(u64, u64)>,
    ) {
        self.insert_origin(key, m, info, verdict, false);
    }

    /// [`Self::insert_with`], tagging whether a predictive prefetch produced the entry.
    pub fn insert_origin(
        &self,
        key: String,
        m: &Message,
        info: Arc<AnswerInfo>,
        verdict: Option<(u64, u64)>,
        predicted: bool,
    ) {
        if !self.can_cache(m) || self.ttl_of(m) == 0 {
            return;
        }
        let _ = self.insert_origin_owned(key, m.clone(), info, verdict, predicted);
    }

    /// Like [`Self::insert_origin`], taking ownership of `m` so no `Message::clone()` occurs.
    ///
    /// Returns `Ok(CacheHit)` backed by the freshly-encoded [`Wire`] bytes and normalized
    /// `Arc<Message>` when stored (allowing cache misses to serve wire bytes without calling
    /// `Message::to_vec()` a second time), or `Err(Box<Message>)` when uncacheable, effective
    /// TTL is zero (RFC 8767 §4), or encoding fails.
    pub fn insert_origin_owned(
        &self,
        key: String,
        mut m: Message,
        info: Arc<AnswerInfo>,
        verdict: Option<(u64, u64)>,
        predicted: bool,
    ) -> std::result::Result<CacheHit, Box<Message>> {
        if !self.can_cache(&m) {
            return Err(Box::new(m));
        }
        // RFC 8767 §4: zero-TTL responses are transaction-only and must never be cached or served stale.
        let entry_ttl = self.ttl_of(&m);
        if entry_ttl == 0 {
            return Err(Box::new(m));
        }
        normalize_for_cache(&mut m);
        let negative = m.answers.is_empty();
        for r in m
            .answers
            .iter_mut()
            .chain(m.authorities.iter_mut())
            .chain(m.additionals.iter_mut())
        {
            let base = if negative {
                match &r.data {
                    RData::SOA(soa) => soa.minimum.min(r.ttl),
                    _ => r.ttl,
                }
            } else {
                r.ttl
            };
            r.ttl = self.clamp_ttl(base, entry_ttl);
        }
        let Some(wire) = m.to_vec().ok().and_then(Wire::new) else {
            return Err(Box::new(m));
        };
        let message = Arc::new(m);
        let wire = Arc::new(wire);
        let stored_at = now();
        if predicted {
            self.predictions
                .insert(&key, &message, stored_at + u64::from(entry_ttl));
        }
        self.inner.insert(
            key,
            Entry {
                message: Arc::clone(&message),
                wire: Arc::clone(&wire),
                stored_at,
                ttl: entry_ttl,
                info: Arc::clone(&info),
                verdict,
                predicted,
            },
        );
        Ok(CacheHit {
            freshness: Freshness::Fresh,
            remaining: entry_ttl,
            age: 0,
            stale_age_secs: 0,
            stored: message,
            wire,
            info,
            verdict,
            predicted,
        })
    }

    /// [`Self::insert_origin_owned`] taking structured [`CacheKeyParts`].
    pub fn insert_origin_parts_owned(
        &self,
        key: &CacheKeyParts<'_>,
        m: Message,
        info: Arc<AnswerInfo>,
        verdict: Option<(u64, u64)>,
        predicted: bool,
    ) -> std::result::Result<CacheHit, Box<Message>> {
        if !self.can_cache(&m) || self.ttl_of(&m) == 0 {
            return Err(Box::new(m));
        }
        self.insert_origin_owned(key.to_key_string(), m, info, verdict, predicted)
    }

    pub fn get(&self, key: &str) -> Option<CacheHit> {
        self.get_at(key, now())
    }

    /// Zero-allocation lookup using structured [`CacheKeyParts`].
    #[inline]
    pub fn get_parts(&self, key: &CacheKeyParts<'_>) -> Option<CacheHit> {
        self.get_parts_at(key, now())
    }

    #[doc(hidden)]
    #[inline]
    pub fn get_parts_at(&self, key: &CacheKeyParts<'_>, t: u64) -> Option<CacheHit> {
        if !self.cfg.enabled {
            return None;
        }
        key.with_str(|k| self.get_at(k, t))
    }

    #[doc(hidden)]
    pub fn get_at(&self, key: &str, t: u64) -> Option<CacheHit> {
        if !self.cfg.enabled {
            return None;
        }
        let Some(e) = self.inner.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let age = t.saturating_sub(e.stored_at);
        self.eval_hit(key, e, age)
    }

    fn eval_hit(&self, key: &str, e: Entry, age: u64) -> Option<CacheHit> {
        let ttl = e.ttl as u64;
        let (freshness, remaining) = if ttl == 0 {
            self.inner.remove(key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        } else if age < ttl {
            let left = (ttl - age) as u32;
            (
                if left <= self.cfg.prefetch_secs {
                    Freshness::Prefetch
                } else {
                    Freshness::Fresh
                },
                left,
            )
        } else if age < ttl + self.cfg.serve_stale_secs {
            (Freshness::Stale, self.cfg.stale_answer_ttl)
        } else {
            self.inner.remove(key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if freshness == Freshness::Stale {
            self.stale_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        Some(CacheHit {
            freshness,
            remaining,
            age: age.min(u32::MAX as u64) as u32,
            stale_age_secs: age.saturating_sub(ttl),
            stored: e.message,
            wire: e.wire,
            info: e.info,
            verdict: e.verdict,
            predicted: e.predicted,
        })
    }

    /// Seconds of TTL left for `key` (0 when expired), without touching hit/miss stats.
    pub fn ttl_left(&self, key: &str) -> Option<u64> {
        let e = self.inner.peek(key)?;
        Some(u64::from(e.ttl).saturating_sub(now().saturating_sub(e.stored_at)))
    }

    /// A/AAAA addresses of every cached answer (bypass cross-check; walks the whole cache, API only).
    pub fn answer_ips(&self) -> std::collections::HashSet<std::net::IpAddr> {
        self.inner
            .iter()
            .flat_map(|(_, e)| e.info.ips.to_vec())
            .collect()
    }

    pub fn clear(&self) {
        self.inner.clear();
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.inner.len() as u64,
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }

    /// Persist all entries with default policy fingerprint `0`.
    pub fn save(&self, path: &Path) -> Result<usize> {
        self.save_with_policy(path, 0)
    }

    /// Persist all entries tagged with `policy_hash`.
    ///
    /// Format: `b"SDNSC2"` magic, 8-byte little-endian `policy_hash`, then repeated
    /// `u16 keylen | key | u64 stored_at | u32 ttl | u32 len | bytes`.
    /// Streams directly to a `0o600` temp file, fsyncs, and atomically renames.
    pub fn save_with_policy(&self, path: &Path, policy_hash: u64) -> Result<usize> {
        let _guard = self.save_lock.lock().unwrap();
        let mono_now = now();
        let wall_now = unix_now();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            create_dir_private(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("{}.{seq}.tmp", std::process::id()));
        let write_result = (|| -> Result<usize> {
            let file =
                create_private_file(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            let mut w = BufWriter::new(file);
            w.write_all(CACHE_MAGIC_V2)?;
            w.write_all(&policy_hash.to_le_bytes())?;
            let mut n = 0;
            for (k, e) in self.inner.iter() {
                if e.ttl == 0 {
                    continue;
                }
                let Ok(kl) = u16::try_from(k.len()) else {
                    continue;
                };
                let bytes = &e.wire.bytes;
                let Ok(bl) = u32::try_from(bytes.len()) else {
                    continue;
                };
                let age = mono_now.saturating_sub(e.stored_at);
                let wall_stored_at = wall_now.saturating_sub(age);
                w.write_all(&kl.to_be_bytes())?;
                w.write_all(k.as_bytes())?;
                w.write_all(&wall_stored_at.to_be_bytes())?;
                w.write_all(&e.ttl.to_be_bytes())?;
                w.write_all(&bl.to_be_bytes())?;
                w.write_all(bytes)?;
                n += 1;
            }
            w.flush()?;
            let file = w.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)
                .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
            Ok(n)
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_result
    }

    /// Load persisted entries with default policy fingerprint `0`, skipping those beyond
    /// the serve-stale window.
    pub fn load(&self, path: &Path) -> Result<usize> {
        self.load_with_policy(path, 0)
    }

    /// Load persisted entries whose stored policy fingerprint matches `policy_hash`,
    /// skipping entries beyond the serve-stale window. Legacy (`SDNSC1`), unrecognized,
    /// or mismatched-policy cache files trigger a graceful cold start (`Ok(0)`).
    pub fn load_with_policy(&self, path: &Path, policy_hash: u64) -> Result<usize> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let Some(rest) = data.strip_prefix(CACHE_MAGIC_V2) else {
            tracing::info!(
                path = %path.display(),
                "ignoring legacy or unrecognized cache file format; starting with cold cache"
            );
            return Ok(0);
        };
        if rest.len() < 8 {
            tracing::info!(
                path = %path.display(),
                "ignoring truncated cache file header; starting with cold cache"
            );
            return Ok(0);
        }
        let (hash_bytes, mut rest) = rest.split_at(8);
        let stored_hash = u64::from_le_bytes(hash_bytes.try_into().unwrap());
        if stored_hash != policy_hash {
            tracing::info!(
                path = %path.display(),
                stored_hash,
                expected_hash = policy_hash,
                "cache policy fingerprint mismatch; starting with cold cache"
            );
            return Ok(0);
        }
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            anyhow::ensure!(r.len() >= n, "truncated cache file");
            let (a, b) = r.split_at(n);
            *r = b;
            Ok(a)
        }
        let wall_now = unix_now();
        let mono_now = now();
        let mut n = 0;
        while !rest.is_empty() {
            let kl = u16::from_be_bytes(take(&mut rest, 2)?.try_into()?) as usize;
            let k = std::str::from_utf8(take(&mut rest, kl)?)?.to_string();
            let wall_stored_at = u64::from_be_bytes(take(&mut rest, 8)?.try_into()?);
            let ttl = u32::from_be_bytes(take(&mut rest, 4)?.try_into()?);
            let bl = u32::from_be_bytes(take(&mut rest, 4)?.try_into()?) as usize;
            let bytes = take(&mut rest, bl)?;
            let age = wall_now.saturating_sub(wall_stored_at);
            if ttl > 0 && age < ttl as u64 + self.cfg.serve_stale_secs {
                // A corrupt record is skipped rather than failing the whole load.
                let Ok(mut message) = Message::from_vec(bytes) else {
                    continue;
                };
                let wire = if message.edns.is_some()
                    || message.metadata.authoritative
                    || !message.metadata.recursion_available
                    || message.metadata.checking_disabled
                {
                    normalize_for_cache(&mut message);
                    let Some(w) = message.to_vec().ok().and_then(Wire::new) else {
                        continue;
                    };
                    w
                } else {
                    let Some(w) = Wire::new(bytes.to_vec()) else {
                        continue;
                    };
                    w
                };
                let info = Arc::new(AnswerInfo::from_message(&message));
                self.inner.insert(
                    k,
                    Entry {
                        info,
                        verdict: None,
                        predicted: false,
                        message: Arc::new(message),
                        wire: Arc::new(wire),
                        stored_at: mono_now.saturating_sub(age),
                        ttl,
                    },
                );
                n += 1;
            }
        }
        Ok(n)
    }
}

const CACHE_MAGIC_V2: &[u8; 6] = b"SDNSC2";

fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};

    fn msg(ttl: u32) -> Message {
        let mut m = Message::response(1, OpCode::Query);
        let n = Name::from_ascii("example.com.").unwrap();
        m.add_query(Query::query(n.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            n,
            ttl,
            RData::A(A("1.2.3.4".parse().unwrap())),
        ));
        m
    }

    #[test]
    fn dnssec_keys_separate() {
        let c = Cache::new(&CacheConfig::default());
        c.insert("a|A".into(), &msg(300));
        assert!(c.get("a|A|do").is_none());
        c.insert("a|A|do".into(), &msg(100));
        assert!(c.get("a|A").unwrap().message().answers[0].ttl > 100);
        assert!(c.get("a|A|do").unwrap().message().answers[0].ttl <= 100);
    }

    #[test]
    fn hits_do_not_mutate_stored_entry() {
        let cfg = CacheConfig {
            min_ttl: 0,
            serve_stale_secs: 100,
            ..Default::default()
        };
        let c = Cache::new(&cfg);
        c.insert("k".into(), &msg(60));
        let t = now();
        let h = c.get_at("k", t + 100).unwrap();
        assert_eq!(h.message().answers[0].ttl, 30);
        let w = Message::from_vec(&h.to_wire(999, false)).unwrap();
        assert_eq!((w.answers[0].ttl, w.metadata.id), (30, 999));
        let f = c.get_at("k", t).unwrap();
        assert_eq!(f.message().answers[0].ttl, 60);
        assert_eq!(
            Message::from_vec(&f.to_wire(1, true)).unwrap().answers[0].ttl,
            60
        );
        assert_eq!(f.stored().metadata.id, 1);
    }

    #[test]
    fn fresh_prefetch_stale_expired() {
        let cfg = CacheConfig {
            min_ttl: 0,
            serve_stale_secs: 100,
            prefetch_secs: 10,
            ..Default::default()
        };
        let c = Cache::new(&cfg);
        c.insert("k".into(), &msg(60));
        let t = c.inner.peek("k").unwrap().stored_at;
        assert_eq!(c.get_at("k", t).unwrap().freshness, Freshness::Fresh);
        let p = c.get_at("k", t + 55).unwrap();
        assert_eq!(p.freshness, Freshness::Prefetch);
        assert!(p.message().answers[0].ttl <= 5);
        let s = c.get_at("k", t + 100).unwrap();
        assert_eq!(s.freshness, Freshness::Stale);
        assert_eq!(s.stale_age_secs, 40);
        assert_eq!(s.message().answers[0].ttl, 30);
        assert!(c.get_at("k", t + 200).is_none());
    }

    #[test]
    fn unused_predictions_count_once_and_lose_priority_until_a_hit() {
        let c = Cache::new(&CacheConfig::default());
        let fill = || c.insert_origin("cold".into(), &msg(60), Arc::default(), None, true);
        fill();
        fill();
        fill();
        assert_eq!(c.predictions.totals(), (0, 2));
        assert!(c.predictions.score("cold", 8) < c.predictions.score("new", 4));
        c.predictions.served("cold", &c.get("cold").unwrap());
        fill();
        assert_eq!(c.predictions.score("cold", 8), 8);
        assert_eq!(c.predictions.totals(), (1, 2));
        c.clear();
        assert_eq!(c.predictions.totals(), (1, 3));
        assert_eq!(c.predictions.totals(), (1, 3));
    }

    /// The patched wire answer decodes to exactly `message()` with the new ID/RD, including
    /// authority/additional records, compressed names and an OPT record whose TTL is not touched.
    #[test]
    fn wire_matches_message() {
        use hickory_proto::op::Edns;
        use hickory_proto::rr::rdata::{NS, SOA};
        let cfg = CacheConfig {
            min_ttl: 0,
            serve_stale_secs: 100,
            prefetch_secs: 10,
            ..Default::default()
        };
        let c = Cache::new(&cfg);
        let mut m = msg(60);
        let z = Name::from_ascii("example.com.").unwrap();
        let ns = Name::from_ascii("ns1.example.com.").unwrap();
        m.add_answer(Record::from_rdata(
            z.clone(),
            40,
            RData::A(A("5.6.7.8".parse().unwrap())),
        ));
        m.add_authority(Record::from_rdata(
            z.clone(),
            500,
            RData::NS(NS(ns.clone())),
        ));
        m.add_additional(Record::from_rdata(
            ns,
            900,
            RData::A(A("9.9.9.9".parse().unwrap())),
        ));
        let mut e = Edns::new();
        e.set_dnssec_ok(true);
        m.set_edns(e);
        c.insert("k|do".into(), &m);
        let mut neg = msg(0);
        neg.answers.clear();
        neg.add_authority(Record::from_rdata(
            z.clone(),
            3600,
            RData::SOA(SOA::new(z.clone(), z, 1, 2, 3, 4, 120)),
        ));
        c.insert("neg".into(), &neg);
        let t = now();
        for (key, dt) in [
            ("k|do", 0),
            ("k|do", 35),
            ("k|do", 100),
            ("neg", 0),
            ("neg", 115),
            ("neg", 150),
        ] {
            let h = c.get_at(key, t + dt).unwrap();
            let mut want = h.message();
            want.metadata.id = 4242;
            want.metadata.recursion_desired = false;
            let got = Message::from_vec(&h.to_wire(4242, false)).unwrap();
            assert_eq!(got.to_vec().unwrap(), want.to_vec().unwrap(), "{key} +{dt}");
            assert!(got.edns.is_none() || got.edns.as_ref().unwrap().flags().dnssec_ok);
        }
    }

    #[test]
    fn ttl_offsets_rejects_garbage() {
        assert!(ttl_offsets(&[0xff; 5]).is_none());
        assert!(ttl_offsets(&[0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 3, b'a']).is_none());
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("warren-cache-{}-{name}", std::process::id()))
    }

    #[test]
    fn persist_roundtrip() {
        let dir = tmp("rt");
        let path = dir.join("cache.bin");
        let c = Cache::new(&CacheConfig::default());
        c.insert("a|A".into(), &msg(300));
        c.insert("b|A".into(), &msg(300));
        assert_eq!(c.save(&path).unwrap(), 2);
        let c2 = Cache::new(&CacheConfig::default());
        assert_eq!(c2.load(&path).unwrap(), 2);
        assert!(c2.get("a|A").is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Corrupt records inside a valid SDNSC2 file are skipped instead of failing the load,
    /// while legacy SDNSC1 files trigger a graceful cold start (`Ok(0)`).
    #[test]
    fn skips_corrupt_records_and_cold_starts_on_legacy_magic() {
        fn rec(buf: &mut Vec<u8>, k: &str, bytes: &[u8]) {
            buf.extend_from_slice(&(k.len() as u16).to_be_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&unix_now().to_be_bytes());
            buf.extend_from_slice(&300u32.to_be_bytes());
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        let dir = tmp("legacy");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.bin");

        // Legacy SDNSC1 file must cold-start cleanly (Ok(0)).
        let mut legacy = b"SDNSC1".to_vec();
        rec(&mut legacy, "a|A", &msg(300).to_vec().unwrap());
        std::fs::write(&path, &legacy).unwrap();
        let c_legacy = Cache::new(&CacheConfig::default());
        assert_eq!(c_legacy.load(&path).unwrap(), 0);
        assert!(c_legacy.get("a|A").is_none());

        // Valid SDNSC2 file skips corrupt records while loading good ones.
        let mut buf = b"SDNSC2".to_vec();
        buf.extend_from_slice(&0u64.to_le_bytes());
        rec(&mut buf, "a|A", &msg(300).to_vec().unwrap());
        rec(&mut buf, "bad|A", &[0xff; 5]);
        rec(&mut buf, "b|A|do", &msg(300).to_vec().unwrap());
        std::fs::write(&path, &buf).unwrap();
        let c = Cache::new(&CacheConfig::default());
        assert_eq!(c.load(&path).unwrap(), 2);
        assert!(c.get("a|A").is_some() && c.get("b|A|do").is_some() && c.get("bad|A").is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn load_with_policy_skips_mismatched_hash_and_loads_matching() {
        let dir = tmp("policy");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("cache.bin");
        let c = Cache::new(&CacheConfig::default());
        c.insert("a|A".into(), &msg(300));
        c.insert("b|A".into(), &msg(300));
        let policy_a = 0x1122_3344_5566_7788u64;
        let policy_b = 0x8877_6655_4433_2211u64;
        assert_eq!(c.save_with_policy(&path, policy_a).unwrap(), 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "newly created cache dir should be 0o700");
            assert_eq!(file_mode, 0o600, "persisted cache file should be 0o600");
        }

        // Mismatched policy hash -> graceful cold start (Ok(0)).
        let wrong = Cache::new(&CacheConfig::default());
        assert_eq!(wrong.load_with_policy(&path, policy_b).unwrap(), 0);
        assert!(wrong.get("a|A").is_none());

        // Matching policy hash -> entries load.
        let right = Cache::new(&CacheConfig::default());
        assert_eq!(right.load_with_policy(&path, policy_a).unwrap(), 2);
        assert!(right.get("a|A").is_some());
        assert!(right.get("b|A").is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pool_key_tag_prevents_flag_and_token_collisions() {
        let c = Cache::new(&CacheConfig::default());
        let dnssec_key = CacheKeyParts {
            dnssec: true,
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        let pool_do_key = CacheKeyParts {
            pool: Some("do"),
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        assert_eq!(dnssec_key.to_key_string(), "example.com|A|do");
        assert_eq!(pool_do_key.to_key_string(), "example.com|A|pool=do");
        assert_ne!(dnssec_key.to_key_string(), pool_do_key.to_key_string());

        c.insert_parts(&dnssec_key, &msg(300));
        assert!(c.get_parts(&dnssec_key).is_some());
        assert!(
            c.get_parts(&pool_do_key).is_none(),
            "pool=\"do\" must not collide with dnssec=true"
        );

        let cd_key = CacheKeyParts {
            cd: true,
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        let pool_cd_key = CacheKeyParts {
            pool: Some("cd"),
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        assert_ne!(cd_key.to_key_string(), pool_cd_key.to_key_string());

        let ecs_key = CacheKeyParts {
            ecs: Some("198.51.100.0/24".parse().unwrap()),
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        let pool_ecs_key = CacheKeyParts {
            pool: Some("ecs=198.51.100.0/24"),
            ..CacheKeyParts::new("example.com", RecordType::A)
        };
        assert_ne!(ecs_key.to_key_string(), pool_ecs_key.to_key_string());
    }

    #[test]
    fn normalizes_flags_strips_upstream_edns_and_obeys_ad_cd() {
        use hickory_proto::op::Edns;
        use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
        let c = Cache::new(&CacheConfig::default());
        let mut m = msg(120);
        m.metadata.authoritative = true;
        m.metadata.recursion_available = false;
        m.metadata.authentic_data = true;
        let mut e = Edns::new();
        e.set_max_payload(4096);
        e.set_dnssec_ok(true);
        e.options_mut().insert(EdnsOption::Unknown(
            u16::from(EdnsCode::NSID),
            b"up-ns1".to_vec(),
        ));
        m.set_edns(e);
        c.insert("a|A".into(), &m);

        let hit = c.get("a|A").unwrap();
        // Client without EDNS, without AD/DO: no OPT, AA=0, RA=1, AD=0, CD=0.
        let plain =
            Message::from_vec(&hit.to_wire_for(11, true, false, false, false, false)).unwrap();
        assert_eq!(plain.metadata.id, 11);
        assert!(!plain.metadata.authoritative);
        assert!(plain.metadata.recursion_available);
        assert!(plain.metadata.recursion_desired);
        assert!(!plain.metadata.authentic_data);
        assert!(!plain.metadata.checking_disabled);
        assert!(plain.edns.is_none());

        // Client with EDNS+DO+CD: clean OPT (1232, DO=1, no upstream options), AD=1, CD=1.
        let edns = Message::from_vec(&hit.to_wire_for(22, false, true, true, true, true)).unwrap();
        assert_eq!(edns.metadata.id, 22);
        assert!(!edns.metadata.authoritative);
        assert!(edns.metadata.recursion_available);
        assert!(!edns.metadata.recursion_desired);
        assert!(edns.metadata.authentic_data);
        assert!(edns.metadata.checking_disabled);
        let opt = edns.edns.as_ref().expect("clean OPT synthesized");
        assert_eq!(opt.max_payload(), 1232);
        assert!(opt.flags().dnssec_ok);
        assert!(
            opt.options().options.is_empty(),
            "upstream EDNS options stripped"
        );
    }

    #[test]
    fn min_ttl_floor_and_decrement_by_age() {
        let cfg = CacheConfig {
            min_ttl: 30,
            max_ttl: 300,
            serve_stale_secs: 0,
            ..Default::default()
        };
        let c = Cache::new(&cfg);
        let mut m = msg(0);
        m.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            100,
            RData::A(A("5.6.7.8".parse().unwrap())),
        ));
        c.insert("k".into(), &m);
        let t = now();
        let h0 = c.get_at("k", t).unwrap();
        assert_eq!(h0.remaining, 30);
        assert_eq!(h0.message().answers[0].ttl, 30);
        assert_eq!(h0.message().answers[1].ttl, 100);
        let h20 = c.get_at("k", t + 20).unwrap();
        assert_eq!(h20.remaining, 10);
        assert_eq!(h20.message().answers[0].ttl, 10);
        assert_eq!(h20.message().answers[1].ttl, 80);
        let w20 = Message::from_vec(&h20.to_wire(7, true)).unwrap();
        assert_eq!((w20.answers[0].ttl, w20.answers[1].ttl), (10, 80));
    }

    #[test]
    fn answer_info_extracts_svcb_https_and_dname() {
        use hickory_proto::rr::rdata::{
            HTTPS, NULL, SVCB,
            svcb::{IpHint, SvcParamKey},
        };
        use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
        let mut m = Message::response(1, OpCode::Query);
        let owner = Name::from_ascii("app.example.").unwrap();
        let target = Name::from_ascii("tracker.cdn.example.").unwrap();
        let svcb = SVCB::new(
            1,
            target.clone(),
            vec![(
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A("203.0.113.5".parse().unwrap())])),
            )],
        );
        m.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::HTTPS(HTTPS(svcb)),
        ));
        // Root target "." must NOT be recorded as a target name.
        let root_svcb = SVCB::new(1, Name::root(), vec![]);
        m.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::SVCB(root_svcb),
        ));
        // DNAME encoded as wire Name in Unknown rdata.
        let mut wire = Vec::new();
        let mut enc = BinEncoder::new(&mut wire);
        Name::from_ascii("alias.evil.example.")
            .unwrap()
            .emit(&mut enc)
            .unwrap();
        m.add_answer(Record::from_rdata(
            owner,
            60,
            RData::Unknown {
                code: RecordType::DNAME,
                rdata: NULL::with(wire),
            },
        ));
        let info = AnswerInfo::from_message(&m);
        let targets: Vec<&str> = info.targets.iter().map(|s| s.as_ref()).collect();
        assert_eq!(targets, vec!["tracker.cdn.example", "alias.evil.example"]);
        assert_eq!(
            info.ips.as_ref(),
            &["203.0.113.5".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn wire_with_options_encodes_nsid_and_cookie_and_patches_ttls() {
        use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};

        let cfg = CacheConfig {
            min_ttl: 0,
            max_ttl: 300,
            serve_stale_secs: 60,
            ..Default::default()
        };
        let c = Cache::new(&cfg);
        c.insert("example.com|A".into(), &msg(120));
        let t = now();
        let hit = c.get_at("example.com|A", t + 25).unwrap();

        let nsid = b"warren-node-1";
        let cookie: [u8; 16] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
            0xa7, 0xa8,
        ];

        // Both NSID (option 3) and Cookie (option 10) with DO=1.
        let wire = hit.to_wire_for_with_options(
            0x1234,
            true,
            false,
            true,
            true,
            true,
            Some(nsid),
            Some(&cookie),
        );
        let parsed = Message::from_vec(&wire).expect("valid DNS wire message");
        assert_eq!(parsed.metadata.id, 0x1234);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].ttl, 95);
        let opt = parsed.edns.as_ref().expect("OPT RR present");
        assert_eq!(opt.max_payload(), 1232);
        assert!(opt.flags().dnssec_ok);
        match opt.options().get(EdnsCode::NSID) {
            Some(EdnsOption::NSID(p)) => assert_eq!(p.as_ref(), nsid),
            Some(EdnsOption::Unknown(3, b)) => assert_eq!(b.as_slice(), nsid),
            other => panic!("unexpected NSID option: {other:?}"),
        }
        match opt.options().get(EdnsCode::Cookie) {
            Some(EdnsOption::Unknown(10, b)) => assert_eq!(b.as_slice(), &cookie),
            other => panic!("unexpected Cookie option: {other:?}"),
        }

        // Cookie only, DO=0.
        let wire_cookie = hit.to_wire_for_with_options(
            0x5678,
            true,
            false,
            false,
            true,
            false,
            None,
            Some(&cookie),
        );
        let parsed_cookie = Message::from_vec(&wire_cookie).expect("valid cookie-only wire");
        let opt_cookie = parsed_cookie.edns.as_ref().expect("OPT present");
        assert!(!opt_cookie.flags().dnssec_ok);
        assert!(opt_cookie.options().get(EdnsCode::NSID).is_none());
        match opt_cookie.options().get(EdnsCode::Cookie) {
            Some(EdnsOption::Unknown(10, b)) => assert_eq!(b.as_slice(), &cookie),
            other => panic!("unexpected Cookie option: {other:?}"),
        }

        // NSID only, DO=0.
        let wire_nsid =
            hit.to_wire_for_with_options(0x9abc, true, false, false, true, false, Some(nsid), None);
        let parsed_nsid = Message::from_vec(&wire_nsid).expect("valid nsid-only wire");
        let opt_nsid = parsed_nsid.edns.as_ref().expect("OPT present");
        assert!(opt_nsid.options().get(EdnsCode::Cookie).is_none());
        match opt_nsid.options().get(EdnsCode::NSID) {
            Some(EdnsOption::NSID(p)) => assert_eq!(p.as_ref(), nsid),
            Some(EdnsOption::Unknown(3, b)) => assert_eq!(b.as_slice(), nsid),
            other => panic!("unexpected NSID option: {other:?}"),
        }

        // want_edns=false must not emit an OPT RR even when options are supplied.
        let wire_plain = hit.to_wire_for_with_options(
            0x0042,
            true,
            false,
            false,
            false,
            true,
            Some(nsid),
            Some(&cookie),
        );
        let parsed_plain = Message::from_vec(&wire_plain).expect("valid plain wire");
        assert!(parsed_plain.edns.is_none());
        assert_eq!(parsed_plain.answers[0].ttl, 95);
    }

    #[test]
    fn key_parts_matches_canonical_string_keys_and_oversized_fallback() {
        let c = Cache::new(&CacheConfig::default());

        // Fast record type table must agree with RecordType::Display.
        for rt in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::CNAME,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::TXT,
            RecordType::MX,
            RecordType::NS,
            RecordType::PTR,
            RecordType::SOA,
            RecordType::SRV,
            RecordType::CAA,
            RecordType::DS,
            RecordType::DNSKEY,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::NSEC3,
            RecordType::NAPTR,
            RecordType::TLSA,
            RecordType::SSHFP,
            RecordType::ANY,
        ] {
            assert_eq!(fast_record_type_str(rt), Some(rt.to_string().as_str()));
        }

        let basic = CacheKeyParts::new("example.com", RecordType::A);
        assert_eq!(basic.to_key_string(), "example.com|A");
        c.insert_parts(&basic, &msg(120));
        assert!(c.get("example.com|A").is_some());
        assert!(c.get_parts(&basic).is_some());

        let qualified = CacheKeyParts {
            name: "example.com",
            qtype: RecordType::AAAA,
            qclass: DNSClass::CH,
            dnssec: true,
            cd: true,
            pool: Some("corp"),
            ecs: Some("198.51.100.0/24".parse().unwrap()),
            stub: None,
        };
        let expected = "example.com|AAAA|CH|do|cd|pool=corp|ecs=198.51.100.0/24";
        assert_eq!(qualified.to_key_string(), expected);
        c.insert(expected.into(), &msg(90));
        assert!(c.get_parts(&qualified).is_some());
        assert!(
            c.get_parts(&CacheKeyParts {
                cd: false,
                ..qualified
            })
            .is_none()
        );

        // Oversized key (> STACK_KEY_CAP) falls back cleanly to heap formatting.
        let long_name = "a".repeat(STACK_KEY_CAP + 32);
        let big = CacheKeyParts::new(&long_name, RecordType::TXT);
        let big_str = format!("{long_name}|TXT");
        assert_eq!(big.to_key_string(), big_str);
        c.insert_parts(&big, &msg(60));
        assert!(c.get_parts(&big).is_some());
        assert!(c.get(&big_str).is_some());
    }

    #[test]
    fn insert_origin_owned_returns_hit_without_reencode_and_preserves_uncacheable() {
        let c = Cache::new(&CacheConfig::default());
        let m = msg(180);
        let info = Arc::new(AnswerInfo::from_message(&m));
        let hit = c
            .insert_origin_owned("owned.example|A".into(), m, info, None, false)
            .expect("cacheable response returns CacheHit");
        assert_eq!(hit.freshness, Freshness::Fresh);
        assert_eq!(hit.age, 0);
        assert_eq!(hit.remaining, 180);
        let parsed = Message::from_vec(&hit.to_wire_for(99, true, false, true, true, false))
            .expect("valid wire from owned insert");
        assert_eq!(parsed.metadata.id, 99);
        assert_eq!(parsed.answers[0].ttl, 180);
        assert!(c.get("owned.example|A").is_some());

        // Uncacheable response (ServFail) returns Err(m) untouched.
        let mut sf = msg(60);
        sf.metadata.response_code = ResponseCode::ServFail;
        let err_msg = c
            .insert_origin_owned(
                "sf.example|A".into(),
                sf,
                Arc::new(AnswerInfo::default()),
                None,
                false,
            )
            .err()
            .expect("ServFail must not be cached");
        assert_eq!(err_msg.metadata.response_code, ResponseCode::ServFail);
        assert!(c.get("sf.example|A").is_none());
    }

    #[test]
    fn max_ttl_zero_means_unlimited_and_never_panics_with_min_ttl() {
        let c = Cache::new(&CacheConfig {
            min_ttl: 30,
            max_ttl: 0,
            negative_ttl: 15,
            ..Default::default()
        });

        // Positive answer below min_ttl is floored to 30; large TTL is kept uncapped.
        c.insert("small.example|A".into(), &msg(5));
        let hit = c.get("small.example|A").expect("cached small positive");
        assert_eq!(hit.remaining, 30);
        assert_eq!(hit.stored.answers[0].ttl, 30);

        c.insert("large.example|A".into(), &msg(200_000));
        let hit = c.get("large.example|A").expect("cached large positive");
        assert_eq!(hit.remaining, 200_000);
        assert_eq!(hit.stored.answers[0].ttl, 200_000);

        // Negative answer (NXDOMAIN) with SOA minimum below min_ttl and without SOA.
        let mut nx_soa = Message::response(1, OpCode::Query);
        nx_soa.metadata.response_code = ResponseCode::NXDomain;
        nx_soa.add_authority(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            20,
            RData::SOA(hickory_proto::rr::rdata::SOA::new(
                Name::from_ascii("ns1.example.").unwrap(),
                Name::from_ascii("hostmaster.example.").unwrap(),
                1,
                3600,
                600,
                86400,
                10,
            )),
        ));
        c.insert("nx-soa.example|A".into(), &nx_soa);
        let hit = c.get("nx-soa.example|A").expect("cached nxdomain with soa");
        assert_eq!(hit.remaining, 30);
        assert_eq!(hit.stored.authorities[0].ttl, 30);

        let mut nx_plain = Message::response(2, OpCode::Query);
        nx_plain.metadata.response_code = ResponseCode::NXDomain;
        c.insert("nx-plain.example|A".into(), &nx_plain);
        let hit = c.get("nx-plain.example|A").expect("cached plain nxdomain");
        assert_eq!(hit.remaining, 30);

        // Defensive: even direct construction with min_ttl > max_ttl > 0 must not panic.
        let inverted = Cache::new(&CacheConfig {
            min_ttl: 120,
            max_ttl: 60,
            ..Default::default()
        });
        inverted.insert("inv.example|A".into(), &msg(10));
        let hit = inverted.get("inv.example|A").expect("cached inverted");
        assert_eq!(hit.remaining, 60);
        assert_eq!(hit.stored.answers[0].ttl, 60);
    }

    #[test]
    fn zero_ttl_answer_is_not_cached_served_stale_or_loaded() {
        let cfg = CacheConfig {
            min_ttl: 0,
            serve_stale_secs: 60,
            stale_answer_ttl: 30,
            ..Default::default()
        };
        let c = Cache::new(&cfg);

        // Positive TTL-0 answer must not be admitted or served stale.
        let m = msg(0);
        let info = Arc::new(AnswerInfo::from_message(&m));
        let returned = c
            .insert_origin_owned("zero.example|A".into(), m, info, None, false)
            .err()
            .expect("effective TTL-0 answer must not be cached");
        assert_eq!(returned.answers[0].ttl, 0);
        c.insert("zero.example|A".into(), &msg(0));
        assert_eq!(c.stats().entries, 0);
        let t = now();
        assert!(c.get_at("zero.example|A", t).is_none());
        assert!(c.get_at("zero.example|A", t + 5).is_none());

        // Negative answer with SOA minimum 0 must also stay uncached when min_ttl == 0.
        let mut nx_zero = Message::response(1, OpCode::Query);
        nx_zero.metadata.response_code = ResponseCode::NXDomain;
        nx_zero.add_authority(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            0,
            RData::SOA(hickory_proto::rr::rdata::SOA::new(
                Name::from_ascii("ns1.example.").unwrap(),
                Name::from_ascii("hostmaster.example.").unwrap(),
                1,
                3600,
                600,
                86400,
                0,
            )),
        ));
        c.insert("nx-zero.example|A".into(), &nx_zero);
        assert!(c.get_at("nx-zero.example|A", t).is_none());

        // Persisted SDNSC2 files containing a legacy ttl=0 entry must not load it into serve-stale.
        let dir = tmp("zero-ttl-load");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.bin");
        let mut buf = b"SDNSC2".to_vec();
        buf.extend_from_slice(&0u64.to_le_bytes());
        let bytes = msg(0).to_vec().unwrap();
        let key = "persisted-zero.example|A";
        buf.extend_from_slice(&(key.len() as u16).to_be_bytes());
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(&unix_now().to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(&bytes);
        std::fs::write(&path, &buf).unwrap();

        let loaded = c.load(&path).unwrap();
        assert_eq!(loaded, 0);
        assert!(c.get(key).is_none());
        std::fs::remove_dir_all(dir).ok();
    }
}
