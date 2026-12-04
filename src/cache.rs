//! Response cache with serve-stale (RFC 8767), prefetch signalling and disk persistence.

pub mod management;
pub mod predict;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use hickory_proto::op::{Message, ResponseCode};
use serde::Serialize;

use crate::config::CacheConfig;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
                hickory_proto::rr::RData::CNAME(n) => {
                    targets.push(crate::rewrite::normalize(&n.0.to_ascii()).into_boxed_str())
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

#[derive(Clone)]
struct Entry {
    /// Decoded response, shared (not cloned) with hits for logging/plugins/explain.
    message: Arc<Message>,
    /// Wire form plus byte offsets of every RR TTL field (OPT excluded), so the
    /// server path can answer by copying and patching instead of encoding.
    wire: Arc<Wire>,
    stored_at: u64,
    ttl: u32,
    info: Arc<AnswerInfo>,
    /// Insert-time blocking verdict `(blocker generation, per-group blocked bits)`.
    verdict: Option<(u64, u64)>,
    /// Inserted by a predictive prefetch (for hit attribution).
    predicted: bool,
}

struct Wire {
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

pub struct CacheHit {
    pub freshness: Freshness,
    /// Every RR TTL is clamped to this on the way out.
    pub remaining: u32,
    stored: Arc<Message>,
    wire: Arc<Wire>,
    pub info: Arc<AnswerInfo>,
    pub verdict: Option<(u64, u64)>,
    /// Entry came from a predictive prefetch.
    pub predicted: bool,
}

impl CacheHit {
    /// Stored response with original TTLs. Fine for rcode/rdata inspection.
    pub fn stored(&self) -> &Message {
        &self.stored
    }

    /// Owned response with TTLs clamped to `remaining`.
    pub fn message(&self) -> Message {
        let mut m = Message::clone(&self.stored);
        for r in m
            .answers
            .iter_mut()
            .chain(m.authorities.iter_mut())
            .chain(m.additionals.iter_mut())
        {
            r.ttl = r.ttl.min(self.remaining);
        }
        m
    }

    /// Wire response for a request with `id`/`rd`: one copy, TTLs and header patched in place.
    pub fn to_wire(&self, id: u16, rd: bool) -> Vec<u8> {
        let mut b = self.wire.bytes.to_vec();
        b[0..2].copy_from_slice(&id.to_be_bytes());
        b[2] = (b[2] & !1) | rd as u8;
        for &o in self.wire.ttl_offsets.iter() {
            let o = o as usize;
            let t = u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
            b[o..o + 4].copy_from_slice(&t.min(self.remaining).to_be_bytes());
        }
        b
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
}

pub fn key(name: &str, qtype: impl std::fmt::Display) -> String {
    format!("{name}|{qtype}")
}

impl Cache {
    pub fn new(cfg: &CacheConfig) -> Self {
        Self {
            cfg: cfg.clone(),
            inner: quick_cache::sync::Cache::new(cfg.max_entries.max(1) as usize),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Whether existing entries have the requested lookup policy and capacity.
    /// Persistence scheduling and predictive prefetch do not change cached entries.
    pub(crate) fn matches_policy(&self, cfg: &CacheConfig) -> bool {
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

    fn ttl_of(&self, m: &Message) -> u32 {
        let ttl = if m.answers.is_empty() {
            // Negative answer: SOA minimum (RFC 2308), else configured default.
            m.authorities
                .iter()
                .find_map(|r| match &r.data {
                    hickory_proto::rr::RData::SOA(soa) => Some(soa.minimum.min(r.ttl)),
                    _ => None,
                })
                .unwrap_or(self.cfg.negative_ttl)
        } else {
            m.answers.iter().map(|r| r.ttl).min().unwrap_or(0)
        };
        ttl.clamp(self.cfg.min_ttl, self.cfg.max_ttl)
    }

    pub fn insert(&self, key: String, m: &Message) {
        self.insert_with(key, m, Arc::new(AnswerInfo::from_message(m)), None);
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
        if !self.cfg.enabled
            || !matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            || m.metadata.truncation
        {
            return;
        }
        let Some(wire) = m.to_vec().ok().and_then(Wire::new) else {
            return;
        };
        self.inner.insert(
            key,
            Entry {
                message: Arc::new(m.clone()),
                wire: Arc::new(wire),
                stored_at: now(),
                ttl: self.ttl_of(m),
                info,
                verdict,
                predicted,
            },
        );
    }

    pub fn get(&self, key: &str) -> Option<CacheHit> {
        self.get_at(key, now())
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
        let ttl = e.ttl as u64;
        let (freshness, remaining) = if age < ttl {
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
        Some((e.stored_at + e.ttl as u64).saturating_sub(now()))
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

    /// Persist all entries. Format: magic, then repeated
    /// `u16 keylen | key | u64 stored_at | u32 ttl | u32 len | bytes`.
    pub fn save(&self, path: &Path) -> Result<usize> {
        let mut buf = b"SDNSC1".to_vec();
        let mut n = 0;
        for (k, e) in self.inner.iter() {
            let bytes = &e.wire.bytes;
            buf.extend_from_slice(&(k.len() as u16).to_be_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&e.stored_at.to_be_bytes());
            buf.extend_from_slice(&e.ttl.to_be_bytes());
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(bytes);
            n += 1;
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, path)?;
        Ok(n)
    }

    /// Load persisted entries, skipping those beyond the serve-stale window.
    pub fn load(&self, path: &Path) -> Result<usize> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut rest = data
            .strip_prefix(b"SDNSC1")
            .context("bad cache file magic")?;
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            anyhow::ensure!(r.len() >= n, "truncated cache file");
            let (a, b) = r.split_at(n);
            *r = b;
            Ok(a)
        }
        let t = now();
        let mut n = 0;
        while !rest.is_empty() {
            let kl = u16::from_be_bytes(take(&mut rest, 2)?.try_into()?) as usize;
            let k = std::str::from_utf8(take(&mut rest, kl)?)?.to_string();
            let stored_at = u64::from_be_bytes(take(&mut rest, 8)?.try_into()?);
            let ttl = u32::from_be_bytes(take(&mut rest, 4)?.try_into()?);
            let bl = u32::from_be_bytes(take(&mut rest, 4)?.try_into()?) as usize;
            let bytes = take(&mut rest, bl)?;
            if t.saturating_sub(stored_at) < ttl as u64 + self.cfg.serve_stale_secs {
                // A corrupt record is skipped rather than failing the whole load.
                let (Ok(message), Some(wire)) =
                    (Message::from_vec(bytes), Wire::new(bytes.to_vec()))
                else {
                    continue;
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
                        stored_at,
                        ttl,
                    },
                );
                n += 1;
            }
        }
        Ok(n)
    }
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
        let t = now();
        assert_eq!(c.get_at("k", t).unwrap().freshness, Freshness::Fresh);
        let p = c.get_at("k", t + 55).unwrap();
        assert_eq!(p.freshness, Freshness::Prefetch);
        assert!(p.message().answers[0].ttl <= 5);
        let s = c.get_at("k", t + 100).unwrap();
        assert_eq!(s.freshness, Freshness::Stale);
        assert_eq!(s.message().answers[0].ttl, 30);
        assert!(c.get_at("k", t + 200).is_none());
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

    /// A cache.bin written by the previous (moka, wire-bytes) build loads unchanged; corrupt
    /// records are skipped instead of failing the load.
    #[test]
    fn loads_legacy_file_and_skips_corrupt_records() {
        fn rec(buf: &mut Vec<u8>, k: &str, bytes: &[u8]) {
            buf.extend_from_slice(&(k.len() as u16).to_be_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&now().to_be_bytes());
            buf.extend_from_slice(&300u32.to_be_bytes());
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        let dir = tmp("legacy");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.bin");
        let mut buf = b"SDNSC1".to_vec();
        rec(&mut buf, "a|A", &msg(300).to_vec().unwrap());
        rec(&mut buf, "bad|A", &[0xff; 5]);
        rec(&mut buf, "b|A|do", &msg(300).to_vec().unwrap());
        std::fs::write(&path, &buf).unwrap();
        let c = Cache::new(&CacheConfig::default());
        assert_eq!(c.load(&path).unwrap(), 2);
        assert!(c.get("a|A").is_some() && c.get("b|A|do").is_some() && c.get("bad|A").is_none());
        std::fs::remove_dir_all(dir).ok();
    }
}
